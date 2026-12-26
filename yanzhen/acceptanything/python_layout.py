"""Resolve a Django application's own declarations without evaluating build files."""

import hashlib
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .formats import require


def owner(root: Path, entry: Path | None) -> Path:
    """Only ancestors of the actual entry may supply application dependencies."""
    folder = entry or root
    require(folder.resolve().is_relative_to(root.resolve()), "管理入口超出快照")
    while True:
        for name in ("requirements.txt", "requirements/base.txt", "pyproject.toml"):
            file = folder / name
            if not file.is_file():
                continue
            require(
                file.resolve().is_relative_to(root.resolve()) and not file.is_symlink(),
                "依赖声明超出快照",
            )
            if name != "pyproject.toml":
                return folder
            spec = tomllib.loads(file.read_text(encoding="utf-8-sig"))
            if spec.get("project", {}).get("dependencies") or spec.get("tool", {}).get(
                "poetry", {}
            ).get("dependencies"):
                return folder
        if folder == root:
            return root
        require(
            folder.parent != folder and folder.is_relative_to(root), "管理入口不合法"
        )
        folder = folder.parent


@dataclass
class Requirements:
    lines: list[str] = field(default_factory=list)
    hashes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)

    def include(self, root: Path, file: Path):
        require(file.is_file() and not file.is_symlink(), "依赖引用超出快照")
        file = file.resolve()
        require(file.is_relative_to(root.resolve()), "依赖引用超出快照")
        name = file.relative_to(root.resolve()).as_posix()
        if name in self.sources:
            return
        content = file.read_bytes()
        self.sources[name] = hashlib.sha256(content).hexdigest()
        # Rebuild requirement lines as data. Never pass repository options or
        # include paths through to the installer.
        raw = content.decode("utf-8-sig").replace("\r\n", "\n")
        for line in re.sub(r"\\\n", " ", raw).splitlines():
            text = re.sub(r"(?:^|\s+)#.*", "", line).strip()
            if not text or re.fullmatch(
                r"(?:-i|--index-url)\s+https://(?:pypi\.python\.org|pypi\.org)/simple/?",
                text,
            ):
                continue
            include = re.fullmatch(r"(?:-r\s*|--requirement[= ])([\w./-]+)", text)
            if include:
                require(not Path(include[1]).is_absolute(), "不允许绝对依赖引用")
                self.include(root, file.parent / include[1])
                continue
            parts = re.split(r"\s+--hash(?:=|\s+)", text)
            requirement = Requirement(parts[0])
            require(
                not requirement.url and "$" not in text and "\\" not in text,
                "不支持动态依赖或自定义源",
            )
            item = str(requirement)
            if len(parts) > 1:
                hashes = tuple(sorted(set(x.strip().lower() for x in parts[1:])))
                require(
                    len(requirement.specifier) == 1
                    and all(
                        s.operator == "==" and "*" not in s.version
                        for s in requirement.specifier
                    )
                    and all(re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes),
                    "带摘要的依赖必须使用精确版本和 SHA-256",
                )
                require(self.hashes.get(item, hashes) == hashes, "重复依赖的摘要不一致")
                self.hashes[item] = hashes
            self.lines.append(item)


def read_requirements(root, folder, runtime):
    result = Requirements()
    files = ["requirements.txt"]
    if not (folder / files[0]).is_file():
        files = ["requirements/base.txt"]
    if not runtime:
        files.extend(["requirements-dev.txt", "requirements-test.txt"])
        if files[0] == "requirements/base.txt":
            files.extend(["requirements/test.txt", "requirements/dev.txt"])
    for name in files:
        if (folder / name).is_file():
            result.include(root, folder / name)
    if result.hashes:
        require(
            all(line in result.hashes for line in result.lines),
            "依赖锁文件包含未校验的条目，不能绕过摘要安装",
        )
    return result


def locked_install(files, hashes):
    """Install every pinned application wheel with verification before runner tools."""
    pins = []
    hashed = []
    extras = []
    for line in files["requirements.txt"].decode().splitlines():
        if line not in hashes:
            require(line in ("pytest", "pytest-django"), "不能向锁文件添加未核对依赖")
            extras.append(line)
            continue
        req = Requirement(line)
        hashed.append(line + "".join(" --hash=" + value for value in hashes[line]))
        marker = f"; {req.marker}" if req.marker else ""
        pins.append(f"{canonicalize_name(req.name)}{req.specifier}{marker}")
    require(hashed, "没有可安装的锁定依赖")
    files["requirements.txt"] = ("\n".join(hashed) + "\n").encode()
    recipe = files["Dockerfile"].decode()
    install = "python -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all:"
    if "astral-sh/uv:" in recipe.splitlines()[0]:
        install = (
            "UV_HTTP_TIMEOUT=180 UV_HTTP_RETRIES=3 uv pip install "
            "--no-config --system --only-binary=:all:"
        )
    steps = [f"RUN {install} --require-hashes -r requirements.txt"]
    if extras:
        files["constraints.txt"] = ("\n".join(pins) + "\n").encode()
        steps += [
            "COPY constraints.txt ./",
            f"RUN {install} -c constraints.txt " + " ".join(extras),
        ]
    steps.append("RUN --network=none python -m pip check")
    original = "RUN python -m pip install --only-binary=:all: --disable-pip-version-check --no-cache-dir -r requirements.txt && python -m pip check"
    require(recipe.count(original) == 1, "无法绑定摘要安装步骤")
    files["Dockerfile"] = recipe.replace(original, "\n".join(steps)).encode()
