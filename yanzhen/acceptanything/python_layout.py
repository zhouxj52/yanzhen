"""Resolve a Django application's own declarations without evaluating build files."""

import hashlib
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .formats import require


# Keep distribution names and importable fixture providers together. A dev
# dependency often supplies a fixture without an import in the test sources.
FIXTURE_PROVIDERS = {
    "pytest-env": "pytest_env.plugin",
    "pytest-mock": "pytest_mock",
    "pytest-httpx": "pytest_httpx",
    "pytest-asyncio": "pytest_asyncio.plugin",
    "time-machine": "time_machine",
    "faker": "faker.contrib.pytest.plugin",
}
IMPORT_ALIASES = {
    "factory": "factory-boy",
    "pil": "pillow",
    "yaml": "pyyaml",
    "dateutil": "python-dateutil",
    "bs4": "beautifulsoup4",
    "django-filters": "django-filter",
    "rest-framework": "djangorestframework",
}


def locked_test_imports(root, declared, used):
    """Resolve imports from the declared dev/test closure only, never by guessing PyPI names."""
    import sys
    from packaging.version import Version

    lock = root / "uv.lock"
    if not used or not lock.is_file() or lock.is_symlink():
        return []
    try:
        rows = tomllib.loads(lock.read_text())["package"]
        spec = tomllib.loads((root / "pyproject.toml").read_text())
        project = spec["project"]
        key = canonicalize_name(project["name"], validate=True)
        packages = {}
        for row in rows:
            packages.setdefault(
                canonicalize_name(row["name"], validate=True), []
            ).append(row)
        if len(packages.get(key, [])) != 1:
            return []
        main = packages[key][0]
        if main["source"] not in ({"editable": "."}, {"virtual": "."}):
            return []
        todo = []
        for spec_table, lock_table in (
            (project.get("optional-dependencies", {}), "optional-dependencies"),
            (spec.get("dependency-groups", {}), "dev-dependencies"),
        ):
            for group in ("dev", "development", "test", "tests", "testing"):
                roots = set()
                for raw in spec_table.get(group, []):
                    if isinstance(raw, str):
                        req = Requirement(raw)
                        if not req.url and not req.marker:
                            roots.add(canonicalize_name(req.name))
                for edge in main.get(lock_table, {}).get(group, []):
                    if canonicalize_name(edge["name"]) in roots:
                        todo.append(edge)
        seen, selected = set(), []
        while todo:
            edge = todo.pop()
            if edge.get("marker") or edge.get("source"):
                continue
            name = canonicalize_name(edge["name"])
            if name in seen or len(packages.get(name, [])) != 1:
                continue
            row = packages[name][0]
            if (
                row["source"].get("registry", "").rstrip("/")
                != "https://pypi.org/simple"
            ):
                continue
            if (
                row.get("resolution-markers")
                or edge.get("version", row["version"]) != row["version"]
            ):
                continue
            seen.add(name)
            todo.extend(row.get("dependencies", ()))
            module = name.replace("-", "_")
            if (
                name in used
                and name not in declared
                and row.get("wheels")
                and module not in sys.stdlib_module_names
                and not any(
                    (folder / module).exists() or (folder / (module + ".py")).exists()
                    for folder in (
                        root,
                        root / "src",
                        root / "tests",
                        root / "src/tests",
                    )
                )
            ):
                selected.append(name + "==" + str(Version(row["version"])))
        return sorted(selected)
    except (KeyError, OSError, ValueError, TypeError, AttributeError, RecursionError):
        # The normal lock verifier still checks all required distributions.
        return []


def django_test_root(source: Path, app: Path) -> Path:
    """Honor a parent pytest root only when all its testpaths are inside this app."""
    parent = owner(source, app)
    if parent == app:
        return app
    current = app
    while current != parent:
        if any(
            (current / f).exists()
            for f in (
                "tox.ini",
                "pytest.ini",
                ".pytest.ini",
                "pyproject.toml",
                "setup.cfg",
                "pytest.toml",
            )
        ):
            return app
        current = current.parent
    config = parent / "pyproject.toml"
    if config.is_symlink() or not config.is_file():
        return app
    try:
        tool = tomllib.loads(config.read_text())["tool"]["pytest"]
        paths = tool.get("ini_options", tool)["testpaths"]
        if isinstance(paths, str):
            paths = paths.split()
        if not isinstance(paths, list) or not paths:
            return app
        for raw in paths:
            if not isinstance(raw, str) or not re.fullmatch(r"[\w./-]+", raw):
                return app
            path = parent / raw
            if (
                Path(raw).is_absolute()
                or ".." in Path(raw).parts
                or not path.is_relative_to(app)
                or path.resolve() != parent.resolve() / raw
                or not path.is_dir()
            ):
                return app
        return parent
    except (KeyError, ValueError, TypeError, AttributeError, OSError, RuntimeError):
        return app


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
