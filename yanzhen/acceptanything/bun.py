"""Frozen Bun installs with public registry dependencies and offline asset builds.

The networked build context contains only validated, script-free manifests.
Project code sees an isolated copy of the source in the existing offline runner.
"""

import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from ..verifyagent.source_runner import docker, workspace
from . import assets
from .formats import require
from .sandbox import call, local, obtain, safe_path

_VERSION = r"[1-9][0-9]*\.[0-9]+\.[0-9]+"
_NAME = r"(?:@[a-zA-Z0-9_-][\w.-]*/)?[a-zA-Z0-9_-][\w.-]*"
_GROUPS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
_COMMAND = ["bun", "run", "--no-install", "build"]


def is_bun(path):
    if any((path / n).is_file() for n in ("bun.lock", "bun.lockb")):
        return True
    try:
        pkg = json.loads((path / "package.json").read_bytes())
        return isinstance(pkg, dict) and str(pkg.get("packageManager", "")).startswith(
            "bun@"
        )
    except (OSError, ValueError):
        return False


def _package(path):
    file = path / "package.json"
    require(file.is_file() and not file.is_symlink(), "缺少独立的 Bun 包声明")
    try:
        pkg = json.loads(file.read_bytes(), object_pairs_hook=_mapping)
    except ValueError:
        raise ValueError("Bun 包声明格式错误") from None
    require(isinstance(pkg, dict), "Bun 包声明格式错误")
    return pkg


def _build_dirs(root):
    for lock in sorted(root.rglob("bun.lock")):
        path = lock.parent
        if any(
            part in {"node_modules", "vendor", ".git"}
            for part in path.relative_to(root).parts
        ):
            continue
        try:
            scripts = _package(path).get("scripts")
        except ValueError:
            continue
        if (
            isinstance(scripts, dict)
            and isinstance(scripts.get("build"), str)
            and scripts["build"].strip()
        ):
            yield path


def targets(root):
    """Top-level bundles only. Nested bundles are staged first in the same worker."""
    dirs = set(_build_dirs(root))
    return [
        p.relative_to(root).as_posix()
        for p in sorted(dirs)
        if not dirs.intersection(p.parents)
    ]


def _path(root, rel):
    where = safe_path(root, rel)
    require(
        where.resolve() == root.resolve() / rel and where.is_dir(),
        "Bun 工作目录不在当前快照中",
    )
    return where


def _version(root, paths):
    declared = set()
    for path in {*paths, root}:
        if (path / ".bun-version").is_file():
            declared.add((path / ".bun-version").read_text().strip().removeprefix("v"))
        if (path / "package.json").is_file():
            manager = _package(path).get("packageManager")
            if isinstance(manager, str) and manager.startswith("bun@"):
                declared.add(manager[4:])
    if not declared:
        for spec in (root / ".github" / "workflows").glob("*.y*ml"):
            if spec.is_file() and not spec.is_symlink():
                declared.update(
                    re.findall(
                        rf"""(?m)^\s*bun-version:\s*['"]?v?({_VERSION})['"]?\s*(?:#.*)?$""",
                        spec.read_text(errors="replace"),
                    )
                )
    require(
        len(declared) == 1 and re.fullmatch(_VERSION, next(iter(declared))),
        "未找到唯一的 Bun 精确版本声明",
    )
    return declared.pop()


def _mapping(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Bun 清单存在重复字段")
    return result


def _dependencies(value):
    require(
        isinstance(value, dict)
        and all(
            re.fullmatch(_NAME, k, re.ASCII)
            and isinstance(v, str)
            and re.fullmatch(r"[a-zA-Z0-9*+. |<>=^~-]+", v)
            for k, v in value.items()
        ),
        "仅支持公共注册表中的 Bun 依赖",
    )


def _files(path):
    """Re-serialize Bun's text lock (trailing commas), rejecting alternate sources."""
    lock = path / "bun.lock"
    require(lock.is_file() and not lock.is_symlink(), "需要可核验的文本 bun.lock")
    require(
        not any(
            (path / other).exists()
            for other in (
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "bun.lockb",
                "bunfig.toml",
                ".npmrc",
            )
        ),
        "存在其他依赖锁或自定义安装配置，未采用默认 Bun 策略",
    )
    pkg = _package(path)
    require(
        not {
            "overrides",
            "resolutions",
            "trustedDependencies",
            "workspaces",
            "patchedDependencies",
            "catalog",
            "catalogs",
        }
        & pkg.keys()
        and (
            "packageManager" not in pkg
            or re.fullmatch("bun@" + _VERSION, str(pkg["packageManager"]))
        ),
        "Bun 工作区、包管理器或依赖策略不受支持",
    )
    require(
        isinstance(pkg.get("name"), str) and re.fullmatch(_NAME, pkg["name"], re.ASCII),
        "Bun 项目缺少标准包名",
    )
    try:
        # Match strings first, so a literal comma followed by a brace is never rewritten.
        text = re.sub(
            r'"(?:[^"\\]|\\.)*"|,(?=\s*[]}])',
            lambda match: "" if match[0] == "," else match[0],
            lock.read_text(),
        )
        data = json.loads(text, object_pairs_hook=_mapping)
    except (json.JSONDecodeError, UnicodeError):
        raise ValueError("无法解析文本 Bun 锁") from None
    require(
        isinstance(data, dict)
        and set(data) <= {"lockfileVersion", "configVersion", "workspaces", "packages"}
        and data.get("lockfileVersion") == 1
        and data.get("configVersion", 0) in (0, 1)
        and isinstance(data.get("workspaces"), dict)
        and set(data["workspaces"]) == {""}
        and isinstance(data.get("packages"), dict),
        "Bun 锁版本或工作区不受支持",
    )
    member = data["workspaces"][""]
    require(
        isinstance(member, dict)
        and set(member) <= {"name", *_GROUPS}
        and member.get("name") == pkg["name"],
        "Bun 锁的工作区声明不匹配",
    )
    for key in _GROUPS:
        _dependencies(member.get(key, {}))
        require(member.get(key, {}) == pkg.get(key, {}), "Bun 依赖与锁不匹配")
    for key, item in data["packages"].items():
        require(
            re.fullmatch(rf"{_NAME}(?:/{_NAME})*", key, re.ASCII)
            and isinstance(item, list)
            and len(item) == 4
            and item[1] == ""
            and isinstance(item[0], str)
            and re.fullmatch(
                rf"{_NAME}@[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.-]+)?", item[0], re.ASCII
            )
            and isinstance(item[3], str)
            and re.fullmatch(r"sha512-[a-zA-Z0-9+/]{86}==", item[3]),
            "Bun 锁包含非公开来源或缺失 SHA-512",
        )
        fields = item[2]
        require(
            isinstance(fields, dict)
            and set(fields) <= {*_GROUPS, "os", "cpu", "bin", "libc", "optionalPeers"}
            and all(
                isinstance(fields.get(n, ""), str)
                and re.fullmatch(r"[!a-zA-Z0-9_-]*", fields.get(n, ""))
                for n in ("os", "cpu", "libc")
            ),
            "Bun 锁包含未识别的包配置",
        )
        for group in _GROUPS:
            _dependencies(fields.get(group, {}))
        peers = fields.get("optionalPeers", [])
        require(
            isinstance(peers, list)
            and all(
                isinstance(n, str) and n in fields.get("peerDependencies", {})
                for n in peers
            ),
            "Bun 可选依赖声明不匹配",
        )
        binaries = fields.get("bin", {})
        if isinstance(binaries, str):
            binaries = {"bin": binaries}
        require(
            isinstance(binaries, dict)
            and all(
                re.fullmatch(r"[\w.-]+", k)
                and k not in (".", "..")
                and isinstance(v, str)
                and re.fullmatch(r"[\w./-]+", v)
                and not Path(v).is_absolute()
                and ".." not in Path(v).parts
                for k, v in binaries.items()
            ),
            "Bun 命令路径不受支持",
        )
    return {
        "package.json": json.dumps(member).encode(),
        "bun.lock": json.dumps(data).encode(),
    }


def _plan(root, rel):
    where = _path(root, rel)
    require(is_bun(where), "未声明 Bun")
    children = sorted(
        (p for p in _build_dirs(where) if p != where),
        key=lambda p: (-len(p.parts), str(p)),
    )
    paths = [*children, where]
    dirs = [p.relative_to(root).as_posix() for p in paths]
    manifests = [_files(_path(root, name)) for name in dirs]
    version = _version(root, paths)
    identity = hashlib.sha256(json.dumps([version, dirs]).encode())
    for group in manifests:
        for file in group.values():
            identity.update(hashlib.sha256(file).digest())
    return dirs, manifests, version, identity.hexdigest()


def _recipe(base, arch, version, count, manifest):
    platform = {"amd64": "x64", "arm64": "aarch64"}.get(arch)
    require(platform and re.fullmatch(_VERSION, version), "不支持的 Bun 平台或版本")
    recipe = [
        "FROM " + base,
        "WORKDIR /runtime",
        (
            "RUN npm install --ignore-scripts --no-audit --no-fund --no-save --no-package-lock "
            "--registry=https://registry.npmjs.org/ --fetch-retries=2 "
            f"@oven/bun-linux-{platform}-musl@{version} && "
            f"ln -s /runtime/node_modules/@oven/bun-linux-{platform}-musl/bin/bun /usr/local/bin/bun "
            f'&& test "$(bun --version)" = "{version}"'
        ),
        "ENV HOME=/tmp",
        "USER 65534:65534",
    ]
    for i in range(count):
        recipe.extend(
            [
                f"COPY --chown=65534:65534 d{i}/ /deps/d{i}/",
                (
                    f"RUN cd /deps/d{i} && bun install --ignore-scripts --frozen-lockfile "
                    "--registry=https://registry.npmjs.org/ && mkdir -p node_modules"
                ),
            ]
        )
    recipe.append(f"LABEL yz.bun.plan={manifest}")
    return "\n".join(recipe) + "\n"


def prepare(sb, runner, rel):
    """Resolve dependency images independently; failures never abort unrelated checks."""
    sb.project["runners"][runner] = None
    row = {"stack": "bun", "workdir": rel, "source": "blocked"}
    sb.info["dependencies"].append(row)
    try:
        dirs, groups, version, manifest = _plan(sb.root, rel)
        row.update(version=version, manifest=manifest, members=dirs)
        base_id, base = obtain(
            "node:22-alpine", ["mirror.gcr.io/library/node:22-alpine"]
        )
        arch = call("image", "inspect", "--format", "{{.Architecture}}", base)
        recipe = _recipe(base, arch, version, len(groups), manifest)
        tag = (
            "yz-deps:bun-"
            + hashlib.sha256((base_id + recipe).encode()).hexdigest()[:24]
        )
        image = local(tag)
        if not image:
            with tempfile.TemporaryDirectory() as tmp:
                for i, files in enumerate(groups):
                    directory = Path(tmp) / f"d{i}"
                    directory.mkdir()
                    for name, content in files.items():
                        (directory / name).write_bytes(content)
                (Path(tmp) / "Dockerfile").write_text(recipe)
                result = subprocess.run(
                    ["docker", "build", "--pull=false", "-t", tag, tmp],
                    timeout=600,
                    capture_output=True,
                    check=False,
                )
                if result.returncode:
                    row["diagnostic_sha256"] = hashlib.sha256(result.stderr).hexdigest()
                    details = (
                        (b"lockfile had changes", "Bun 冻结安装需变更锁文件"),
                        (b"Integrity check failed", "Bun 包完整性校验失败"),
                        (b"GET https://registry.npmjs.org", "Bun 公共包下载未完成"),
                        (b"ETIMEDOUT", "Bun 公共包下载超时"),
                        (b"ENOTFOUND", "Bun 公共注册表不可用"),
                    )
                    raise ValueError(
                        next(
                            (msg for marker, msg in details if marker in result.stderr),
                            "Bun 镜像构建或冻结安装未完成",
                        )
                    )
            image = local(tag)
            source = "built"
        else:
            source = "cached"
        require(image, "Bun 依赖镜像不可用")
        row.update(image=image, source=source, base=base_id)
        sb.project["runners"][runner] = image
    except (
        OSError,
        ValueError,
        TypeError,
        RecursionError,
        subprocess.TimeoutExpired,
    ) as exc:
        row["reason"] = str(exc) if type(exc) is ValueError else type(exc).__name__
        sb.issues.append(rel + " 前端依赖未就绪 " + row["reason"])


def prepare_native(root, rel, container, image):
    dirs, _, _, manifest = _plan(root, rel)
    require(
        call(
            "image",
            "inspect",
            "--format",
            '{{index .Config.Labels "yz.bun.plan"}}',
            image,
        )
        == manifest,
        "Bun 隔离镜像与清单不符",
    )
    require(
        call("inspect", "--format", "{{.HostConfig.NetworkMode}}", container) == "none",
        "Bun 脚本必须离线执行",
    )
    for i, directory in enumerate(dirs):
        # Vite and similar bundlers create temporary directories below node_modules.
        # Keep the image immutable and write only to the worker's private volume.
        docker(
            "exec",
            "-w",
            "/tmp/project/" + directory,
            container,
            "sh",
            "-ec",
            'test ! -L node_modules && test ! -e node_modules && cp -R "$1" .',
            "restore",
            f"/deps/d{i}/node_modules",
            timeout=120,
        )
    prereqs = []
    for directory in dirs[:-1]:
        proc = docker(
            "exec",
            "-w",
            "/tmp/project/" + directory,
            container,
            *_COMMAND,
            timeout=220,
            check=False,
        )
        prereqs.append(
            {"workdir": directory, "command": _COMMAND, "exit_code": proc.returncode}
        )
    return list(_COMMAND), prereqs


def _cached(record, dest):
    expected = {f["path"]: f["sha256"] for f in record["files"]}
    found = {}
    for path in dest.rglob("*"):
        require(not path.is_symlink(), "Bun 产物包含符号链接")
        if path.is_file():
            found[path.relative_to(dest).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    require(expected and expected == found, "Bun 已构建静态文件变化")
    return dest


def build_asset(sb, directory):
    """Stage a dist-only bundle in the sandbox's disposable copy, never the intake tree."""
    rel = str(directory)
    where = _path(sb.root, rel)
    require(
        sb.root.resolve() == Path(sb.temp.name).resolve() / "source",
        "非隔离环境禁止写入",
    )
    dest = where / "dist"
    require(not dest.is_symlink(), "Bun 产物目录不可为链接")
    image = next(
        (
            sb.project["runners"].get(k)
            for k, p in sb.project["workdirs"].items()
            if p == rel and k.startswith("npm-build")
        ),
        None,
    )
    require(image, "缺少 Bun 构建镜像")
    records = sb.info.setdefault("static_builds", [])
    if dest.exists():
        for row in records:
            if (
                row.get("state") == "ready"
                and row.get("workdir") == rel
                and row.get("image") == image
            ):
                return _cached(row, dest)
        raise ValueError("已有资源目录，未覆盖")
    row = {
        "workdir": rel,
        "command": _COMMAND,
        "image": image,
        "state": "blocked",
        "output": dest.relative_to(sb.root).as_posix(),
        "scope": "dist-only",
    }
    records.append(row)
    try:
        with workspace(
            sb.root, image, compile_tools=True, node_compile=True, long_tests=True
        ) as name:
            cmd, prereqs = prepare_native(sb.root, rel, name, image)
            row["preparation"] = prereqs
            require(
                all(p["exit_code"] == 0 for p in prereqs), "嵌套 Bun 前端构建未完成"
            )
            proc = docker(
                "exec",
                "-w",
                "/tmp/project/" + rel,
                name,
                *cmd,
                timeout=220,
                capture=True,
                check=False,
            )
            row.update(
                exit_code=proc.returncode,
                output_sha256=hashlib.sha256(proc.stdout).hexdigest(),
            )
            require(proc.returncode == 0, "Bun 离线构建未完成")
            raw = docker(
                "exec",
                name,
                "tar",
                "-cf",
                "-",
                "-C",
                "/tmp/project/" + rel + "/dist",
                ".",
                timeout=60,
                capture=True,
            ).stdout
        row["files"] = assets.unpack(raw, dest, require_index=False)
        row["state"] = "ready"
        return dest
    except (ValueError, OSError, tarfile.TarError) as exc:
        row["reason"] = type(exc).__name__
        raise
