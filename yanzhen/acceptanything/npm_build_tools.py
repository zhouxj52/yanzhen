"""Isolate a native documentation builder's Git CLI from runtime and test images.

System packages come only from the clean matching Node base. The dependency
image is a source of /deps files only. We never import Git history, manufacture
a HEAD, alter a build script, or disable a documentation feature.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from ..verifyagent.schema import digest
from ..verifyagent.source_runner import LIMITS
from . import npm_time
from .formats import require
from .npm_workspace import unique
from .pnpm import integrity
from .runtime import npm_program

IMAGE = re.compile(r"sha256:[a-f0-9]{64}")
WARNING = "构建快照不含 Git 历史，未核验页面更新时间和历史贡献者。"
ERRORS = (
    OSError,
    ValueError,
    TypeError,
    AttributeError,
    KeyError,
    RuntimeError,
    subprocess.TimeoutExpired,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def declaration(root, directory):
    """Use direct, locked VitePress builds (including npm script aliases)."""
    if (
        not isinstance(directory, str)
        or not directory
        or Path(directory).is_absolute()
        or ".." in Path(directory).parts
    ):
        return None
    work = root / directory
    if (
        not work.resolve().is_relative_to(root.resolve())
        or work.resolve() != root.resolve() / directory
    ):
        return None
    sources = {}
    for name in ("package.json", "package-lock.json"):
        file = work / name
        if file.is_symlink() or not file.is_file():
            return None
        sources[name] = file.read_bytes()
    pkg = json.loads(sources["package.json"], object_pairs_hook=unique)
    command = npm_program(pkg.get("scripts", {}), "build")
    if not re.fullmatch(r"vitepress\s+build(?:\s+(?:\.|[\w-]+(?:/[\w-]+)*))?", command):
        return None
    lock = json.loads(sources["package-lock.json"], object_pairs_hook=unique)
    packages = lock["packages"]
    tool = packages["node_modules/vitepress"]
    version = tool["version"]
    if not (
        lock.get("lockfileVersion") in (2, 3)
        and not pkg.get("workspaces")
        and not packages[""].get("workspaces")
        and str(pkg.get("packageManager", "npm@")).startswith("npm@")
        and any(
            pkg.get(k, {}).get("vitepress")
            and pkg[k]["vitepress"] == packages[""].get(k, {}).get("vitepress")
            for k in ("devDependencies", "dependencies")
        )
        and re.fullmatch(r"[12]\.\d+\.\d+(?:-[\w.-]+)?", version)
        and tool.get("resolved")
        == f"https://registry.npmjs.org/vitepress/-/vitepress-{version}.tgz"
        and integrity(tool.get("integrity"))
        and not tool.get("optional")
        and not tool.get("link")
        and tool.get("bin", {}).get("vitepress") == "bin/vitepress.js"
        and not any(
            (work / n).exists()
            for n in ("yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
        )
    ):
        return None
    return {
        "tool": "vitepress",
        "version": version,
        "workdir": directory,
        "package_sha256": sha(sources["package.json"]),
        "lock_sha256": sha(sources["package-lock.json"]),
    }, sources


def inspect(tag, run):
    obj = json.loads(
        run("image", "inspect", "--format", "{{json .}}", tag), object_pairs_hook=unique
    )
    config = obj["Config"]
    layers = obj["RootFS"]["Layers"]
    require(
        IMAGE.fullmatch(obj["Id"])
        and obj["Os"] == "linux"
        and obj["Architecture"] in ("arm64", "amd64")
        and layers
        and all(IMAGE.fullmatch(x) for x in layers)
        and not config.get("OnBuild")
        and not config.get("Volumes")
        and not config.get("Healthcheck")
        and not config.get("Shell"),
        "镜像配置不可核对",
    )
    return obj


def validate(root, image):
    base = root["RootFS"]["Layers"]
    child = image["RootFS"]["Layers"]
    config = image["Config"]
    require(
        root["Config"].get("User") in ("", None, "root", "0")
        and root["Config"].get("WorkingDir") in ("", None, "/")
        and image["Architecture"] == root["Architecture"]
        and child[: len(base)] == base
        and len(child) > len(base)
        and config.get("User") == "65534:65534"
        and config.get("WorkingDir") == "/deps"
        and root["Config"].get("Env")
        and config.get("Env") == root["Config"]["Env"],
        "工具与安装镜像的 Node 基础层不匹配",
    )


def select(image, run):
    for major in ("22", "24", "26", "20"):
        for prefix in ("", "mirror.gcr.io/library/"):
            name = f"{prefix}node:{major}-alpine"
            try:
                root = inspect(name, run)
                validate(root, image)
            except ERRORS:
                continue
            return name, root
    raise ValueError("缺少匹配的本机 Node 基础镜像")


def recipe(name, tag):
    require(
        re.fullmatch(r"(?:mirror\.gcr\.io/library/)?node:(?:20|22|24|26)-alpine", name)
        and re.fullmatch("yz-deps:js-[0-9a-f]{12}", tag),
        "工具层来源无效",
    )
    return (
        f"FROM {name}\n"
        'RUN ["/sbin/apk", "add", "--no-cache", "--no-scripts", "git"]\n'
        "WORKDIR /deps\n"
        f"COPY --from={tag} /deps/ /deps/\n"
        "USER 65534:65534\n"
    )


def git_version(image, run):
    require(IMAGE.fullmatch(image), "文档构建镜像未固定")
    value = run(
        "run",
        "--rm",
        "--network=none",
        *LIMITS,
        "--entrypoint=/usr/bin/git",
        image,
        "--version",
    )
    m = re.fullmatch(r"git version (\d+\.\d+\.\d+(?:\.\d+)?)", value)
    require(m, "Git 命令不可用")
    return m[1]


def install(row, sources, deps):
    from .sandbox import call, local

    base = row["base"]
    row["phase"] = "base"
    bindings = [
        d
        for d in deps
        if d.get("image") == base
        and d.get("stack") == "js"
        and d.get("source") in ("built", "cached")
        and d.get("files") == list(sources)
    ]
    require(bindings and IMAGE.fullmatch(base), "npm 镜像缺少准备记录")
    manifest = bindings[-1]["manifest"]
    require(re.fullmatch("[0-9a-f]{64}", manifest), "npm 镜像标识无效")
    tag = "yz-deps:js-" + manifest[:12]
    require(local(tag) == base, "npm 镜像身份已变化")
    original = inspect(base, call)
    require(original["Id"] == base, "npm 镜像标识不一致")
    node, root = select(original, call)
    row.update(
        node=node,
        node_image=root["Id"],
        phase="lock",
        npm_manifest=manifest,
        npm_verifier=sha(npm_time.VERIFIER.read_bytes()),
    )
    original_tree = npm_time.verify(base, sources, call)
    dockerfile = recipe(node, tag)
    key = digest([base, root["Id"], dockerfile])
    dst = "yz-deps:docs-" + key[:24]
    image = local(dst)
    row.update(
        manifest=key,
        recipe_sha256=sha(dockerfile.encode()),
        cached=bool(image),
        phase="install",
    )
    if not image:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text(dockerfile)
            call(
                "build",
                "--pull=false",
                "--platform=linux/" + root["Architecture"],
                "-t",
                dst,
                tmp,
                timeout=240,
            )
            image = local(dst)
    row["phase"] = "verify"
    require(
        image and image != base and local(node) == root["Id"] and local(tag) == base,
        "文档构建来源已变化",
    )
    post = inspect(image, call)
    require(post["Id"] == image, "工具镜像身份无效")
    validate(root, post)
    tree = npm_time.verify(image, sources, call)
    require(original_tree == tree, "添加工具导致 npm 安装结果变化")
    version = git_version(image, call)
    row.update(git=version, tree=tree, image=image, phase="verified", state="ready")
    return image


def prepare(sb):
    """An unavailable tool preserves the original npm task, including its errors."""
    project = sb.project
    for task, directory in project.get("workdirs", {}).items():
        base = project["runners"].get(task)
        if not task.startswith("npm-build") or not base:
            continue
        previous = project.get("npm_build_tools", {}).get(task)
        if (
            previous
            and previous.get("state") == "ready"
            and previous.get("image") == base
        ):
            base = previous["base"]
            project["runners"][task] = base
        project.get("npm_build_tools", {}).pop(task, None)
        try:
            spec = declaration(sb.root, directory)
        except ERRORS:
            continue
        if not spec:
            continue
        declared, sources = spec
        row = {
            "source": "npm-build-tools",
            "stack": "js",
            "scope": "build-only",
            "protocol": "npm-build-tools/v1",
            "runner": task,
            "base": base,
            "history": False,
            "warning": WARNING,
            "snapshot": project["source_sha256"],
            "declaration": declared,
            "state": "unavailable",
            "phase": "snapshot",
        }
        sb.info["dependencies"].append(row)
        if WARNING not in sb.info["warnings"]:
            sb.info["warnings"].append(WARNING)
        try:
            require(row["snapshot"] == sb.info["snapshot"], "构建快照不一致")
            image = install(row, sources, sb.info["dependencies"])
        except ERRORS as exc:
            row.update(error=type(exc).__name__, image=base)
            sb.info["warnings"].append(
                "文档构建 Git 工具未就绪，保留原始 npm 构建任务。"
            )
        else:
            project["runners"][task] = image
        project.setdefault("npm_build_tools", {})[task] = row


def receipt(project, task, source, directory, image):
    row = project.get("npm_build_tools", {}).get(task)
    if row is None:
        return {}
    declaration_now = declaration(source, directory)
    require(
        declaration_now
        and row["declaration"] == declaration_now[0]
        and row["runner"] == task
        and row["snapshot"] == project["source_sha256"]
        and row["image"] == image
        and row["protocol"] == "npm-build-tools/v1"
        and row["scope"] == "build-only"
        and row["history"] is False
        and row["warning"] == WARNING,
        "文档构建工具与本次快照或入口不一致",
    )
    if row["state"] == "ready":
        tree = row["tree"]
        table = json.loads(declaration_now[1]["package-lock.json"])["packages"]
        require(
            all(
                type(tree[k]) is int and tree[k] >= 0
                for k in ("required", "installed", "omitted_optional")
            )
            and tree["installed"] + tree["omitted_optional"] == len(table) - 1
            and tree["installed"]
            >= tree["required"]
            == sum(1 for k, v in table.items() if k and v.get("optional") is not True)
            and re.fullmatch("[0-9a-f]{64}", tree["tree_sha256"])
            and re.fullmatch("[0-9a-f]{64}", row["npm_manifest"])
            and IMAGE.fullmatch(row["base"])
            and IMAGE.fullmatch(row["node_image"]),
            "文档构建依赖数量或来源未绑定",
        )
        tag = "yz-deps:js-" + row["npm_manifest"][:12]
        dockerfile = recipe(row["node"], tag)
        require(
            row["phase"] == "verified"
            and IMAGE.fullmatch(image)
            and image != row["base"]
            and row["recipe_sha256"] == sha(dockerfile.encode())
            and row["manifest"] == digest([row["base"], row["node_image"], dockerfile])
            and row["npm_verifier"] == sha(npm_time.VERIFIER.read_bytes())
            and row["tree"]["lock_sha256"] == row["declaration"]["lock_sha256"]
            and row["tree"]["package_sha256"] == row["declaration"]["package_sha256"]
            and re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", row["git"]),
            "文档构建工具回执无效",
        )
    else:
        require(
            row["state"] == "unavailable" and image == row["base"],
            "文档构建回退镜像不一致",
        )
    return {"npm_build_tools": row}


def notices(data):
    """Classify non-fatal CLI warnings without retaining arbitrary log content."""
    warnings = []
    if (
        b"Your Vite config uses features that are unsupported by `configLoader: 'native'`"
        in data
    ):
        warnings.append("Vite 提示当前配置尚不兼容原生配置加载器。")
    return {"build_warnings": warnings} if warnings else {}
