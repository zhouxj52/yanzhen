"""Managed, throw-away test environments. No host Compose, shell or repository Dockerfile execution."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shlex
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml

from ..settings import ROOT
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.source_flow import copy_snapshot
from ..verifyagent.source_runner import docker
from .formats import require
from . import launch as acquisition
from .restoration import entry, npm_entry


def call(*args, timeout=30, check=True):
    r = docker(*args, capture=True, timeout=timeout, check=False)
    if check and r.returncode:
        raise ValueError("容器操作未完成 " + args[0])
    return r.stdout.decode(errors="replace").strip() if not r.returncode else ""


def local(tag):
    value = call("image", "inspect", "--format", "{{.Id}}", tag, check=False)
    return value if re.fullmatch("sha256:[0-9a-f]{64}", value) else None


def obtain(tag, aliases=()):
    for t in (tag, *aliases):
        v = local(t)
        if v:
            return v, t
    for t in (tag, *aliases):
        if t.startswith("yz-"):
            continue
        try:
            call("pull", t, timeout=120, check=False)
        except ValueError:
            # A pull may finish in the daemon after the client timed out.
            # Always inspect the selected reference before trying another source.
            pass
        v = local(t)
        if v:
            return v, t
    from .registry import bridge

    result = bridge(tag, aliases, local, call)
    if result:
        return result
    raise ValueError("未取得受支持镜像 " + tag)


def safe_path(root, folder):
    require(
        isinstance(folder, str)
        and not Path(folder).is_absolute()
        and re.fullmatch(r"[\w./-]+", folder)
        and ".." not in Path(folder).parts,
        "服务目录超出快照",
    )
    return root / folder


def read(p):
    return p.read_text(encoding="utf-8-sig", errors="replace") if p.is_file() else ""


def checked_yaml(path):
    text = read(path)
    require(
        not any(
            isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
            for t in yaml.scan(text)
        ),
        "请展开 YAML 锚点",
    )
    return yaml.safe_load(text) or {}


def dependency_files(root, kind):
    if kind == "py":
        from .python_package import resolve

        manifest = resolve(root).manifest
        return manifest, {"requirements.txt": manifest}
    if kind == "go":
        from . import go_material

        require(
            not any((root / k).is_symlink() for k in ("go.mod", "go.sum")),
            "Go 模块声明和锁文件不允许符号链接",
        )
        mod = (root / "go.mod").read_bytes()
        lock = (root / "go.sum").read_bytes() if (root / "go.sum").is_file() else b""
        files = {"go.mod": mod, "go.sum": lock}
        directives = go_material.directives(mod)
        require(b"toolchain" not in directives, "Go 工具链需要单独准备")
        if b"replace" in directives:
            require(
                go_material.locked(files),
                "Go 替换项必须指向固定的远程模块，实际依赖须有完整 go.sum 且无歧义",
            )
        return mod + b"\0" + lock, files
    package = (root / "package.json").read_bytes()
    data = json.loads(package)
    if str(data.get("packageManager","")).startswith("yarn@") or (root / "yarn.lock").is_file():
        from .classic_yarn import material
        return material(root, package)
    workspace_lock = (root / "pnpm-lock.yaml").is_file() and (
        root / "pnpm-workspace.yaml"
    ).is_file()
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, value in data.get(group, {}).items():
            require(
                re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name)
                and (
                    re.fullmatch(r"[\w.^~<>=*| +_-]+", value)
                    or (
                        workspace_lock and value == "catalog:"
                    )
                    or (
                        workspace_lock
                        and re.fullmatch(r"link:[\w-]+(?:/[\w-]+)*", value)
                    )
                ),
                "仅支持 npm 公共仓库版本依赖",
            )
    files = {"package.json": package}
    if (root / "package-lock.json").is_file():
        require(
            not (root / "pnpm-lock.yaml").exists(),
            "同时存在 npm 和 pnpm 锁文件，需确认构建入口",
        )
        lock = (root / "package-lock.json").read_bytes()
        table = json.loads(lock)
        require(
            table.get("lockfileVersion") in (2, 3) and "packages" in table,
            "需要 npm v2 或 v3 锁文件",
        )
        if data.get("workspaces") or table["packages"].get("", {}).get("workspaces"):
            from .npm_workspace import material

            return material(root, package, lock)
        for k in table["packages"]:
            if not k:
                continue
            require(
                npm_entry(table["packages"], k),
                "存在非公共或未校验的 npm 依赖",
            )
        files["package-lock.json"] = lock
        return lock, files
    if (root / "pnpm-lock.yaml").is_file():
        lock = (root / "pnpm-lock.yaml").read_bytes()
        from . import pnpm

        from .node_tools import selected

        tool, _ = selected(root, data)
        table = pnpm.load(lock, {**data, "packageManager": tool})
        files["pnpm-lock.yaml"] = lock
        members = set(table["importers"]) - {"."}
        if members:
            ws = checked_yaml(root / "pnpm-workspace.yaml")
            return pnpm.assemble(root, ws, table, files, data)
        require(
            not re.search(rb"(?i)(?<![\w.-])(?:link|workspace):[^\s]", lock),
            "根工作区存在本地依赖",
        )
        require(
            not any(
                str(v).startswith("link:")
                for g in pnpm.GROUPS
                for v in data.get(g, {}).values()
            ),
            "缺少链接的成员",
        )
        if (root / "pnpm-workspace.yaml").is_file():
            workspace = checked_yaml(root / "pnpm-workspace.yaml")
            from .assets import workspace_settings

            files["pnpm-workspace.yaml"] = yaml.safe_dump(
                workspace_settings(workspace, table, data)
            ).encode()
            return b"pnpm-single-v1" + package + b"\0" + lock + b"\0" + files[
                "pnpm-workspace.yaml"
            ], files
        return b"pnpm-v1" + package + b"\0" + lock, files
    return package, files


def deps(root, kind, record, *, public=False, npm=None, snapshot=None, provenance=None,
         python_runtime=False, python_build=False):
    git_archive = None
    if kind == "js":
        from . import npm_git

        try:
            git_archive = npm_git.candidate(root, provenance)
        except npm_git.Blocked as exc:
            record.append(dict(stack="js", source="blocked", reason=str(exc)))
            raise
    if git_archive:
        key, files, pins, staged = git_archive
    elif kind == "py":
        from . import python_package, python_wheels

        package = python_package.resolve(root, runtime=python_runtime, build=python_build)
        key, files = package.key, {"requirements.txt": package.manifest}
        receipt = package.receipt()
        if snapshot:
            receipt["directory"] = root.relative_to(snapshot).as_posix()
        record.append(receipt)
    else:
        key, files = dependency_files(root, kind)
    runtime = None
    modules = materials = None
    if kind == "go":
        from . import go_material
        from .runtime import go_tag

        replacing = b"replace" in go_material.directives(files["go.mod"])
        if public is True and files["go.sum"]:
            modules = go_material.locked(files)
        require(not replacing or modules, "Go 替换依赖仅允许公开快照的离线锁定安装")
        requested = go_tag(files["go.mod"])
        image, runtime = obtain(requested, ["mirror.gcr.io/library/" + requested])
        key += b"\0" + image.encode()
        if replacing:
            key += b"go-checked-replace-v1"
        elif public is True and files["go.sum"]:
            key += b"go-checked-offline-v1" if modules else b"checksum-proxies-v1"
        record.append(
            dict(
                stack=kind,
                source="resolution",
                requested=requested,
                selected=runtime,
                image=image,
            )
        )
    if kind == "py":
        if (root / "poetry.lock").exists():
            key += b"\0" + (root / "poetry.lock").read_bytes()
        if package.version != "3.12" or package.requires or package.dynamic or package.declared_image:
            tag = "python:" + package.version + "-slim"
            try:
                image, runtime = obtain(tag, ["mirror.gcr.io/library/" + tag])
            except ValueError:
                require(
                    package.version == "3.9" and not package.requires
                    and re.search(r'(?m)^python\s*=\s*"\^3\.9', read(root / "pyproject.toml")),
                    "未取得所需 Python 镜像 " + tag + " " + package.requires,
                )
                image, runtime = obtain(
                    "python:3.10-slim", ["mirror.gcr.io/library/python:3.10-slim"]
                )
                record.append(dict(stack="py", source="compatible", requested=tag,
                                   selected=runtime, image=image))
            if runtime.startswith("yz-runtime:"):
                # verify_daemon has already bound the exported config to the
                # manifest ID, which differs from the config ID on containerd.
                require(re.fullmatch(r"yz-runtime:[a-f0-9]{64}", runtime)
                        and re.fullmatch(r"sha256:[a-f0-9]{64}", image),
                        "Python 运行时镜像摘要或已验证的桥接标记无效")
            receipt.update(requested=tag, selected=runtime, base_image=image)
            key += b"\0" + image.encode()
    executable = npm_version = None
    if kind == "js":
        data = json.loads(files["package.json"])
        version = data.get("devEngines", {}).get("runtime", {}).get(
            "version"
        ) or data.get("engines", {}).get("node", "")
        from .node_tools import selected, npm_pin
        if "pnpm-lock.yaml" in files:
            executable, pin = selected(root, data)
            if pin:
                record.append(pin)
                version = version or pin["node"]
                key += b"\0" + executable.encode()
            if not version and executable.startswith(("pnpm@11.", "pnpm@12.")):
                version = "24"
        if "package-lock.json" in files and (npm_version := npm_pin(data)):
            key += b"\0" + npm_version.encode() + b"\0" + files["package.json"]
            record.append(dict(stack="js",source="engines.npm",selected=npm_version))
            if not version and npm_version.startswith(("npm@11.", "npm@12.")):
                version = "24"
        if not version and "pnpm-workspace.yaml" in files:
            declared = set(
                re.findall(
                    r"(?im)^FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/library/)?node:(\d+)\b",
                    read(root / "Dockerfile"),
                )
            )
            if len(declared) == 1:
                version = declared.pop()
        if "yarn.lock" in files:
            if not version:
                from .node_tools import node_ci
                pin = node_ci(snapshot or root)
                if pin:
                    record.append(pin)
                    version = pin["selected"]
                else:
                    version = "24"
        match = re.match(r"^\s*(?:>=|\^|~|=|v)?\s*(\d+)", str(version))
        require("yarn.lock" not in files or match, "无法确定 Yarn 所需 Node 版本")
        if match and (int(match[1]) in {20, 24, 26} or "yarn.lock" in files):
            if "yarn.lock" in files:
                require(match[1] in {"20","22","24"}, "当前 Yarn Classic 运行时不满足 Node 声明")
                from . import classic_yarn
                entries = classic_yarn.sources(files["yarn.lock"])
                record.append(dict(stack="js",source="offline-yarn",manager="yarn@"+classic_yarn.PIN,
                                   packages=len(entries),legacy_integrity=sum(x[1]=="sha1" for x in entries.values()),
                                   lock_sha256=hashlib.sha256(files["yarn.lock"]).hexdigest()))
            tag = "node:" + match[1] + "-alpine"
            image, runtime = obtain(tag, ["mirror.gcr.io/library/" + tag])
            key += b"\0" + image.encode() + b"\0" + files["package.json"]
    if git_archive:
        if not runtime:
            tag = "node:22-alpine"
            image, runtime = obtain(tag, ["mirror.gcr.io/library/" + tag])
            key += b"\0" + image.encode()
        packer = image
    flags = []
    if kind == "js" and "package-lock.json" in files and npm:
        options = npm["options"]
        require(
            re.fullmatch("[a-f0-9]{40}", npm["oid"])
            and all(
                k in ("legacy-peer-deps", "install-links", "strict-peer-deps")
                and type(v) is bool
                for k, v in options.items()
            ),
            "npm 安装选项无效",
        )
        flags = ["--" + k + "=" + str(v).lower() for k, v in sorted(options.items())]
        key += b"\0npm-options\0" + " ".join(flags).encode()
        record.append(
            dict(stack=kind, source="git-npm-options", oid=npm["oid"], flags=flags)
        )
    addons = []
    bindings = []
    if kind == "js" and "package-lock.json" in files:
        from . import npm_workspace

        bindings = npm_workspace.binding(files)
        if bindings or git_archive:
            from . import npm_time

            key += b"npm-verified-root-v1\0" + npm_time.VERIFIER.read_bytes()
        for folder, info in json.loads(files["package-lock.json"])["packages"].items():
            if (
                not git_archive
                and info.get("hasInstallScript")
                and not info.get("optional")
                and re.fullmatch(
                    r"node_modules/(?:@[a-z0-9_.-]+/)?[a-z0-9_][a-z0-9_.-]*", folder
                )
            ):
                addons.append(folder.removeprefix("node_modules/"))
        if addons:
            key += b"offline-node-gyp-v1" + files["package.json"]
    tag = "yz-deps:" + kind + "-" + hashlib.sha256(key).hexdigest()[:12]
    image = local(tag)
    if kind == "py" and image and not python_wheels.verify_cached(
        image=image, files=files, record=record, profile=package.profile
    ):
        image = None
    if modules and image:
        try:
            go_material.recheck(image, files, modules, record)
        except ValueError:
            image = None
    recovery = None
    if not image and kind=="js" and provenance:
        from . import npm_time
        when=npm_time.window(files,provenance,flags)
        if when:
            recovery=dict(record=record,when=when,files=files,key=key,provenance=provenance,run=call,lookup=local,
                          directory_hint=root.relative_to(snapshot).as_posix() if snapshot else None)
            cached=npm_time.restore(**recovery)
            if cached:
                return cached
    if not image:
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / name).write_bytes(data)
            suffix = {"js": "node", "py": "python", "go": "go"}[kind]
            recipe = read(ROOT / "scripts" / "fusion-runner" / ("Dockerfile." + suffix))
            require(recipe, "缺少受控构建定义")
            if runtime:
                recipe = re.sub(r"^FROM [^\n]+", "FROM " + runtime, recipe, count=1)
            if kind == "py":
                recipe = python_package.guard(recipe, package.requires)
            if modules:
                materials = go_material.prepare(Path(tmp), files, modules, record)
                recipe = go_material.recipe(recipe)
                materials["recipe"] = hashlib.sha256(recipe.encode()).hexdigest()
            elif kind == "go" and public and files["go.sum"]:
                recipe = recipe.replace(
                    "RUN go mod download && go mod verify",
                    "RUN cp go.sum /tmp/original.sum && cp go.mod /tmp/original.mod && GOPROXY='https://proxy.golang.org|https://goproxy.cn|https://goproxy.io' go mod download && go mod verify && cmp go.mod /tmp/original.mod && cmp go.sum /tmp/original.sum",
                )
                record.append(
                    dict(
                        stack="go",
                        source="public-proxies",
                        integrity="go.sum + go mod verify",
                    )
                )
            if npm_version:
                recipe = recipe.replace("WORKDIR /deps", "RUN npm install --global --ignore-scripts --no-audit --no-fund "
                                        + npm_version + " && test $(npm -v) = " + npm_version.split("@")[1] + "\nWORKDIR /deps")
            if "pnpm-lock.yaml" in files:
                recipe = recipe.replace(
                    "COPY package*.json ./", "COPY package.json pnpm-lock.yaml ./"
                ).replace(
                    "RUN npm ci --ignore-scripts --no-audit --no-fund --fetch-retries=2",
                    "RUN npm install --global --ignore-scripts --no-audit --no-fund "
                    + executable
                    + " && pnpm install --frozen-lockfile --ignore-scripts",
                )
                if "pnpm-workspace.yaml" in files:
                    recipe = (
                        recipe.replace(
                            "COPY package.json pnpm-lock.yaml ./", "COPY . ./"
                        )
                        .replace(
                            "RUN npm install --global",
                            "RUN --mount=type=cache,id=pnpm-"
                            + hashlib.sha256(key).hexdigest()
                            + ",target=/runner-store,sharing=locked npm install --global",
                        )
                        .replace(
                            "pnpm install --frozen-lockfile",
                            "pnpm install --store-dir=/runner-store --fetch-timeout=180000 --network-concurrency=6 --frozen-lockfile",
                        )
                    )
            elif kind == "js" and "package-lock.json" not in files:
                recipe = recipe.replace("npm ci ", "npm install ")
            if (
                kind == "js"
                and "package-lock.json" in files
                and any(k.endswith("/package.json") for k in files)
            ):
                recipe = recipe.replace("COPY package*.json ./", "COPY . ./")
                record.append(
                    dict(
                        stack=kind,
                        source="npm-workspaces",
                        members=sorted(
                            str(Path(k).parent)
                            for k in files
                            if k.endswith("/package.json")
                        ),
                    )
                )
            if flags:
                recipe = recipe.replace("npm ci ", "npm ci " + " ".join(flags) + " ")
            if git_archive:
                try:
                    recipe = npm_git.recipe(recipe)
                    npm_git.stage(Path(tmp), packer, pins, staged, record)
                except npm_git.Blocked as exc:
                    record.append(dict(stack="js", source="blocked", reason=str(exc)))
                    raise
            ci_recipe=recipe
            if addons:
                recipe = recipe.replace(
                    "USER 65534:65534",
                    "RUN apk add --no-cache python3 make g++ && chown -R 65534:65534 /deps\nUSER 65534:65534\nENV HOME=/tmp npm_config_nodedir=/usr/local\nRUN --network=none npm rebuild --offline --build-from-source "
                    + " ".join(addons),
                )
            if "yarn.lock" in files:
                classic_yarn.mirror(Path(tmp), files["yarn.lock"])
                recipe = classic_yarn.recipe(runtime)
            (Path(tmp) / "Dockerfile").write_text(recipe)
            platform = []
            if runtime:
                arch = call(
                    "image", "inspect", "--format", "{{.Architecture}}", runtime
                )
                if not arch:
                    arch = call(
                        "image",
                        "inspect",
                        "--platform=linux/amd64",
                        "--format",
                        "{{.Architecture}}",
                        runtime,
                        check=False,
                    )
                require(arch in {"arm64", "amd64"}, "基础镜像架构未知")
                platform = ["--platform=linux/" + arch]
            command = ["docker", "build", *platform, "--pull=false", "-t", tag, tmp]
            if materials:
                build = go_material.install(command, materials)
            else:
                build = subprocess.run(
                    command,
                    timeout=1500 if kind=="js" and any(x.endswith(".lock") or x.endswith("-lock.json") or x.endswith("-lock.yaml") for x in files) else 400,
                    capture_output=True,
                    check=False,
                )
            if build.returncode:
                from ..verifyagent.security import Redactor

                logs = build.stderr.decode(errors="replace")
                hints = re.findall(
                    r"(?im)(?:No matching distribution found for |Could not find a version that satisfies the requirement |npm error code |failed to resolve source metadata for )([a-zA-Z0-9_.=-]+)",
                    logs,
                )
                from .runtime import diagnostic

                if git_archive:
                    # Do not forward arbitrary npm output or repository URLs.
                    codes = re.findall(r"(?m)npm (?:error|ERR!) code (E[A-Z0-9_]{2,24})\b", logs)
                    reason = "npm 固定源安装未完成" + (" " + codes[-1] if codes else "")
                else:
                    reason = Redactor()(hints[-1]) if hints else diagnostic(build.stderr)
                if kind == "py" and (mismatch := re.search(
                    r"PY_RUNTIME_MISMATCH (3\.\d+\.\d+)\b", logs
                )):
                    reason = "实际 Python " + mismatch[1] + " 不满足 " + package.requires
                record.append(
                    dict(
                        stack=kind,
                        manifest=hashlib.sha256(key).hexdigest(),
                        source="blocked",
                        reason=reason,
                        diagnostic_sha256=hashlib.sha256(build.stderr).hexdigest(),
                    )
                )
                if git_archive:
                    raise npm_git.Blocked(reason)
                if recovery and npm_time.drift(logs):
                    return npm_time.restore(**recovery,build=(tmp,ci_recipe,platform))
                from .restoration import locked_source, offline_build

                # Only a Python failure on a declared exact release may reach
                # isolated source recovery. Lock ownership stays with the resolver.
                recovered = kind == "py" and not python_build and python_wheels.recover(
                    root=root, reason=reason, files=files, recipe=recipe,
                    command=command, record=record, profile=package.profile,
                )
                if not recovered:
                    archive = locked_source(root, reason) if kind == "py" and not python_build else None
                    if not archive:
                        raise ValueError("依赖构建未完成 " + reason)
                    (Path(tmp) / "Dockerfile").write_text(offline_build(recipe, archive))
                    record.append(dict(stack=kind, source="offline-wheel", archive=archive))
                    call("build", *platform, "--pull=false", "-t", tag, tmp, timeout=400)
            if addons:
                record.append(dict(stack="js",source="offline-native",packages=addons))
            image = local(tag)
            require(image, "依赖准备失败")
            if materials:
                go_material.recheck(image, files, modules, record)
                materials.update(state="verified", image=image, verified=True)
        origin = "built"
    else:
        origin = "cached"
    if git_archive:
        npm_time.attest(
            image, files, call, record, origin, staged=staged,
            disabled_install_scripts=[
                name for name, row in json.loads(files["package-lock.json"])["packages"].items()
                if row.get("hasInstallScript")
            ],
            fixed_sources=[
                dict(package=v["expected"]["name"], commit=v["commit"], integrity=v["integrity"])
                for v in pins.values()
            ],
        )
    if bindings:
        npm_time.attest(image, files, call, record, origin, members=bindings)
    record.append(
        dict(
            stack=kind,
            manifest=hashlib.sha256(key).hexdigest(),
            image=image,
            source=origin,
            files=list(files),
        )
    )
    return image


def build_tool_layer(base, image, tag, context):
    """Only replay a stateless, platform-owned package install after a transport error."""
    for retry in (False, True):
        require(local(base) == image, "基础镜像身份已变化")
        try:
            result = subprocess.run(
                ["docker", "build", "--pull=false", "--progress=plain",
                 "--build-arg", "BASE="+base, "-t", tag, str(context)],
                timeout=240, check=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
        except subprocess.TimeoutExpired:
            raise ValueError("测试工具安装超时，完成状态未确认") from None
        except OSError:
            raise ValueError("测试工具构建器不可用") from None
        if result.returncode == 0:
            require(local(base) == image, "工具安装过程中基础镜像身份已变化")
            return
        # Never store raw build logs, mirrors or proxy configuration.
        transient = re.search(
            rb"temporary error|temporar(?:ily unavailable|y failure)|"
            rb"connection (?:timed out|reset)|i/o timeout|TLS handshake timeout|"
            rb"unexpected EOF|network is unreachable|HTTP[^\n]{0,32}\b(?:502|503|504)\b",
            result.stderr or b"", re.I)
        if not transient or retry:
            detail = "依赖下载连续出现网络异常" if transient else "测试工具镜像构建失败"
            raise ValueError(f"{detail}（退出码 {result.returncode}）")
        time.sleep(1)


def terminal_deps(image, record, stack="py"):
    """Add standard POSIX CLI utilities without rebuilding project dependencies."""
    manifest = next(
        r["manifest"]
        for r in record
        if r.get("stack") == stack and r.get("manifest") and r.get("image") == image
        and r.get("source") != "go-material"
    )
    base = "yz-deps:" + stack + "-" + manifest[:12]
    file = "Dockerfile.go-tools" if stack == "go" else "Dockerfile.terminal"
    recipe = (ROOT / "scripts/fusion-runner" / file).read_bytes()
    key = hashlib.sha256(image.encode() + recipe).hexdigest()
    tag = "yz-deps:terminal-" + key[:12]
    resolved = local(tag)
    origin = "cached"
    if not resolved:
        require(local(base) == image, "基础镜像身份已变化")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_bytes(recipe)
            build_tool_layer(base, image, tag, tmp)
            resolved = local(tag)
            require(resolved, "终端依赖准备失败")
        origin = "built"
    record.append(
        dict(
            stack="terminal",
            manifest=key,
            base=image,
            image=resolved,
            source=origin,
            files=[file],
        )
    )
    return resolved


def asgi(path, service):
    cmd = service.get("command") or []
    if isinstance(cmd, str):
        cmd = shlex.split(cmd)
    if not cmd:
        m = re.search(r"(?im)^\s*CMD\s+(\[.*\])\s*$", read(path / "Dockerfile"))
        if m:
            cmd = json.loads(m[1])
    service.pop("_yz_migrate", None)
    parsed = entry(path, cmd)
    if parsed:
        cmd, migrate = parsed
        if migrate:
            service["_yz_migrate"] = True
    if not cmd:
        m = re.search(
            r"(?m)^uvicorn\s+([a-zA-Z][\w.:]*)([^\n]*)", read(path / "README.md")
        )
        if m:
            cmd = shlex.split(m[0])
    if not cmd:
        import ast

        entries = []
        for f in path.rglob("*.py"):
            parts = f.relative_to(path).with_suffix("").parts
            if not all(v.isidentifier() for v in parts) or set(parts) & {
                "tests",
                "examples",
                "test",
                "docs",
            }:
                continue
            if not f.stem.isidentifier() or f.stem.startswith("test"):
                continue
            try:
                tree = ast.parse(read(f))
            except (SyntaxError, RecursionError):
                continue
            if not any(
                isinstance(x, ast.ImportFrom)
                and x.module in ("fastapi", "starlette.applications")
                for x in tree.body
            ):
                continue
            for stmt in tree.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id in ("FastAPI", "Starlette")
                ):
                    entries.append(".".join(parts) + ":" + stmt.targets[0].id)
        if len(entries) == 1:
            cmd = ["uvicorn", entries[0]]
    if len(cmd) < 2 or cmd[0] != "uvicorn":
        return
    require(re.fullmatch(r"[\w.]+:\w+", cmd[1]), "ASGI 应用入口无效")
    port = int(cmd[cmd.index("--port") + 1]) if "--port" in cmd else 8000
    require(1024 <= port <= 65535, "无效服务端口")
    return [
        "uvicorn",
        cmd[1],
        *(["--factory"] if "--factory" in cmd else []),
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
    ], port


def declaration(root):
    path = next(
        (
            root / n
            for n in (
                "compose.yaml",
                "compose.yml",
                "docker-compose.yml",
                "docker-compose.yaml",
            )
            if (root / n).is_file()
        ),
        None,
    )
    if not path:
        return {}
    rows = checked_yaml(path).get("services", {})
    require(
        isinstance(rows, dict)
        and all(
            re.fullmatch(r"[a-z][a-z0-9-]{0,50}", k) and isinstance(v, dict)
            for k, v in rows.items()
        ),
        "服务声明无效",
    )
    return rows


def role(image):
    x = re.fullmatch(
        r"(?:docker.io/)?(postgres|redis|qdrant/qdrant|minio/minio|mongo):([a-zA-Z0-9_.-]+)",
        image,
    )
    return x.groups() if x else None


def services_env(s, services, dbpass):
    result = {}
    for key, value in s.get("environment", {}).items():
        if not isinstance(value, str) or not re.fullmatch("[A-Z][A-Z_0-9]*", key):
            continue
        if (
            key.endswith(("_CONFIG_PATH", "_CONFIG_FILE"))
            and re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*\.(?:yml|yaml|json)", value)
            and ".." not in value
        ):
            result[key] = value
        elif key.endswith(("_URL", "_DSN", "_ENDPOINT")):
            u = urlsplit(value)
            if u.hostname not in services or u.scheme not in (
                "http",
                "redis",
                "postgresql",
                "postgres",
                "mongodb",
            ):
                continue
            if u.scheme in ("postgres", "postgresql"):
                result[key] = f"postgresql://runner:{dbpass}@{u.hostname}:5432/test"
            elif not (u.username or u.password or u.query or u.fragment):
                result[key] = value
    return result


def startup_status(services, name, info):
    """A missing engine reply is not evidence that an application exited."""
    ident = services[name]
    for attempt in range(3):
        try:
            value = call(
                "inspect", "--format",
                "{{if .State.Running}}yes{{else}}{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}{{end}}",
                ident, check=False, timeout=7,
            )
        except ValueError:
            value = ""
        if value == "yes":
            return
        record = dict(service=name, attempt=attempt+1, state="unknown")
        info.setdefault("startup_probes", []).append(record)
        status = re.fullmatch(r"(exited|dead|removing|paused|created|restarting) (\d+) (true|false)", value)
        if status:
            record.update(state=status[1], exit_code=int(status[2]), oom=status[3]=="true")
            if status[1] in ("exited","dead","removing"):
                reason = "内存不足" if record["oom"] else f"退出码 {record['exit_code']}"
                raise ValueError(f"应用启动进程已退出，{reason}")
        if attempt < 2:
            time.sleep(0.25 * (attempt+1))
    raise ValueError("容器状态未能确认，未授予运行授权")


class StartupProgress:
    """Credit actual stage transitions and increasing compiler units only.

    Requests, CPU time, an alive PID, a repeated marker and a changing log of
    HTTP errors cannot reset the idle window. Service readiness still needs HTTP.
    """
    def __init__(self, stages):
        self.remaining=list(stages)
        self.stage=None
        self.units=0

    def observe(self, marker, units=""):
        changed=False
        if marker in self.remaining:
            self.stage=marker
            self.units=0
            self.remaining=self.remaining[self.remaining.index(marker)+1:]
            changed=True
        if (marker==self.stage and marker in ("compile","migrate") and re.fullmatch(r"[0-9]{1,12}",units)
                and int(units)>self.units):
            self.units=int(units)
            changed=True
        if changed:
            return dict(stage=self.stage,**({"units":self.units} if self.stage in ("compile","migrate") else {}))


def landing_query(query):
    """Only passive routing selectors. Never forward credentials or nested URLs."""
    if not query or re.fullmatch(r"(?i)(next|return_url)=(?:/|%2f)", query):
        return True
    fields = query.split("&")
    parsed = {}
    for part in fields:
        key, sep, value = part.partition("=")
        if not sep or key.lower() in parsed or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value):
            return False
        parsed[key.lower()] = value.lower()
    return bool(parsed) and all(
        (key in {"action", "page", "view", "route"} and
         value in {"login", "signin", "sign-in", "log-in", "index", "showlogin", "home"})
        or (key in {"controller", "module"} and
            re.fullmatch(r"(?:auth|login|session|user|account|security|authentication)(?:controller)?", value))
        for key, value in parsed.items()
    )


class Sandbox:
    def __init__(self, identifier, project):
        self.project = project
        self.prefix = "yz-job-" + identifier
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "source"
        self.root.mkdir(mode=0o755)
        self.services = {}
        self.pending_launches = []
        self.networks = []
        self.origin = None
        self.secret = secrets.token_hex(18)
        self.info = dict(
            environment="isolated",
            services=[],
            dependencies=[],
            warnings=[],
            files=project["files"],
            snapshot=project["source_sha256"],
        )
        self.primary = None
        self.ui = None
        self.issues = []
        self.library = []
        self.sessions = {}
        self.pending_overlay = None
        self.fixture = None

    def network(self, internal):
        for _ in range(8):
            net = self.prefix + ("-internal" if internal else "-gateway")
            subnet = f"10.{100 + secrets.randbelow(145)}.{secrets.randbelow(255)}.0/24"
            args = [
                "--label",
                "yz.job=" + self.prefix,
                "--subnet",
                subnet,
                *(["--internal"] if internal else []),
                net,
            ]
            ident, _ = acquisition.acquire(
                self, "network", net, [str(bool(internal)).lower(), subnet],
                args, call, allow_failure=True,
            )
            if ident:
                self.networks.append(ident)
                return net
        raise ValueError("无法建立独立 Docker 网络")

    def start(
        self,
        name,
        image,
        args=(),
        env=None,
        source=False,
        work="/tmp",
        gateway=False,
        entry=None,
        provider=False,
        extras=(),
    ):
        require(
            name not in self.services and re.fullmatch("[a-z][a-z0-9-]*", name),
            "重复或无效服务名",
        )
        compiling = bool(env and env.get("GOMAXPROCS"))
        bundling = bool(env and env.get("BROWSER") == "none")
        options = [
            "--name",
            self.prefix + "-" + name,
            "--label",
            "yz.job=" + self.prefix,
            "--network",
            self.net,
            "--network-alias",
            name,
            "--pids-limit",
            "256",
            "--memory",
            "5000m" if compiling else "3500m" if bundling else "1200m",
            "--cpus",
            "2",
            "--pull",
            "never",
            "--security-opt",
            "no-new-privileges",
            "--log-opt",
            "max-size=2m",
        ]
        if gateway:
            options += ["--publish", "127.0.0.1::80"]
        elif not provider:
            options += [
                "--cap-drop=ALL",
                "--read-only",
                "--user",
                "65534:65534",
                "--tmpfs",
                "/tmp:rw,exec,nosuid,nodev,size=3800m,mode=1777"
                if compiling or bundling
                else "/tmp:rw,exec,nosuid,nodev,size=840m,mode=1777",
                "--env",
                "HOME=/tmp",
                "-w",
                work,
            ]
        if source:
            options += [
                "--mount",
                "type=bind,source="
                + str(self.root.resolve())
                + ",target=/source,readonly",
            ]
        for k, v in (env or {}).items():
            options += ["--env", k + "=" + str(v)]
        if entry:
            options += ["--entrypoint", entry]
        full_name = self.prefix + "-" + name
        ident, nonce = acquisition.acquire(
            self, "container", full_name, image, [*options, *extras, image, *args], call,
        )
        # Track the resource before start. If Docker times out or returns an
        # error it must still be reclaimed during reset/close.
        self.services[name] = ident
        acquisition.launch(self, ident, nonce, full_name, image, call)
        self.info["services"].append(
            dict(name=name, image=image, container=ident, source_readonly=source)
        )
        return ident

    def infrastructure(self, name, dep):
        kind, version = dep
        tag = kind + ":" + version
        aliases = ["mirror.gcr.io/" + ("library/" if "/" not in kind else "") + tag]
        if kind == "qdrant/qdrant":
            aliases.insert(0, "yz-provider:qdrant-" + version)
        try:
            image, actual = obtain(tag, aliases)
        except (ValueError, subprocess.TimeoutExpired):
            if kind != "minio/minio":
                raise
            choices = call(
                "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "minio/minio"
            ).splitlines()
            choices = sorted(
                x for x in choices if re.fullmatch(r"minio/minio:RELEASE[.0-9TZ-]+", x)
            )
            if not choices:
                raise
            image, actual = obtain(choices[-1])
            self.info["warnings"].append(
                tag + " 不可用，使用本机 " + actual + "，不核验对象存储兼容性"
            )
        args, env = [], {}
        if kind == "postgres":
            env = dict(
                POSTGRES_USER="runner",
                POSTGRES_DB="test",
                POSTGRES_PASSWORD=self.secret,
            )
        elif kind == "mysql":
            env = dict(MYSQL_DATABASE="test", MYSQL_USER="runner", MYSQL_PASSWORD=self.secret,
                       MYSQL_RANDOM_ROOT_PASSWORD="yes")
        elif kind == "mariadb":
            env = dict(
                MARIADB_DATABASE="test",
                MARIADB_USER="runner",
                MARIADB_PASSWORD=self.secret,
                MARIADB_RANDOM_ROOT_PASSWORD="yes",
            )
        elif kind == "redis":
            args = ["redis-server", "--appendonly", "yes"]
        elif kind == "minio/minio":
            args = ["server", "/data"]
            env = dict(MINIO_ROOT_USER="runner", MINIO_ROOT_PASSWORD=self.secret)
        elif kind == "qdrant/qdrant":
            env = dict(
                QDRANT__SERVICE__HOST="0.0.0.0",
                QDRANT__STORAGE__PERFORMANCE__MAX_SEARCH_THREADS="2",
            )
        self.start(
            name, image, args, env, provider=not actual.startswith("yz-provider:")
        )
        self.info["services"][-1].update(
            provider=actual, requested=kind + ":" + version
        )
        from .provider_readiness import wait_for_provider
        wait_for_provider(self.info["services"][-1], kind)

    def prepare(self):
        copy_snapshot(
            dict(
                project=self.project["id"], source_sha256=self.project["source_sha256"]
            ),
            self.root,
        )
        inputs = self.project["provenance"].get("inputs", {})
        for name in inputs.get("executable", []):
            (self.root / name).chmod(0o755)
        restored = set()
        if inputs.get("internal_links"):
            from .git_links import stage
            try:
                receipt=stage(self.project,self.root)
                self.info["git_links"]=receipt
                restored.update(receipt["restored"])
            except (OSError, ValueError, KeyError, RuntimeError) as exc:
                self.info["warnings"].append("临时链接未还原 "+type(exc).__name__)
        for miss in inputs.get("omitted", []):
            if miss["reason"] == "link" and miss["path"] in restored:
                continue
            if miss["reason"] != "policy" or re.search(
                r"(?:^|/)(?:tests?|testdata|fixtures)/", miss["path"]
            ):
                self.issues.append(
                    "隔离快照未还原 " + miss["reason"] + " " + miss["path"]
                )
        from .restoration import compile_catalogs

        try:
            from .environments import django_root
            compile_catalogs(self.root, self.info["dependencies"], django_app=django_root(self.root))
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            self.issues.append("翻译目录未编译 " + type(exc).__name__)
        self.net = self.network(True)
        from .assets import member

        from .pnpm import register_suites

        try:
            register_suites(self)
        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
            yaml.YAMLError,
            AttributeError,
        ) as exc:
            self.issues.append("工作区自测入口未确认 " + type(exc).__name__)
        from . import bun, npm_git

        workspace_cache = {}
        node_images = self.node_images = {}
        for runner, rel in self.project.get("workdirs", {}).items():
            if runner.startswith("npm-build") and bun.is_bun(self.root / rel):
                bun.prepare(self, runner, rel)
                continue
            try:
                from .npm_workspace import declares

                shared = (
                    declares(self.root, rel)
                    or member(self.root, rel)
                    or (rel == "." and (self.root / "pnpm-lock.yaml").is_file())
                )
            except (ValueError, yaml.YAMLError, TypeError, AttributeError):
                self.project["runners"][runner] = None
                self.issues.append(rel + " 工作区声明不可读")
                continue
            if shared and (
                runner.startswith("npm-build")
                or runner in self.project.get("nested_tests", {})
                or runner in {"mocha", "jest", "vitest", "tap"}
            ):
                if "image" not in workspace_cache:
                    try:
                        workspace_cache["image"] = deps(
                            self.root,
                            "js",
                            self.info["dependencies"],
                            npm=inputs.get("npm", {}).get("."),
                        )
                    except (
                        TypeError,
                        ValueError,
                        KeyError,
                        OSError,
                        AttributeError,
                        yaml.YAMLError,
                        subprocess.TimeoutExpired,
                    ) as exc:
                        workspace_cache["image"] = None
                        self.issues.append(
                            "共享工作区依赖未就绪 "
                            + (
                                str(exc)[:150]
                                if type(exc) is ValueError
                                else type(exc).__name__
                            )
                        )
                self.project["runners"][runner] = workspace_cache["image"]
                continue
            suite = runner in self.project.get("node_suites", {})
            if (
                suite
                or runner in self.project.get("nested_tests", {})
                or (
                    runner.startswith("npm-build")
                    and any(
                        (self.root / rel / lock).is_file()
                        for lock in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
                    )
                )
                or runner in {"mocha", "jest", "vitest", "tap"}
            ):
                if rel in node_images:
                    self.project["runners"][runner] = node_images[rel]
                    continue
                try:
                    self.project["runners"][runner] = deps(
                        self.root / rel,
                        "js",
                        self.info["dependencies"],
                        npm=inputs.get("npm", {}).get(rel),
                        provenance=self.project.get("provenance"),
                        snapshot=self.root,
                    )
                except (
                    ValueError,
                    yaml.YAMLError,
                    AttributeError,
                    TypeError,
                    KeyError,
                    OSError,
                    subprocess.TimeoutExpired,
                ) as exc:
                    self.issues.append(
                        rel + " 前端构建依赖未就绪 "
                        + (str(exc) if isinstance(exc, npm_git.Blocked) else type(exc).__name__)
                    )
                    self.project["runners"][runner] = None
                node_images[rel]=self.project["runners"][runner]
        from . import npm_build_tools
        npm_build_tools.prepare(self)
        from .environments import django_root, serve_django, php_entry

        django = django_root(self.root)
        if django is not None:
            return serve_django(self, django)
        if php_entry(self.root) is not None:
            from .environments import serve_php

            return serve_php(self)
        try:
            rows = declaration(self.root)
        except (ValueError, yaml.YAMLError) as exc:
            self.issues.append("服务编排未解析 " + type(exc).__name__)
            rows = {}
        apps = []
        for name, s in rows.items():
            dep = role(s.get("image", ""))
            if dep:
                try:
                    self.infrastructure(name, dep)
                except Exception as exc:
                    self.issues.append(name + " 依赖启动失败 " + str(exc)[:120])
            elif s.get("build"):
                cfg = s["build"]
                folder = cfg.get("context", ".") if isinstance(cfg, dict) else cfg
                path = safe_path(self.root, folder)
                if path == self.root and (path / "package-lock.json").is_file():
                    from .npm_workspace import container_member

                    try:
                        target = container_member(self.root, s)
                        if target:
                            path = safe_path(self.root, target)
                            self.info.setdefault("member_bindings", []).append(
                                dict(
                                    service=name,
                                    workdir=target,
                                    source="container_and_lock",
                                )
                            )
                    except (TypeError, KeyError, AttributeError, OSError, ValueError):
                        self.issues.append(name + " 无法核对工作区成员启动声明")
                        continue
                apps.append((name, path, s))
            else:
                self.issues.append("未支持的依赖声明 " + name)
        if not apps:
            from .restoration import inferred_apps

            apps = inferred_apps(self.root)
            self.info["inferred_apps"] = [
                dict(name=n, root=p.relative_to(self.root).as_posix())
                for n, p, _ in apps
            ]
        self.launch_apps(apps)

    def launch_apps(self, apps):
        from .assets import member
        inputs = self.project["provenance"].get("inputs", {})
        images = {}
        node_images = getattr(self, "node_images", {})

        def image(path, kind):
            location=path.relative_to(self.root).as_posix()
            if kind=="js" and location in node_images:
                require(node_images[location],"前端依赖未就绪")
                return node_images[location]
            if (path, kind) not in images:
                images[path, kind] = deps(
                    path,
                    kind,
                    self.info["dependencies"],
                    public=self.project.get("provenance", {}).get("anonymous") is True,
                    provenance=self.project.get("provenance"),
                    snapshot=self.root,
                    npm=inputs.get("npm", {}).get(
                        path.relative_to(self.root).as_posix()
                    ),
                )
            return images[path, kind]

        def python_image(path):
            from .python_package import prepare

            return prepare(
                self, path, lambda: image(path, "py"),
                lambda: deps(path, "py", self.info["dependencies"], snapshot=self.root,
                             provenance=self.project.get("provenance"), python_runtime=True),
                build=lambda: deps(path, "py", self.info["dependencies"], snapshot=self.root,
                                   provenance=self.project.get("provenance"), python_build=True),
            )

        scripts = {}
        for name, path, s in apps:
            try:
                rel = path.relative_to(self.root).as_posix()
                from .restoration import flask_entry

                if s.get("_ui_only"):
                    scripts[name] = (path, rel)
                    continue
                launch = asgi(path, s)
                entry_issues = []
                flask_app = None if launch or s.get("command") else flask_entry(path, entry_issues)
                if entry_issues:
                    self.issues.extend(name + " " + msg for msg in entry_issues)
                    # A missing web binding does not invalidate the native suite.
                    python_image(path)
                    continue
                if flask_app:
                    launch = (
                        [
                            "python",
                            "-m",
                            "flask",
                            "--app",
                            flask_app,
                            "run",
                            "--host=0.0.0.0",
                            "--port=8000",
                            "--no-reload",
                            "--no-debugger",
                        ],
                        8000,
                    )
                if launch:
                    cmd, port = launch
                    py = python_image(path)
                    env = services_env(s, self.services, self.secret)
                    env.update(
                        PYTHONPATH="/source/" + rel + ":/source/" + rel + "/src",
                        PYTHONDONTWRITEBYTECODE="1",
                    )
                    if "SECRET_KEY=" in read(path / ".env.example"):
                        env["SECRET_KEY"] = self.secret
                    if flask_app:
                        if path == self.root:
                            self.flask_image = py
                        env.update(
                            PYTHONPATH="/tmp/site:/tmp/site/src",
                            FLASK_DEBUG="0",
                            SECRET_KEY=self.secret,
                        )
                        init = bool(
                            re.search(
                                r"(?m)^\s*\$?\s*flask(?: --app [\w.:]+)? init-db\s*$",
                                read(path / "README.md"),
                            )
                        )
                        script = 'cp -R "$1" /tmp/site && cd /tmp/site && shift && '
                        if init:
                            script += 'python -m flask --app "$5" init-db && '
                        self.start(
                            name,
                            py,
                            ["-c", script + 'exec "$@"', "app", "/source/" + rel, *cmd],
                            env,
                            source=True,
                            entry="/bin/sh",
                        )
                        if init:
                            self.info["services"][-1]["migration"] = "flask init-db"
                    elif s.get("_yz_migrate"):
                        require((path / "alembic.ini").is_file(), "缺少迁移配置")
                        self.start(
                            name,
                            py,
                            [
                                "-c",
                                'alembic upgrade head && exec "$@"',
                                "application",
                                *cmd,
                            ],
                            env,
                            source=True,
                            entry="/bin/sh",
                            work="/source/" + rel,
                        )
                        self.info["services"][-1]["migration"] = "alembic upgrade head"
                    else:
                        self.start(
                            name, py, cmd, env, source=True, work="/source/" + rel
                        )
                    if not self.primary or not s.get("command"):
                        self.primary = (name, port)
                    self.info["services"][-1].update(entry=cmd, port=port)
                elif path == self.root and (
                    (path / "pyproject.toml").is_file() or (path / "setup.py").is_file()
                ):
                    py = python_image(path)
                    self.library_service(name, py, "py")
                elif (path / "package.json").is_file() or (path / "go.mod").is_file():
                    scripts[name] = (path, rel)
                else:
                    self.issues.append(name + " 缺少受支持的入口")
            except Exception as exc:
                self.issues.append(name + " " + str(exc)[:150])
        for name, (path, rel) in scripts.items():
            try:
                if (path / "go.mod").is_file():
                    self.go(name, path, image(path, "go"))
                else:
                    if self.info.get("embedded", {}).get("workdir") == rel or getattr(self,"browser_bundle",{}).get("workdir")==rel:
                        continue
                    require(
                        not member(self.root, rel),
                        "未交付的工作区前端不能降级为独立 npm 安装",
                    )
                    from .npm_workspace import declares

                    js = image(self.root if declares(self.root, rel) else path, "js")
                    self.node(name, path, rel, js)
            except Exception as exc:
                self.issues.append(name + " " + str(exc)[:150])
        if self.primary or self.ui:
            try:
                self.gateway()
            except ValueError:
                self.info["diagnostics"] = self.diagnostics()
                raise
        else:
            raise ValueError("未启动可供验收的服务")

    def node(self, name, path, rel, image):
        pkg = json.loads(read(path / "package.json"))
        runners = self.project["runners"]
        for runner, directory in self.project["workdirs"].items():
            if directory == rel and (
                runner.startswith("npm-build")
                or runner in {"mocha", "tap", "vitest", "jest", "node"}
                or runner in self.project.get("nested_tests", {})
                or runner in self.project.get("node_suites", {})
            ):
                if self.project.get("npm_build_tools", {}).get(runner, {}).get("state") != "ready":
                    runners[runner] = image
        if rel == "." and "node" in runners:
            runners["node"] = image
        scripts = pkg.get("scripts", {})
        from .runtime import node_entry, node_literal_port

        from .npm_workspace import declares, mount_script

        binding = None
        if declares(self.root, rel):
            _, frozen = dependency_files(self.root, "js")
            binding = (
                "cp -R /source /tmp/project; "
                + mount_script(frozen)
                + 'cd "/tmp/project/$1"; '
            )
        selected = node_entry(path, pkg)
        if selected:
            main, init, loader = selected
            listener = node_literal_port(read(path / main)) or 8080
            if binding:
                from .npm_workspace import web_output
                from .assets import frontend_assets

                client = web_output(self.root, path / main, frozen)
                if client and frontend_assets(self, client, image):
                    self.info["embedded"] = dict(workdir=client, entry=main)
            if scripts.get("build") and re.search(
                r"""['"]/?dist(?:/|['"])""", read(path / main)
            ):
                from .assets import frontend_assets

                frontend_assets(self, rel, image)
            env = {
                "PORT": str(listener),
                "HOST": "0.0.0.0",
                "BASE_URL": f"http://127.0.0.1:{listener}",
                "SECRET_KEY": self.secret,
            }
            databases = [
                x["name"]
                for x in self.info["services"]
                if x.get("provider", "").startswith("postgres:")
            ]
            if len(databases) == 1:
                env["DATABASE_URL"] = (
                    f"postgresql://runner:{self.secret}@{databases[0]}:5432/test"
                )
            if init:
                require(len(databases) == 1, "初始化需要唯一的隔离 PostgreSQL 服务")
                from .fixtures import admin_seed, synthetic

                seed = admin_seed(self.root, path, init)
                if seed:
                    self.fixture = synthetic()
                    self.info["identity_seed"] = seed
                    env.update(
                        {k: self.fixture[v] for k, v in seed["bindings"].items()}
                    )
            if "sails" in pkg.get("dependencies", {}):
                env["sails_port"] = "8080"
            args = [
                "-ec",
                'cp -R "$1" /tmp/project; cd /tmp/project; ln -s /deps/node_modules .; if [ -n "$3" ]; then node "./$3"; fi; app="$2"; shift 3; exec node "$@" "./$app"',
                "app",
                "/source/" + rel,
                main,
                init,
                *loader,
            ]
            if binding:
                args[1] = (
                    binding
                    + 'if [ -n "$3" ]; then node "./$3"; fi; app="$2"; shift 3; exec node "$@" "./$app"'
                )
                args[3] = rel
            self.start(name, image, args, env, source=True, entry="/bin/sh")
            self.primary = (name, listener)
            self.info["services"][-1].update(
                entry=" ".join(["node", *loader, main]),
                migration=init or None,
                port=listener,
            )
        elif re.match(r"^vite(?:\s|$)", scripts.get("dev") or scripts.get("start", "")):
            env = {"BROWSER": "none"}
            if self.primary:
                for key in re.findall(
                    r"process\.env\.((?:VITE_|DEV_)\w*(?:PROXY|API)\w*|PROXY_TARGET)",
                    "\n".join(
                        read(path / ("vite.config." + x))
                        for x in ("ts", "js", "mts", "mjs")
                    ),
                ):
                    env[key] = "http://%s:%s" % self.primary
            args = [
                "-c",
                'cp -R /source /tmp/project && cd "/tmp/project/$1" && cp -R /deps/node_modules . && exec ./node_modules/.bin/vite --host 0.0.0.0 --port 5173 --strictPort',
                "app",
                rel,
            ]
            if binding:
                args[0] = "-ec"
                args[1] = (
                    binding
                    + "exec /tmp/project/node_modules/.bin/vite --host 0.0.0.0 --port 5173 --strictPort"
                )
            self.start(name, image, args, env, source=True, entry="/bin/sh")
            self.ui = (name, 5173)
            self.info["services"][-1].update(entry="Vite dev", port=5173)
        elif path == self.root:
            if scripts.get("test") == "tap":
                runners.pop("undetected", None)
                runners.pop("node", None)
                runners["tap"] = image
            if scripts.get("test") == "mocha":
                runners.pop("undetected", None)
                runners["mocha"] = image
            self.library_service(name, image, "js")
        else:
            raise ValueError("未识别 Node 服务启动方式")

    def library_service(self, name, image, stack):
        from .examples import examples

        rows = examples(self.root, stack)
        require(rows, "缺少能安全编译为公开函数调用的文档样例")
        if stack == "py" and any(row["call"].get("script") for row in rows):
            try:
                image = terminal_deps(image, self.info["dependencies"])
                if self.project["runners"].get("pytest"):
                    self.project["runners"]["pytest"] = image
            except (ValueError, OSError, subprocess.TimeoutExpired):
                self.issues.append("终端工具依赖未就绪，继续用基础环境验证可执行范围")
        dest = self.root.parent / "runner"
        dest.mkdir(mode=0o755)
        (dest / "calls.json").write_text(json.dumps([r["call"] for r in rows]))
        filename = "invoke." + ("py" if stack == "py" else "cjs")
        (dest / filename).write_bytes(
            (ROOT / "scripts" / "fusion-runner" / filename).read_bytes()
        )
        env = {"PYTHONPATH": "/source:/source/src", "NODE_PATH": "/deps/node_modules"}
        dynamic = stack == "py" and bool(
            re.search(
                r"(?i)hatch-vcs|setuptools.scm", read(self.root / "pyproject.toml")
            )
        )
        args = ["/runner/" + filename]
        if dynamic:
            env["SETUPTOOLS_SCM_PRETEND_VERSION"] = (
                "0+snapshot." + self.project["source_sha256"][:12]
            )
            env["PYTHONPATH"] = "/tmp/installed"
            args = [
                "-c",
                "cp -R /source /tmp/build && cd /tmp/build && python -P -m pip install --no-index --no-build-isolation --no-deps --target /tmp/installed . && cd /tmp && exec python -P /runner/invoke.py",
            ]
            self.info["version_source"] = (
                "synthetic:" + env["SETUPTOOLS_SCM_PRETEND_VERSION"]
            )
            self.issues.append("版本来自快照摘要，版本相关断言不能作交付依据")
        self.start(
            name,
            image,
            args,
            env,
            source=True,
            entry="/bin/sh" if dynamic else "python" if stack == "py" else "node",
            extras=["--mount", f"type=bind,source={dest},target=/runner,readonly"],
        )
        self.info["services"][-1].update(
            entry=filename,
            port=8080,
            bindings=hashlib.sha256((dest / "calls.json").read_bytes()).hexdigest(),
        )
        self.primary = (name, 8080)
        self.library = rows

    def go(self, name, path, image, *, trial=None):
        runners = self.project["runners"]
        runners.pop("undetected", None)
        runners["go-test"] = image
        self.project["workdirs"]["go-test"] = path.relative_to(self.root).as_posix()
        if not trial and any(
            re.search(
                r'\bexec\.Command(?:Context)?\([^\n]*?"(?:git|bash|ssh-keygen)"',
                read(p),
            )
            for p in path.rglob("*_test.go")
        ):
            try:
                runners["go-test"] = terminal_deps(
                    image, self.info["dependencies"], "go"
                )
            except ValueError as exc:
                self.issues.append(f"自测依赖的 Git、Bash 或 SSH 工具未还原，{exc}")
        image = runners["go-test"]
        # Do not run a project Makefile, Dockerfile or build hooks.
        from .runtime import port_hints, go_program, go_container_root

        candidates = [
            entry for entry in [path, path / "cmd", *sorted(path.glob("cmd/*"))] if go_program(entry)
        ]
        origin = go_container_root(self.root, path, candidates)
        ports = port_hints(origin)
        if trial is not None:
            require(trial["port"] in ports, "端口不在声明范围")
            candidates = [p for p in candidates if p.relative_to(path).as_posix() == trial["entry"]]
            ports = [trial["port"]]
        require(
            len(ports) == 1 and 1024 <= ports[0] <= 65535 and len(candidates) == 1,
            "Go 服务需要唯一 main 入口和 EXPOSE 端口",
        )
        rel = path.relative_to(self.root).as_posix()
        target = "./" + candidates[0].relative_to(path).as_posix()
        require(re.fullmatch(r"[\w./-]+", target), "Go 入口目录无效")
        env = {"PORT": str(ports[0]), "GOMAXPROCS": "2", "GOMEMLIMIT": "1400MiB"}
        from .runtime import container_recipes

        declarations = container_recipes(origin)
        from .service_profiles import declared_cgo

        if declared_cgo(declarations) == "0":
            env["CGO_ENABLED"] = "0"
        if origin != path:
            from .service_bindings import go_local_password

            env.update(go_local_password(self, path, origin))
            self.info["port_binding"] = dict(
                kind="module_and_declared_binary",
                module=rel,
                entry=target,
                port=ports[0],
            )
        for f in declarations if origin == path else []:
            for definition in re.findall(
                r"(?m)^ENV\s+(.+)$", read(f).replace(chr(92) + chr(10), " ")
            ):
                for var, v in re.findall(
                    r'(?:^|\s)([A-Z][A-Z_0-9]*_PORT)="?(\d+)"?(?:\s|$)', definition
                ):
                    if int(v) == ports[0]:
                        env[var] = v
        from .service_bindings import go_database, listener

        self.info["port_sources"] = [
            p.relative_to(self.root).as_posix()
            for p in declarations
            if re.search(r"(?im)^\s*EXPOSE[ \t]+", read(p))
        ]
        if origin == path:
            env.update(listener(declarations, ports[0]))
        if self.root == path:
            env.update(go_database(self, path))
        port_flag = any(
            re.search(r'\.Flags\(\)\.Int\("port",', read(f))
            for f in candidates[0].glob("*.go")
        )
        from .runtime import go_web_args, service_command

        extra = (go_web_args(candidates[0]) or service_command(origin)) + (
            ["--port", str(ports[0])] if port_flag else []
        )
        from .runtime import link_flags

        from .assets import embedded_assets
        from .go_web_assets import check_command, supply

        go_assets = None
        embedded = embedded_assets(self, path)
        if embedded:
            self.info["embedded"] = embedded
            self.info["embed_protocol"] = 1
        else:
            # This tag belongs only to this binary. It cannot certify an
            # untagged go test invocation or an unrelated frontend build.
            go_assets = supply(self, path, target)
            embedded = go_assets
        metadata = link_flags(path, self.project["provenance"])
        flags = "-s -w" + "".join(" -X " + k + "=" + v for k, v in metadata.items())
        from .configuration import declaration as ini_overlay

        overlay = ini_overlay(path)
        mounts = []
        if not embedded:
            from . import web_bundle
            mounts.extend(web_bundle.supply(self, path) or [])
        setup = ""
        if trial and trial.get("gateway_origin"):
            from .go_origin import bind
            require(not overlay and not self.recovery_profile, "配置需求冲突")
            setup = bind(self, trial, path, env, mounts)
        if overlay and self.pending_overlay is None:
            dest = self.root.parent / "profiles"
            dest.mkdir(mode=0o755)
            mounts = [
                "--mount",
                f"type=bind,source={dest},target=/run/generated,readonly",
            ]
            env["USER"] = "nobody"
            env["YZ_CONFIG_FILE"] = overlay.path
            setup = 'for i in $(seq 1 100); do test -f /run/generated/settings && break; sleep 0.2; done; mkdir -p "/tmp/$(dirname "$YZ_CONFIG_FILE")" && cp /run/generated/settings "/tmp/$YZ_CONFIG_FILE" || exit 1; '
            self.pending_overlay = (overlay, dest, ports[0])
            self.info["profile"] = overlay.public()
            from .fixtures import cli_schema

            program = candidates[0].name
            if candidates[0] == path:
                module = re.search(r"(?m)^module\s+([\w./-]+)", read(path / "go.mod"))
                program = module[1].split("/")[-1] if module else ""
            cli = cli_schema(path, program)
            if cli:
                self.info["identity_cli"] = cli
        profile = getattr(self, "recovery_profile", None)
        if profile:
            from .recovery import go_profile

            require(not setup and profile == go_profile(path), "配置来源变更")
            values = dict(listener="0.0.0.0", temporary=self.secret, ipv6_off="-")
            env.update({k: values[v] for k, v in profile["fields"].items()})
            env.update(YZ_TEMPLATE=profile["source"], YZ_DEST=profile["destination"])
            setup = 'test ! -e "/tmp/$YZ_DEST" && cp -- "/source/$YZ_TEMPLATE" "/tmp/$YZ_DEST" || exit 1; '
        self.start(
            name,
            image,
            [
                "-c",
                setup
                + "echo compile > /tmp/.yz-stage; go build -v "
                + ("-tags " + embedded["tag"] + " " if embedded and embedded["tag"] else "")
                + '-ldflags="$2" -p=2 -mod=readonly -o /tmp/app "$1" 2>/tmp/.yz-compile && '
                + check_command(go_assets)
                + 'shift 2 && cd /tmp && echo serve > /tmp/.yz-stage && exec /tmp/app "$@" || { tail -n 20 /tmp/.yz-compile >&2; exit 1; }',
                "launch",
                target,
                flags,
                *extra,
            ],
            env=env,
            source=True,
            work="/source/" + rel,
            entry="/bin/sh",
            extras=mounts,
        )
        self.primary = (name, ports[0])
        self.info["services"][-1].update(
            entry="go build " + target,
            stages=["compile","serve"],
            port=ports[0],
            metadata=metadata,
            arguments=extra,
        )
        if getattr(self,"browser_bundle",None) and mounts and any("target=/source/" in m for m in mounts):
            from ..verifyagent.schema import digest
            self.info["services"][-1]["browser_bundle"]=digest(self.browser_bundle)
        if go_assets:
            self.info["services"][-1]["go_vite"] = go_assets

    def gateway(self, *, observed_api=None):
        from .exploration import path_ok

        # Only the current attempt can establish readiness and grant a lease.
        MANAGED_ORIGINS.discard(self.origin)
        self.info.pop("ready", None)
        self.origin = None
        main = self.primary or self.ui
        require(main and main[0] in self.services, "未启动应用")
        api = "http://%s:%s" % main
        front = ""
        if self.ui and self.primary:
            ui = "http://%s:%s" % self.ui
            front = (
                "location / { proxy_pass "
                + ui
                + "; proxy_set_header Host $http_host; } location ^~ /api/ { proxy_set_header Host $http_host; proxy_pass "
                + api
                + "; } location = /openapi.json { proxy_pass "
                + api
                + "; }"
            )
        else:
            front = (
                "location / { proxy_pass "
                + api
                + "; proxy_set_header Host $http_host; }"
            )
        # Map only this container's wildcard listener to the approved loopback gateway.
        front = front.replace(
            "proxy_pass " + api + ";",
            "proxy_pass "
            + api
            + "; proxy_cookie_domain 0.0.0.0 127.0.0.1; proxy_redirect http://0.0.0.0:"
            + str(main[1])
            + "/ http://$http_host/; proxy_redirect default;",
        )
        path = self.root.parent / "default.conf"
        front = front.replace(
            "proxy_pass ",
            "proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_pass ",
        )
        from . import static_delivery
        routing,mounts=static_delivery.edge(self)
        front+=routing
        path.write_text(
            "map $http_upgrade $connection_upgrade { default upgrade; '' close; } server { listen 80; "
            + front
            + " }"
        )
        gateway = self.start(
            "yz-edge",
            obtain("nginx:alpine", ["mirror.gcr.io/library/nginx:alpine"])[0],
            gateway=True,
            extras=[
                "--mount",
                f"type=bind,source={path},target=/etc/nginx/conf.d/default.conf,readonly",
                *mounts,
            ],
        )
        call("network", "connect", self.network(False), gateway)
        result = call("port", gateway, "80/tcp")
        require(re.fullmatch(r"127\.0\.0\.1:\d+", result), "测试网关没有绑定本机")
        self.origin = "http://" + result
        if self.pending_overlay:
            overlay, dest, internal = self.pending_overlay
            scratch = dest / "pending"
            scratch.write_text(
                overlay.render(self.secret, internal, urlsplit(self.origin).port)
            )
            scratch.chmod(0o444)
            scratch.rename(dest / "settings")
            if self.info.get("flask_origin"):
                self.info["flask_origin"].update(
                    state="issued", listener=internal,
                    lease_sha256=hashlib.sha256((self.origin + "/").encode()).hexdigest(),
                )
            if self.info.get("gateway_origin"):
                self.info["gateway_origin"].update(state="issued", listener=internal,
                                                   lease_sha256=hashlib.sha256((dest / "settings").read_bytes()).hexdigest())
        with httpx.Client(
            base_url=self.origin, trust_env=False, timeout=2, follow_redirects=False
        ) as client:
            observations = self.info.setdefault("readiness_history", [])
            history = {}
            first_miss = None
            observations.append(history)
            combined = bool(self.primary and self.ui)

            def page_ok(response):
                body = response.content.strip()
                if response.status_code != 200 or not body:
                    return False
                if self.info.get("bundle_missing") and not self.ui and b"<html" in body.lower() and not re.search(rb"(?i)<(?:script|a|form|input|button)\b",body):
                    history["ui_missing"] = True
                    return False
                if body.startswith(b"{"):
                    try:
                        from ..verifyagent.response_json import response_json

                        data = response_json(response.content)
                    except (ValueError, RecursionError):
                        return False
                    if isinstance(data, dict) and (
                        data.get("error")
                        or data.get("errors")
                        or str(data.get("detail", "")).casefold()
                        in {"not found", "internal server error"}
                    ):
                        return False
                # Reject default server pages and common soft errors. Preserve
                # no page text, tokens, or redirect query strings in evidence.
                return not re.search(
                    rb"(?is)^\s*(?:404(?: not found)?|not found|internal server error|welcome to nginx!)\s*$"
                    rb"|<(?:title|h1)[^>]*>\s*(?:welcome to nginx!|apache2 [^<]*default page|"
                    rb"index of /|(?:404|500|502|503)(?: [^<]*)?|not found|internal server error)\s*<",
                    body[:16384],
                )

            def api_ok(response):
                if not page_ok(response):
                    return False
                try:
                    from ..verifyagent.response_json import response_json

                    data = response_json(response.content)
                except (ValueError, RecursionError):
                    return False
                if response.request.url.path == "/openapi.json":
                    return (
                        isinstance(data, dict)
                        and bool(data.get("openapi") or data.get("swagger"))
                        and isinstance(data.get("paths"), dict)
                    )
                return isinstance(data, list) or (
                    isinstance(data, dict)
                    and bool(data)
                    and not (data.get("error") or data.get("errors"))
                )

            def home_ok(response):
                if page_ok(response):
                    return True
                # Login and locale selectors can redirect in sequence. Check every
                # hop before issuing a fresh local GET, including loop detection.
                seen = {response.request.url.raw_path}
                for _ in range(client.max_redirects):
                    if not response.is_redirect:
                        return False
                    location = response.headers.get("location", "")
                    if not location or re.search(r"[\x00-\x20\\]", location):
                        return False
                    try:
                        dest = urlsplit(location)
                        if not dest.path and not dest.netloc and not dest.scheme and location.startswith("?"):
                            dest = dest._replace(path=response.request.url.path)
                    except ValueError:
                        return False
                    if (
                        dest.netloc or dest.scheme
                    ) and f"{dest.scheme}://{dest.netloc}" != self.origin:
                        return False
                    if location.startswith("//") or dest.fragment or "#" in location:
                        return False
                    if not path_ok(dest.path):
                        # A newly migrated private site may redirect its home
                        # to a setup form. Only this readiness GET is allowed.
                        from .setup_form import local_landing
                        if not local_landing(self, dest.path, location):
                            return False
                    if not landing_query(dest.query):
                        history["redirect_blocked"] = "non_navigation_query"
                        return False
                    if combined and (
                        dest.path.startswith("/api/") or dest.path == "/openapi.json"
                    ):
                        return False
                    path = dest.path + ("?" + dest.query if dest.query else "")
                    raw_path = httpx.URL(path).raw_path
                    if raw_path in seen:
                        return False
                    seen.add(raw_path)
                    response = client.get(path)
                    key = "redirect_" + str(response.status_code)
                    history[key] = history.get(key, 0) + 1
                    if page_ok(response):
                        history["landing"] = dict(path=dest.path, status=response.status_code,
                                                  hops=len(seen)-1)
                        return True
                return False

            def alternate():
                entries = ["/api/", "/api/v1/", "/api/v2/"]
                if combined and observed_api is not None:
                    from .frontend_pair import pair_path

                    require(pair_path(observed_api), "缺少界面请求依据")
                    entries.insert(0, observed_api)
                if not combined:
                    entries = ["/openapi.json", *entries, "/admin/login/"]
                for endpoint in entries:
                    try:
                        probe = client.get(endpoint)
                    except httpx.HTTPError:
                        continue
                    if endpoint == "/admin/login/":
                        ok = page_ok(probe) and bool(
                            re.search(
                                rb"""(?is)<input\b[^>]*\btype\s*=\s*['"]?password\b""",
                                probe.content,
                            )
                        )
                    else:
                        ok = api_ok(probe)
                    self.info.setdefault("fallback_probes", []).append(
                        {"path": endpoint, "status": probe.status_code, "usable": ok}
                    )
                    if ok:
                        return probe
                return None

            def accept(response, *, partial=False):
                for component in (self.primary, None if partial else self.ui):
                    if component:
                        startup_status(self.services,component[0],self.info)
                self.info["ready"] = dict(
                    probe=response.request.url.path,
                    status=response.status_code,
                    application=self.primary[0] if self.primary else None,
                    ui=self.ui[0] if self.ui and not partial else None,
                )
                if partial:
                    self.info["ready"]["partial"] = True
                    self.issues.append(
                        "首页未就绪，仅确认备用入口可响应 " + response.request.url.path
                    )
                MANAGED_ORIGINS.add(self.origin)

            alternate_path = None
            primary = next((s for s in self.info["services"] if self.primary and s.get("name") == self.primary[0]), {})
            progress = StartupProgress(primary.get("stages", []))
            start_time = time.monotonic()
            retries = 600 if str(primary.get("entry", "")).startswith("go build ") or progress.remaining else 200
            count = 0
            while count < retries:
                count += 1
                if progress.remaining and (not progress.stage and count==1 or count % 15 == 0):
                    cid = self.services[self.primary[0]]
                    marker = call("exec",cid,"sh","-c",
                                  "test -f /tmp/.yz-stage && test ! -L /tmp/.yz-stage && head -c 20 /tmp/.yz-stage",check=False)
                    units = ""
                    if marker in ("compile","migrate") and (marker==progress.stage or marker in progress.remaining):
                        progress_command = (
                            "test -f /tmp/.yz-compile && test ! -L /tmp/.yz-compile && wc -l < /tmp/.yz-compile"
                            if marker=="compile" else
                            "test -f /tmp/.yz-migrations && test ! -L /tmp/.yz-migrations && "
                            "grep -Ec 'Applying [[:alnum:]_.]+.* OK|\\[info\\] Migration [^ ]+ migrated|[.] +DONE' /tmp/.yz-migrations || true"
                        )
                        units=call("exec",cid,"sh","-c",progress_command,check=False).strip()
                    event = progress.observe(marker,units)
                    if event:
                        self.info.setdefault("startup", []).append(dict(
                            service=self.primary[0], **event,
                            elapsed_ms=round((time.monotonic()-start_time)*1000)))
                        count=0
                        retries=600 if progress.remaining else 200
                try:
                    response = client.get("/openapi.json" if combined else "/")
                    code = str(response.status_code)
                    history[code] = history.get(code, 0) + 1
                    if (
                        code == "502"
                        and history[code] % 30 == 0
                        and self.primary
                        and not self.ui
                        and not getattr(self, "recovery_profile", None)
                    ):
                        service = self.services[self.primary[0]]
                        # A long compiler run is not a failed runtime listener.
                        if (
                            any(
                                str(x.get("entry", "")).startswith("go build ")
                                for x in self.info["services"]
                            )
                            and call(
                                "exec", service, "cat", "/proc/1/comm", check=False
                            )
                            == "app"
                        ):
                            from .recovery import go_profile

                            if go_profile(self.root):
                                first_miss = first_miss or history[code]
                                if history[code] - first_miss >= 60:
                                    raise ValueError(
                                        "编译已完成，应用未在声明的端口响应"
                                    )
                    if not combined and home_ok(response):
                        return accept(response)
                    # A healthy UI cannot stand in for a missing backend.
                    # A health endpoint alone never demonstrates a usable API.
                    backend = response if combined and api_ok(response) else None
                    if backend is None and alternate_path:
                        retry = client.get(alternate_path)
                        if api_ok(retry):
                            backend = retry
                        else:
                            alternate_path = None
                    if (
                        self.primary
                        and backend is None
                        and (history[code] == 3 or history[code] % 30 == 0)
                    ):
                        backend = alternate()
                        if combined and backend is not None:
                            alternate_path = backend.request.url.path
                    if backend is not None:
                        if not combined:
                            return accept(backend, partial=True)
                        try:
                            front_response = client.get("/")
                            ui_code = "ui_" + str(front_response.status_code)
                            if home_ok(front_response):
                                return accept(backend)
                        except httpx.HTTPError as exc:
                            ui_code = "ui_" + type(exc).__name__
                        history[ui_code] = history.get(ui_code, 0) + 1
                        if history[ui_code] >= 30:
                            return accept(backend, partial=True)
                    if (
                        history[code] >= 3
                        and response.status_code < 500
                        and backend is None
                    ):
                        raise ValueError(f"入口 HTTP {code} 未能确认可用应用")
                except httpx.HTTPError as exc:
                    code = type(exc).__name__
                    history[code] = history.get(code, 0) + 1
                if self.primary:
                    startup_status(self.services,self.primary[0],self.info)
                time.sleep(0.4)
        raise ValueError("临时网关或上游未就绪")

    def liveness(self):
        # An earlier 200 does not prove a process survived module compilation.
        rows = []
        for name, ident in self.services.items():
            out = call(
                "inspect",
                "--format",
                "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}",
                ident,
                check=False,
            ).split()
            if len(out) != 3 or not out[2].isdigit():
                rows.append(dict(service=name, running=None, reason="进程状态未知"))
            else:
                rows.append(
                    dict(
                        service=name,
                        running=out[0] == "true",
                        oom=out[1] == "true",
                        exit_code=int(out[2]),
                    )
                )
        return rows

    def diagnostics(self):
        # Keep only known exception summaries, never service logs or request payloads.
        rows = []
        for service in self.info["services"]:
            if not service.get("source_readonly"):
                continue
            try:
                result = subprocess.run(
                    ["docker", "logs", "--tail", "400", service["container"]],
                    capture_output=True,
                    timeout=5,
                )
            except (OSError, subprocess.TimeoutExpired):
                # Diagnostics must not replace the original readiness exception.
                rows.append(dict(service=service["name"], issue="诊断日志不可用"))
                continue
            if result.returncode:
                continue
            from .go_origin import MISSING

            counts = {}
            for line in (
                (result.stdout + b"\n" + result.stderr)
                .decode(errors="replace")
                .splitlines()
            ):
                missing = MISSING.search(line)
                if missing and service["name"] == "application":
                    key = missing[1].lower()
                    hints = self.info.setdefault("missing_origins", [])
                    if key not in hints:
                        hints.append(key)
                    msg = "missing public origin: " + key
                    counts[msg] = counts.get(msg, 0) + 1
                for token in (
                    "signal: killed",
                    "no space left on device",
                    "permission denied",
                    "cannot find module",
                    "failed to lift app",
                    "E_VIEW_FAILED",
                    "connection refused",
                    "unable to open database file",
                    "Module build failed",
                    "Failed to resolve import",
                ):
                    if token.lower() in line.lower():
                        counts[token] = counts.get(token, 0) + 1
                m = re.fullmatch(
                    r"([A-Za-z][\w.]{0,70}(?:Error|Exception|ImproperlyConfigured|DoesNotExist|CommandError))(?:: (.*))?",
                    line.strip(),
                )
                if not m:
                    continue
                value = m[1]
                if value == "ModuleNotFoundError" and re.fullmatch(
                    r"No module named '[\w.]{1,90}'", m[2] or ""
                ):
                    value += ": " + m[2]
                if value == "AttributeError" and re.fullmatch(
                    r"'\w{1,60}' object has no attribute '\w{1,60}'", m[2] or ""
                ):
                    value += ": " + m[2]
                counts[value] = counts.get(value, 0) + 1
            if counts:
                row = dict(service=service["name"], exceptions=counts)
                if service["name"] == "application" and any(
                    k in counts for k in ("importlib.metadata.PackageNotFoundError", "PackageNotFoundError")
                ):
                    from .config_context import context

                    traces = [
                        hint for stream in (result.stdout, result.stderr)
                        if (hint := context(getattr(self, "root", None), stream.decode(errors="replace")))
                    ]
                    if len(traces) == 1:
                        row["config_context"] = traces[0]
                rows.append(row)
        return rows

    def close(self):
        from ..verifyagent.sessions import expire

        expire(getattr(self, "target_id", None))
        self.registration_subject = None
        self.sessions.clear()
        getattr(self, "headers", {}).clear()
        MANAGED_ORIGINS.discard(self.origin)
        errors = []
        for name, ident in reversed(list(self.services.items())):
            try:
                if call(
                    "inspect", "--format", "{{.Id}}", ident, check=False
                ) != ident or not call("rm", "-fv", ident, check=False):
                    errors.append(name)
            except ValueError:
                errors.append(name)
        errors.extend(acquisition.reconcile(self, call))
        for net in reversed(self.networks):
            try:
                if not call("network", "rm", net, check=False):
                    errors.append(net[:12])
            except ValueError:
                errors.append(net[:12])
        self.temp.cleanup()
        return errors
