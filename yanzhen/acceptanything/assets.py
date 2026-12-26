"""Bind locked JavaScript workspace members and hand off their offline web build."""

import hashlib
import io
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

from ..verifyagent.source_runner import docker, workspace
from .formats import require


def workspace_settings(ws, table):
    """Restore lock resolution policy. Never take lifecycle scripts or registry settings."""
    # These values concern writing manifests, notifications or lifecycle commands.
    # The installer is frozen and always disables lifecycle scripts.
    if isinstance(ws, dict):
        ws = ws.copy()
        for key, expected in {
            "savePrefix": "",
            "updateNotifier": False,
            "ignoreScripts": True,
            "verifyDepsBeforeRun": False,
        }.items():
            if key in ws and type(ws[key]) is type(expected) and ws[key] == expected:
                del ws[key]
    supported = {
        "autoInstallPeers",
        "allowBuilds",
        "onlyBuiltDependencies",
        "ignoredBuiltDependencies",
        "packages",
        "overrides",
        "minimumReleaseAge",
        "strictDepBuilds",
        "minimumReleaseAgeExclude",
        "blockExoticSubdeps",
        "trustPolicy",
        "trustPolicyExclude",
    }
    require(
        isinstance(ws, dict)
        and not set(ws) - supported
        and ws.get("packages", ["."]) == ["."],
        "不支持的 pnpm 工作区配置",
    )
    require(
        type(ws.get("strictDepBuilds", True)) is bool
        and isinstance(ws.get("minimumReleaseAgeExclude", []), list)
        and all(
            isinstance(x, str)
            and re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+", x)
            for x in ws.get("minimumReleaseAgeExclude", [])
        ),
        "工作区构建策略无效",
    )
    safe = {
        k: v
        for k, v in ws.items()
        if k
        not in (
            "allowBuilds",
            "onlyBuiltDependencies",
            "ignoredBuiltDependencies",
            "strictDepBuilds",
            "minimumReleaseAgeExclude",
        )
    }
    for key in ("autoInstallPeers", "blockExoticSubdeps"):
        require(type(safe.get(key, False)) is bool, "仅接受明确的布尔选项")
    require(
        type(safe.get("minimumReleaseAge", 0)) is int
        and safe.get("minimumReleaseAge", 0) >= 0
        and safe.get("trustPolicy", "no-downgrade") == "no-downgrade",
        "无法还原 pnpm 安装约束",
    )
    require(
        isinstance(ws.get("overrides", {}), dict)
        and isinstance(ws.get("trustPolicyExclude", []), list)
        and all(
            isinstance(x, str) and re.fullmatch(r"[\w./@~^><= *+|-]+", x)
            for x in [
                *ws.get("overrides", {}),
                *ws.get("overrides", {}).values(),
                *ws.get("trustPolicyExclude", []),
            ]
        ),
        "pnpm 覆盖规则需要额外来源",
    )
    require(
        ws.get("overrides", {}) == table.get("overrides", {}),
        "pnpm 覆盖规则和锁文件不一致",
    )
    return safe


def member(root, rel):
    if (
        rel == "."
        or not (root / "pnpm-workspace.yaml").is_file()
        or not (root / "pnpm-lock.yaml").is_file()
    ):
        return False
    from .sandbox import checked_yaml

    spec = checked_yaml(root / "pnpm-workspace.yaml")
    return bool(
        isinstance(spec, dict)
        and re.fullmatch(r"[\w-]+(?:/[\w-]+)*", rel)
        and any(
            v == rel or v == str(Path(rel).parent) + "/*"
            for v in spec.get("packages", [])
        )
        and not any(
            (root / rel / file).exists()
            for file in ("package-lock.json", "pnpm-lock.yaml")
        )
    )


def build_command(root, rel):
    if member(root, rel) or (root / rel / "pnpm-lock.yaml").is_file():
        return ["pnpm", "--config.verify-deps-before-run=false", "run", "build"]
    return ["npm", "--offline", "--no-audit", "run", "build"]


def mount_modules(root, rel, args, *, shared=False):
    """Restore each member's own node_modules, preserving relative workspace links."""
    from .npm_workspace import declares, mount_script

    if declares(root, rel):
        from .sandbox import dependency_files

        _, files = dependency_files(root, "js")
        docker(*args, "sh", "-ec", mount_script(files), timeout=120)
        return
    if (
        member(root, rel)
        or rel == "."
        and (root / "pnpm-workspace.yaml").is_file()
        and (root / "pnpm-lock.yaml").is_file()
    ):
        from .sandbox import dependency_files

        _, files = dependency_files(root, "js")
        members = sorted(
            str(Path(n).parent) for n in files if n.endswith("/package.json")
        )
        if members:
            docker(
                *args,
                "sh",
                "-ec",
                "cd /tmp/project; cmp /deps/pnpm-lock.yaml pnpm-lock.yaml; cmp /deps/package.json package.json; "
                "test ! -e node_modules; ln -s /deps/node_modules node_modules; "
                'for m do cmp "/deps/$m/package.json" "$m/package.json"; '
                'if test -d "/deps/$m/node_modules"; then test ! -e "$m/node_modules"; '
                'cp -R "/deps/$m/node_modules" "$m/node_modules"; fi; done',
                "bind",
                *members,
                timeout=120,
            )
            return
    if shared:
        # Pure CLI builds need read access to the dependency tree only. Copying
        # it to a tmpfs charges the whole tree against the compiler's memory.
        docker(
            *args,
            "sh",
            "-ec",
            "test -d /deps/node_modules; test ! -e node_modules; "
            "if test -f /deps/pnpm-lock.yaml; then cmp /deps/pnpm-lock.yaml pnpm-lock.yaml; "
            "else cmp /deps/package-lock.json package-lock.json; fi; "
            "cmp /deps/package.json package.json; ln -s /deps/node_modules node_modules",
            timeout=120,
        )
        return
    docker(
        *args,
        "sh",
        "-ec",
        "if test -d /deps/node_modules; then if test -f /deps/pnpm-lock.yaml; then cmp /deps/pnpm-lock.yaml pnpm-lock.yaml; else cmp /deps/package-lock.json package-lock.json; fi; cp -R /deps/node_modules .; fi",
        timeout=120,
    )


def angular_bundle(root, rel):
    """Use an explicit production target only. Never evaluate an angular.json builder on the host."""
    where = root / rel
    file = where / "angular.json"
    if not file.is_file():
        return
    spec = json.loads(file.read_bytes())
    package = json.loads((where / "package.json").read_bytes())
    if not re.fullmatch(
        r"ng\s+build(?:\s+--configuration[= ]production)?",
        package.get("scripts", {}).get("build", ""),
    ):
        return
    projects = [
        v
        for v in spec.get("projects", {}).values()
        if v.get("projectType") == "application"
    ]
    if len(projects) != 1:
        return
    build = projects[0].get("architect", {}).get("build", {})
    if build.get("builder") not in (
        "@angular/build:application",
        "@angular-devkit/build-angular:application",
        "@angular-devkit/build-angular:browser",
    ):
        return
    profile = "production"
    if profile not in build.get("configurations", {}):
        return
    options = {**build.get("options", {}), **build["configurations"][profile]}
    dest = options.get("outputPath")
    if isinstance(dest, dict):
        dest = str(Path(dest["base"]) / dest.get("browser", "browser"))
    if not isinstance(dest, str) or not re.fullmatch(r"[\w./-]+", dest):
        return
    resolved = (where / dest).resolve()
    if not resolved.is_relative_to(root.resolve()) or resolved.exists():
        return
    path = resolved.relative_to(root.resolve())
    if not re.fullmatch(r"[\w-]+(?:/[\w-]+)*", str(path)) or not set(path.parts) & {
        "static",
        "dist",
        "build",
        "public",
    }:
        return
    return str(path), ["./node_modules/.bin/ng", "build", "--configuration", profile]


def output_path(root, rel):
    from .sandbox import read

    where = root / rel
    raw = json.loads(read(where / "package.json")).get("scripts", {}).get("build", "")
    if not isinstance(raw, str) or not re.search(r"(?:^|&&\s*)vite build(?:\s|$)", raw):
        return
    config = "\n".join(read(p) for p in where.glob("vite.config.*"))
    out = re.findall(r"""outDir\s*:\s*['"]([\w./-]+)['"]""", config)
    if (
        len(out) > 1
        or (not out and re.search(r"\boutDir\s*:", config))
        or "--outDir" in raw
    ):
        return
    path = (where / (out[0] if out else "dist")).resolve()
    if (
        path.is_relative_to(root.resolve())
        and path.name in {"dist", "build"}
        and not path.exists()
    ):
        key = path.relative_to(root.resolve()).as_posix()
        if re.fullmatch(r"[\w-]+(?:/[\w-]+)*", key):
            return key


def unpack(raw, directory, *, require_index=True):
    """No extractall, symlinks, writes into the checkout or executable server source."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as data:
        for entry in data:
            if entry.isdir():
                continue
            path = PurePosixPath(entry.name)
            require(
                not path.is_absolute()
                and entry.isfile()
                and not entry.issparse()
                and path.parts
                and all(not p.startswith(".") and "\\" not in p for p in path.parts)
                and path not in files,
                "资源包包含非普通文件或不安全路径",
            )
            if path.suffix.lower() not in {
                ".html",
                ".css",
                ".js",
                ".mjs",
                ".woff",
                ".woff2",
                ".png",
                ".jpg",
                ".jpeg",
                ".webp",
                ".ico",
                ".svg",
                ".gif",
                ".json",
                ".txt",
                ".wasm",
                ".bcmap",
                ".pfb",
                ".ttf",
                ".otf",
                ".avif",
                ".webmanifest",
                ".gz",
                ".br",
                ".xml",
                ".map",
                ".mp3",
                ".wav",
                ".mp4",
                ".eot",
                ".dat",
            }:
                continue
            files[path] = data.extractfile(entry).read()
    if require_index:
        require(
            any(path.name == "index.html" and value for path, value in files.items()),
            "未构建可展示的页面入口",
        )
    else:
        require(
            any(path.name.lower().endswith(
                (".js", ".mjs", ".css", ".js.gz", ".mjs.gz", ".css.gz")
            ) and value for path, value in files.items()),
            "构建结果缺少非空脚本或样式",
        )
    require(
        not directory.exists() and not directory.is_symlink(), "已有资源目录，未覆盖"
    )
    import tempfile

    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as staging:
        for path, content in files.items():
            f = Path(staging) / path
            f.parent.mkdir(parents=True, exist_ok=True)
            with f.open("xb") as stream:
                stream.write(content)
        Path(staging).chmod(0o755)
        Path(staging).rename(directory)
    return [
        dict(path=k.as_posix(), sha256=hashlib.sha256(v).hexdigest(), size=len(v))
        for k, v in sorted(files.items())
    ]


def member_build(root, rel):
    """Use a private volume for workspace builds that must copy the shared dependency tree."""
    from .npm_workspace import declares

    return bool(rel != "." and declares(root, rel))


def build_env(*, workspace_copy=False):
    # The native build and the artifact build use the same worker budget.
    env = ("-e", "NG_BUILD_MAX_WORKERS=1", "-e", "NG_CLI_ANALYTICS=false")
    if workspace_copy:
        env += ("-e", "NODE_OPTIONS=--max-old-space-size=3072")
    return env


def frontend_assets(sb, rel, image, angular=None):
    if angular:
        dest, cmd = angular
    else:
        dest = output_path(sb.root, rel)
        if not dest:
            return False
        cmd = build_command(sb.root, rel)
    row = dict(workdir=rel, output=dest, command=cmd, image=image, state="blocked")
    sb.info.setdefault("static_builds", []).append(row)
    try:
        with workspace(
            sb.root,
            image,
            compile_tools=True,
            node_compile=True,
            large_build=bool(angular) or member_build(sb.root, rel),
        ) as handle:
            args = (
                "exec",
                *build_env(workspace_copy=member_build(sb.root, rel)),
                "-w",
                "/tmp/project/" + rel,
                handle,
            )
            mount_modules(sb.root, rel, args, shared=bool(angular))
            result = docker(
                *args,
                "sh",
                "-c",
                '"$@" 2>&1',
                "builder",
                *cmd,
                capture=True,
                timeout=220,
                check=False,
            )
            row.update(
                exit_code=result.returncode,
                output_sha256=hashlib.sha256(result.stdout).hexdigest(),
            )
            require(result.returncode == 0, "前端离线构建退出异常")
            raw = docker(
                "exec",
                handle,
                "tar",
                "-cf",
                "-",
                "-C",
                "/tmp/project/" + dest,
                ".",
                capture=True,
                timeout=60,
            ).stdout
            row["files"] = unpack(raw, sb.root / dest)
            row["state"] = "ready"
            return True
    except (ValueError, OSError, tarfile.TarError) as exc:
        row["reason"] = str(exc) if type(exc) is ValueError else type(exc).__name__
        sb.issues.append("前端资源未交付 " + rel)
        return False


def embedded_assets(sb, backend):
    """Use Go production embed only when the target directory and build tag are both explicit."""
    from .sandbox import read

    dockerfile = read(backend / "Dockerfile")
    tags = set(
        re.findall(
            r"\bgo\s+build\b[^\n]*\s-tags(?:\s+|=)['\"]?(prod|production)\b", dockerfile
        )
    )
    if len(tags) != 1:
        return
    tag = tags.pop()
    for runner, rel in sb.project.get("workdirs", {}).items():
        if not runner.startswith("npm-build"):
            continue
        image = sb.project["runners"].get(runner)
        output = output_path(sb.root, rel)
        if not image or not output:
            continue
        assets = sb.root / output
        if not assets.is_relative_to(backend):
            continue
        for go in assets.parent.glob("*.go"):
            body = read(go)
            if re.search(r"(?m)^//go:build\s+" + tag + r"\s*$", body) and re.search(
                r"(?m)^//go:embed\s+(?:all:)?" + assets.name + r"(?:/\*)?\s*$", body
            ):
                if frontend_assets(sb, rel, image):
                    return dict(
                        tag=tag,
                        directory=output,
                        workdir=rel,
                        source=go.relative_to(sb.root).as_posix(),
                    )
                return
