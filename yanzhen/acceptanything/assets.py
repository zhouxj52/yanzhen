"""Bind locked JavaScript workspace members and hand off their offline web build."""

import hashlib
import io
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

from ..verifyagent.source_runner import docker, workspace
from .formats import require


def _catalog(ws, table, manifest):
    """Validate default catalog pins against the lock. Keep actual selectors for pnpm."""
    from .pnpm import GROUPS, NAME

    catalog = ws.get("catalog", {})
    pins = ws.get("overrides", {})
    require(isinstance(catalog, dict) and isinstance(pins, dict)
            and all(isinstance(k, str) and re.fullmatch(NAME, k)
                    and isinstance(v, str)
                    and re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?", v)
                    for k, v in catalog.items()), "工作区版本目录需要固定公开版本")
    referenced = set()
    for group in GROUPS:
        for key, value in (manifest or {}).get(group, {}).items():
            if value != "catalog:":
                continue
            locked = table.get("importers", {}).get(".", {}).get(group, {}).get(key)
            require(key in catalog and isinstance(locked, dict)
                    and locked.get("specifier") in (catalog[key], "catalog:")
                    and isinstance(locked.get("version"), str)
                    and locked["version"].split("(", 1)[0] == catalog[key],
                    "引用的工作区版本目录和锁不一致")
            referenced.add(key)
    resolved = {}
    for key, value in pins.items():
        if value == "catalog:":
            require(key in catalog, "覆盖规则缺少版本目录项")
            value = catalog[key]
            referenced.add(key)
        resolved[key] = value
    require(set(catalog) == referenced, "版本目录有未核实的项")
    return resolved


def workspace_settings(ws, table, manifest=None):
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
        "publicHoistPattern",
        "catalog",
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
    resolved = _catalog(ws, table, manifest)
    patterns = ws.get("publicHoistPattern", [])
    require(isinstance(patterns, list)
            and all(isinstance(p, str) and re.fullmatch(r"!?@?[\w*.-]+(?:/[\w*.-]+)?", p)
                    and ".." not in p for p in patterns),
            "无效的依赖提升规则")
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
                *resolved.values(),
                *ws.get("trustPolicyExclude", []),
            ]
        ),
        "pnpm 覆盖规则需要额外来源",
    )
    require(
        resolved == table.get("overrides", {}),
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
    if (root / rel / "yarn.lock").is_file():
        return ["yarn", "--offline", "--non-interactive", "run", "build"]
    if member(root, rel) or (root / rel / "pnpm-lock.yaml").is_file():
        return ["pnpm", "--config.verify-deps-before-run=false", "run", "build"]
    return ["npm", "--offline", "--no-audit", "run", "build"]


def mount_modules(root, rel, args, *, shared=False):
    """Restore each member's own node_modules, preserving relative workspace links."""
    from .npm_workspace import declares, mount_script

    if (root / rel / "yarn.lock").is_file():
        docker(*args, "sh", "-ec",
               "cmp /deps/yarn.lock yarn.lock; cmp /deps/package.json package.json; "
               "test ! -e node_modules; cp -R /deps/node_modules .", timeout=260)
        return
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


def vite_destination(root, rel):
    """Read a literal Vite outDir or one local, literal const. No JS execution."""
    from .sandbox import read, safe_path
    work=safe_path(root,rel)
    scripts=json.loads(read(work/"package.json")).get("scripts", {})
    command=scripts.get("build") if isinstance(scripts,dict) else None
    if not isinstance(command,str) or not re.search(
            r"(?:^|&&\s*)vite build(?:\s+--(?:emptyOutDir|sourcemap|manifest))*\s*$",command):
        return
    files=[p for p in work.glob("vite.config.*") if p.is_file() and not p.is_symlink()
           and p.suffix in (".js",".ts",".mts",".cjs",".mjs",".cts")]
    if len(files)!=1:
        return
    data=files[0].read_bytes()
    text=data.decode(errors="replace")
    declarations=re.findall(r"(?m)^\s*outDir\s*:\s*([^,\n]+)\s*[,}]?",text)
    if len(declarations)!=1 or not re.search(r"(?m)^\s*build\s*:\s*\{",text):
        return
    value=declarations[0].strip()
    if re.fullmatch(r"[A-Za-z_]\w*", value):
        names=re.findall(r"(?m)^\s*const\s+"+re.escape(value)+r"(?:\s*:\s*string)?\s*=\s*([^;\n]+);?\s*$",text)
        if len(names)!=1:
            return
        value=names[0].strip()
    match=re.fullmatch(r"""(['"])([\w./-]+)\1""",value)
    if not match or match[2].startswith("/") or not work.resolve().is_relative_to(root.resolve()):
        return
    dest=(work/match[2]).resolve()
    if not dest.is_relative_to(root.resolve()) or dest.exists() or dest.is_symlink():
        return
    route=dest.relative_to(root.resolve())
    if ("static" not in route.parts[:-1] or not re.fullmatch(r"[\w-]+(?:/[\w-]+)*",route.as_posix())
            or any(item in route.parts for item in ("node_modules","vendor","tests","migrations"))):
        return
    return dict(destination=route.as_posix(), config=files[0].relative_to(root).as_posix(),
                sha256=hashlib.sha256(data).hexdigest())


def vite_index(files):
    """Keep the generated index for the backend, bind entry names to actual assets."""
    key = PurePosixPath(".vite/manifest.json")
    metadata=PurePosixPath(".vite/dependencies.json")
    if metadata in files:
        items=json.loads(files[metadata])
        require(isinstance(items,list) and all(isinstance(row,dict)
              and all(isinstance(row.get(k),str) and row[k] for k in ("name","version"))
              for row in items), "构建依赖清单无效")
    if key not in files:
        return
    entries=json.loads(files[key])
    require(isinstance(entries,dict) and entries, "Vite 构建索引为空")
    entrypoints=0
    for row in entries.values():
        require(isinstance(row,dict) and isinstance(row.get("file"),str), "构建文件名缺失")
        for name in [row["file"], *row.get("css",[])]:
            require(isinstance(name,str) and PurePosixPath(name) in files, "构建索引引用未交付资源")
        if row.get("isEntry") is True:
            entrypoints+=1
    require(entrypoints,"构建索引缺少入口")


WEB_EXTENSIONS = {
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
            }


def unpack(raw, directory, *, require_index=True, vite=False, template=False):
    """No extractall, symlinks, writes into the checkout or executable server source."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as data:
        for entry in data:
            if entry.isdir():
                continue
            path = PurePosixPath(entry.name)
            if template and path == PurePosixPath(".nojekyll") and entry.isfile():
                continue
            require(
                not path.is_absolute()
                and entry.isfile()
                and not entry.issparse()
                and path.parts
                and ((vite and path.as_posix() in (".vite/manifest.json",".vite/dependencies.json"))
                     or all(not p.startswith(".") and "\\" not in p for p in path.parts))
                and path not in files,
                "资源包包含非普通文件或不安全路径",
            )
            if vite and path.suffix.lower() in {".map", ".xml", ".txt", ".gz", ".br"}:
                continue
            if path.suffix.lower() not in WEB_EXTENSIONS:
                continue
            if template and path.as_posix() != "index.html" and (
                    path.parts[0]!="static" or path.suffix.lower() not in {
                        ".js",".mjs",".css",".woff2",".woff",".png",".jpg",".jpeg",".gif",".ico",
                        ".webp",".ttf",".otf",".avif",".svg",".webmanifest",".wasm"}):
                continue
            files[path] = data.extractfile(entry).read()
    if template:
        index = files.get(PurePosixPath("index.html"),b"")
        require(index and not any(tag in index for tag in (b"{{",b"{%",b"{#")) and
                any(path.suffix in {".js",".mjs"} and data for path,data in files.items()),
                "入口页不是可独立交付的静态页面")
        require(not any(p.is_symlink() for p in directory.parents), "构建目标包含符号链接")
    if vite:
        vite_index(files)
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


def needs_build_volume(root,rel):
    """Build families that materialize dependency copies and parallel client/server bundles."""
    folder=root/rel
    manifest=folder/"package.json"
    if not manifest.is_file():
        return False
    try:
        data=json.loads(manifest.read_bytes())
        packages={**data.get("dependencies",{}),**data.get("devDependencies",{})}
        command=data.get("scripts",{}).get("build","")
        return any(pkg in packages and re.search(r"(?<![\w-])"+pkg+r"\s+(?:build|generate)\b",command) is not None
                   for pkg in ("next","nuxt","gatsby","astro","remix"))
    except (ValueError, OSError,TypeError,AttributeError):
        return False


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


def frontend_assets(sb, rel, image, angular=None, *, vite=None, delivery=None, go_vite=None, bundle=None):
    from . import build_cache
    if bundle:
        spec, output = bundle
        dest, cmd = spec["output"], build_command(sb.root, rel)
        cmd[-1] = spec["script"]
    elif go_vite:
        from . import go_web_assets

        require(rel == go_vite["workdir"] and not (angular or vite or delivery), "前端交付来源冲突")
        dest, cmd = go_vite["output"], build_command(sb.root, rel)
    elif delivery:
        from . import web_delivery
        backend = delivery["sources"][0]["path"]
        folder = sb.root / backend
        from .environments import django_root
        require(delivery==web_delivery.declared(sb.root, rel, django_root(sb.root), folder),
                "构建交付声明已改变")
        dest,cmd=delivery["destination"],build_command(sb.root,rel)
        require(not (sb.root/delivery["build_output"]).exists(),"构建目录已有文件，不能作为本次证据")
    elif vite:
        require(vite==vite_destination(sb.root,rel), "前端输出声明已改变")
        dest,cmd=vite["destination"],build_command(sb.root,rel)
    elif angular:
        dest, cmd = angular
    else:
        dest = output_path(sb.root, rel)
        if not dest:
            return False
        cmd = build_command(sb.root, rel)
    row = dict(workdir=rel, output=dest, command=cmd, image=image, state="blocked")
    if bundle:
        row["bundle"] = spec
    if vite:
        row.update(vite=vite)
    if delivery:
        row.update(delivery=delivery)
    if go_vite:
        row.update(go_vite=go_vite)
    sb.info.setdefault("static_builds", []).append(row)
    try:
        if go_vite:
            go_web_assets.prepare(sb, go_vite, image)
        with build_cache.prepare(sb.root/rel) as (mount, cache), workspace(
            sb.root,
            image,
            compile_tools=True,
            node_compile=True,
            large_build=bool(angular or mount or delivery) or member_build(sb.root, rel) or needs_build_volume(sb.root,rel),
            **({"build_cache": mount} if mount else {}),
            watch_build=True,
            long_tests=True,
        ) as handle:
            args = (
                "exec",
                *build_env(workspace_copy=member_build(sb.root, rel) and not (mount or delivery or needs_build_volume(sb.root, rel))),
                "-w",
                "/tmp/project/" + rel,
                handle,
            )
            if cache:
                row["build_cache"]=cache
            row["phase"]="prepare"
            mount_modules(sb.root, rel, args, shared=bool(angular))
            from . import build_steps
            prep=row["preparation"]=build_steps.prepare(sb.root,rel,args)
            require(all(x["exit_code"]==0 for x in prep),"前端构建前置条件未完成")
            large = bool(mount or delivery or needs_build_volume(sb.root,rel))
            options = build_cache.build_env(mount, large=large)
            if large:
                row["worker_budget"] = build_cache.worker_budget()
            if delivery:
                for key,value in delivery["env"].items():
                    options+=("-e",key+"="+value)
            if options:
                args=("exec", *options, "-e", "NUXT_TELEMETRY_DISABLED=1", *args[1:])
            if bundle:
                docker(*args, "sh", "-ec", 'test -d "$1" && test ! -L "$1" && mv "$1" /tmp/previous-assets',
                       "builder", "/tmp/project/" + dest, timeout=30)
            row["phase"]="build"
            from .build_progress import Watch
            watch = Watch(handle, "/tmp/project" if rel=="." else "/tmp/project/"+rel)
            try:
                result = docker(
                    *args,
                    "sh",
                    "-c",
                    '"$@" 2>&1',
                    "builder",
                    *cmd,
                    capture=True,
                    timeout=600,
                    progress=watch,
                    check=False,
                )
            finally:
                row["build_progress"]=watch.receipt()
            row.update(
                exit_code=result.returncode,
                output_sha256=watch.output_sha256 or hashlib.sha256(result.stdout).hexdigest(),
            )
            require(result.returncode == 0, "前端离线构建退出异常")
            row["phase"]="transfer"
            raw = docker(
                "exec",
                handle,
                "tar",
                "-cf",
                "-",
                "-C",
                "/tmp/project/" + (delivery["build_output"] if delivery else dest),
                *((go_web_assets.MANIFEST, go_vite["assets"]) if go_vite else (".",)),
                capture=True,
                timeout=60,
            ).stdout
            if bundle:
                row["files"] = unpack(raw, output)
                require((output/"index.html").is_file() and any(f["size"] and f["path"].endswith((".js",".mjs")) for f in row["files"]),
                        "未生成有效入口和脚本")
            elif go_vite:
                row["files"], row["entries"] = go_web_assets.transfer(raw, sb.root / dest, go_vite)
            else:
                row["files"] = unpack(raw, sb.root / dest, require_index=not vite, vite=bool(vite),template=bool(delivery))
            if vite or delivery:
                for f in row["files"]:
                    f["path"] = dest+"/"+f["path"]
            row.update(state="ready",phase="delivered")
            return True
    except (ValueError, OSError, tarfile.TarError) as exc:
        row["reason"] = str(exc) if type(exc) is ValueError else type(exc).__name__
        sb.issues.append("前端资源未交付 " + rel)
        return False


def embedded_assets(sb, backend):
    """Supply actual built files for an unconditional embed or a declared production tag."""
    from .sandbox import read

    dockerfile = read(backend / "Dockerfile")
    tags = set(
        re.findall(
            r"\bgo\s+build\b[^\n]*\s-tags(?:\s+|=)['\"]?(prod|production)\b", dockerfile
        )
    )
    production = tags.pop() if len(tags) == 1 else None
    for runner, rel in sb.project.get("workdirs", {}).items():
        if not runner.startswith("npm-build"):
            continue
        image = sb.project["runners"].get(runner)
        if not image:
            continue
        try:
            output = output_path(sb.root, rel)
        except (ValueError, AttributeError, OSError, RecursionError):
            # A separately reported docs or workspace task must not prevent
            # discovery of a different locked web bundle for this Go service.
            continue
        if not output:
            continue
        assets = sb.root / output
        if not assets.is_relative_to(backend):
            continue
        for go in sorted(assets.parent.glob("*.go")):
            if go.name.startswith((".", "_")) or go.name.endswith("_test.go") or go.is_symlink():
                continue
            body = read(go)
            tag = ""
            if re.search(r"(?m)^\s*//(?:go:build|\s*\+build)\s", body):
                if not production or not re.search(r"(?m)^//go:build\s+" + production + r"\s*$", body):
                    continue
                tag = production
            if re.search(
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


def restore_embed(origin, info, dest):
    """Use the same previously measured bytes for go:embed in native tests.

    Inputs are the sandbox's newly built static bundle and a clean disposable
    snapshot, never the checkout. Test runs never create empty placeholders.
    """
    from ..verifyagent.schema import digest

    artifact = info["embedded"]
    folder = artifact["directory"]
    require(bool(re.fullmatch(r"(?:[\w-]+/)*(?:dist|build)", folder)), "嵌入目录不合法")
    work = artifact["workdir"]
    target = dest / folder
    rel = Path(artifact["source"])
    require(
        rel.parent == Path(folder).parent
        and not rel.is_absolute()
        and re.fullmatch(r"[\w.-]+\.go", rel.name)
        and not rel.name.endswith("_test.go")
        and not (dest / rel).is_symlink()
        and (dest / rel).resolve(strict=True).is_relative_to(dest.resolve())
        and target.resolve().is_relative_to(dest.resolve())
        and not target.exists() and not target.is_symlink()
        and output_path(dest, work) == folder,
        "未核实嵌入源码和目标目录",
    )
    src = (dest / rel).read_bytes()
    require(re.search(rb"(?m)^//go:embed\s+(?:all:)?" + target.name.encode() + rb"(?:/\*)?\s*$", src),
            "嵌入声明已变化")
    rows = [row for row in info["static_builds"] if row.get("state") == "ready"
            and row.get("output") == folder and row.get("workdir") == work
            and not row.get("vite") and not row.get("delivery")]
    require(len(rows) == 1 and rows[0]["files"] and rows[0].get("exit_code") == 0,
            "前端构建证据不完整")
    build = rows[0]
    source = origin / folder
    require(not source.is_symlink() and source.resolve(strict=True).is_relative_to(origin.resolve()),
            "构建目录越界")
    for record in build["files"]:
        path = Path(record["path"])
        item = source / path
        require(path.parts and not path.is_absolute() and path.as_posix() == record["path"]
                and all(not s.startswith(".") and "\\" not in s for s in path.parts)
                and path.suffix.lower() in WEB_EXTENSIONS and item.is_file() and not item.is_symlink()
                and item.resolve().is_relative_to(source.resolve()),
                "构建交付文件非法")
        content = item.read_bytes()
        require(len(content) == record["size"] and hashlib.sha256(content).hexdigest() == record["sha256"],
                "嵌入资源与构建回执不一致")
        output = target / path
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(content)
    return dict(protocol=1, source=artifact["source"], source_sha256=hashlib.sha256(src).hexdigest(),
                directory=folder, build=build["output_sha256"], count=len(build["files"]),
                manifest=digest(build["files"]), tag=artifact["tag"])
