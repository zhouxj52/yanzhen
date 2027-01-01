"""Build a locked Laravel Vite frontend and verify delivery into the PHP copy.

Static source discovery never evaluates a Vite config. Builds use the task's
existing JS image and the same offline workspace protocol as native tests.
Only a measured bundle can be staged, and only the live application's copy
can establish delivery. Neither observation certifies a business test.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import tarfile
import tempfile
from pathlib import Path

import esprima

from ..verifyagent.schema import digest
from ..verifyagent.source_runner import docker, workspace
from . import assets, build_steps, npm_workspace
from .build_progress import Watch
from .formats import require
from .runtime import npm_program

OUT = "public/build"
MANIFEST = OUT + "/manifest.json"
NAME = r"[A-Za-z0-9_@+-][A-Za-z0-9_@+.-]*"
RELATIVE = NAME + r"(?:/" + NAME + r")*"
COMMAND = ["npm", "--offline", "--no-audit", "run", "build"]
COPY = (
    "test -d public && test ! -L public && test ! -e public/build && test ! -L public/build || exit 1; "
    "cp -R /run/yz-assets/build public/build; test -s public/build/manifest.json; "
)

# No application bootstrap, input-dependent commands or PHP configuration.
# Compare the copy PHP actually sees to the isolated builder's evidence.
READBACK = r"""
$base='public/build';
if (!is_dir($base) || is_link('public') || is_link($base)) exit(2);
$rows=[];
$dir=new RecursiveDirectoryIterator($base,FilesystemIterator::SKIP_DOTS);
foreach (new RecursiveIteratorIterator($dir) as $f) {
    if ($f->isLink() || !$f->isFile()) exit(3);
    $p=$f->getPathname();
    $rows[]=['path'=>$p,'size'=>$f->getSize(),'sha256'=>hash_file('sha256',$p)];
}
echo json_encode($rows, JSON_THROW_ON_ERROR);
"""


def _source(root, path):
    require(
        path.resolve() == root.resolve() / path.relative_to(root)
        and path.is_file()
        and not path.is_symlink(),
        "前端输入文件缺失或指向快照外",
    )
    return path.read_bytes()


def _object(node):
    require(node.type == "ObjectExpression", "Vite 配置不是静态对象")
    result = {}
    for prop in node.properties:
        require(
            prop.type == "Property" and prop.kind == "init" and not prop.computed,
            "Vite 配置包含动态选项",
        )
        name = prop.key.name if prop.key.type == "Identifier" else prop.key.value
        require(isinstance(name, str) and name not in result, "Vite 配置项重复")
        result[name] = prop.value
    return result


def _literal(node):
    require(
        node.type == "Literal" and isinstance(node.value, str) and node.value,
        "Vite 路径需明确声明",
    )
    return node.value


def _input(data, work, root):
    tree = esprima.parseModule(data.decode("utf-8-sig")).body
    (plugin,) = [
        spec.local.name
        for item in tree
        if item.type == "ImportDeclaration"
        and item.source.value == "laravel-vite-plugin"
        for spec in item.specifiers
        if spec.type == "ImportDefaultSpecifier"
    ]
    (node,) = [
        item.declaration for item in tree if item.type == "ExportDefaultDeclaration"
    ]
    if node.type == "CallExpression" and node.callee.name == "defineConfig":
        (node,) = node.arguments
    if node.type in ("ArrowFunctionExpression", "FunctionExpression"):
        node = node.body
        if node.type == "BlockStatement":
            (node,) = [v.argument for v in node.body if v.type == "ReturnStatement"]
    settings = _object(node)
    require(
        "root" not in settings and settings["plugins"].type == "ArrayExpression",
        "前端工作目录不明确",
    )
    if "build" in settings:
        build = _object(settings["build"])
        require(
            not {
                "outDir",
                "manifest",
                "rollupOptions",
                "rolldownOptions",
                "ssr",
                "lib",
            }.intersection(build),
            "构建产物根目录或入口被覆盖",
        )
    (call,) = [
        p
        for p in settings["plugins"].elements
        if p and p.type == "CallExpression" and p.callee.name == plugin
    ]
    (value,) = call.arguments
    opts = _object(value) if value.type == "ObjectExpression" else {"input": value}
    public = (
        _literal(opts["publicDirectory"]) if "publicDirectory" in opts else "public"
    )
    directory = (
        _literal(opts["buildDirectory"]) if "buildDirectory" in opts else "build"
    )
    require(
        all(
            re.fullmatch(r"[\w./-]+", part) and not Path(part).is_absolute()
            for part in (public, directory)
        )
        and (work / public / directory).resolve() == root.resolve() / OUT,
        "前端产物目录与 Laravel 服务不符",
    )
    items = opts["input"]
    paths = [
        _literal(v)
        for v in (items.elements if items.type == "ArrayExpression" else [items])
    ]
    require(
        paths
        and len(set(paths)) == len(paths)
        and all(re.fullmatch(RELATIVE, v) for v in paths),
        "Vite 入口重复或越界",
    )
    return sorted(paths)


def _candidate(root, runner, rel, package):
    work = root / rel
    suffix = (
        ""
        if rel == "."
        else "-" + hashlib.sha256((rel + "/package.json").encode()).hexdigest()[:12]
    )
    require(runner == "npm-build" + suffix, "前端运行器与工作目录不一致")
    require(
        npm_program(package.get("scripts", {}), "build") == "vite build",
        "未发现可独立验证的 Vite 构建声明",
    )
    require(rel == "." or npm_workspace.declares(root, rel), "子包未由根工作区声明")
    from .sandbox import dependency_files

    _, locked = dependency_files(root, "js")
    member = (work / "package.json").relative_to(root).as_posix()
    require(
        "package-lock.json" in locked
        and member in locked
        and assets.build_command(root, rel) == COMMAND,
        "成员清单或锁文件未绑定",
    )
    packages = json.loads(
        locked["package-lock.json"], object_pairs_hook=npm_workspace.unique
    )["packages"]
    require(
        all(
            any(
                k in packages and not packages[k].get("link")
                for k in {f"node_modules/{name}", f"{rel}/node_modules/{name}"}
            )
            for name in ("vite", "laravel-vite-plugin")
        ),
        "Vite 构建依赖未锁定",
    )
    (config,) = [
        p
        for p in work.glob("vite.config.*")
        if re.fullmatch(r"vite\.config\.[cm]?[jt]s", p.name)
    ]
    inputs = _input(_source(root, config), work, root)
    sources = {
        f.relative_to(root).as_posix(): hashlib.sha256(_source(root, f)).hexdigest()
        for f in (
            root / "package.json",
            root / "package-lock.json",
            work / "package.json",
            config,
            *(work / path for path in inputs),
        )
    }
    return {
        "protocol": "laravel-vite/v1",
        "runner": runner,
        "workdir": rel,
        "output": OUT,
        "manifest": MANIFEST,
        "config": config.relative_to(root).as_posix(),
        "inputs": inputs,
        "sources": sources,
    }


def declaration(root, workdirs):
    """Pick a unique root or locked npm workspace producer, ignoring unrelated builds."""
    plans = []
    identified = False
    for runner, rel in workdirs.items():
        if not runner.startswith("npm-build") or not (
            rel == "." or re.fullmatch(RELATIVE, rel)
        ):
            continue
        try:
            data = _source(root, root / rel / "package.json")
            package = json.loads(data, object_pairs_hook=npm_workspace.unique)
            if not any(
                "laravel-vite-plugin" in package.get(group, {})
                for group in ("dependencies", "devDependencies")
            ):
                continue
            identified = True
            plans.append(_candidate(root, runner, rel, package))
        except (
            esprima.Error,
            ValueError,
            TypeError,
            OSError,
            KeyError,
            IndexError,
            AttributeError,
            RecursionError,
        ):
            continue
    if not identified:
        return
    require(len(plans) == 1, "Laravel Vite 缺少唯一、可复核的锁定构建声明")
    return plans[0]


def _check_image(sb, spec):
    work = spec["workdir"]
    image = sb.project["runners"].get(spec["runner"])
    require(
        isinstance(image, str) and re.fullmatch("sha256:[a-f0-9]{64}", image),
        "Laravel 前端依赖镜像不可用",
    )
    sources = spec["sources"]
    deps = [
        d
        for d in sb.info["dependencies"]
        if d.get("stack") == "js" and d.get("image") == image
    ]
    member = (Path(work) / "package.json").as_posix()
    require(
        any(
            r.get("source") in ("built", "cached")
            and {"package.json", "package-lock.json", member} <= set(r.get("files", []))
            for r in deps
        ),
        "Laravel 运行器没有相符的依赖清单",
    )
    if work != ".":
        from .sandbox import dependency_files

        _, locked = dependency_files(sb.root, "js")
        if npm_workspace.binding(locked):
            require(
                any(
                    r.get("source") == "npm-verified-root"
                    and r.get("ci_scripts") == "disabled"
                    and r.get("package_sha256") == sources["package.json"]
                    and r.get("lock_sha256") == sources["package-lock.json"]
                    and r.get("member_sha256", {}).get(member) == sources[member]
                    for r in deps
                ),
                "根工作区安装结果与成员不一致",
            )
    return image


def _manifest(plan, target, files):
    """Prove the entire declared entry set, including imported chunks and SRI."""
    measured = {item["path"]: item for item in files}
    require(
        MANIFEST in measured
        and len(measured) == len(files)
        and all(
            row["size"] > 0 and name.startswith(OUT + "/")
            for name, row in measured.items()
        ),
        "Vite 清单缺失、文件为空或目录不符",
    )
    data = json.loads(
        (target / "build" / "manifest.json").read_bytes(),
        object_pairs_hook=npm_workspace.unique,
    )
    require(isinstance(data, dict) and data, "Vite 资源清单无效")
    entries = {}
    for key, record in data.items():
        require(isinstance(record, dict), "Vite 索引条目无效")
        filename = record.get("file")
        require(
            isinstance(filename, str)
            and re.fullmatch(RELATIVE, filename)
            and filename != "manifest.json"
            and OUT + "/" + filename in measured,
            "Vite 清单引用未交付的文件",
        )
        for field in ("imports", "dynamicImports"):
            group = record.get(field, [])
            require(
                isinstance(group, list)
                and all(isinstance(name, str) and name in data for name in group),
                "Vite 模块依赖未交付",
            )
        for field in ("css", "assets"):
            group = record.get(field, [])
            require(
                isinstance(group, list)
                and all(
                    isinstance(name, str)
                    and name != "manifest.json"
                    and OUT + "/" + name in measured
                    and (field != "css" or name.endswith(".css"))
                    for name in group
                ),
                "Vite 样式或关联资源未交付",
            )
        if "integrity" in record:
            value = record["integrity"]
            require(isinstance(value, str) and value.strip(), "Vite 完整性信息无效")
            for token in value.split():
                algorithm, _, expected = token.partition("-")
                require(
                    algorithm in {"sha256", "sha384", "sha512"}, "未知的资源完整性算法"
                )
                actual = hashlib.new(
                    algorithm, (target / "build" / filename).read_bytes()
                ).digest()
                require(
                    base64.b64encode(actual).decode() == expected,
                    "Vite 资源与声明的摘要不一致",
                )
        if key in plan["inputs"]:
            require(
                record.get("src", key) == key
                and filename.endswith((".js", ".mjs", ".css"))
                and (
                    record.get("isEntry") is True
                    or (
                        "isEntry" not in record
                        and key.endswith((".css", ".scss", ".sass", ".less"))
                        and filename.endswith(".css")
                    )
                ),
                "入口文件与清单不一致",
            )
            entries[key] = {"file": filename, "css": record.get("css", [])}
    require(sorted(entries) == plan["inputs"], "缺少 Laravel Vite 入口")
    return entries


def _fresh(root):
    require(
        not (root / "public" / "hot").exists()
        and not (root / "public" / "hot").is_symlink(),
        "前端声明了开发服务器，不能核实本地生产产物",
    )
    require(
        (root / "public").is_dir()
        and not (root / "public").is_symlink()
        and not (root / OUT).exists()
        and not (root / OUT).is_symlink(),
        "已有 public/build 或公开目录不可信，未覆盖",
    )


def stage(sb, extras):
    """Return None only when Laravel Vite is not the selected delivery protocol."""
    from .php_runtime import _extract_assets

    row = None
    try:
        plan = declaration(sb.root, sb.project.get("workdirs", {}))
        if not plan:
            return None
        image = _check_image(sb, plan)
        work = plan["workdir"]
        row = {
            "workdir": work,
            "image": image,
            "output": OUT,
            "command": COMMAND,
            "state": "blocked",
            "phase": "prepare",
            "laravel_vite": plan,
        }
        sb.info.setdefault("static_builds", []).append(row)
        _fresh(sb.root)
        shared = assets.member_build(sb.root, work)
        with workspace(
            sb.root,
            image,
            compile_tools=True,
            node_compile=True,
            long_tests=True,
            large_build=shared or assets.needs_build_volume(sb.root, work),
            watch_build=True,
        ) as handle:
            folder = (Path("/tmp/project") / work).as_posix()
            args = (
                "exec",
                *assets.build_env(workspace_copy=shared),
                "-w",
                folder,
                handle,
            )
            assets.mount_modules(sb.root, work, args)
            row["preparation"] = build_steps.prepare(sb.root, work, args)
            require(
                all(r["exit_code"] == 0 for r in row["preparation"]),
                "前端构建前置步骤未完成",
            )
            watch = Watch(handle, folder)
            row["phase"] = "build"
            try:
                result = docker(
                    *args,
                    "sh",
                    "-c",
                    '"$@" 2>&1',
                    "builder",
                    *COMMAND,
                    progress=watch,
                    capture=True,
                    check=False,
                    timeout=600,
                )
            finally:
                row["build_progress"] = watch.receipt()
            row.update(
                exit_code=result.returncode,
                output_sha256=watch.output_sha256
                or hashlib.sha256(result.stdout).hexdigest(),
            )
            require(result.returncode == 0, "Laravel Vite 离线构建失败")
            row["phase"] = "transfer"
            raw = docker(
                "exec",
                "-w",
                "/tmp/project",
                handle,
                "sh",
                "-ec",
                "test ! -L public; test ! -L public/build; test -d public/build; "
                "tar -cf - -C /tmp/project/public build",
                capture=True,
                timeout=90,
            ).stdout
        target = Path(tempfile.mkdtemp(dir=sb.root.parent))
        target.chmod(0o755)
        _fresh(sb.root)
        files = sorted(
            _extract_assets(raw, target, sb.root), key=lambda row: row["path"]
        )
        entries = _manifest(plan, target, files)
        require(
            declaration(sb.root, sb.project["workdirs"]) == plan
            and _check_image(sb, plan) == image,
            "前端构建来源已变化",
        )
        extras.extend(
            ["--mount", f"type=bind,source={target},target=/run/yz-assets,readonly"]
        )
        row.update(files=files, entries=entries, state="staged", phase="staged")
        return COPY
    except (
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        RecursionError,
        OSError,
        tarfile.TarError,
    ) as exc:
        if row is not None:
            row["error"] = type(exc).__name__
        phase = row["phase"] if row else "discovery"
        reason = {
            "discovery": "构建来源或镜像未核实",
            "prepare": "构建前置条件未满足",
            "build": "离线前端构建失败",
            "transfer": "清单或交付文件未核实",
        }[phase]
        sb.issues.append("Laravel Vite " + reason)
        return ""


def confirm(sb, service, row):
    """Separate the staged browser build from an observed copy in the live PHP app."""
    if not row or "laravel_vite" not in row or row["state"] != "staged":
        return
    try:
        container = sb.services["application"]
        require(
            service.get("name") == "application"
            and service.get("container") == container
            and service.get("source_readonly") is True,
            "运行服务与交付对象不一致",
        )
        result = docker(
            "exec",
            "-w",
            "/tmp/project",
            container,
            "php",
            "-n",
            "-r",
            READBACK,
            capture=True,
            timeout=90,
        )
        observed = json.loads(result.stdout, object_pairs_hook=npm_workspace.unique)
        require(
            isinstance(observed, list)
            and sorted(observed, key=lambda f: f["path"]) == row["files"]
            and all(type(f["size"]) is int for f in observed),
            "在用资源与已构建内容不同",
        )
        manifest = next(f for f in observed if f["path"] == MANIFEST)
        row.update(state="ready", phase="delivered")
        service["laravel_vite"] = {
            "build": digest(row),
            "manifest_sha256": manifest["sha256"],
            "count": len(observed),
            "readback_sha256": digest(sorted(observed, key=lambda f: f["path"])),
        }
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        RecursionError,
        StopIteration,
    ) as exc:
        row["error"] = type(exc).__name__
        sb.issues.append("Laravel 前端产物未在应用容器中核实")
