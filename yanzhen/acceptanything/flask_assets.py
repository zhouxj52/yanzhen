"""Deliver declared Flask-WebpackExt assets independently of the native build.

The Python and Node halves run in different offline workers. Only verified JSON
moves between them. No application import, hook or package code runs on the host.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

import esprima

from ..verifyagent.schema import digest as json_digest
from ..verifyagent.source_runner import docker, workspace
from . import assets, build_cache, runtime_observation
from .build_progress import Watch
from .formats import require
from .npm_workspace import unique

FILE = r"[a-zA-Z_][\w-]*(?:/[a-zA-Z_][\w-]*)*"
JSON_FILE = r"[A-Za-z0-9_-]+\.json"
BASE = Path("/tmp/project")


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def inside(root, path):
    return path.resolve().is_relative_to(
        root.resolve()
    ) and path.resolve() == root.resolve() / path.relative_to(root)


def descendants(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from descendants(value)
    elif isinstance(node, list):
        for child in node:
            yield from descendants(child)


def properties(node):
    return {
        prop["key"].get("name", prop["key"].get("value")): prop["value"]
        for prop in node.get("properties", [])
        if prop["type"] == "Property" and not prop.get("computed")
    }


def chain(node):
    parts = []
    while node.get("type") == "MemberExpression" and not node.get("computed"):
        parts.append(node["property"]["name"])
        node = node["object"]
    if node.get("type") == "Identifier":
        return [node["name"], *reversed(parts)]
    return []


def javascript(root, config):
    """Read the JSON configuration and the static manifest's output fields."""

    def parse(path):
        require(inside(root, path) and path.is_file(), "Webpack 配置不在快照中")
        # Esprima's Python port predates import.meta. It isn't a path source.
        return esprima.parseModule(
            path.read_text().replace("import.meta.url", "__import_meta_url")
        ).toDict()

    entry = parse(config)
    files = [config]
    for imp in entry["body"]:
        if imp["type"] == "ImportDeclaration":
            src = imp["source"]["value"]
            if re.fullmatch(r"\./" + FILE + r"\.[cm]?js", src):
                files.append(root / src)
    reads = []
    for n in descendants(entry):
        if (
            n.get("type") == "CallExpression"
            and chain(n["callee"]) in (["readFileSync"], ["fs", "readFileSync"])
            and n["arguments"]
        ):
            name = n["arguments"][0].get("value")
            if isinstance(name, str) and re.fullmatch(r"\./" + JSON_FILE, name):
                reads.append(name[2:])
    (config_name,) = reads
    options = []
    for file in files:
        tree = entry if file == config else parse(file)
        if not any(
            n.get("source", {}).get("value") == "webpack-manifest-plugin"
            for n in tree["body"]
        ):
            continue
        paths = []
        plugins = []
        for node in descendants(tree):
            if node.get("type") == "ObjectExpression" and (
                output := properties(node).get("output")
            ):
                attrs = properties(output)
                if "path" in attrs and "publicPath" in attrs:
                    paths.append((chain(attrs["path"]), chain(attrs["publicPath"])))
            if node.get("type") == "NewExpression" and chain(node["callee"]) == [
                "WebpackManifestPlugin"
            ]:
                attrs = properties(node["arguments"][0])
                plugins.append((attrs["fileName"]["value"], chain(attrs["publicPath"])))
        ((dest, url),) = paths
        ((name, public),) = plugins
        require(
            re.fullmatch(JSON_FILE, name)
            and url == public
            and len(dest) > 1
            and dest[:-1] == url[:-1],
            "Webpack 未声明一致的清单位置",
        )
        options.append(
            {
                "config": config_name,
                "manifest": name,
                "output": dest[1:],
                "prefix": url[1:],
            }
        )
    (result,) = options
    return result, files


def assignments(fn):
    return {
        node.targets[0].id: node.value
        for node in fn.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
    }


def called(tree, name):
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == name
    ]


def webpack_flags(args, variables, functions):
    """Resolve only production builds. Never replay a shell, npx or arbitrary flags."""
    command = [getattr(n, "value", None) for n in args[:2]]
    if command == ["npx", "webpack"]:
        tail = args[2:]
    elif command and command[0] in ("webpack", "./node_modules/.bin/webpack"):
        tail = args[1:]
    else:
        return
    if len(tail) == 1 and isinstance(tail[0], ast.Starred):
        item = variables.get(ast.unparse(tail[0].value))
        if isinstance(item, ast.Call) and (fn := functions.get(ast.unparse(item.func))):
            lists = [
                n
                for n in ast.walk(fn)
                if isinstance(n, ast.List)
                and any(getattr(arg, "value", None) == "--mode" for arg in n.elts)
            ]
            if len(lists) != 1:
                return
            item = lists[0]
        if not isinstance(item, ast.List):
            return
        tail = item.elts
    flags = []
    for arg in tail:
        if isinstance(arg, ast.IfExp) and {
            getattr(opt, "value", None) for opt in (arg.body, arg.orelse)
        } == {"production", "development"}:
            flags.append("production")
        elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            flags.append(arg.value)
        else:
            return
    if "--mode" in flags:
        pos = flags.index("--mode")
        if flags[pos : pos + 2] != ["--mode", "production"]:
            return
        extra = flags[:pos] + flags[pos + 2 :]
    elif "--mode=production" in flags:
        extra = [a for a in flags if a != "--mode=production"]
    else:
        return
    if len(set(flags)) == len(flags) and set(extra) <= {"--profile", "--progress"}:
        return flags


def emission(args, variables, data):
    if (
        len(args) < 4
        or ast.unparse(args[0]) != "sys.executable"
        or getattr(args[2], "value", None) != "--output"
    ):
        return
    path = getattr(args[1], "value", None)
    if not isinstance(path, str) or not re.fullmatch(FILE + r"\.py", path):
        return
    value = variables.get(ast.unparse(args[3]), args[3])
    fields = []
    while isinstance(value, ast.Subscript):
        fields.insert(0, ast.literal_eval(value.slice))
        value = value.value
    if fields and isinstance(value, ast.Name) and value.id == data.id:
        return path, fields


def config_dump(fn, variables, config):
    for stmt in fn.body:
        if not isinstance(stmt, ast.With) or len(stmt.items) != 1:
            continue
        context = stmt.items[0]
        op = context.context_expr
        if (
            not isinstance(op, ast.Call)
            or ast.unparse(op.func) != "open"
            or not op.args
        ):
            continue
        path = variables.get(ast.unparse(op.args[0]), op.args[0])
        if getattr(path, "value", None) != config or not isinstance(
            context.optional_vars, ast.Name
        ):
            continue
        for call in called(stmt, "json.dump"):
            if (
                len(call.args) == 2
                and isinstance(call.args[0], ast.Name)
                and ast.unparse(call.args[1]) == context.optional_vars.id
            ):
                yield call.args[0], call.lineno


def pipeline(root, config_name):
    """Bind a JSON producer, its URL export and the production webpack invocation."""
    options = []
    for file in root.rglob("*.py"):
        if not inside(root, file) or not re.fullmatch(
            FILE + r"\.py", file.relative_to(root).as_posix()
        ):
            continue
        blob = file.read_bytes()
        if config_name.encode() not in blob or b"webpack" not in blob:
            continue
        tree = ast.parse(blob)
        functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        for fn in functions.values():
            variables = assignments(fn)
            calls = called(fn, "subprocess.check_call")
            for data, start in config_dump(fn, variables, config_name):
                constructor = variables.get(data.id)
                if (
                    not isinstance(constructor, ast.Call)
                    or not isinstance(constructor.func, ast.Name)
                    or constructor.keywords
                ):
                    continue
                producer = functions.get(constructor.func.id)
                if (
                    not producer
                    or len(producer.args.args) != len(producer.args.defaults)
                    or producer.args.kwonlyargs
                ):
                    continue
                if constructor.args and not (
                    len(constructor.args) == len(producer.args.defaults) == 1
                    and ast.literal_eval(producer.args.defaults[0]) == "/"
                ):
                    continue
                exports = []
                builds = []
                for step in calls:
                    if (
                        not step.args
                        or not isinstance(step.args[0], ast.List)
                        or step.keywords
                    ):
                        continue
                    args = step.args[0].elts
                    if result := emission(args, variables, data):
                        exports.append((step.lineno, *result))
                    if flags := webpack_flags(args, variables, functions):
                        builds.append((step.lineno, flags))
                if (
                    len(builds) == len(exports) == 1
                    and start < exports[0][0] < builds[0][0]
                ):
                    _, path, fields = exports[0]
                    options.append(
                        {
                            "generator": file.relative_to(root).as_posix(),
                            "factory": producer.name,
                            "emitter": path,
                            "map_field": fields,
                            "flags": builds[0][1],
                        }
                    )
    (option,) = options
    emitter = root / option["emitter"]
    require(inside(root, emitter), "路由导出入口越界")
    tree = ast.parse(emitter.read_bytes())
    require(
        any(
            isinstance(n, ast.Attribute) and n.attr == "url_map" for n in ast.walk(tree)
        ),
        "缺少路由来源",
    )
    # A Git-less snapshot may use only a flag explicitly guarding Git reads.
    switches = []
    for stmt in ast.walk(tree):
        if not isinstance(stmt, ast.If) or stmt.orelse:
            continue
        m = re.fullmatch(
            r"not os\.environ\.get\('([A-Z_]*NO_GIT)'\)", ast.unparse(stmt.test)
        )
        if m and any(
            isinstance(n, ast.List)
            and n.elts
            and getattr(n.elts[0], "value", None) == "git"
            for n in ast.walk(stmt)
        ):
            switches.append(m[1])
    require(len(switches) <= 1, "无法唯一确定无 Git 模式")
    option["switches"] = switches
    return option, tree


def flask_classes(root, app):
    """A constructor name suffix alone is not evidence of a Flask application."""
    recognized = set()
    sources = []
    for imp in app.body:
        if isinstance(imp, ast.Import):
            recognized.update(
                (a.asname or a.name) + ".Flask" for a in imp.names if a.name == "flask"
            )
            continue
        if not isinstance(imp, ast.ImportFrom) or not imp.module or imp.level:
            continue
        if imp.module == "flask":
            recognized.update(
                a.asname or a.name for a in imp.names if a.name == "Flask"
            )
            continue
        library = root.joinpath(*imp.module.split(".")).with_suffix(".py")
        if not inside(root, library) or not library.is_file():
            continue
        raw = library.read_bytes()
        if b"Flask" not in raw:
            continue
        module = ast.parse(raw)
        parents = {
            a.asname or a.name
            for stmt in module.body
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "flask"
            for a in stmt.names
            if a.name == "Flask"
        }
        children = {
            stmt.name
            for stmt in module.body
            if isinstance(stmt, ast.ClassDef)
            and any(ast.unparse(x) in parents for x in stmt.bases)
        }
        if any(a.name in children for a in imp.names):
            sources.append(library)
            recognized.update(
                a.asname or a.name for a in imp.names if a.name in children
            )
    recognized.update(
        stmt.name
        for stmt in app.body
        if isinstance(stmt, ast.ClassDef)
        and any(ast.unparse(x) in recognized for x in stmt.bases)
    )
    return recognized, sources


def endpoint(root, tree, manifest):
    """The URL exporter must import the factory declaring this Flask static root."""
    options = []
    for imp in ast.walk(tree):
        if not isinstance(imp, ast.ImportFrom) or imp.level or not imp.module:
            continue
        file = root.joinpath(*imp.module.split(".")).with_suffix(".py")
        if (
            not inside(root, file)
            or not file.is_file()
            or b"WEBPACKEXT_MANIFEST_PATH" not in file.read_bytes()
        ):
            continue
        app = ast.parse(file.read_bytes())
        classes, libraries = flask_classes(root, app)
        settings = [
            n.value
            for n in ast.walk(app)
            if isinstance(n, ast.Assign)
            and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Subscript)
            and isinstance(n.targets[0].value, ast.Attribute)
            and n.targets[0].value.attr == "config"
            and getattr(n.targets[0].slice, "value", None) == "WEBPACKEXT_MANIFEST_PATH"
        ]
        (path,) = settings
        if isinstance(path, ast.Call) and ast.unparse(path.func) in (
            "os.path.join",
            "path.join",
        ):
            value = "/".join(ast.literal_eval(arg) for arg in path.args)
        else:
            value = ast.literal_eval(path)
        require(
            re.fullmatch(FILE + "/" + re.escape(manifest), value),
            "Flask 清单路径未绑定",
        )
        for alias in imp.names:
            if not called(tree, alias.asname or alias.name):
                continue
            for fn in app.body:
                if not isinstance(fn, ast.FunctionDef) or fn.name != alias.name:
                    continue
                for node in ast.walk(fn):
                    if (
                        not isinstance(node, ast.Call)
                        or ast.unparse(node.func) not in classes
                        or len(node.args) != 1
                        or any(arg.arg in (None, "root_path") for arg in node.keywords)
                    ):
                        continue
                    if (
                        isinstance(node.args[0], ast.Name)
                        and node.args[0].id == "__name__"
                    ):
                        base = file.parent
                    else:
                        module = ast.literal_eval(node.args[0])
                        require(
                            re.fullmatch(r"\w+(?:\.\w+)*", module), "静态目录未绑定"
                        )
                        base = root.joinpath(*module.split("."))
                    items = [
                        ast.literal_eval(arg.value)
                        for arg in node.keywords
                        if arg.arg == "static_folder"
                    ]
                    (static,) = items or ["static"]
                    require(re.fullmatch(FILE, static), "静态目录未绑定")
                    dest = base / static / Path(value).parent
                    require(
                        inside(root, dest)
                        and dest.parent.is_dir()
                        and not dest.exists()
                        and not dest.is_symlink(),
                        "静态目标不可写入或已有内容",
                    )
                    options.append(
                        ([file, *libraries], dest.relative_to(root).as_posix())
                    )
    (item,) = options
    return item


def declared(root):
    (config,) = [
        p for p in root.glob("webpack.config.*") if p.suffix in (".js", ".cjs", ".mjs")
    ]
    package, lock = root / "package.json", root / "package-lock.json"
    require(
        all(inside(root, f) and f.is_file() for f in (package, lock)),
        "npm 根包无法绑定",
    )
    table = json.loads(lock.read_bytes(), object_pairs_hook=unique)["packages"]
    require(
        all(
            "node_modules/" + k in table
            for k in ("webpack", "webpack-cli", "webpack-manifest-plugin")
        ),
        "Webpack 工具链未锁定",
    )
    schema, files = javascript(root, config)
    build, tree = pipeline(root, schema["config"])
    app, output = endpoint(root, tree, schema["manifest"])
    sources = [
        package,
        lock,
        *files,
        root / build["generator"],
        root / build["emitter"],
        *app,
    ]
    return dict(
        protocol="flask-webpack/v1",
        **schema,
        **build,
        destination=output,
        sources={
            f.relative_to(root).as_posix(): digest(f.read_bytes()) for f in sources
        },
    )


def lookup(data, fields):
    for field in fields:
        require(
            isinstance(field, str) and isinstance(data, dict) and field in data,
            "缺少声明的构建字段",
        )
        data = data[field]
    return data


def inputs(root, schema, data):
    require(
        lookup(data, schema["output"]) == str(BASE / schema["destination"]),
        "构建输出与 Flask 静态目录不匹配",
    )
    prefix = lookup(data, schema["prefix"])
    require(
        isinstance(prefix, str) and re.fullmatch(r"/(?:[\w-]+/)+", prefix),
        "构建前缀不是本地静态目录",
    )
    output = Path(lookup(data, schema["map_field"]))
    require(
        output.parent == BASE
        and re.fullmatch(JSON_FILE, output.name)
        and output.name != schema["config"],
        "路由文件路径不明确",
    )
    for path in (output.name, schema["config"]):
        require(
            not (root / path).exists() and not (root / path).is_symlink(),
            "生成的输入将覆盖源码",
        )
    return prefix, output.name


# Runs only inside separate read-only, nonnetworked throw-away containers.
GENERATE = """
import json, pathlib, runpy, sys
data=runpy.run_path(sys.argv[1])[sys.argv[2]]()
with pathlib.Path(sys.argv[3]).open('x') as f:
    json.dump(data, f, allow_nan=False)
"""
READ = """
import os,sys,pathlib
f=pathlib.Path(sys.argv[1])
if not f.is_file() or f.is_symlink() or f.resolve().parent!=pathlib.Path('/tmp/project'):
    sys.exit(1)
sys.stdout.buffer.write(f.read_bytes())
"""


def run_step(row, phase, args, *command, watch=None):
    from .native import build_issue

    row["phase"] = phase
    container = args[-1]
    before = runtime_observation.memory_events(container)
    entry = {"phase": phase, "exit_code": None}
    row["steps"].append(entry)
    try:
        proc = docker(
            *args,
            "sh",
            "-c",
            '"$@" 2>&1',
            "invoke",
            *command,
            capture=True,
            check=False,
            timeout=600 if watch else 180,
            **({"progress": watch} if watch else {}),
        )
    finally:
        resources = entry["resources"] = runtime_observation.compare(
            before, runtime_observation.memory_events(container)
        )
        if watch:
            entry["build_progress"] = watch.receipt()
    entry.update(
        exit_code=proc.returncode,
        output_sha256=(watch.output_sha256 if watch else None) or digest(proc.stdout),
    )
    if proc.returncode or resources.get("oom_kill_delta", 0):
        missing = re.search(
            rb"ModuleNotFoundError: No module named '([A-Za-z0-9_.]+)'", proc.stdout
        )
        if resources.get("oom_kill_delta", 0):
            reason = "构建期间容器发生内存不足终止事件"
        elif proc.returncode in (137, 143):
            reason = "构建中断，退出码与进程被终止一致，未确认内存不足"
        elif missing:
            reason = "缺少 Python 模块 " + missing[1].decode()
        else:
            reason = build_issue(proc.stdout, proc.returncode, resources)
        entry["reason"] = reason
        raise ValueError("Flask 静态资源构建未完成")


def generated(handle, name):
    blob = docker(
        "exec",
        "-w",
        str(BASE),
        handle,
        "python",
        "-I",
        "-S",
        "-c",
        READ,
        name,
        capture=True,
        timeout=60,
    ).stdout
    return blob, json.loads(blob, object_pairs_hook=unique)


def prepare_json(root, schema, row):
    with workspace(root, row["python"], compile_tools=True, long_tests=True) as handle:
        flags = [
            "-e",
            "PYTHONPATH=/tmp/project:/tmp/project/src",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
        ]
        for key in schema["switches"]:
            flags += ["-e", key + "=1"]
        args = ("exec", *flags, "-w", str(BASE), handle)
        config = schema["config"]
        run_step(
            row,
            "config",
            args,
            "python",
            "-P",
            "-c",
            GENERATE,
            schema["generator"],
            schema["factory"],
            config,
        )
        raw, data = generated(handle, config)
        prefix, source = inputs(root, schema, data)
        run_step(
            row,
            "routes",
            args,
            "python",
            "-P",
            schema["emitter"],
            "--output",
            str(BASE / source),
        )
        blob, export = generated(handle, source)
        require(
            isinstance(export, dict)
            and isinstance(export.get("rules"), (list, dict))
            and export["rules"],
            "没有导出实际路由",
        )
        row.update(
            prefix=prefix,
            inputs={source: digest(blob), config: digest(raw)},
            rule_groups=len(export["rules"]),
        )
        return {config: raw, source: blob}


def compile_assets(root, schema, files, row):
    with workspace(
        root,
        row["node"],
        compile_tools=True,
        node_compile=True,
        webpack_budget=row.setdefault("memory_budget", {}),
        large_build=True,
        watch_build=True,
        long_tests=True,
    ) as handle:
        args = ("exec", "-w", str(BASE), handle)
        row["phase"] = "dependencies"
        assets.mount_modules(root, ".", args)
        with tempfile.TemporaryDirectory() as folder:
            for name, blob in files.items():
                path = Path(folder) / name
                path.write_bytes(blob)
                path.chmod(0o644)
                docker("cp", str(path), handle + ":" + str(BASE / name), timeout=60)
        row["worker_budget"] = build_cache.worker_budget()
        argv = ("exec", *build_cache.build_env(None, large=True), *args[1:])
        run_step(
            row,
            "webpack",
            argv,
            "./node_modules/.bin/webpack",
            *schema["flags"],
            watch=Watch(handle, str(BASE)),
        )
        row["phase"] = "export"
        return docker(
            "exec",
            handle,
            "tar",
            "-cf",
            "-",
            "-C",
            str(BASE / schema["destination"]),
            ".",
            capture=True,
            timeout=180,
        ).stdout


def package_notices(
    raw, names, dest, root, schema, doc, prefix, linked, *, packages_out
):
    """Verify copied npm documentation without publishing it to the application.

    A basename by itself proves nothing. Require a direct copy of a package
    directory (manifest names equal output paths), with the installed version
    declared by the input lock and its actual JS entry delivered. The archive
    used here already passed assets.unpack's regular file and path checks.
    """
    if not names:
        return []
    lock = (root / "package-lock.json").read_bytes()
    require(digest(lock) == schema["sources"]["package-lock.json"], "锁文件已变化")
    packages = json.loads(lock, object_pairs_hook=unique)["packages"]
    for name in names:
        path = PurePosixPath(name)
        require(
            path.name in {"LICENSE", "LICENSE.md", "README", "README.md", "NOTICE"}
            and len(path.parts) >= 2
            and path.as_posix() == name
            and not path.is_absolute()
            and all(
                not part.startswith(".") and "\\" not in part for part in path.parts
            )
            and doc.get(name) == prefix + name,
            "清单引用了未交付的静态资源",
        )
        metadata = (path.parent / "package.json").as_posix()
        require(
            metadata in linked and doc.get(metadata) == prefix + metadata,
            "随包文档缺少绑定的包声明",
        )
        manifest_data = (dest / metadata).read_bytes()
        pkg = json.loads(manifest_data, object_pairs_hook=unique)
        package, version, entry = pkg["name"], pkg["version"], pkg["main"]
        require(
            isinstance(package, str)
            and re.fullmatch(
                r"(?:@[a-z0-9_-][a-z0-9._-]*/)?[a-z0-9_-][a-z0-9._-]*", package
            )
            and isinstance(version, str)
            and re.fullmatch(r"[A-Za-z0-9_+.-]+", version)
            and isinstance(entry, str)
            and packages.get("node_modules/" + package, {}).get("version") == version,
            "随包文档缺少锁定的依赖版本",
        )
        main = path.parent / entry
        require(
            main.is_relative_to(path.parent)
            and main.as_posix() in linked
            and main.suffix in (".js", ".mjs")
            and doc.get(main.as_posix()) == prefix + main.as_posix(),
            "随包文档未绑定运行入口",
        )
        # Keep the three public lock/entry fields only, never arbitrary package metadata.
        packages_out[path.parent.as_posix()] = {
            "name": package,
            "version": version,
            "main": main.relative_to(path.parent).as_posix(),
            "metadata_sha256": digest(manifest_data),
        }
    records = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name).as_posix()
            if name not in names:
                continue
            require(
                member.isfile()
                and not member.issparse()
                and name not in records
                and member.size,
                "随包文档为空或重复",
            )
            body = archive.extractfile(member).read()
            text = body.decode("utf-8")
            require(
                text.strip()
                and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text),
                "随包文档内容无效",
            )
            records[name] = {
                "path": name,
                "size": len(body),
                "sha256": digest(body),
                "served": False,
            }
    require(set(records) == names, "随包文档原件缺失")
    return [records[name] for name in sorted(records)]


def mount(root, output, schema, row, raw):
    require(
        not output.exists() and not output.is_symlink() and "," not in str(output),
        "交付目录已存在或无效",
    )
    target = root / schema["destination"]
    require(
        inside(root, target) and not target.exists() and not target.is_symlink(),
        "静态文件与源码冲突",
    )
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        stage = Path(folder)
        dest = stage / schema["destination"]
        files = assets.unpack(raw, dest, require_index=False)
        manifest_blob = (dest / schema["manifest"]).read_bytes()
        doc = json.loads(manifest_blob, object_pairs_hook=unique)
        require(isinstance(doc, dict) and doc, "Webpack 清单为空")
        known = {item["path"] for item in files if item["size"]}
        linked = set()
        notices = set()
        links = {}
        package_info = {}
        for key, url in doc.items():
            require(
                isinstance(url, str) and url.startswith(row["prefix"]),
                "清单引用了其他来源的静态资源",
            )
            name = url[len(row["prefix"]) :]
            # Logical chunk names need not be public identifiers. Preserve their
            # equality to delivered paths without exporting the raw manifest.
            links[digest(key.encode())] = name
            if name in known:
                linked.add(name)
            else:
                require(key == name, "清单引用了未交付的静态资源")
                notices.add(name)
        records = package_notices(
            raw,
            notices,
            dest,
            root,
            schema,
            doc,
            row["prefix"],
            linked,
            packages_out=package_info,
        )
        require(
            any(n.endswith((".js", ".mjs", ".css")) for n in linked),
            "清单未绑定脚本或样式",
        )
        for item in files:
            item["path"] = schema["destination"] + "/" + item["path"]
        stage.chmod(0o755)
        stage.rename(output)
    args = mount_args(output)
    # This is a read-only staging receipt, not a claim of HTTP reachability.
    # The application trial records whether it actually received the mount.
    row.update(
        delivery={
            "protocol": "flask-static/v1",
            "archive_sha256": digest(raw),
            "archive_bytes": len(raw),
            "manifest_sha256": digest(manifest_blob),
            "index_sha256": json_digest(
                [schema, files, links, package_info, records, row["prefix"]]
            ),
            "target": "/run/yz-static",
            "readonly": True,
        },
        manifest_links=links,
        notice_packages=package_info,
        files=files,
        references=len(linked),
        manifest_entries=len(doc),
        unserved_documents=records,
        status="ready",
        phase="delivered",
    )
    return args


def mount_args(output):
    require(
        output.is_dir()
        and not output.is_symlink()
        and "," not in str(output.resolve()),
        "交付目录不可用",
    )
    return [
        "--mount",
        f"type=bind,source={output.resolve()},target=/run/yz-static,readonly",
    ]


def verify_previous(output, root, previous):
    expected = {item["path"]: item for item in previous["files"]}
    actual = set()
    for file in output.rglob("*"):
        rel = file.relative_to(output).as_posix()
        require(
            not file.is_symlink() and inside(output, file) and inside(root, root / rel),
            "静态快照包含链接",
        )
        if file.is_dir():
            require(
                any(path.startswith(rel + "/") for path in expected),
                "静态缓存出现未绑定的目录",
            )
            continue
        require(
            file.is_file() and rel in expected and not (root / rel).exists(),
            "静态文件来源未验证",
        )
        require(
            file.stat().st_size == expected[rel]["size"]
            and digest(file.read_bytes()) == expected[rel]["sha256"],
            "静态文件内容已变化",
        )
        actual.add(rel)
    require(actual and actual == set(expected), "静态文件不完整")


ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    SyntaxError,
    IndexError,
    AttributeError,
    RecursionError,
    RuntimeError,
    OSError,
    subprocess.TimeoutExpired,
    tarfile.TarError,
    esprima.Error,
)


def prepare(sb):
    """A static asset failure never blocks app startup or native tests."""
    root = sb.root
    try:
        schema = declared(root)
    except ERRORS:
        return []
    previous = sb.info.get("flask_assets")
    row = sb.info["flask_assets"] = {
        "status": "blocked",
        "phase": "bindings",
        "steps": [],
        "declaration": schema,
    }
    try:
        base = Path(sb.temp.name).resolve()
        require(root.resolve() == base / "source", "构建仅允许在临时验收空间执行")
        node = sb.node_images.get(".")
        py = sb.flask_image
        require(
            all(
                isinstance(i, str) and re.fullmatch("sha256:[0-9a-f]{64}", i)
                for i in (node, py)
            ),
            "缺少已验证的 Python 或 npm 镜像",
        )
        row.update(node=node, python=py)
        target = base / "flask-static"
        if target.exists() or target.is_symlink():
            row["phase"] = "recheck"
            args = mount_args(target)
            require(
                previous
                and previous["status"] == "ready"
                and previous["declaration"] == schema
                and previous["node"] == node
                and previous["python"] == py,
                "静态文件与当次构建不一致",
            )
            verify_previous(target, root, previous)
            previous["rechecks"] = previous.get("rechecks", 0) + 1
            sb.info["flask_assets"] = previous
            return args
        generated_inputs = prepare_json(root, schema, row)
        raw = compile_assets(root, schema, generated_inputs, row)
        row["phase"] = "manifest"
        require(schema == declared(root), "生成期间构建声明已变化")
        return mount(root, target, schema, row, raw)
    except ERRORS as exc:
        if previous:
            sb.info.setdefault("flask_assets_history", []).append(previous)
        row["reason"] = (
            str(exc)
            if type(exc) is ValueError
            and re.fullmatch(r"[\u4e00-\u9fff A-Za-z_-]+", str(exc))
            else type(exc).__name__
        )
        if row["steps"] and row["steps"][-1].get("reason"):
            row["reason"] = row["steps"][-1]["reason"]
        sb.issues.append("Flask 静态资源未交付 " + row["phase"] + " " + row["reason"])
        return []
