"""Discover a declared npm-dependent PEP 517 hook. Never import project modules."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
import subprocess
import tempfile
import tomllib
from email.parser import BytesHeaderParser
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version

from ..settings import ROOT
from ..verifyagent.schema import digest
from .formats import require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def local_file(root, path):
    return (
        path.is_file()
        and path.is_relative_to(root)
        and path.resolve() == root.resolve() / path.relative_to(root)
    )


def static_dir(expr, module, variables):
    """A tiny path evaluator for literal cwd; no repository expressions run."""
    if isinstance(expr, ast.Name):
        return variables.get(expr.id)
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        if (
            re.fullmatch(r"[\w./-]+", expr.value)
            and ".." not in Path(expr.value).parts
            and not expr.value.startswith("/")
        ):
            return Path(expr.value)
    if isinstance(expr, ast.Attribute) and expr.attr == "parent":
        path = static_dir(expr.value, module, variables)
        return path.parent if path else None
    if isinstance(expr, ast.Call) and not expr.keywords:
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id == "Path"
            and len(expr.args) == 1
            and isinstance(expr.args[0], ast.Name)
            and expr.args[0].id == "__file__"
        ):
            return module
        if (
            isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "resolve"
            and not expr.args
        ):
            return static_dir(expr.func.value, module, variables)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        left = static_dir(expr.left, module, variables)
        right = static_dir(expr.right, module, variables)
        if left and right and not right.is_absolute():
            return left / right


def npm_dirs(tree, hook, path, root):
    variables = {}
    for row in [*tree.body, *hook.body]:
        if (
            isinstance(row, ast.Assign)
            and len(row.targets) == 1
            and isinstance(row.targets[0], ast.Name)
        ):
            variables[row.targets[0].id] = static_dir(row.value, path, variables)
    found = {}
    for row in hook.body:
        if not isinstance(row, ast.Expr) or not isinstance(row.value, ast.Call):
            continue
        call = row.value
        if (
            not isinstance(call.func, ast.Attribute)
            or call.func.attr not in {"check_call", "run", "check_output"}
            or not isinstance(call.func.value, ast.Name)
            or call.func.value.id != "subprocess"
            or not call.args
            or not isinstance(call.args[0], (ast.List, ast.Tuple))
            or any(k.arg in {"shell", None} for k in call.keywords)
        ):
            continue
        cmd = tuple(
            x.value if isinstance(x, ast.Constant) else None for x in call.args[0].elts
        )
        if cmd not in {("npm", "ci"), ("npm", "run", "build")}:
            continue
        where = next((kv.value for kv in call.keywords if kv.arg == "cwd"), None)
        directory = static_dir(where, path, variables) if where else root
        if directory:
            directory = directory if directory.is_absolute() else root / directory
            if directory.is_relative_to(root):
                found.setdefault(directory.relative_to(root).as_posix(), []).append(cmd)
    return [
        folder
        for folder, ops in found.items()
        if ops == [("npm", "ci"), ("npm", "run", "build")]
    ]


def declaration(root):
    spec = root / "pyproject.toml"
    if not local_file(root, spec):
        return
    data = tomllib.loads(spec.read_text())
    build = data.get("build-system", {})
    backend = build.get("build-backend", "")
    dirs = build.get("backend-path", [])
    if len(dirs) != 1 or not re.fullmatch(r"\w+(?:\.\w+)*", backend):
        return
    from .sandbox import dependency_files, safe_path

    path = safe_path(root, dirs[0]) / (backend.replace(".", "/") + ".py")
    if not local_file(root, path):
        return
    tree = ast.parse(path.read_bytes())
    hook = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "build_wheel"
    ]
    if len(hook) != 1:
        return
    functions = [(tree, hook[0], path)]
    # Follow only directly called local helpers from the public build hook.
    search = data.get("tool", {}).get("setuptools", {}).get("packages", {})
    search = (
        search.get("find", {}).get("where", ["."])
        if isinstance(search, dict)
        else ["."]
    )
    if not isinstance(search, list):
        return
    roots = {safe_path(root, folder) for folder in search} | {path.parent, root}
    names = {
        x.value.func.id
        for x in hook[0].body
        if isinstance(x, ast.Expr)
        and isinstance(x.value, ast.Call)
        and isinstance(x.value.func, ast.Name)
    }
    for node in [*tree.body, *hook[0].body]:
        if not isinstance(node, ast.ImportFrom) or node.level or not node.module:
            continue
        referenced = {v.name for v in node.names if (v.asname or v.name) in names}
        if not referenced:
            continue
        paths = [d / (node.module.replace(".", "/") + ".py") for d in roots]
        files = [f for f in paths if local_file(root, f)]
        if len(files) == 1:
            parsed = ast.parse(files[0].read_bytes())
            functions.extend(
                (parsed, fn, files[0])
                for fn in parsed.body
                if isinstance(fn, ast.FunctionDef) and fn.name in referenced
            )
    matches = [
        (directory, f)
        for t, fn, f in functions
        for directory in npm_dirs(t, fn, f, root)
    ]
    if len(matches) != 1:
        return
    folder, helper = matches[0]
    frontend = safe_path(root, folder)
    if not all(
        local_file(root, frontend / k) for k in ("package.json", "package-lock.json")
    ):
        return
    if any((d / ".npmrc").exists() for d in (frontend, root)):
        return
    _, files = dependency_files(frontend, "js")
    pkg = json.loads(files["package.json"])
    if set(files) != {"package.json", "package-lock.json"} or not pkg.get(
        "scripts", {}
    ).get("build"):
        return
    from .node_tools import node_ci

    ci = node_ci(root)
    major = ci["selected"] if ci else "22"
    if engine := pkg.get("engines", {}).get("node"):
        match = re.fullmatch(r"(?:\^|~|>=)?(20|22|24|26)(?:\.(?:x|\d+)){0,2}", engine)
        if not match or ci and match[1] != major:
            return
        major = match[1]
    sources = {
        f.relative_to(root).as_posix(): sha(f.read_bytes())
        for f in (spec, path, helper, *(frontend / k for k in files))
    }
    return (
        dict(
            protocol="pep517-npm/v1",
            frontend=folder,
            sources=sources,
            node_tag="node:" + major + "-bookworm-slim",
        ),
        files,
    )


def attach(root, project, records):
    """Optional build layer. Leave Django, tests and the original wheel runner independent."""
    from . import sandbox

    project.pop("wheel_toolchain", None)
    runners = project["runners"]
    base = runners.get("wheel")
    if not base:
        return
    row = dict(stack="python-node", source="pep517", base=base, status="blocked")
    try:
        selected = declaration(root)
        if not selected:
            return
        detail, files = selected
        row.update(detail)
        sources = {
            r["manifest"]
            for r in records
            if r.get("stack") == "django"
            and r.get("image") == base
            and re.fullmatch("[a-f0-9]{64}", r.get("manifest", ""))
        }
        require(len(sources) == 1, "无法确认原始 Python 镜像")
        tag = "yz-deps:django-" + next(iter(sources))[:12]
        require(sandbox.local(tag) == base, "原始 Python 工具镜像已变更")
        node, ref = sandbox.obtain(
            detail["node_tag"], ["mirror.gcr.io/library/" + detail["node_tag"]]
        )
        recipe = (ROOT / "scripts/fusion-runner/Dockerfile.python-node").read_bytes()
        row.update(node=node, recipe=sha(recipe))
        key = digest([base, node, row["recipe"], detail])
        dest = "yz-deps:python-node-" + key[:20]
        result = sandbox.local(dest)
        row.update(manifest=key, cached=bool(result))
        if not result:
            with tempfile.TemporaryDirectory() as tmp:
                for name, raw in {**files, "Dockerfile": recipe}.items():
                    (Path(tmp) / name).write_bytes(raw)
                sandbox.call(
                    "build",
                    "--pull=false",
                    "--build-arg",
                    "NODE=" + ref,
                    "--build-arg",
                    "PYTHON=" + tag,
                    "-t",
                    dest,
                    tmp,
                    timeout=480,
                )
            result = sandbox.local(dest)
        require(
            result and sandbox.local(tag) == base and sandbox.local(ref) == node,
            "工具镜像未核实",
        )
        row.update(status="ready", image=result)
        project["wheel_toolchain"] = key
        runners["wheel"] = result
    except (
        OSError,
        ValueError,
        SyntaxError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        subprocess.TimeoutExpired,
        RuntimeError,
    ) as exc:
        row["reason"] = type(exc).__name__
    records.append(row)


# The wheel stays in the networkless build worker. Only its validated, inert
# distribution record may cross into a separate source test run.
EXTRACT = """
from pathlib import Path
import base64,hashlib,json,re,zipfile
wheels=list(Path('/tmp/wheels').glob('*.whl'))
if len(wheels)!=1 or wheels[0].is_symlink() or not wheels[0].is_file():
    raise ValueError("ambiguous wheel")
path=wheels[0]
with path.open('rb') as fp:
    filehash=hashlib.file_digest(fp,"sha256").hexdigest()
    with zipfile.ZipFile(fp) as z:
        candidates=[v for v in z.infolist() if v.filename.endswith('.dist-info/METADATA')]
        if len(candidates)!=1 or candidates[0].file_size>4194304: raise ValueError("metadata")
        data=z.read(candidates[0])
        print(json.dumps([path.name,filehash,candidates[0].filename,base64.b64encode(data).decode()]))
"""


def validate_record(raw, root, project):
    from packaging.utils import parse_wheel_filename

    wheel, filehash, filename, encoded = json.loads(raw)
    require(
        all(isinstance(v, str) for v in (wheel, filehash, filename, encoded)),
        "包元数据类型异常",
    )
    require(
        re.fullmatch("[0-9a-f]{64}", filehash)
        and re.fullmatch(r"[\w.+!-]+\.whl", wheel),
        "产物标识不合法",
    )
    distribution, version, *_ = parse_wheel_filename(wheel)
    require(
        filename == "-".join(wheel.split("-")[:2]) + ".dist-info/METADATA",
        "元数据路径与产物不符",
    )
    data = base64.b64decode(encoded, validate=True)
    require(0 < len(data) <= 4 << 20, "元数据不可用")
    meta = BytesHeaderParser().parsebytes(data)
    spec = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    require(
        len(meta.get_all("Name", [])) == len(meta.get_all("Version", [])) == 1
        and distribution
        == canonicalize_name(meta["Name"], validate=True)
        == canonicalize_name(spec["name"], validate=True)
        and version == Version(meta["Version"])
        and ("version" not in spec or version == Version(spec["version"])),
        "产物身份与声明不一致",
    )
    return dict(
        protocol="wheel-metadata/v1",
        wheel=wheel,
        sha256=filehash,
        path=filename,
        metadata_sha256=sha(data),
        source_sha256=project["source_sha256"],
        image=project["runners"]["wheel"],
    ), data


def capture(container, root, project, store):
    from ..verifyagent.source_runner import docker

    received = docker(
        "exec", container, "python", "-I", "-c", EXTRACT, capture=True, timeout=60
    )
    receipt, data = validate_record(received.stdout, root, project)
    store.update(receipt=receipt, data=data)
    return receipt


def materialize(source, project, store):
    rec, data = store["receipt"], store["data"]
    require(
        rec["source_sha256"] == project["source_sha256"]
        and rec["image"] == project["runners"]["wheel"]
        and sha(data) == rec["metadata_sha256"]
        and re.fullmatch(r"[\w.+!-]+\.dist-info/METADATA", rec["path"]),
        "包元数据绑定不符",
    )
    dest = source / rec["path"]
    dest.parent.mkdir(exist_ok=False, mode=0o755)
    with dest.open("xb") as f:
        f.write(data)
    return dict(command=["wheel", "metadata"], exit_code=0, record=rec)
