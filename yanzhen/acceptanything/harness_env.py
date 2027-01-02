"""Build from static distribution metadata. Never pass a VCS URL to pip."""

from __future__ import annotations

import ast
import hashlib
import re
import subprocess
import sys
import tempfile
import warnings
from collections import defaultdict
from functools import cache
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from . import python_package as packages
from .formats import require
from .remote import git
from .sandbox import local, obtain


def pinned(item):
    req = Requirement(item)
    match = re.fullmatch(
        r"git\+(https://(?:github\.com|gitlab\.com|gitcode\.com)/[\w.-]+(?:/[\w.-]+)+)"
        r"@([0-9a-f]{40})(?:#subdirectory=([\w./-]+))?",
        req.url or "",
        re.ASCII,
    )
    require(
        match and not req.marker and not req.extras,
        "只接受无条件、匿名 HTTPS 和完整提交号的 Git 依赖",
    )
    url, commit, directory = match.groups()
    for part in url.split("/")[3:] + (directory.split("/") if directory else []):
        require(
            part not in {"", ".", "..", ".git"} and not part.startswith("-"),
            "依赖路径无效",
        )
    return dict(
        name=canonicalize_name(req.name),
        url=url,
        commit=commit,
        directory=directory or ".",
    )


def materialize(pin, temp, destination):
    git(["init", "--quiet", "--template=", str(temp)])
    commit = pin["commit"]
    git(["fetch", "--quiet", "--depth=1", "--no-tags", pin["url"], commit], cwd=temp)
    require(
        git(["rev-parse", "FETCH_HEAD^{commit}"], cwd=temp) == commit,
        "固定依赖提交不一致",
    )
    tree = git(["ls-tree", "-rz", commit], cwd=temp)
    require(
        tree
        and all(
            x.startswith(("100644 blob ", "100755 blob "))
            for x in tree.split("\0")
            if x
        ),
        "依赖中存在链接或子模块",
    )
    git(["checkout", "--quiet", "--detach", commit], cwd=temp)
    source = temp / pin["directory"]
    require((source / "pyproject.toml").is_file(), "固定依赖缺少静态包声明")
    meta = packages.metadata(source)
    project = meta["project"]
    require(
        canonicalize_name(project["name"]) == pin["name"]
        and not project.get("dynamic"),
        "依赖包名不匹配或配置为动态声明",
    )
    for path in source.rglob("*"):
        rel = path.relative_to(source)
        if ".git" in rel.parts or not path.is_file():
            continue
        require(
            not path.is_symlink() and path.resolve().is_relative_to(source.resolve()),
            "依赖路径越界",
        )
        out = destination / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(path.read_bytes())
    pin["manifest_sha256"] = hashlib.sha256(
        (source / "pyproject.toml").read_bytes()
    ).hexdigest()
    return list(packages._declared(project.get("dependencies", []))) + list(
        packages._declared(meta.get("build-system", {}).get("requires", []))
    )


def extras_manifest(project, extras):
    """Expand references to local extras without installing the project from an index."""
    name = canonicalize_name(project["name"], validate=True)
    table = project.get("optional-dependencies", {})
    keys = {canonicalize_name(k, validate=True): k for k in table}
    require(len(keys) == len(table), "可选组名称冲突")
    visiting = set()
    done = set()
    result = []

    def visit(k):
        require(k in keys and k not in visiting, "可选组缺失或循环依赖")
        if k in done:
            return
        visiting.add(k)
        for item in packages._declared(table[keys[k]]):
            dep = Requirement(item)
            if canonicalize_name(dep.name) == name:
                require(
                    dep.extras and not dep.url and not dep.marker and not dep.specifier,
                    "无法静态还原本项目引用",
                )
                for group in sorted(dep.extras):
                    visit(canonicalize_name(group))
            else:
                result.append(item)
        visiting.remove(k)
        done.add(k)

    for group in extras:
        require(group in table, "额外依赖必须来自项目声明")
        visit(canonicalize_name(group))
    return sorted(set(result))


# Test sources supply observations only. Commands and OS packages come exclusively
# from this platform-owned map and are installed before any target code can run.
SYSTEM_TOOLS = {
    "git": "git",
    "ps": "procps",
    "pgrep": "procps",
    "pkill": "procps",
    "top": "procps",
    "free": "procps",
    "unzip": "unzip",
    "zip": "zip",
    "make": "make",
    "which": "debianutils",
}


def _provided(root, project):
    """Names already selected by the full static environment, without resolving it."""
    try:
        groups = packages.metadata(root).get("dependency-groups", {})
        rows = [
            *project.get("dependencies", []),
            *packages._groups(project.get("optional-dependencies", {})),
            *packages._groups(groups),
        ]
        return {
            canonicalize_name(req.name)
            for req in map(Requirement, rows)
            if not req.marker
        }
    except (ValueError, TypeError, OSError, AttributeError, RecursionError):
        return set()


def _tree(path):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            return ast.parse(path.read_bytes())
    except (SyntaxError, ValueError, RecursionError, OSError):
        return None


def _record_tool(tools, node, relative):
    name = (
        ast.unparse(node.func)
        if isinstance(node.func, (ast.Attribute, ast.Name))
        and isinstance(getattr(node.func, "value", None), (type(None), ast.Name))
        else ""
    )
    arg = node.args[0]
    if name in {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "run",
        "Popen",
        "check_call",
        "check_output",
        "asyncio.create_subprocess_exec",
    }:
        arg = (
            arg.elts[0] if isinstance(arg, (ast.List, ast.Tuple)) and arg.elts else arg
        )
        if (
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, str)
            and arg.value in SYSTEM_TOOLS
        ):
            tools.setdefault(
                arg.value,
                str(relative) + ":" + str(node.lineno),
            )


def _imports(tree, relative, tools=None):
    """Report imports reached before module-level skips or mocked imports.

    A from-list member may denote a re-exported symbol, not a submodule.
    Keep it as a suggestion only, even when its name matches a distribution.
    """
    top = set(tree.body)
    guarded = False
    pytest = set()
    skip = set()
    ignored = set()
    for node in ast.walk(tree):
        if tools is not None and isinstance(node, ast.Call) and node.args:
            _record_tool(tools, node, relative)
        if isinstance(node, ast.If) and (
            getattr(node.test, "id", None) == "TYPE_CHECKING"
            or getattr(node.test, "attr", None) == "TYPE_CHECKING"
            or isinstance(node.test, ast.Constant)
            and not node.test.value
        ):
            ignored.update(part for stmt in node.body for part in ast.walk(stmt))
        if node in ignored:
            continue
        if (
            isinstance(node, ast.Call)
            and node.args
            and (
                (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "importorskip"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in pytest
                )
                or isinstance(node.func, ast.Name)
                and node.func.id in skip
            )
        ):
            arg = node.args[0]
            if (
                isinstance(arg, ast.Constant)
                and type(arg.value) is str
                and packages.MODULE.fullmatch(arg.value)
            ):
                yield arg.value, node.lineno, False
        if (
            node in top
            and not guarded
            and isinstance(
                node, (ast.Assign, ast.AnnAssign, ast.Expr, ast.If, ast.With, ast.Try)
            )
        ):
            # A skip can terminate the entire module before later imports.
            # A module injection may satisfy them without a distribution.
            guarded = any(
                isinstance(part, ast.Call)
                and (
                    getattr(part.func, "attr", None) in {"importorskip", "skip"}
                    or getattr(part.func, "id", None) in skip | {"importorskip", "skip"}
                )
                or (
                    isinstance(part, ast.Attribute)
                    and part.attr == "modules"
                    and isinstance(part.value, ast.Name)
                    and part.value.id == "sys"
                )
                for part in ast.walk(node)
            )
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        strong = node in top and not guarded
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "pytest":
                    pytest.add(alias.asname or alias.name)
                yield alias.name, node.lineno, strong
        elif isinstance(node, ast.ImportFrom):
            parts = []
            if node.level:
                path = relative.parts[:-1]
                if node.level > len(path):
                    continue
                parts.extend(path[: len(path) + 1 - node.level])
            if node.module:
                parts.append(node.module)
            module = ".".join(parts)
            if node.module:
                yield module, node.lineno, strong
            for alias in node.names:
                if module == "pytest" and alias.name == "importorskip":
                    skip.add(alias.asname or alias.name)
                if alias.name.islower():
                    yield module + "." + alias.name, node.lineno, False


def extra_signals(root, project, *, tools=None, required=None):
    """Follow test imports and at most one explicit local module, without executing it."""
    table = project.get("optional-dependencies", {})
    if (tools is None and not table) or not project.get("name"):
        return {}
    candidates = defaultdict(set)
    unconditional = set()
    provided = _provided(root, project) if table else set()
    for group, rows in table.items():
        if not isinstance(rows, list) or not isinstance(group, str):
            continue
        for item in rows:
            try:
                dep = Requirement(item)
            except (TypeError, ValueError):
                continue
            key = canonicalize_name(dep.name)
            if (
                not dep.url
                and key != canonicalize_name(project["name"])
                and key not in provided
            ):
                candidates[key].add(group)
                if not dep.marker:
                    unconditional.add(key)

    # Use the two layouts supported by python_package.local_module. Index once
    # so unrelated imports do not trigger a filesystem walk per dotted prefix.
    files = defaultdict(list)
    roots = set()
    tests = []
    for path in root.rglob("*.py"):
        rel = path.relative_to(root)
        if (
            path.name.startswith("test_")
            or path.name.endswith("_test.py")
            or path.name == "conftest.py"
        ):
            tests.append(rel)
        if not candidates:
            continue
        parts = rel.with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for names in (parts, parts[1:] if parts[:1] == ("src",) else ()):
            if names:
                files[".".join(names)].append(rel)
                roots.add(names[0])

    @cache
    def local_refs(rel):
        if packages.local_file(root, rel) and (tree := _tree(root / rel)):
            # Importing a local module does not run unrelated function bodies.
            tree.body = [
                node
                for node in tree.body
                if isinstance(
                    node,
                    (
                        ast.Import,
                        ast.ImportFrom,
                        ast.If,
                        ast.Try,
                        ast.With,
                        ast.Assign,
                        ast.Expr,
                    ),
                )
            ]
            return tuple(_imports(tree, rel))
        return ()

    @cache
    def match(module):
        parts = module.split(".")
        if parts[0] in roots or parts[0] in sys.stdlib_module_names:
            return None
        prefixes = [".".join(parts[:i]) for i in range(1, len(parts) + 1)]
        matches = [
            (key, prefix)
            for prefix in prefixes
            if (key := canonicalize_name(prefix)) in candidates or key in provided
        ]
        if matches:
            key, prefix = matches[-1]
            if key in candidates:
                return key, prefix, len(matches) == 1
        return None

    hits = defaultdict(dict)

    def observe(module, strong, origin, indirect=False):
        result = match(module)
        if result is None:
            return
        key, spelling, unique = result
        groups = candidates[key]
        needed = strong and unique and len(groups) == 1 and key in unconditional
        # One vote per distribution, even if it has multiple import spellings.
        for group in groups:
            item = (not needed, indirect, not strong, spelling, origin)
            if key not in hits[group] or item < hits[group][key]:
                hits[group][key] = item

    for rel in tests:
        if not packages.local_file(root, rel) or not (tree := _tree(root / rel)):
            continue
        for module, line, strong in _imports(tree, rel, tools):
            if candidates:
                origin = f"{rel}:{line}"
                if len(files.get(module, ())) == 1:
                    source = files[module][0]
                    for child, lineno, direct in local_refs(source):
                        observe(
                            child,
                            strong and direct,
                            f"{origin} → {source}:{lineno}",
                            True,
                        )
                else:
                    observe(module, strong, origin)
    result = {}
    for group, rows in sorted(hits.items()):
        refs = {}
        for weak, _, _, name, source in rows.values():
            refs[name] = source
            if required is not None and not weak:
                required.setdefault(group, set()).add(name)
        result[group] = dict(sorted(refs.items()))
    return result


def system_layer(tools):
    from .python_wheels import _apt

    require(all(tool in SYSTEM_TOOLS for tool in tools), "工具不在构建清单中")
    names = sorted({SYSTEM_TOOLS[k] for k in tools})
    return _apt(" ".join(names)) if names else ""


def expand_local_groups(project, lines):
    if not project.get("name"):
        return lines, []
    owner = canonicalize_name(project["name"], validate=True)
    optional = project.get("optional-dependencies", {})
    groups = {canonicalize_name(k): k for k in optional}
    external, local = [], set()
    for text in lines:
        dep = Requirement(text)
        if canonicalize_name(dep.name) != owner:
            external.append(text)
            continue
        require(
            dep.extras and not dep.url and not dep.marker and not dep.specifier,
            "依赖清单引用自身发行包，已阻止安装替代实现",
        )
        for key in dep.extras:
            item = groups.get(canonicalize_name(key))
            require(item is not None, "项目自引用未声明此可选组")
            local.add(item)
    if local:
        external.extend(extras_manifest(project, sorted(local)))
    return list(dict.fromkeys(external)), sorted(local)


def compatible_runtimes(requires):
    """Use only supported minor versions inside the declared range, preserving exact pins."""
    from packaging.specifiers import SpecifierSet

    if requires is not None and not isinstance(requires, str):
        return []
    try:
        spec = SpecifierSet(requires or "")
        return [
            minor
            for minor in packages.SUPPORTED
            if packages._candidates(spec, minor)
            and not any(
                q.operator in ("==", "===") and "*" not in q.version for q in spec
            )
        ]
    except (TypeError, ValueError):
        return []


def prepare(root, profile, extras, record):
    """No repository code, credentials or build hooks in the networked step."""
    from .discovery import SECRET

    pins = []
    package = packages.resolve(
        root, runtime=profile == "runtime", build=profile == "build", pins=pins
    )
    if "requested_python" in record:
        from dataclasses import replace

        minor = record["requested_python"]
        require(
            minor in compatible_runtimes(package.requires)
            and package.version.count(".") == 1,
            "目标运行时与版本约束或固定镜像不一致",
        )
        package = replace(package, version=minor)
    lines = [line for line in package.manifest.decode().splitlines() if line.strip()]
    project = packages.metadata(root).get("project", {})
    if extras:
        lines.extend(extras_manifest(project, extras))
    lines, expanded = expand_local_groups(project, lines)
    if expanded:
        record["local_groups"] = expanded
    if profile == "full":
        lines.append("wheel")
    record.update(profile=profile, extras=extras, python=package.version, pins=pins)
    with tempfile.TemporaryDirectory() as path:
        base = Path(path)
        stage = base / "context"
        stage.mkdir()
        offline = []
        for index, pin in enumerate(pins):
            name = f"pin{index}"
            record["step"] = "验证固定提交"
            lines.extend(materialize(pin, base / name, stage / name))
            offline.append(f"COPY --chown=65534:65534 {name}/ /tmp/{name}/\n")
        content = "\n".join(dict.fromkeys(packages._declared(lines))) + "\n"
        (stage / "requirements.txt").write_text(content)
        record["manifest_sha256"] = hashlib.sha256(content.encode()).hexdigest()
        record["step"] = "解析运行时"
        ver = package.version
        tag = "python:" + ver + "-slim"
        uv = "ghcr.io/astral-sh/uv:python" + ver + "-trixie-slim"
        image, runtime = (
            obtain(uv, [tag, "mirror.gcr.io/library/" + tag])
            if local(uv)
            else obtain(tag, ["mirror.gcr.io/library/" + tag])
        )
        record.update(base=image, step="安装二进制依赖")
        installer = (
            "uv pip install --system --no-cache --only-binary=:all: "
            if runtime == uv
            else "python -m pip install --only-binary=:all: --no-cache-dir "
        )
        script = (
            f"FROM {runtime}\nWORKDIR /deps\nCOPY requirements.txt ./\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1\n"
            f"RUN --network=none python -I -c 'import sys; assert tuple(sys.version_info[:2]) == {tuple(int(x) for x in ver.split('.')[:2])}'\n"
            f"RUN {installer}-r requirements.txt\n"
            + system_layer(record.get("system_tools", {}))
            + "".join(offline)
            + "USER 65534:65534\nENV HOME=/tmp\n"
        )
        if pins:
            # Container user cannot change the interpreter, platform or index wheels.
            script += (
                (
                    "RUN --network=none python -I -m pip install --no-index --no-deps "
                    "--no-build-isolation --target=/tmp/vendor "
                )
                + " ".join(f"/tmp/pin{i}" for i in range(len(pins)))
                + "\n"
            )
            script += (
                "USER root\nRUN --network=none mv /tmp/vendor /opt/vendor && echo /opt/vendor > /usr/local/lib/python"
                + ".".join(package.version.split(".")[:2])
                + "/site-packages/yz-vendor.pth\nUSER 65534:65534\n"
            )
        script += "RUN --network=none python -m pip check && python -m pip list --format=json >/tmp/distributions.json\n"
        script = packages.guard(script, package.requires)
        (stage / "Dockerfile").write_text(script)
        record["recipe_sha256"] = hashlib.sha256(script.encode()).hexdigest()
        command = [
            "docker",
            "build",
            "--progress=plain",
            "--iidfile",
            str(base / "image"),
            str(stage),
        ]
        with (base / "build.log").open("wb") as log:
            try:
                result = subprocess.run(
                    command,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    timeout=300,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                record["step"] = "安装超时，状态未知"
                raise
        raw = (base / "build.log").read_bytes()
        record["log_sha256"] = hashlib.sha256(raw).hexdigest()
        if result.returncode:
            message = raw.decode(errors="replace")
            record["diagnostic"] = "\n".join(
                x for x in message.splitlines() if not SECRET.search(x)
            )[-2400:]
            raise ValueError("依赖构建未完成，保留原始诊断摘要")
        selected = (base / "image").read_text().strip()
        require(
            re.fullmatch("sha256:[0-9a-f]{64}", selected)
            and local(selected) == selected,
            "无法核对镜像摘要",
        )
        record.update(image=selected, step="就绪")
        return selected
