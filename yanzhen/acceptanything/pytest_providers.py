"""Bind CI services to test-only fixture reads. Never execute project setup scripts."""

from __future__ import annotations

import ast
import hashlib
import re
import shlex
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from .extensions import ci_jobs, extension_names, services
from .formats import require

# No application settings, flags, credentials, configured hosts or URLs are imported.
KEY = re.compile(
    r"(?:[A-Z][A-Z0-9_]*_)?TEST_(?:(?P<pg>DATABASE|DB|POSTGRES(?:QL)?)|REDIS(?:_CACHE)?)_(?:URL|URI|DSN)"
)
MODULE = re.compile(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", re.ASCII)
PYTEST = re.compile(r"(?:(?:python3?|python3\.\d+)\s+-m\s+)?pytest(?:\s+.*)?")
REDIS_INSTALL = re.compile(
    r"(?:sudo\s+)?apt(?:-get)?\s+install\s+(?:(?:-y|--yes)\s+)?redis-server(?:\s+(?:-y|--yes))?"
)
REDIS_DEFAULT = "7.4-alpine"


def _read(root, file, inputs):
    path = root / file
    require(
        path.is_file() and path.resolve() == path and path.is_relative_to(root),
        "测试服务声明未绑定只读快照",
    )
    data = path.read_bytes()
    inputs[file.as_posix()] = hashlib.sha256(data).hexdigest()
    return data


def _entries(root, inputs):
    manifest = Path("pyproject.toml")
    if not (root / manifest).is_file():
        return {}
    body = tomllib.loads(_read(root, manifest, inputs).decode("utf-8-sig"))
    result = body.get("project", {}).get("entry-points", {}).get("pytest11", {})
    require(isinstance(result, dict), "pytest11 入口声明不明确")
    return result


def _local(root, name):
    require(isinstance(name, str) and MODULE.fullmatch(name), "本地夹具名称无效")
    module = Path(*name.split("."))
    candidates = [
        base / filename
        for base in (Path("."), Path("src"))
        for filename in (module.with_suffix(".py"), module / "__init__.py")
        if (root / base / filename).is_file()
    ]
    require(len(candidates) <= 1, "测试夹具模块路径存在歧义")
    return candidates[0] if candidates else None


def _fixture_reads(node):
    if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
        return
    if not any(
        ast.unparse(d.func if isinstance(d, ast.Call) else d) == "pytest.fixture"
        for d in node.decorator_list
    ):
        return
    for value in ast.walk(node):
        expr = None
        if (
            isinstance(value, ast.Subscript)
            and isinstance(value.ctx, ast.Load)
            and ast.unparse(value.value) == "os.environ"
        ):
            expr = value.slice
        elif (
            isinstance(value, ast.Call)
            and value.args
            and ast.unparse(value.func) in ("os.environ.get", "os.getenv")
        ):
            expr = value.args[0]
        if not isinstance(expr, ast.Constant) or not isinstance(expr.value, str):
            continue
        key = KEY.fullmatch(expr.value)
        if key:
            yield ("postgres" if key["pg"] else "redis"), expr.value, expr.lineno


def fixture_keys(root, inputs):
    """Follow a declared plugin chain, not filenames or unrelated helper code."""
    pending = [
        Path(p) for p in ("conftest.py", "tests/conftest.py") if (root / p).is_file()
    ]
    if not pending:
        return {}
    entries = _entries(root, inputs)
    seen = set()
    result = {}
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        tree = ast.parse(_read(root, path, inputs))
        declarations = [
            item
            for item in tree.body
            if isinstance(item, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(t, ast.Name) and t.id == "pytest_plugins"
                for t in (
                    item.targets if isinstance(item, ast.Assign) else [item.target]
                )
            )
        ]
        require(len(declarations) <= 1, "pytest_plugins 有多份声明")
        if declarations:
            names = ast.literal_eval(declarations[0].value)
            names = [names] if isinstance(names, str) else names
            require(isinstance(names, (list, tuple)), "夹具入口需要静态列表")
            for name in names:
                require(isinstance(name, str), "夹具入口不是模块名")
                dest = _local(root, entries.get(name, name))
                require(dest or name not in entries, "本地 pytest11 入口未找到")
                if dest:
                    pending.append(dest)
        for node in tree.body:
            for kind, name, line in _fixture_reads(node):
                item = result.setdefault(
                    kind, {"key": name, "file": path.as_posix(), "line": line}
                )
                require(item["key"] == name, "同一服务有多个测试地址，不能合并")
    return result


def _declared(job, key):
    """Read a literal URL *shape* in the pytest step only. Never keep the value."""
    found = set()
    for step in job["steps"]:
        if not isinstance(step, dict) or not isinstance(step.get("run"), str):
            continue
        lines = [s.strip() for s in step["run"].splitlines()]
        launches = [i for i, line in enumerate(lines) if PYTEST.fullmatch(line)]
        if not launches:
            continue
        for env in (job.get("env") or {}, step.get("env") or {}):
            if isinstance(env, dict) and key in env:
                require(isinstance(env[key], str), "测试服务地址声明存在歧义")
                found.add(env[key])
        for s in lines[: min(launches)]:
            if re.match(r"export\s+" + re.escape(key) + "=", s):
                args = shlex.split(s, comments=True)
                require(len(args) == 2, "测试服务地址含额外操作")
                found.add(args[1].split("=", 1)[1])
    require(len(found) <= 1, "同一测试阶段存在多个地址")
    return next(iter(found), None)


def _candidate(job, lines, fixtures):
    declared = services(job)
    if "redis" not in declared and any(REDIS_INSTALL.fullmatch(line) for line in lines):
        # Match only an explicit package dependency. Never execute apt or infer a service from imports.
        declared["redis"] = {"alias": None, "version": REDIS_DEFAULT}
    if not (declared.keys() & fixtures.keys()):
        return None
    result = {}
    database = None
    for kind, fixture in fixtures.items():
        value = _declared(job, fixture["key"])
        if value == "":
            return None  # Explicit no-service/skip configuration cannot satisfy a full suite.
        if kind not in declared:
            continue
        provider = declared[kind]
        if value is not None:
            uri = urlsplit(value)
            require(
                uri.scheme
                in (("postgres", "postgresql") if kind == "postgres" else ("redis",))
                and uri.hostname
                in {"localhost", "127.0.0.1", "::1", provider["alias"]} - {None}
                and not uri.query
                and not uri.fragment,
                "测试服务地址未绑定 CI 临时服务",
            )
            if kind == "postgres" and uri.path not in ("", "/"):
                require(
                    re.fullmatch(r"/[A-Za-z_][A-Za-z0-9_]*", uri.path),
                    "测试数据库名称不明确",
                )
                database = uri.path[1:]
        result[kind] = dict(**provider, fixture=fixture, declared=value is not None)
    if result.keys() != fixtures.keys():
        return None  # No cross-job stitching.
    extensions = []
    if "postgres" in result:
        aliases = {"localhost", "127.0.0.1", result["postgres"]["alias"]}
        extensions = list(extension_names(lines, target=database, hosts=aliases))
    return {"services": result, "extensions": extensions}


def discover(root):
    root = Path(root).resolve(strict=True)
    if not (root / ".github/workflows").is_dir():
        return None
    workflows = [
        row
        for row in ci_jobs(root)
        if any(PYTEST.fullmatch(line) for line in row[-1])
        and (
            row[3].get("services")
            or any(REDIS_INSTALL.fullmatch(line) for line in row[-1])
        )
    ]
    if not workflows:
        return None
    inputs = {}
    fixtures = fixture_keys(root, inputs)
    if not fixtures:
        return None
    candidates = []
    for path, sha, jobname, job, lines in workflows:
        plan = _candidate(job, lines, fixtures)
        if plan:
            candidates.append((path, sha, jobname, plan))
    require(candidates, "没有单个 CI 任务能同时满足所有测试夹具")
    path, sha, name, replay = candidates[0]
    require(all(c[3] == replay for c in candidates), "多个 pytest CI 任务要求不同服务")
    inputs[path] = sha
    for config in (
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "setup.cfg",
        "tox.ini",
    ):
        if (root / config).is_file():
            _read(root, Path(config), inputs)
    return dict(version=1, workflow=path, job=name, inputs=inputs, **replay)


def discover_for_plan(root):
    """A profile error affects only native pytest. No workflow values enter diagnostics."""
    try:
        return discover(root)
    except (
        ValueError,
        TypeError,
        AttributeError,
        OSError,
        SyntaxError,
        UnicodeError,
        RuntimeError,
    ):
        return {"version": 1, "state": "unresolved"}
