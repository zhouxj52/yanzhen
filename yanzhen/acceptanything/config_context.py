"""Source-checked context for startup errors. Never expose traceback text to a planner."""

from __future__ import annotations

import ast
import hashlib
import re

from .python_package import local_file, metadata

_FRAME = re.compile(
    r'^\s*File "/tmp/site/((?:[A-Za-z_]\w*/)*(?:config|configuration|settings|defaults)\.py)", line ([1-9]\d{0,7}), in ([a-zA-Z_]\w*)\s*$',
    re.ASCII,
)
_ERROR = re.compile(
    r"^(?:importlib\.metadata\.)?PackageNotFoundError: No package metadata was found for ([\w.-]+)$",
    re.ASCII,
)
_VARIABLE = re.compile(r"[A-Z][A-Z0-9_]*_(?:CONFIG|SETTINGS)(?:_FILE|_PATH)?")
_EXCLUDED = ("PYTHON", "LD_", "PIP_", "FLASK_")


def _traceback(lines):
    """Select only complete tracebacks for the current exception, without using source snippets."""
    active = False
    frame = None
    for line in lines:
        if line == "Traceback (most recent call last):":
            active = True
            frame = None
        elif active and (match := _FRAME.fullmatch(line)):
            frame = (match[1], int(match[2]), match[3])
        elif active and line and not line[0].isspace():
            error = _ERROR.fullmatch(line)
            if frame and error:
                yield (*frame, error[1])
            active = False
            frame = None


def _lookup(node):
    if not isinstance(node, ast.Subscript) or not isinstance(node.ctx, ast.Load):
        return None
    if ast.unparse(node.value) != "os.environ" or not isinstance(
        node.slice, ast.Constant
    ):
        return None
    key = node.slice.value
    if (
        isinstance(key, str)
        and _VARIABLE.fullmatch(key)
        and not key.startswith(_EXCLUDED)
    ):
        return key
    return None


def _candidate(root, rel, line, func, project):
    if not local_file(root, rel):
        return None
    raw = (root / rel).read_bytes()
    module = ast.parse(raw)
    defs = [f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == func]
    if len(defs) != 1:
        return None
    body = defs[0].body
    hit = [
        n
        for n in body
        if n.lineno == line
        and isinstance(n, (ast.If, ast.Assign, ast.Expr, ast.Return))
    ]
    if len(hit) != 1:
        return None
    hints = []
    for node in body:
        if (
            not isinstance(node, ast.Try)
            or node.end_lineno >= line
            or node.orelse
            or node.finalbody
            or len(node.handlers) != 1
            or len(node.body) != 1
            or not isinstance(node.body[0], ast.Return)
        ):
            continue
        handler = node.handlers[0]
        if (
            not isinstance(handler.type, ast.Name)
            or handler.type.id != "KeyError"
            or len(handler.body) != 1
            or not isinstance(handler.body[0], ast.Pass)
        ):
            continue
        expr = node.body[0].value
        if (
            isinstance(expr, ast.Call)
            and ast.unparse(expr.func)
            in {"os.path.expanduser", "os.path.abspath", "Path"}
            and len(expr.args) == 1
            and not expr.keywords
        ):
            expr = expr.args[0]
        key = _lookup(expr)
        if key:
            hints.append((node.body[0].lineno, key))
    if len(hints) != 1:
        return None
    return {
        "protocol": "python-config-fallback/v1",
        "distribution": project,
        "project_sha256": hashlib.sha256(
            (root / "pyproject.toml").read_bytes()
        ).hexdigest(),
        "settings": rel,
        "settings_sha256": hashlib.sha256(raw).hexdigest(),
        "line": line,
        "lookup_line": hints[0][0],
        "variable": hints[0][1],
        "evidence": "startup_trace_and_source_order",
    }


def context(root, output):
    """The frame is a hint. Neither the raw log nor its contents can approve an action."""
    try:
        matches = set(_traceback(output.splitlines()))
        if len(matches) != 1 or not local_file(root, "pyproject.toml"):
            return None
        rel, line, func, dist = matches.pop()
        name = metadata(root).get("project", {}).get("name")
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z0-9][\w.-]*", name, re.ASCII
        ):
            return None
        if re.sub("[-_.]+", "-", name.lower()) != re.sub("[-_.]+", "-", dist.lower()):
            return None
        return _candidate(root, rel, line, func, name)
    except (
        OSError,
        TypeError,
        ValueError,
        AttributeError,
        KeyError,
        SyntaxError,
        RecursionError,
    ):
        return None


def bound(diagnostics, choices):
    """Bind a hint only to a currently offered configuration and the exact files it declares."""
    linked = []
    for row in diagnostics:
        data = row.get("config_context")
        if not data or row.get("service") != "application":
            continue
        for index, action in enumerate(choices, 1):
            if (
                action.get("kind") == "flask_services"
                and action.get("settings") == data["settings"]
                and (action.get("config") or {}).get("variable") == data["variable"]
                and (action.get("sources") or {}).get(data["settings"])
                == data["settings_sha256"]
                and (action.get("sources") or {}).get("pyproject.toml")
                == data["project_sha256"]
            ):
                linked.append({"option": index, "basis": data})
    return linked[0] if len(linked) == 1 else None
