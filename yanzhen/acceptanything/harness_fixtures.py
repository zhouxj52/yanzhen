"""Extract input fixtures from a single authored document without importing it.

This is a syntactic admission test, not a sandbox. Trusted callers must still
bind the extracted code to the approved document, run it in the isolated guest,
and exclude fixture calls from evidence of the target's behavior.
"""

from __future__ import annotations

import ast
import re
import symtable
from collections import defaultdict

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_DEFS = (*_FUNCTIONS, ast.ClassDef)
_BUILTINS = {
    "abs",
    "all",
    "any",
    "bool",
    "bytes",
    "dict",
    "enumerate",
    "float",
    "frozenset",
    "int",
    "isinstance",
    "len",
    "list",
    "max",
    "min",
    "object",
    "range",
    "reversed",
    "round",
    "set",
    "sorted",
    "str",
    "sum",
    "tuple",
    "zip",
    "TypeError",
    "ValueError",
    "RuntimeError",
    "KeyError",
    "IndexError",
    "Exception",
    "super",
    "print",
}
# Deliberately small. State access is confined to inputs supplied at call time.
_METHODS = {
    "get",
    "items",
    "keys",
    "values",
    "copy",
    "count",
    "index",
    "append",
    "extend",
    "pop",
    "update",
    "setdefault",
    "join",
    "split",
    "splitlines",
    "strip",
    "lower",
    "upper",
    "startswith",
    "endswith",
    "get_state",
    "set_state",
    "update_state",
    "get_global_state",
    "set_global_state",
    "update_global_state",
    "get_session_state",
    "set_session_state",
    "model_dump",
    "to_dict",
}
_DENY = re.compile(
    r"(?i)https?://|localhost:|127\.0\.0\.1:|"
    r"\b(?:environ|getenv|api_key|password|access_token|socket|"
    r"httpx|subprocess|popen|aiohttp|urllib|builtins|exec|eval|globals|requests?|requests_session|client_session|http|https|ftp|ftplib|"
    r"locals|open|os|sys|shutil|pathlib|importlib|io|pickle|environb|read_text|read_bytes|read_file|write_file|write_text|write_bytes)\b"
)


def _globals(table):
    for symbol in table.get_symbols():
        if symbol.is_referenced() and symbol.is_global():
            yield symbol.get_name()
    for child in table.get_children():
        yield from _globals(child)


def _literal(expr):
    try:
        ast.literal_eval(expr)
        return True
    except (TypeError, ValueError):
        return False


def _type_hint(expr):
    return all(
        isinstance(
            node,
            (
                ast.Name,
                ast.Attribute,
                ast.Load,
                ast.Subscript,
                ast.Tuple,
                ast.List,
                ast.Constant,
                ast.BinOp,
                ast.BitOr,
                ast.Slice,
            ),
        )
        for node in ast.walk(expr)
    )


def _simple(fn):
    if fn.name.startswith("_") and fn.name not in ("__init__", "__call__"):
        return False
    if fn.decorator_list or getattr(fn, "type_params", None):
        return False
    args = fn.args
    annotations = [
        a.annotation
        for a in (
            *args.args,
            *args.posonlyargs,
            *args.kwonlyargs,
            args.vararg,
            args.kwarg,
        )
        if a
    ]
    return all(_type_hint(x) for x in [*annotations, fn.returns] if x) and all(
        _literal(x) for x in [*args.defaults, *args.kw_defaults] if x
    )


def _allowed(definition):
    if isinstance(definition, ast.ClassDef):
        if (
            definition.keywords
            or definition.decorator_list
            or getattr(definition, "type_params", None)
        ):
            return False
        if any(
            not isinstance(b, (ast.Name, ast.Attribute)) or not _type_hint(b)
            for b in definition.bases
        ):
            return False
        for stmt in definition.body:
            if (
                isinstance(stmt, ast.Pass)
                or isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
            ):
                continue
            if (
                isinstance(stmt, ast.Assign)
                and _literal(stmt.value)
                and all(isinstance(t, ast.Name) for t in stmt.targets)
            ):
                continue
            if not isinstance(stmt, _FUNCTIONS) or not _simple(stmt):
                return False
        functions = {s for s in definition.body if isinstance(s, _FUNCTIONS)}
    else:
        if not _simple(definition):
            return False
        functions = {definition}
    if not functions:
        return False
    if any(
        not fn.body
        or all(
            isinstance(stmt, ast.Pass)
            or isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            for stmt in fn.body
        )
        for fn in functions
    ):
        return False
    for node in ast.walk(definition):
        if isinstance(
            node,
            (
                ast.Import,
                ast.ImportFrom,
                ast.Lambda,
                ast.Global,
                ast.Nonlocal,
                ast.With,
                ast.AsyncWith,
                ast.Delete,
                ast.NamedExpr,
                ast.While,
            ),
        ):
            return False
        if isinstance(node, _DEFS) and node != definition and node not in functions:
            return False
        if isinstance(node, ast.Constant) and node.value is Ellipsis:
            return False
        if isinstance(node, (ast.Name, ast.arg)):
            name = node.id if isinstance(node, ast.Name) else node.arg
            if (
                name.startswith("__")
                or isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and name in _BUILTINS
            ):
                return False
            if isinstance(node, ast.arg) and name in _BUILTINS:
                return False
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_") and not (
                node.attr == "__init__"
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "super"
            ):
                return False
            if isinstance(node.ctx, ast.Store) and not (
                isinstance(node.value, ast.Name) and node.value.id == "self"
            ):
                return False
        if isinstance(node, ast.keyword) and node.arg in (None, "file", "stream"):
            return False
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _BUILTINS:
                continue
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr == "get"
                and (
                    getattr(fn.value, "id", "") or getattr(fn.value, "attr", "")
                ).lower()
                in {"session", "client", "connection", "browser", "http_client"}
            ):
                return False
            if isinstance(fn, ast.Attribute) and fn.attr in _METHODS | {"__init__"}:
                continue
            return False
    return True


def catalog(programs: list[str], packages: list[str]) -> list[dict]:
    """Return standalone, unambiguous declarations and only their required imports."""
    roots = {p.split(".")[0] for p in packages} | {"typing", "collections"}
    imports = defaultdict(set)
    definitions = defaultdict(dict)
    shadowed = set()
    for code in programs:
        if type(code) is not str:
            continue
        try:
            tree = ast.parse(code)
        except (SyntaxError, TypeError, ValueError, RecursionError, OverflowError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    remote = isinstance(node, ast.ImportFrom)
                    name = alias.asname or (
                        alias.name if remote else alias.name.split(".")[0]
                    )
                    module = node.module if remote else alias.name
                    if (
                        not module
                        or module.split(".")[0] not in roots
                        or remote
                        and node.level
                        or alias.name == "*"
                        or name.startswith("_")
                        or any(
                            x.startswith("_")
                            for x in (module + "." + alias.name).split(".")
                        )
                    ):
                        shadowed.add(name)
                        continue
                    single = (
                        ast.ImportFrom(module, [alias], 0)
                        if remote
                        else ast.Import([alias])
                    )
                    imports[name].add(ast.unparse(single))
            elif isinstance(node, _DEFS):
                try:
                    definitions[node.name][ast.unparse(node)] = node
                except RecursionError:
                    shadowed.add(node.name)
            else:
                shadowed.update(
                    n.id
                    for n in ast.walk(node)
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
                )
    out = []
    for name, choices in definitions.items():
        if (
            len(choices) != 1
            or name.startswith("_")
            or name in _BUILTINS
            or name in imports
            or name in shadowed
        ):
            continue
        code, node = next(iter(choices.items()))
        try:
            if _DENY.search(code) or not _allowed(node):
                continue
            used = set(_globals(symtable.symtable(code, "<document>", "exec")))
            if (
                used & (shadowed | definitions.keys())
                or used & imports.keys() & _BUILTINS
            ):
                continue
            needed = sorted(used - _BUILTINS)
            if any(len(imports[k]) != 1 for k in needed):
                continue
            unit = ast.unparse(
                ast.parse("\n".join([*(next(iter(imports[k])) for k in needed), code]))
            )
            if not _DENY.search(unit):
                out.append({"name": name, "code": unit})
        except (SyntaxError, ValueError, RecursionError, OverflowError):
            continue
    return out
