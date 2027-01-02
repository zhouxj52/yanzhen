"""Read public Python call shapes only. Never load an SDK or evaluate its annotations."""

from __future__ import annotations

import ast
import os
import stat
from functools import cache

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _public(name):
    return name.isidentifier() and not name.startswith("_")


def _parse(root, parts):
    """Resolve each component relative to its already opened directory.

    O_NOFOLLOW excludes both escaping links and links replaced after validation.
    Ignore non-regular files. The source is always decoded as UTF-8, without
    consulting an arbitrary codec specified by the untrusted target.
    """
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, directory)
    try:
        for component in parts[:-1]:
            nxt = os.open(component, directory, dir_fd=fd)
            os.close(fd)
            fd = nxt
        f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return None
            return ast.parse(file.read().decode("utf-8-sig"))
    finally:
        os.close(fd)


def _params(fn, bound):
    args = fn.args
    pos = args.posonlyargs + args.args
    items = []
    for i, a in enumerate(pos):
        if bound and i == 0:
            continue
        items.append(a.arg + ("=..." if i >= len(pos) - len(args.defaults) else ""))
        if i + 1 == len(args.posonlyargs):
            items.append("/")
    if args.vararg:
        items.append("*" + args.vararg.arg)
    elif args.kwonlyargs:
        items.append("*")
    for a, default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        items.append(a.arg + ("=..." if default is not None else ""))
    if args.kwarg:
        items.append("**" + args.kwarg.arg)
    return ", ".join(items)


def _yielding(fn):
    # Nested definitions may yield without making the outer call a generator.
    nodes = list(fn.body)
    while nodes:
        n = nodes.pop()
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(n, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
            nodes.extend(ast.iter_child_nodes(n))
    return False


def _describe(name, node):
    if isinstance(node, ast.ClassDef):
        for method in node.body:
            if isinstance(method, _FUNCTIONS):
                if method.name == "__init__":
                    yield f"{name}({_params(method, True)})"
                elif _public(method.name):
                    yield from _describe(f"{name}.{method.name}", method)
        return
    decorators = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
    if "property" in decorators:
        yield name
    elif not any(
        isinstance(d, ast.Attribute) and d.attr in {"setter", "deleter"}
        for d in node.decorator_list
    ):
        bound = "." in name and "staticmethod" not in decorators
        args = _params(node, bound)
        if isinstance(node, ast.AsyncFunctionDef):
            prefix = "async for … in " if _yielding(node) else "await "
        else:
            prefix = ""
        yield f"{prefix}{name}({args})"


def lookup(root, program, packages, *, exported_alternatives=False) -> list[str]:
    """Show declared usage for explicitly imported local names. Runtime behaviour
    and default values are deliberately excluded from this model-facing hint.
    """
    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        return []
    try:
        body = ast.parse(program).body
    except (SyntaxError, TypeError, ValueError, RecursionError):
        return []
    allowed = set(packages)

    @cache
    def declarations(module):
        if (
            not module
            or module[0] not in allowed
            or not all(_public(p) for p in module)
        ):
            return None, ()
        for prefix in ((), ("src",)):
            for package in (True, False):
                parent = module if package else module[:-1]
                filename = "__init__" if package else module[-1]
                for ext in (".pyi", ".py"):
                    try:
                        tree = _parse(root, (*prefix, *parent, filename + ext))
                    except (
                        OSError,
                        ValueError,
                        SyntaxError,
                        RecursionError,
                        OverflowError,
                    ):
                        continue
                    if tree:
                        return tree, parent
        return None, ()

    def resolve(module, name, *, only_package=None):
        # Follow explicit re-exports. Never guess a dynamic binding or star import.
        seen = set()
        while (module, name) not in seen and _public(name):
            if only_package and module[:1] != (only_package,):
                return []
            seen.add((module, name))
            tree, parent = declarations(module)
            if not tree:
                break
            redirect = None
            found = []
            for row in tree.body:
                if isinstance(row, (*_FUNCTIONS, ast.ClassDef)) and row.name == name:
                    found.append(row)
                elif isinstance(row, ast.ImportFrom):
                    if row.level > len(parent):
                        continue
                    target = parent[: len(parent) - row.level + 1] if row.level else ()
                    if row.module:
                        target += tuple(row.module.split("."))
                    for a in row.names:
                        if (a.asname or a.name) == name:
                            redirect = target, a.name
            if found:
                return found
            if not redirect:
                break
            module, name = redirect
        return []

    def alternative(module, name):
        """Find a documented name explicitly re-exported by its own parent.

        A stale import is still replayed verbatim. Only suggest a possible
        public entry point to the planner. Do not redirect application code,
        guess a sibling from a class name or mine source for expected results.
        """
        if len(module) < 2 or not all(map(_public, module)) or not _public(name):
            return
        parent = module[:-1]
        package, path = declarations(parent)
        if not package or path != parent or declarations(module)[0]:
            return
        exports = []
        for row in package.body:
            if isinstance(row, ast.ImportFrom):
                if any(a.name == "*" for a in row.names):
                    return
                for a in row.names:
                    if (a.asname or a.name) != name:
                        continue
                    owner = parent[: len(parent) - row.level + 1] if row.level else ()
                    if row.level > len(parent) or not row.module or a.name != name:
                        return
                    owner += tuple(row.module.split("."))
                    if owner[0] != module[0] or owner == module:
                        return
                    exports.append(owner)
            elif isinstance(row, (*_FUNCTIONS, ast.ClassDef)):
                if row.name == name:
                    return
            elif any(
                (
                    isinstance(n, ast.Name)
                    and n.id == name
                    and isinstance(n.ctx, (ast.Store, ast.Del))
                )
                or (
                    isinstance(n, ast.alias)
                    and (n.asname or n.name.split(".")[0]) == name
                )
                for n in ast.walk(row)
            ):
                return
        if (
            len(exports) == 1
            and len(resolve(parent, name, only_package=module[0])) == 1
        ):
            return f"from {'.'.join(module)} import {name} → from {'.'.join(parent)} import {name}"

    bindings = {}
    references = {}
    direct = set()
    for row in body:
        if isinstance(row, ast.ImportFrom) and not row.level and row.module:
            module = tuple(row.module.split("."))
            for a in row.names:
                if _public(a.name):
                    bindings[a.asname or a.name] = (*module, a.name)
                    references[(*module, a.name)] = None
                    direct.add((*module, a.name))
        elif isinstance(row, ast.Import):
            for a in row.names:
                parts = tuple(a.name.split("."))
                bindings[a.asname or parts[0]] = parts if a.asname else parts[:1]
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if not isinstance(node, ast.Attribute):
            continue
        attrs = []
        while isinstance(node, ast.Attribute):
            attrs.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in bindings:
            references[(*bindings[node.id], *reversed(attrs))] = None
    lines = {}
    for ref in references:
        if len(ref) < 2:
            continue
        module, name = ref[:-1], ref[-1]
        found = resolve(module, name)
        if exported_alternatives:
            if not found and ref in direct:
                hint = alternative(module, name)
                if hint:
                    lines[hint] = None
            continue
        if found:
            lines[f"from {'.'.join(module)} import {name}"] = None
            for declaration in found:
                for line in _describe(name, declaration):
                    lines[line] = None
    return list(lines)


def adjacent(root, topic, packages, text, *, supplied=()):
    """Find public entry points in the documented module. Never show bodies or defaults."""
    import re

    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        return []
    parts = tuple(topic.split("."))
    if (
        not parts
        or not all(_public(x) for x in parts)
        or parts[0] not in {p.split(".")[0] for p in packages}
    ):
        return []
    tokens = set(re.findall(r"[a-z][a-z0-9]{2,}", text.lower()))
    entries = []
    for prefix in ((), ("src",)):
        for suffix in (("__init__.pyi",), ("__init__.py",), ()):
            path = (
                (*prefix, *parts, *suffix)
                if suffix
                else (*prefix, *parts[:-1], parts[-1] + ".py")
            )
            try:
                tree = _parse(root, path)
            except (OSError, ValueError, SyntaxError, RecursionError, OverflowError):
                continue
            if not tree:
                continue
            for node in tree.body:
                if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)) or not _public(
                    node.name
                ):
                    continue
                name = node.name
                words = set(re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)", name))
                ranks = sum(len(t) for t in words if t.lower() in tokens)
                names = [f"from {topic} import {name}", *_describe(name, node)]
                entries.extend((-ranks, v) for v in names if v not in supplied)
            return list(
                dict.fromkeys(v for _, v in sorted(entries, key=lambda pair: pair[0]))
            )
    return []
