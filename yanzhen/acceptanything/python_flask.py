"""Follow declared Flask entry points without importing a checkout or invoking its CLI."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .python_package import MODULE, local_module, metadata

SKIP = {
    "test",
    "tests",
    "example",
    "examples",
    "demo",
    "docs",
    "fixtures",
    "vendor",
    "build",
    "dist",
}


def _ref(expr):
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute) and (base := _ref(expr.value)):
        return base + "." + expr.attr
    return ""


def _imports(body, package, *, enclosing=None, arguments=None):
    """An imported alias is evidence only while its binding is unambiguous."""
    result = {}

    def record(name, target):
        result[name] = target if result.get(name, target) == target else None

    for node in body:
        if isinstance(node, ast.Import):
            for item in node.names:
                key = item.asname or item.name.split(".")[0]
                record(key, item.name if item.asname else key)
        elif isinstance(node, ast.ImportFrom):
            prefix = node.module or ""
            if node.level:
                parts = package.split(".") if package else []
                if len(parts) < node.level:
                    continue
                prefix = ".".join(
                    parts[: len(parts) - node.level + 1] + ([prefix] if prefix else [])
                )
            for item in node.names:
                record(item.asname or item.name, prefix + "." + item.name)
    result = {**(enclosing or {}), **result}
    # Avoid following a stale import after a direct assignment or local
    # replacement. A function argument shadows even a same-named local class.
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        else:
            targets = node.targets if isinstance(node, ast.Assign) else [_assign(node)]
            names = [target.id for target in targets if isinstance(target, ast.Name)]
        for name in names:
            if name in result or arguments is not None:
                result[name] = None
    if arguments is not None:
        for arg in (
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
            arguments.vararg,
            arguments.kwarg,
        ):
            if arg:
                result[arg.arg] = None
    return result


def _bind(expr, module, imports):
    ref = _ref(expr)
    if not ref:
        return ""
    name, dot, attr = ref.partition(".")
    target = imports.get(name, module + "." + name)
    return target + dot + attr if target else ""


def _no_args(fn):
    return (
        isinstance(fn, ast.FunctionDef)
        and not fn.decorator_list
        and len(fn.args.args) + len(fn.args.posonlyargs) == len(fn.args.defaults)
        and None not in fn.args.kw_defaults
    )


def _keyword(call, name):
    return next((arg.value for arg in call.keywords if arg.arg == name), None)


def _assign(node):
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return node.targets[0]
    if isinstance(node, ast.AnnAssign):
        return node.target


class FlaskTree:
    """Resolve only the finite import chain reached by an explicit console script."""

    def __init__(self, root):
        self.root = root
        self.modules = {}
        self.unresolved = False

    def load(self, module):
        if module not in self.modules:
            if set(module.split(".")) & SKIP:
                return [], {}, ""
            path = local_module(self.root, module)
            if not path:
                return [], {}, ""
            package = (
                module if path.name == "__init__.py" else module.rpartition(".")[0]
            )
            try:
                body = ast.parse(path.read_bytes()).body
            except (OSError, ValueError, SyntaxError, RecursionError):
                return [], {}, ""
            self.modules[module] = body, _imports(body, package), package
        return self.modules[module]

    def lookup(self, ref):
        module, _, symbol = ref.rpartition(".")
        body, imports, package = self.load(module)
        nodes = [
            s
            for s in body
            if getattr(s, "name", None) == symbol or _ref(_assign(s)) == symbol
        ]
        node = nodes[0] if len(nodes) == 1 and symbol not in imports else None
        return module, node, imports, package

    def flask_class(self, ref, seen=()):
        if ref in ("flask.Flask", "flask.app.Flask"):
            return not any(
                (base / name).exists()
                for base in (self.root, self.root / "src")
                for name in ("flask.py", "flask/__init__.py")
            )
        if not ref or ref in seen:
            return False
        module, node, imports, _ = self.lookup(ref)
        return (
            isinstance(node, ast.ClassDef)
            and not node.decorator_list
            and any(
                self.flask_class(_bind(base, module, imports), (*seen, ref))
                for base in node.bases
            )
        )

    def factory(self, ref, seen=()):
        """Require a direct return of the constructed instance or a pure no-arg forwarding wrapper."""
        if not ref or ref in seen:
            return None
        module, fn, imports, package = self.lookup(ref)
        if not _no_args(fn) or not fn.body or not isinstance(fn.body[-1], ast.Return):
            return None
        imports = _imports(fn.body, package, enclosing=imports, arguments=fn.args)
        result = fn.body[-1].value
        if isinstance(result, ast.Name):
            values = [s.value for s in fn.body if _ref(_assign(s)) == result.id]
            if len(values) != 1:
                return None
            result = values[0]
        if not isinstance(result, ast.Call):
            return None
        target = _bind(result.func, module, imports)
        if self.flask_class(target):
            return module + ":" + fn.name + "()"
        if (
            not result.args
            and not result.keywords
            and all(
                isinstance(n, (ast.Import, ast.ImportFrom))
                or (
                    isinstance(n, ast.Expr)
                    and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str)
                )
                for n in fn.body[:-1]
            )
        ):
            return self.factory(target, (*seen, ref))

    def callback(self, ref):
        result = self.factory(ref)
        if not result:
            self.unresolved = True
        return result

    def group(self, ref):
        module, fn, imports, _ = self.lookup(ref)
        if isinstance(fn, ast.FunctionDef):
            groups = [
                node
                for node in fn.decorator_list
                if isinstance(node, ast.Call)
                and _bind(node.func, module, imports) == "click.group"
            ]
            if len(groups) != 1:
                return None
            call = groups[0]
            group = _bind(_keyword(call, "cls"), module, imports)
        elif isinstance(_assign(fn), ast.Name) and isinstance(fn.value, ast.Call):
            call = fn.value
            group = _bind(call.func, module, imports)
        else:
            return None
        if group == "flask.cli.FlaskGroup":
            return self.callback(_bind(_keyword(call, "create_app"), module, imports))
        mod, cls, cls_imports, _ = self.lookup(group)
        if (
            not isinstance(cls, ast.ClassDef)
            or cls.decorator_list
            or len(cls.bases) != 1
            or _bind(cls.bases[0], mod, cls_imports) != "flask.cli.FlaskGroup"
        ):
            return None
        init = [
            s
            for s in cls.body
            if isinstance(s, ast.FunctionDef) and s.name == "__init__"
        ]
        if len(init) != 1 or _keyword(call, "create_app"):
            self.unresolved = True
            return None
        calls = [
            s.value
            for s in init[0].body
            if isinstance(s, ast.Expr)
            and isinstance(s.value, ast.Call)
            and isinstance(s.value.func, ast.Attribute)
            and s.value.func.attr == "__init__"
            and isinstance(s.value.func.value, ast.Call)
            and _ref(s.value.func.value.func) == "super"
        ]
        if len(calls) == 1:
            return self.callback(
                _bind(_keyword(calls[0], "create_app"), mod, cls_imports)
            )
        self.unresolved = True
        return None

    def declared(self):
        project = metadata(self.root).get("project", {})
        scripts = project.get("scripts", {})
        found = set()
        for value in scripts.values():
            if not isinstance(value, str):
                continue
            module, _, name = value.partition(":")
            if MODULE.fullmatch(module) and re.fullmatch(
                r"[a-zA-Z_]\w*", name, re.ASCII
            ):
                entry = self.group(module + "." + name)
                if entry:
                    found.add(entry)
        return found

    def conventional(self):
        entries = set()
        for files in ("*.py", "*/__init__.py", "src/*/__init__.py", "src/*.py"):
            for path in self.root.glob(files):
                module = path.parent.name if path.name == "__init__.py" else path.stem
                if not MODULE.fullmatch(module) or module in SKIP | {"__init__", "src"}:
                    continue
                body, imports, _ = self.load(module)
                if not any(
                    item in {"flask", "flask.Flask", "flask.app.Flask"}
                    for item in imports.values()
                ):
                    continue
                for node in body:
                    assigned = _assign(node)
                    if isinstance(assigned, ast.Name) and isinstance(
                        node.value, ast.Call
                    ):
                        _, binding, _, _ = self.lookup(module + "." + assigned.id)
                        if binding is node and self.flask_class(
                            _bind(node.value.func, module, imports)
                        ):
                            entries.add(module + ":" + assigned.id)
                    elif isinstance(node, ast.FunctionDef) and node.name in {
                        "create_app",
                        "make_app",
                    }:
                        entry = self.factory(module + "." + node.name)
                        if entry:
                            entries.add(entry)
        return entries


def flask_entry(root: Path, diagnostics=None):
    tree = FlaskTree(root)
    try:
        found = tree.declared()
        if tree.unresolved:
            if diagnostics is not None:
                diagnostics.append("Flask CLI 已声明，但缺少可核对的项目内无参应用工厂")
            return None
        if not found:
            found = tree.conventional()
    except (OSError, AttributeError, ValueError, TypeError, RecursionError):
        return None
    if len(found) == 1:
        return next(iter(found))
    if found and diagnostics is not None:
        diagnostics.append("存在多个 Flask 应用入口，需要明确选择")
    return None
