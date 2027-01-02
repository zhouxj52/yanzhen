"""Recognize two output wrappers in generated Python probes.

The guest already imports asyncio and gives top-level awaits a single event
loop. Only a dedicated, otherwise unused import for that runner can disappear.
No program runs here. The result still requires the ordinary full probe checks.
"""

from __future__ import annotations

import ast
import builtins

_RESERVED = frozenset(
    (
        "asyncio",
        "main",
        "print",
        "eval",
        "exec",
        "compile",
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "open",
        "input",
        "breakpoint",
        "dir",
        "super",
    )
)
_DYNAMIC = (
    ast.NamedExpr,
    ast.Lambda,
    ast.Yield,
    ast.YieldFrom,
    ast.GeneratorExp,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
    ast.Starred,
    ast.JoinedStr,
)


def _ordinary(name):
    return not name.startswith("__") and name not in _RESERVED


def _bound(stmt):
    if (
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
    ):
        name = stmt.targets[0].id
        if _ordinary(name) and name not in vars(builtins):
            return name
    return None


def _runner(node):
    if not (
        isinstance(node, ast.Call)
        and not node.keywords
        and len(node.args) == 1
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "asyncio"
    ):
        return False
    arg = node.args[0]
    return (
        isinstance(arg, ast.Call)
        and not arg.args
        and not arg.keywords
        and isinstance(arg.func, ast.Name)
        and arg.func.id == "main"
    )


def _terminal(body):
    if not body or not isinstance(body[-1], ast.Expr):
        return None
    last = body[-1].value
    if (
        isinstance(last, ast.Call)
        and isinstance(last.func, ast.Name)
        and last.func.id == "print"
        and len(last.args) == 1
        and not last.keywords
    ):
        last = last.args[0]
    if _runner(last):
        return body[:-1], last, None
    if (len(body) > 1 and isinstance(last, ast.Dict) and last.keys
            and (out := _bound(body[-2])) and _runner(body[-2].value)):
        return body[:-2], body[-2].value, out
    if len(body) > 1 and isinstance(last, ast.Name) and _bound(body[-2]) == last.id:
        return body[:-2], body[-2].value, last.id
    return None


def _simple(expr, bound, output):
    for n in ast.walk(expr):
        if isinstance(n, _DYNAMIC):
            return False
        if isinstance(n, ast.Attribute) and n.attr.startswith("_"):
            return False
        if isinstance(n, ast.Name):
            if (
                not _ordinary(n.id)
                or n.id == output
                or (n.id not in bound and n.id not in vars(builtins))
            ):
                return False
        if isinstance(n, ast.keyword) and n.arg is None:
            return False
    return True


def _body(stmts, expr, names, output):
    # Do not move a local binding across a shadowed or unbound global read.
    if not isinstance(expr, ast.Dict) or not expr.keys:
        return False
    if any(
        not isinstance(k, ast.Constant)
        or type(k.value) is not str
        or not k.value.strip()
        for k in expr.keys
    ):
        return False
    if len({k.value for k in expr.keys}) != len(expr.keys):
        return False
    for stmt in stmts:
        name = _bound(stmt)
        if name:
            if (
                name in names
                or name == output
                or not _simple(stmt.value, names, output)
            ):
                return False
            names.add(name)
        elif not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, (ast.Call, ast.Await))
            and _simple(stmt.value, names, output)
        ):
            return False
    return _simple(expr, names, output)


def _rewrite(tree):
    tail = _terminal(tree.body)
    if not tail:
        return None
    leading, value, output = tail
    wrapped = _runner(value)
    if not wrapped and not isinstance(value, ast.Dict):
        return None
    imports = []
    names = set()
    runner_import = False
    index = 0
    for stmt in leading:
        if not isinstance(stmt, (ast.Import, ast.ImportFrom)):
            break
        index += 1
        if (
            wrapped
            and isinstance(stmt, ast.Import)
            and len(stmt.names) == 1
            and stmt.names[0].name == "asyncio"
            and stmt.names[0].asname is None
        ):
            if runner_import:
                return None
            runner_import = True
            continue
        if isinstance(stmt, ast.ImportFrom) and (
            stmt.level or stmt.module in ("__future__", "asyncio")
        ):
            return None
        for alias in stmt.names:
            name = alias.asname or alias.name.split(".")[0]
            if (
                not _ordinary(name)
                or name in names
                or name == output
                or name in vars(builtins)
                or alias.name == "*"
                or alias.name.split(".")[0] in ("asyncio", "print", "main")
            ):
                return None
            names.add(name)
        imports.append(stmt)
    stmts = leading[index:]
    if wrapped:
        if (
            not runner_import
            or len(stmts) != 1
            or not isinstance(stmts[0], ast.AsyncFunctionDef)
        ):
            return None
        fn = stmts[0]
        if (
            fn.name != "main"
            or fn.decorator_list
            or fn.returns
            or getattr(fn, "type_params", None)
            or any(ast.iter_child_nodes(fn.args))
            or not isinstance(fn.body[-1], ast.Return)
            or not any(isinstance(n, ast.Await) for n in ast.walk(fn))
        ):
            return None
        stmts = fn.body[:-1]
        value = fn.body[-1].value
        envelope = tree.body[-1].value
        if output and isinstance(envelope, ast.Dict):
            # Only an exact, ordered projection of the returned dictionary
            # or a single field wrapping the result is transparent.
            if (len(envelope.values)==1 and isinstance(envelope.values[0], ast.Name)
                    and envelope.values[0].id==output):
                envelope = ast.Dict(keys=envelope.keys, values=[value])
                value = envelope
            elif (not isinstance(value, ast.Dict)
                  or len(envelope.keys)!=len(value.keys)
                  or any(not isinstance(k,ast.Constant) or not isinstance(v,ast.Subscript)
                         or not isinstance(v.value, ast.Name) or v.value.id!=output
                         or ast.dump(k)!=ast.dump(v.slice) or original is None
                         or ast.dump(k)!=ast.dump(original)
                         for k,v,original in zip(envelope.keys,envelope.values,value.keys,strict=True))):
                return None
    if not _body(stmts, value, names, output):
        return None
    return ast.Module(body=[*imports, *stmts, ast.Expr(value=value)], type_ignores=[])


def program(text: str) -> str:
    """Normalize only an unambiguous result binding or asyncio.run(main())."""
    if type(text) is not str:
        return text
    try:
        tree = ast.parse(text)
        normalized = _rewrite(tree)
        if normalized is None:
            return text
        # Reject malformed source even if removing its wrapper would fix it.
        compile(
            tree, "<probe>", "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT, dont_inherit=True
        )
        result = ast.unparse(normalized)
        if ast.dump(ast.parse(result)) != ast.dump(normalized):
            return text
        compile(
            result, "<probe>", "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT, dont_inherit=True
        )
        return result
    except (
        SyntaxError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
        UnicodeError,
    ):
        return text


def result_expression(text):
    """A bare top-level return/print of a dictionary is an output envelope.

    Preserve the expression and all other statements. Never unwrap a call to
    a user-defined print or turn another kind of value into an assertion.
    """
    if not isinstance(text, str):
        return text
    try:
        tree = ast.parse(text)
        last = tree.body[-1]
        if (
            len(tree.body) >= 2
            and isinstance(last, ast.Expr)
            and isinstance(last.value, ast.Name)
            and _bound(tree.body[-2]) == last.value.id
            and isinstance(tree.body[-2].value, ast.Dict)
            and any(
                isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                for n in tree.body[:-2]
            )
        ):
            # Only remove an adjacent, previously unused output name. The
            # original expressions remain in the same order and execute once.
            name = last.value.id
            if any(
                isinstance(n, ast.Name)
                and n.id == name
                or isinstance(n, ast.alias)
                and (n.name == "*" or (n.asname or n.name.split(".")[0]) == name)
                or isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and n.name == name
                or isinstance(n, ast.Name)
                and n.id in _RESERVED - {"main", "asyncio"}
                for stmt in tree.body[:-2] + [tree.body[-2].value]
                for n in ast.walk(stmt)
            ):
                return text
            tree.body[-2:] = [ast.Expr(value=tree.body[-2].value)]
        elif isinstance(last, ast.Return) and isinstance(last.value, ast.Dict):
            tree.body[-1] = ast.Expr(value=last.value)
        elif (
            isinstance(last, ast.Expr)
            and isinstance(last.value, ast.Call)
            and isinstance(last.value.func, ast.Name)
            and last.value.func.id == "print"
            and not last.value.keywords
            and len(last.value.args) == 1
            and isinstance(last.value.args[0], ast.Dict)
        ):
            import symtable

            symbols = symtable.symtable(text, "<program>", "exec")
            binding = symbols.lookup("print")
            if (
                binding.is_assigned()
                or binding.is_imported()
                or any(
                    isinstance(n, ast.alias) and n.name == "*" for n in ast.walk(tree)
                )
            ):
                return text
            tree.body[-1] = ast.Expr(value=last.value.args[0])
        else:
            return text
        normalized = ast.unparse(ast.fix_missing_locations(tree))
        compile(
            normalized,
            "<result>",
            "exec",
            ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
            dont_inherit=True,
        )
        if ast.dump(ast.parse(normalized)) == ast.dump(tree):
            return normalized
    except (
        SyntaxError,
        IndexError,
        TypeError,
        ValueError,
        RecursionError,
        OverflowError,
        KeyError,
    ):
        pass
    return text
