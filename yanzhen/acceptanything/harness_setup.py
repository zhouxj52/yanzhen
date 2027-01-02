"""Offline diff for a narrow, additive context repair in a blocked journey.

The caller checks both programs, the original failure and the frozen oracle.
This module does not import the target. It establishes syntactic provenance,
not purity of a third-party constructor; execution still requires isolation.
"""

from __future__ import annotations

import ast
import builtins
from typing import NamedTuple

# No signatures are available here. Positional slots, general **kwargs and
# arbitrary factories cannot be distinguished from changes to business data.
_CONTEXT = {"session": "session", "context": "context", "ctx": "context"}
_FACTORIES = {
    name: kind
    for kind in ("session", "context")
    for name in (kind.title(), "create_" + kind, "new_" + kind, "make_" + kind)
}


class _Import(NamedTuple):
    name: str
    path: tuple[str, ...]


def _public(parts):
    return all(p.isidentifier() and not p.startswith("_") for p in parts)


def _items(code):
    if type(code) is not str:
        raise ValueError
    tree = ast.parse(code)
    compile(
        tree,
        "<journey>",
        "exec",
        flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
        dont_inherit=True,
    )
    if (
        not tree.body
        or not isinstance(tree.body[-1], ast.Expr)
        or not isinstance(tree.body[-1].value, ast.Dict)
    ):
        raise ValueError
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    steps = []
    for stmt in tree.body[:-1]:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if getattr(stmt, "level", 0):
                raise ValueError
            prefix = stmt.module.split(".") if isinstance(stmt, ast.ImportFrom) else []
            for alias in stmt.names:
                path = (*prefix, *alias.name.split("."))
                if not _public(path):
                    raise ValueError
                names.add(alias.asname or (alias.name if prefix else path[0]))
                # A bare dotted import binds the root. Retain the full import in
                # the comparison to prevent silently switching submodules.
                steps.append(type(stmt)(**{**vars(stmt), "names": [alias]}))
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr)):
            steps.append(stmt)
        else:
            raise TypeError
    return steps, ast.dump(tree.body[-1]), names


def _binding(stmt):
    if isinstance(stmt, (ast.ImportFrom, ast.Import)):
        alias = stmt.names[0]
        path = tuple(alias.name.split("."))
        if isinstance(stmt, ast.ImportFrom):
            path = (*stmt.module.split("."), *path)
            return _Import(alias.asname or alias.name, path)
        return _Import(alias.asname or path[0], path if alias.asname else path[:1])
    return None


def _symbol(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or not _public([node.id, *parts]):
        return ()
    return (node.id, *reversed(parts))


def _operation(stmt):
    value = stmt.value
    if isinstance(value, ast.Await):
        value = value.value
    return value if isinstance(value, ast.Call) else None


def _call_package(call, origins):
    if call:
        symbol = _symbol(call.func)
        if symbol:
            return origins.get(symbol[0])
    return None


def _inject(original, amended, origins, contexts, used):
    """Remove only the new keyword bindings; the rest must match exactly."""
    old = _operation(original)
    new = _operation(amended)
    package = _call_package(old, origins)
    if (
        not package
        or not new
        or any(isinstance(a, ast.Starred) for a in old.args)
        or any(k.arg is None for k in old.keywords)
    ):
        return False
    slots = {kw.arg: kw.value for kw in old.keywords}
    categories = [_CONTEXT[k.arg] for k in new.keywords if k.arg in _CONTEXT]
    if len(set(categories)) != len(categories):
        return False
    retained = []
    for kw in new.keywords:
        name = kw.value.id if isinstance(kw.value, ast.Name) else None
        if name not in contexts:
            retained.append(kw)
            continue
        if contexts[name] != (package, _CONTEXT.get(kw.arg)):
            return False
        if kw.arg in slots:
            was = slots[kw.arg]
            if not isinstance(was, ast.Constant) or was.value is not None:
                return False
            kw.value = was
            retained.append(kw)
        used.add(name)
    new.keywords = retained
    return ast.dump(original) == ast.dump(amended)


def _prepare(stmt, roots, reserved, imports, contexts, added, used):
    """Only a fresh name bound to a zero-input factory of an original package."""
    item = _binding(stmt)
    if item:
        if (
            item.name in reserved
            or item.path[0] not in roots
            or not _public([item.name])
        ):
            return False
        # An unaliased dotted import runs extra module code unrelated to the
        # bound root. Require an explicit alias for an added dotted module.
        if (
            isinstance(stmt, ast.Import)
            and "." in stmt.names[0].name
            and not stmt.names[0].asname
        ):
            return False
        imports[item.name] = item.path
        alias = item.name
    else:
        if (
            not isinstance(stmt, ast.Assign)
            or len(stmt.targets) != 1
            or not isinstance(stmt.targets[0], ast.Name)
        ):
            return False
        alias = stmt.targets[0].id
        if alias in reserved or not _public([alias]):
            return False
        call = _operation(stmt)
        if not call or call.args or call.keywords:
            return False
        symbol = _symbol(call.func)
        if not symbol or symbol[0] not in imports:
            return False
        path = (*imports[symbol[0]], *symbol[1:])
        if len(path) < 2 or path[0] not in roots or path[-1] not in _FACTORIES:
            return False
        contexts[alias] = (path[0], _FACTORIES[path[-1]])
        used.add(symbol[0])
    reserved.add(alias)
    added.add(alias)
    return True


def corrected(previous: str, program: str, packages: list[str]) -> bool:
    """True only for additive context injection, never a standalone approval."""
    try:
        if type(packages) is not list or not all(type(p) is str for p in packages):
            return False
        original, output, reserved = _items(previous)
        amended, replacement, _ = _items(program)
        if output != replacement or len(amended) <= len(original):
            return False
        allowed = {p.split(".")[0] for p in packages}
        roots = {item.path[0] for s in original if (item := _binding(s))} & allowed
        reserved.update(vars(builtins))
        imports, origins, contexts = {}, {}, {}
        added, used = set(), set()
        i = 0
        for step in amended:
            if i == len(original):
                return False
            current = original[i]
            binding = _binding(step)
            fresh = binding and binding.name not in reserved
            if (
                isinstance(step, ast.Assign)
                and len(step.targets) == 1
                and isinstance(step.targets[0], ast.Name)
            ):
                fresh = step.targets[0].id not in reserved
            if fresh:
                if not _prepare(step, roots, reserved, imports, contexts, added, used):
                    return False
                continue
            if ast.dump(current) != ast.dump(step) and (
                binding
                or _binding(current)
                or not _inject(current, step, origins, contexts, used)
            ):
                return False
            if binding:
                imports[binding.name] = binding.path
                if binding.path[0] in roots:
                    origins[binding.name] = binding.path[0]
                else:
                    origins.pop(binding.name, None)
            else:
                source = _call_package(_operation(current), origins)
                for node in ast.walk(current):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        imports.pop(node.id, None)
                        origins.pop(node.id, None)
                        if source:
                            origins[node.id] = source
            i += 1
        return bool(contexts) and i == len(original) and added <= used
    except (
        SyntaxError,
        ValueError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        return False


def _ctor_before(body, receiver):
    """Follow a single direct import and constructor in this straight-line scope."""
    imports = {}
    instance = None
    for node in body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if getattr(node, "level", 0):
                return None
            for alias in node.names:
                if alias.name == "*":
                    return None
                item = _binding(type(node)(**{**vars(node), "names": [alias]}))
                if item.name == receiver:
                    return None
                imports[item.name] = item.path
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.Expr)):
            assigned = {
                n.id
                for n in ast.walk(node)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
            }
            if receiver in assigned:
                if (
                    instance
                    or not isinstance(node, ast.Assign)
                    or len(node.targets) != 1
                    or not isinstance(node.targets[0], ast.Name)
                ):
                    return None
                call = _operation(node)
                path = _symbol(call.func) if call else ()
                if not path or path[0] not in imports:
                    return None
                instance = ((*imports[path[0]], *path[1:]), call)
            for name in assigned:
                imports.pop(name, None)
        else:
            return None
    return instance


def _example_scopes(usage):
    for snippet in usage:
        if isinstance(snippet, str):
            try:
                body = ast.parse(snippet).body
            except (ValueError, SyntaxError):
                continue
            yield body
            # Many SDK examples put the actual operations in an async entry
            # function. Inherit only unshadowed module imports from that scope.
            for i, wrapper in enumerate(body):
                if (
                    isinstance(wrapper, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not wrapper.decorator_list
                    and not any(isinstance(n, ast.arg) for n in ast.walk(wrapper.args))
                    and all(
                        isinstance(s, (ast.Import, ast.ImportFrom)) for s in body[:i]
                    )
                ):
                    yield body[:i] + wrapper.body


def _demonstrated(usage, origin, method, awaited):
    for body in _example_scopes(usage):
        for i, node in enumerate(body):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            call = _operation(node)
            path = _symbol(call.func) if call else ()
            if (
                len(path) != 2
                or path[1] != method
                or isinstance(node.value, ast.Await) != awaited
            ):
                continue
            instance = _ctor_before(body[:i], path[0])
            if instance and instance[0] == origin:
                return True
    return False


def lifecycle_repair(previous, program, observed, usage, packages):
    """One demonstrated initialization, immediately after a proven constructor.

    A setup change is never allowed after a result or a domain rejection.
    The full call including await must match an independent usage example.
    """
    import re

    if (
        not observed.get("error")
        or {"value", "raw", "operation_error"} & observed.keys()
    ):
        return False
    if not re.search(
        r"(?i)no such (?:table|relation|schema)|(?:table|relation|schema) .+ does not exist|(?:un|not (?:yet )?)initiali[zs]ed|not (?:yet )?(?:started|ready|connected|configured)|(?:startup|initiali[sz]ation) (?:required|missing)|(?:called )?before (?:await )?(?:[a-z_]+[.])?(?:invoke_)?(?:start_?up|initialize|connect)\(|尚未(?:初始化|启动|连接)",
        str(observed.get("detail", "")),
    ):
        return False
    try:
        before, after = ast.parse(previous).body, ast.parse(program).body
        if len(after) != len(before) + 1:
            return False
        i = next(
            k
            for k, (x, y) in enumerate(zip(before, after))
            if ast.dump(x) != ast.dump(y)
        )
        if (
            not i
            or not isinstance(after[i], ast.Expr)
            or not isinstance(before[i - 1], ast.Assign)
        ):
            return False
        if any(
            ast.dump(x) != ast.dump(y)
            for x, y in zip(before[i:], after[i + 1 :], strict=True)
        ):
            return False
        step = after[i]
        call = _operation(step)
        path = _symbol(call.func) if call else ()
        if len(path) != 2 or call.args or call.keywords:
            return False
        receiver, method = path
        if not re.fullmatch(
            r"(?i)(?:(?:invoke|run|on)_)?(?:start_?up|initiali[zs]e|start|connect|set_?up|bootstrap)",
            method,
        ):
            return False
        instance = _ctor_before(before[:i], receiver)
        if (
            not instance
            or instance[0][0] not in packages
            or instance[1] is not before[i - 1].value
        ):
            return False
        origin, ctor = instance
        if not _seen_constructor(
            observed, origin, ctor, max(n.end_lineno for n in before) + 1
        ):
            return False
        for node in before[i:]:
            for current in ast.walk(node):
                if isinstance(current, ast.Attribute) and _symbol(current) == path:
                    return False
        for body in _example_scopes(usage):
            for pos, node in enumerate(body):
                if (
                    not isinstance(node, ast.Expr)
                    or not pos
                    or not isinstance(body[pos - 1], ast.Assign)
                ):
                    continue
                sample = _operation(node)
                sym = _symbol(sample.func) if sample else ()
                if len(sym) != 2 or sym[1] != method or sample.args or sample.keywords:
                    continue
                if isinstance(node.value, ast.Await) != isinstance(
                    step.value, ast.Await
                ):
                    continue
                found = _ctor_before(body[:pos], sym[0])
                if found and found[0] == origin and found[1] is body[pos - 1].value:
                    return True
    except (
        AttributeError,
        TypeError,
        IndexError,
        ValueError,
        KeyError,
        StopIteration,
        SyntaxError,
        RecursionError,
    ):
        return False
    return False


def _seen_constructor(observed, path, ctor, before_line):
    import hashlib
    import json

    journal = observed.get("journal", {})
    events = journal.get("events")
    if (
        journal.get("complete") is not True
        or not isinstance(events, list)
        or len(events) != journal.get("count")
    ):
        return False
    h = hashlib.sha256()
    matched = False
    for i, event in enumerate(events, 1):
        if (
            event.get("seq") != i
            or event.get("kind") not in ("construct", "call")
            or not 1 <= event["line"] < before_line
        ):
            return False
        h.update(
            json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
            + b"\n"
        )
        if event.get("kind") != "construct" or event.get("direct") is not True:
            continue
        file, _, name = event["function"].partition(":")
        if not file.endswith(".py") or name != path[-1]:
            continue
        module = file.removesuffix(".py").split("/")
        if module[0] == "src":
            module = module[1:]
        # Explicit imports can re-export the same class from a child module.
        if module[-1] == "__init__":
            module.pop()
        if tuple(module[: len(path) - 1]) != path[:-1] or not _public(module):
            continue
        point = tuple(
            event.get(key) for key in ("line", "column", "end_line", "end_column")
        )
        if point == (
            ctor.lineno,
            ctor.col_offset,
            ctor.end_lineno,
            ctor.end_col_offset,
        ):
            matched = True
    return matched and h.hexdigest() == journal.get("sha256")


def _consumed(body, name):
    """Require an intermediate receiver and a later observation from its methods."""
    for stmt in body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            return False
        for ref in ast.walk(stmt):
            if (
                isinstance(ref, ast.Name)
                and ref.id == name
                and not isinstance(ref.ctx, ast.Load)
            ):
                return False
    allowed = set()
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            receiver = node.func.value
            if (
                isinstance(receiver, ast.Name)
                and receiver.id == name
                and _public([node.func.attr])
            ):
                allowed.add(receiver)
    refs = {
        r
        for stmt in body
        for r in ast.walk(stmt)
        if isinstance(r, ast.Name) and r.id == name
    }
    if not refs or refs != allowed:
        return False
    # Walk backwards through pure local assignments, never through an unrelated
    # operation that merely happens to follow construction.
    needed = {x.id for x in ast.walk(body[-1]) if isinstance(x, ast.Name)}
    for stmt in reversed(body[:-1]):
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            continue
        writes = {
            x.id
            for x in ast.walk(stmt)
            if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)
        }
        if writes & needed:
            needed -= writes
            needed |= {x.id for x in ast.walk(stmt.value) if isinstance(x, ast.Name)}
    return name in needed


def missing_factory(
    previous: str, program: str, observed: dict, usage: list[str]
) -> bool:
    """Authorize one demonstrated creation-method correction after AttributeError.

    The original caller, fixture data, result fields, all subsequent statements
    and prior waits stay frozen. Caller separately binds rules and source quotes.
    """
    import re

    try:
        if (
            not isinstance(observed, dict)
            or observed.get("error") != "AttributeError"
            or not isinstance(usage, list)
        ):
            return False
        failure = re.fullmatch(
            r"'(\w+)' object has no attribute '(\w+)'", observed.get("detail", "")
        )
        if not failure:
            return False
        typename, missing = failure.groups()
        before, output, _ = _items(previous)
        after, replacement, _ = _items(program)
        if len(before) != len(after) or output != replacement:
            return False
        changed = [
            i
            for i, (a, b) in enumerate(zip(before, after, strict=True))
            if ast.dump(a) != ast.dump(b)
        ]
        if len(changed) != 1:
            return False
        i = changed[0]
        a, b = before[i], after[i]
        if (
            not isinstance(a, ast.Assign)
            or not isinstance(b, ast.Assign)
            or len(a.targets) != 1
            or not isinstance(a.targets[0], ast.Name)
        ):
            return False
        old, new = _operation(a), _operation(b)
        if not old or not new:
            return False
        symbol = _symbol(old.func)
        target = _symbol(new.func)
        if (
            len(symbol) != 2
            or symbol[-1] != missing
            or len(target) != 2
            or target[0] != symbol[0]
            or target[1] == missing
        ):
            return False
        # Both calls must describe creation of the same resource. Never allow a
        # demonstrated write, lookup or deletion to be substituted for a factory.
        original = re.fullmatch(
            r"(?:get_or_)?(?:create|make|new|build)(?:_(\w+))?", missing
        )
        revised = re.fullmatch(r"(?:create|make|new|build)(?:_(\w+))?", target[1])
        if not original or not revised or original.group(1) != revised.group(1):
            return False
        awaited = isinstance(b.value, ast.Await)
        if awaited and not isinstance(a.value, ast.Await):
            b.value = new
        new.func.attr = missing
        if ast.dump(a) != ast.dump(b):
            return False
        instance = _ctor_before(before[:i], symbol[0])
        if not instance:
            return False
        origin, ctor = instance
        if (
            len(origin) < 2
            or origin[-1] != typename
            or not _seen_constructor(observed, origin, ctor, old.lineno)
        ):
            return False
        name = a.targets[0].id
        if any(
            isinstance(n, ast.Name) and n.id == name
            for stmt in before[:i]
            for n in ast.walk(stmt)
        ):
            return False
        if (
            sum(
                isinstance(n, ast.Attribute) and n.attr == missing
                for n in ast.walk(ast.parse(previous))
            )
            != 1
        ):
            return False
        return _consumed(
            before[i + 1 :] + [ast.parse(previous).body[-1]], name
        ) and _demonstrated(usage, origin, target[1], awaited)
    except (
        TypeError,
        ValueError,
        AttributeError,
        KeyError,
        RecursionError,
        SyntaxError,
        OverflowError,
        IndexError,
    ):
        return False


def _public_import(prior, symbol):
    """Resolve an explicit public alias, without consulting the target."""
    if not symbol:
        return None
    path = None
    for stmt in prior:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if getattr(stmt, "level", 0):
                return None
            for entry in stmt.names:
                if entry.name == "*":
                    return None
                item = _binding(type(stmt)(**{**vars(stmt), "names": [entry]}))
                if item.name == symbol[0]:
                    if path:
                        return None
                    path = (*item.path, *symbol[1:])
        elif not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr)) or any(
            (
                isinstance(node, ast.Name)
                and node.id == symbol[0]
                and isinstance(node.ctx, (ast.Store, ast.Del))
            )
            or (isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store))
            for node in ast.walk(stmt)
        ):
            return None
    return path if path and len(path) > 1 and _public(path) else None


def _constructor_usage(usage, path, keyword):
    # Only straight-line calls count. Comments, annotations, conditionals and
    # incomplete signatures (e.g. Settings(option=...)) are not demonstrations.
    for scope in _example_scopes(usage):
        bound = set()
        for i, stmt in enumerate(scope):
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                continue
            if not isinstance(stmt, (ast.Assign, ast.Expr)):
                break
            call = _operation(stmt)
            if call:
                candidates = [call, *call.args, *(k.value for k in call.keywords)]
                for child in candidates:
                    if not isinstance(child, ast.Call):
                        continue
                    symbol = _symbol(child.func)
                    if not symbol or _public_import(scope[:i], symbol) != path:
                        continue
                    for arg in child.keywords:
                        if arg.arg != keyword:
                            continue
                        if isinstance(arg.value, ast.Name) and arg.value.id in bound:
                            return True
                        if _plain_argument(arg.value) and not isinstance(
                            arg.value, ast.Name
                        ):
                            return True
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if _plain_argument(stmt.value) and not isinstance(
                            stmt.value, ast.Name
                        ):
                            bound.add(target.id)
                        else:
                            bound.discard(target.id)
    return False


def _plain_argument(expr):
    """Moving preparation before an expression must not reorder any operations."""
    if isinstance(expr, ast.Name):
        return True
    try:
        ast.literal_eval(expr)
    except (ValueError, TypeError):
        return False
    return not any(
        isinstance(n, ast.Call) or (isinstance(n, ast.Constant) and n.value is Ellipsis)
        for n in ast.walk(expr)
    )


def _before_argument_error(observed, lineno):
    import hashlib
    import json

    journal = observed.get("journal", {})
    events = journal.get("events")
    if (
        journal.get("complete") is not True
        or not isinstance(events, list)
        or journal.get("count") != len(events)
    ):
        return False
    digest = hashlib.sha256()
    for i, event in enumerate(events, 1):
        # Invalid keyword binding fails before entry into the Python method.
        if (
            event["seq"] != i
            or not 1 <= event["line"] < lineno
            or event["kind"] not in ("call", "construct")
        ):
            return False
        digest.update(
            json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
            + b"\n"
        )
    return digest.hexdigest() == journal.get("sha256")


def relocate_keyword(
    previous: str, program: str, observation: dict, usage: list[str]
) -> bool:
    """Require evidence for moving one rejected keyword into a fresh receiver.

    This only approves a retry. Inputs, operation and readouts are compared
    syntactically and the caller must independently retain the frozen oracle.
    """
    import re

    try:
        if (
            not isinstance(observation, dict)
            or observation.get("error") != "TypeError"
            or not isinstance(usage, list)
        ):
            return False
        match = re.fullmatch(
            r"(\w+)\.(\w+)\(\) got an unexpected keyword argument '(\w+)'",
            observation.get("detail", ""),
        )
        if not match or not _public(match.groups()):
            return False
        cls, method, keyword = match.groups()
        before, output, reserved = _items(previous)
        after, replacement, _ = _items(program)
        if output != replacement or len(after) != len(before) + 1:
            return False
        inserted = next(
            (
                i
                for i, stmt in enumerate(before)
                if ast.dump(stmt) != ast.dump(after[i])
            ),
            None,
        )
        if inserted is None:
            return False
        original = before[inserted]
        instance, invocation = after[inserted : inserted + 2]
        if (
            not isinstance(original, ast.Assign)
            or not isinstance(instance, ast.Assign)
            or len(instance.targets) != 1
            or not isinstance(instance.targets[0], ast.Name)
            or not isinstance(instance.value, ast.Call)
            or not isinstance(invocation, ast.Assign)
        ):
            return False
        alias = instance.targets[0].id
        if alias in reserved or alias in vars(builtins) or not _public([alias]):
            return False
        old, ctor, new = _operation(original), instance.value, _operation(invocation)
        if (
            not old
            or not new
            or not isinstance(old.func, ast.Attribute)
            or old.func.attr != method
        ):
            return False
        symbol = _symbol(old.func.value)
        origin = _public_import(before[:inserted], symbol)
        if (
            not origin
            or origin[-1] != cls
            or ast.dump(old.func.value) != ast.dump(ctor.func)
            or _symbol(new.func) != (alias, method)
            or not _before_argument_error(observation, old.lineno)
        ):
            return False
        # The message contains no source location; repeated candidates cannot
        # be disambiguated by simply picking one of them.
        matches = [
            call
            for call in ast.walk(ast.parse(previous))
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == method
            and any(k.arg == keyword for k in call.keywords)
        ]
        if len(matches) != 1:
            return False
        args = [*old.args, *(k.value for k in old.keywords)]
        if not all(_plain_argument(v) for v in args) or any(
            k.arg is None for k in old.keywords
        ):
            return False
        moved = [k for k in old.keywords if k.arg == keyword]
        if (
            len(moved) != 1
            or ctor.args
            or len(ctor.keywords) != 1
            or ast.dump(moved[0]) != ast.dump(ctor.keywords[0])
        ):
            return False
        if isinstance(moved[0].value, ast.Name):
            # A constructor must not receive another operation's observation
            # or a mutable argument still referenced by the frozen journey.
            name = moved[0].value.id
            refs = [
                n
                for n in ast.walk(ast.parse(previous))
                if isinstance(n, ast.Name) and n.id == name
            ]
            if len(refs) != 2 or not any(
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and stmt.targets[0].id == name
                and not isinstance(stmt.value, ast.Name)
                and _plain_argument(stmt.value)
                for stmt in before[:inserted]
            ):
                return False
        old.keywords.remove(moved[0])
        new.func.value = old.func.value
        after.pop(inserted)
        if any(ast.dump(a) != ast.dump(b) for a, b in zip(before, after, strict=True)):
            return False
        return _constructor_usage(usage, origin, keyword)
    except (
        TypeError,
        ValueError,
        SyntaxError,
        RecursionError,
        OverflowError,
        AttributeError,
        KeyError,
        IndexError,
    ):
        return False


def _extra_await_node(previous, observed):
    """Find the exact probe instruction that rejected an already returned value.

    Old journals show call entry only. They cannot distinguish an invalid await
    inside the method from an invalid await applied by its caller.
    """
    import hashlib
    import json

    def point(node):
        return (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)

    fields = ("line", "column", "end_line", "end_column")
    if (
        type(previous) is not str
        or type(observed) is not dict
        or observed.get("error") != "TypeError"
        or any(
            key in observed
            for key in (
                "value",
                "raw",
                "operation_error",
                "usage_shape",
                "missing_readouts",
            )
        )
    ):
        return None
    item = observed.get("await_error")
    history = observed.get("journal")
    if (
        type(item) is not dict
        or set(item)
        != {*fields, "seq", "returned_type", "program_sha256", "journal_sha256"}
        or type(history) is not dict
        or history.get("complete") is not True
        or type(history.get("count")) is not int
        or type(history.get("events")) is not list
        or not history["events"]
        or history["count"] != len(history["events"])
        or any(type(item[key]) is not int for key in (*fields, "seq"))
        or item["seq"] != history["count"]
        or item["program_sha256"] != hashlib.sha256(previous.encode()).hexdigest()
    ):
        return None
    kind = item["returned_type"]
    if kind not in (
        "list",
        "dict",
        "tuple",
        "set",
        "frozenset",
        "str",
        "bytes",
        "int",
        "bool",
        "float",
        "NoneType",
    ) or observed.get("detail") not in (
        f"object {kind} can't be used in 'await' expression",
        f"'{kind}' object can't be awaited",
    ):
        return None
    digest = hashlib.sha256()
    calls = {}
    location = tuple(item[key] for key in fields)
    for i, event in enumerate(history["events"], 1):
        if (
            type(event) is not dict
            or type(event["seq"]) is not int
            or event["seq"] != i
            or any(type(event[key]) is not int for key in fields)
            or event["kind"] not in ("call", "construct")
            or type(event["direct"]) is not bool
            or type(event["function"]) is not str
            or (tuple(event[key] for key in fields) == location) != (i == item["seq"])
        ):
            return None
        if event["kind"] == "call":
            calls[event["function"]] = event["line"]
        digest.update(
            json.dumps(
                event,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
            + b"\n"
        )
    last = history["events"][-1]
    if (
        last["kind"] != "call"
        or last["direct"] is not True
        or not digest.hexdigest() == item["journal_sha256"] == history.get("sha256")
        or observed.get("calls")
        != [{"function": name, "caller": n} for name, n in calls.items()]
    ):
        return None
    path, line, name = last["function"].split(":", 2)
    if (
        not path.endswith(".py")
        or path.startswith("/")
        or ".." in path.split("/")
        or not line.isdecimal()
        or int(line) <= 0
        or not _public(name.split("."))
    ):
        return None
    _items(previous)
    tree = ast.parse(previous)
    if any(
        isinstance(
            n,
            (
                ast.Lambda,
                ast.GeneratorExp,
                ast.ListComp,
                ast.DictComp,
                ast.SetComp,
                ast.NamedExpr,
                ast.Yield,
                ast.YieldFrom,
            ),
        )
        for n in ast.walk(tree)
    ):
        return None
    candidates = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Await)
        and isinstance(node.value, ast.Call)
        and point(node.value) == location
    ]
    if len(candidates) != 1:
        return None
    target = candidates[0]
    symbol = _symbol(target.value.func)
    if not symbol or symbol[-1] != name.split(".")[-1]:
        return None
    return tree, target


def redundant_await(previous: str, program: str, observed: dict) -> bool:
    """Allow one documented retry with only the failed await removed."""
    try:
        problem = _extra_await_node(previous, observed)
        if problem is None:
            return False
        tree, target = problem
        _items(program)

        class RemoveOne(ast.NodeTransformer):
            def visit_Await(self, node):
                return target.value if node is target else self.generic_visit(node)

        normalized = RemoveOne().visit(tree)
        return ast.dump(normalized) == ast.dump(ast.parse(program))
    except (
        TypeError,
        ValueError,
        SyntaxError,
        RecursionError,
        OverflowError,
        AttributeError,
        KeyError,
        IndexError,
    ):
        return False


def constructor_factory(
    previous: str, program: str, observed: dict, usage: list[str]
) -> bool:
    """Retry a failed zero-argument context constructor, never the business call.

    A factory name alone cannot prove its purpose. Require its exact public
    import and a documented use in the same slot of the same receiver method.
    The caller freezes the acceptance criteria and separately verifies results.
    """
    import re

    def assignment(stmt):
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            return stmt.targets[0].id
        return None

    def split(steps):
        first = next((i for i, s in enumerate(steps) if not _binding(s)), len(steps))
        if any(_binding(s) for s in steps[first:]):
            raise ValueError
        imports = [_binding(s).name for s in steps[:first]]
        if len(imports) != len(set(imports)):
            raise ValueError
        return steps[:first], steps[first:]

    def position(call, slot):
        if any(isinstance(a, ast.Starred) for a in call.args) or any(
            not k.arg for k in call.keywords
        ):
            return None
        if isinstance(slot, int):
            return call.args[slot] if slot < len(call.args) else None
        found = [k.value for k in call.keywords if k.arg == slot]
        return found[0] if len(found) == 1 else None

    def inline_change(left, right):
        """Identify the only replaced direct argument. Do not hoist the call."""
        old_call, new_call = _operation(left), _operation(right)
        if not old_call or not new_call:
            return None
        slots = [*range(len(old_call.args)), *(kw.arg for kw in old_call.keywords)]
        for slot in slots:
            a, b = position(old_call, slot), position(new_call, slot)
            if a is None or b is None:
                return None
            if ast.dump(a) == ast.dump(b):
                # No source location accompanies the TypeError. An earlier
                # call or assignment expression could have failed first.
                if not _plain_argument(a):
                    return None
                continue
            if not isinstance(a, ast.Call) or not isinstance(b, ast.Call):
                return None
            # Compare the entire assignment, including await, bindings, method,
            # all other arguments and their order, modulo this one callee.
            revised_symbol = b.func
            b.func = a.func
            same = ast.dump(left) == ast.dump(right)
            b.func = revised_symbol
            return (slot, a, b) if same else None
        return None

    def documented(receiver, method, slot, awaited, factory):
        for scope in _example_scopes(usage):
            for i, stmt in enumerate(scope):
                if not isinstance(stmt, (ast.Assign, ast.Expr, ast.AnnAssign)):
                    continue
                call = _operation(stmt)
                name = _symbol(call.func) if call else ()
                if (
                    len(name) != 2
                    or name[1] != method
                    or isinstance(stmt.value, ast.Await) != awaited
                ):
                    continue
                prior = scope[:i]
                instance = _ctor_before(prior, name[0])
                if not instance or instance[0] != receiver:
                    continue
                if any(
                    isinstance(n, (ast.Attribute, ast.Subscript))
                    and isinstance(n.ctx, ast.Store)
                    for step in prior
                    for n in ast.walk(step)
                ):
                    continue
                arg = position(call, slot)
                if isinstance(arg, ast.Name):
                    # Accept a direct, freshly assigned local as well as an
                    # inline factory. No aliasing, mutation or intervening use.
                    writes = [j for j, s in enumerate(prior) if assignment(s) == arg.id]
                    if len(writes) != 1:
                        continue
                    j = writes[0]
                    if any(
                        any(
                            n.id == arg.id
                            for n in ast.walk(s)
                            if isinstance(n, ast.Name)
                        )
                        or isinstance(s, (ast.Import, ast.ImportFrom))
                        for s in prior[j + 1 :]
                    ):
                        continue
                    arg = prior[j].value
                    prior = prior[:j]
                if (
                    isinstance(arg, ast.Call)
                    and not arg.args
                    and not arg.keywords
                    and _public_import(prior, _symbol(arg.func)) == factory
                ):
                    return True
        return False

    try:
        if (
            type(observed) is not dict
            or observed.get("error") != "TypeError"
            or {"raw", "value", "operation_error", "await_error", "usage_shape"}
            & observed.keys()
            or type(usage) is not list
        ):
            return False
        failure = re.fullmatch(
            r"(Session|Context)\.__init__\(\) missing 1 required positional argument: '(\w+)'",
            observed.get("detail", ""),
        )
        if not failure or _CONTEXT.get(failure[2]) != failure[1].lower():
            return False
        kind = failure[1].lower()
        prior, output, reserved = _items(previous)
        revised, updated, _ = _items(program)
        old_imports, before = split(prior)
        new_imports, after = split(revised)
        if output != updated or len(before) != len(after):
            return False
        changed = [
            i
            for i, (a, b) in enumerate(zip(before, after))
            if ast.dump(a) != ast.dump(b)
        ]
        if len(changed) != 1:
            return False
        i = changed[0]
        name = assignment(before[i])
        if not name or assignment(after[i]) != name:
            return False
        inline_slot = None
        if _CONTEXT.get(name) == kind:
            old, new = before[i].value, after[i].value
        else:
            change = inline_change(before[i], after[i])
            if not change:
                return False
            inline_slot, old, new = change
        if not all(
            isinstance(c, ast.Call) and not c.args and not c.keywords
            for c in (old, new)
        ):
            return False
        original, target = _symbol(old.func), _symbol(new.func)
        source = _public_import(old_imports + before[:i], original)
        factory = _public_import(new_imports + after[:i], target)
        boundary = before[i].lineno if inline_slot is not None else old.lineno
        if (
            not source
            or source[-1] != failure[1]
            or not factory
            or factory[0] != source[0]
            or any(
                _binding(s).path[-1] == failure[1] and _binding(s).name != original[0]
                for s in old_imports
            )
            or not _before_argument_error(observed, boundary)
        ):
            return False
        tree = ast.parse(previous)
        refs = [n for n in ast.walk(tree) if isinstance(n, ast.Name)]
        if (
            inline_slot is None
            and sum(n.id == name for n in refs) != 2
            or len(original) == 1
            and sum(n.id == original[0] for n in refs) != 1
            or any(_binding(s).name == name for s in old_imports)
            or sum(
                _symbol(n.func)[-1:] in ((failure[1],), original[-1:])
                for n in ast.walk(tree)
                if isinstance(n, ast.Call)
            )
            != 1
        ):
            return False
        # Imports may add exactly the factory and drop only the obsolete class.
        # Retain the import form, order and aliases for every other symbol.
        retained = [ast.dump(s) for s in new_imports]
        old_names = {_binding(s).name for s in old_imports}
        if target[0] not in old_names:
            if len(target) != 1 or target[0] in reserved or target[0] in vars(builtins):
                return False
            retained = [
                ast.dump(s)
                for s in new_imports
                if _binding(s).name != target[0] or not isinstance(s, ast.ImportFrom)
            ]
        if retained != [ast.dump(s) for s in old_imports] and (
            len(original) != 1
            or retained
            != [ast.dump(s) for s in old_imports if _binding(s).name != original[0]]
        ):
            return False
        for j in [i] if inline_slot is not None else range(i + 1, len(before)):
            stmt = before[j]
            result = assignment(stmt)
            call = _operation(stmt)
            method = _symbol(call.func) if call else ()
            if not result or len(method) != 2:
                continue
            slot = inline_slot
            if slot is None:
                slots = [
                    k
                    for k, arg in enumerate(call.args)
                    if isinstance(arg, ast.Name) and arg.id == name
                ] + [
                    k.arg
                    for k in call.keywords
                    if isinstance(k.value, ast.Name) and k.value.id == name
                ]
                if len(slots) != 1 or position(call, slots[0]) is None:
                    continue
                slot = slots[0]
            # A sole or leading positional argument could be the operation's
            # payload. Require an explicit context keyword or a later slot.
            if slot == 0 or isinstance(slot, str) and _CONTEXT.get(slot) != kind:
                return False
            if any(
                isinstance(n, (ast.Attribute, ast.Subscript))
                and isinstance(n.ctx, ast.Store)
                for step in before[:j]
                for n in ast.walk(step)
            ):
                return False
            # A mere input to an unrelated unobserved call is insufficient.
            if not any(
                isinstance(n, ast.Name) and n.id == result
                for n in ast.walk(tree.body[-1])
            ) or any(
                isinstance(n, ast.Name)
                and n.id == result
                and isinstance(n.ctx, ast.Store)
                for s in before[j + 1 :]
                for n in ast.walk(s)
            ):
                return False
            instance = _ctor_before(old_imports + before[:j], method[0])
            if not instance:
                return False
            receiver, ctor = instance
            label = re.sub(r"(?<!^)(?=[A-Z])", "_", receiver[-1]).lower()
            if (
                receiver[0] != source[0]
                or factory[:-1] not in (receiver[:-1], source[:-1])
                or not re.fullmatch(
                    rf"(?:create|new|make|build)_(?:{re.escape(label)}_)?{kind}",
                    factory[-1],
                )
                or not _seen_constructor(observed, receiver, ctor, boundary)
            ):
                return False
            return documented(
                receiver, method[1], slot, isinstance(stmt.value, ast.Await), factory
            )
        return False
    except (
        TypeError,
        ValueError,
        SyntaxError,
        RecursionError,
        OverflowError,
        AttributeError,
        KeyError,
        IndexError,
    ):
        return False


def unsupported_option(previous, program, observed, signatures, objective):
    """Recognize one version-gated *optional* modifier, never a changed operand.

    The failing guest must have reached the exact call. Require positive evidence
    for the parameter, the version failure, and independent unchanged inputs.
    No values are synthesized and no rejected result can be "repaired".
    """
    import hashlib
    import json
    import re

    if (
        not objective
        or not signatures
        or observed.get("error")
        not in {"ValueError", "NotImplementedError", "RuntimeError", "TypeError"}
        or {"value", "raw", "operation_error"}.intersection(observed)
    ):
        return False
    detail = observed.get("detail", "")
    if not (
        re.search(
            r"(?i)\b(?:only (?:supported|available)|requires?|not supported|unsupported)\b",
            detail,
        )
        and re.search(r"\b\d+\.\d+\b", detail)
    ):
        return False
    receipt = observed.get("journal") or {}
    events = receipt.get("events") or []
    if not (
        events
        and receipt.get("complete") is True
        and receipt.get("count") == len(events)
    ):
        return False
    h = hashlib.sha256()
    for i, e in enumerate(events, 1):
        if e.get("seq") != i:
            return False
        h.update(
            (
                json.dumps(
                    e,
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                + "\n"
            ).encode()
        )
    if h.hexdigest() != receipt.get("sha256"):
        return False
    event = events[-1]
    if event.get("kind") != "call" or event.get("direct") is not True:
        return False
    tree = ast.parse(previous)
    point = tuple(event.get(k) for k in ("line", "column", "end_line", "end_column"))
    hits = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and (n.lineno, n.col_offset, n.end_lineno, n.end_col_offset) == point
    ]
    if len(hits) != 1 or not isinstance(hits[0].func, ast.Attribute):
        return False
    op = hits[0]
    method = event.get("function", "").rsplit(":", 1)[-1]
    if not method.endswith("." + op.func.attr) or not (op.args or len(op.keywords) > 1):
        return False
    sig = [s for s in signatures.splitlines() if s.startswith(method + "(")]
    if len(sig) != 1 or any(v.arg is None for v in op.keywords):
        return False
    target = ast.dump(ast.parse(program))
    for i, v in enumerate(op.keywords):
        if not (isinstance(v.value, ast.Constant) and v.value.value is True):
            continue
        name = v.arg
        if (
            not re.search(r"[(,]\s*" + re.escape(name) + r"=\.\.\.(?=[,)])", sig[0])
            or not re.search(r"(?i)\b" + re.escape(name) + r"\b", detail)
            or name.lower() in objective.lower()
        ):
            continue
        del op.keywords[i]
        if ast.dump(tree) == target:
            return True
        op.keywords.insert(i, v)
    return False


def initialization_choices(program, observed, usage, packages):
    """Explain which exact documented setup steps the current evidence supports."""
    options = []
    if not observed.get("error"):
        return options
    try:
        before = ast.parse(program).body
        candidates = {}
        for body in _example_scopes(usage):
            for i, node in enumerate(body):
                if not i or not isinstance(node, ast.Expr):
                    continue
                call = _operation(node)
                path = _symbol(call.func) if call else ()
                if len(path) != 2 or call.args or call.keywords:
                    continue
                found = _ctor_before(body[:i], path[0])
                if found and found[1] is getattr(body[i-1], "value", None):
                    candidates.setdefault(found[0], set()).add((path[1], isinstance(node.value, ast.Await)))
        for i, node in enumerate(before):
            if not (isinstance(node, ast.Assign) and len(node.targets)==1
                    and isinstance(node.targets[0], ast.Name)):
                continue
            name = node.targets[0].id
            origin = _ctor_before(before[:i+1], name)
            if not origin:
                continue
            for method, waited in sorted(candidates.get(origin[0], set())):
                text = ("await " if waited else "") + name + "." + method + "()"
                added = ast.parse(text).body
                new = ast.unparse(ast.Module(body=before[:i+1]+added+before[i+1:], type_ignores=[]))
                if lifecycle_repair(program,new,observed,usage,packages):
                    options.append(dict(after=node.end_lineno, statement=text))
    except (TypeError, ValueError, KeyError, RecursionError, SyntaxError, AttributeError):
        return []
    return options


def move_read_selector(previous, program, observed, checks):
    """Move an unbindable final field selector to the result of that same read.

    Do not allow write parameters or arbitrary options to disappear. A prior
    call must have supplied the same object, key and expected value. The
    operation cannot have run, and the final check must be on this value.
    """
    import re

    if (observed.get("error") != "TypeError" or {"value","raw","operation_error"} & observed.keys()
            or len(checks) != 1 or checks[0].get("op") != "eq" or "expected" not in checks[0]
            or {"right","field","format"} & checks[0].keys()):
        return False
    try:
        old, new = ast.parse(previous).body, ast.parse(program).body
        if len(old)<4 or len(old)!=len(new) or any(
            ast.dump(a)!=ast.dump(b) for a,b in zip(old[:-2],new[:-2],strict=True)
        ):
            return False
        before = old[-2]
        if not (isinstance(before, ast.Assign) and len(before.targets)==1
                and isinstance(before.targets[0], ast.Name)):
            return False
        var = before.targets[0].id
        call = _operation(before)
        path = _symbol(call.func) if call else ()
        if (len(path)!=2 or not re.match(r"^(?:get|read|fetch|lookup)(?:_|[A-Z]|$)",path[1])
                or call.keywords or len(call.args)<2
                or not all(isinstance(n, ast.Constant) and type(n.value) in (str,int) for n in call.args)):
            return False
        key = call.args[-1]
        if (type(key.value) is not str or not key.value.isidentifier() or key.value.startswith("_")
                or not _before_argument_error(observed, before.lineno)):
            return False
        instance = _ctor_before(old[:-2],path[0])
        if not instance or not _seen_constructor(observed, instance[0], instance[1], before.lineno):
            return False
        method = instance[0][-1] + "." + path[1]
        if observed.get("detail") != (
            f"{method}() takes {len(call.args)} positional arguments but {len(call.args)+1} were given"
        ):
            return False
        write = _operation(old[-3])
        dest = _symbol(write.func) if write else ()
        if (not isinstance(old[-3], ast.Expr) or len(dest)!=2 or dest[0]!=path[0]
                or not re.match(r"^(?:set|write|put|save)(?:_|[A-Z]|$)",dest[1])
                or write.keywords or len(write.args)!=len(call.args)+1
                or any(ast.dump(a)!=ast.dump(b) for a,b in zip(write.args[:-1],call.args,strict=True))
                or not isinstance(write.args[-1],ast.Constant)
                or type(write.args[-1].value) is not type(checks[0]["expected"])
                or write.args[-1].value!=checks[0]["expected"]):
            return False
        if not any(e.get("direct") and e["kind"]=="call" and e["line"]==write.lineno
                and e.get("function","").endswith(":"+instance[0][-1]+"."+dest[1])
                for e in observed["journal"]["events"]):
            return False
        final=old[-1].value
        if not (isinstance(final,ast.Dict) and len(final.values)==1
                and isinstance(final.keys[0],ast.Constant) and final.keys[0].value==checks[0]["left"]
                and isinstance(final.values[0],ast.Name) and final.values[0].id==var):
            return False
        call.args.pop()
        # Exact projection in the final read or at its assignment.
        if ast.dump(before)==ast.dump(new[-2]):
            final.values[0]=ast.Subscript(value=final.values[0],slice=key,ctx=ast.Load())
        else:
            before.value=ast.Subscript(value=before.value,slice=key,ctx=ast.Load())
        return ast.dump(before)==ast.dump(new[-2]) and ast.dump(old[-1])==ast.dump(new[-1])
    except (AttributeError,IndexError,TypeError,ValueError,KeyError,RecursionError,SyntaxError):
        return False
