"""Public return paths in documentation. Do not evaluate examples or read their answers."""

from __future__ import annotations

import ast
import re
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock

from ..verifyagent.schema import digest
from . import harness_coverage as coverage
from . import harness_tools as tools

_PRIVATE = re.compile(
    r"password|passwd|secret|token|cookie|auth(?:orization)?|api[_]?key|private|"
    r"credential|accesskey|bearer|signature|sessionid|personal|email|phone|passphrase|pwd|csrf|"
    r"expected|verdict|assert|[a-f0-9]{16}|[0-9]{8}",
    re.IGNORECASE,
)
_INDIRECT = {
    "eval",
    "exec",
    "getattr",
    "setattr",
    "delattr",
    "vars",
    "globals",
    "locals",
    "__import__",
    "compile",
    "open",
    "breakpoint",
}
# Only the model's advisory context is bounded. All eligible plans are considered.
_CONTEXT = 480


def _public(name):
    return (
        isinstance(name, str)
        and name.isascii()
        and tools._public_hint(name)
        and not _PRIVATE.search(name.replace("_", ""))
    )


@dataclass(frozen=True)
class _Ref:
    # None means an imported symbol, () is the direct result of a call.
    operation: str
    fields: tuple[str, ...] | None = None


def _analyze(code, execution=None):
    """Resolve straight-line aliases. Never join names across code samples."""
    if not isinstance(code, str):
        return set(), set()
    calls, reads = set(), set()
    try:
        tree = ast.parse(code)
        if execution is not None and digest(ast.dump(tree)) != execution:
            return set(), set()
        # Do not leak input values used as dictionary keys in the example.
        custom = set()
        # Declarations do not participate in this straight-line data flow.
        top = [
            stmt
            for stmt in tree.body
            if not isinstance(
                stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            )
        ]
        for node in (node for stmt in top for node in ast.walk(stmt)):
            if isinstance(node, ast.Dict):
                keys = node.keys
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                keys = [node.value]
            elif isinstance(node, ast.Call) and not (
                isinstance(node.func, ast.Attribute) and node.func.attr == "get"
            ):
                keys = [*node.args, *(kw.value for kw in node.keywords)]
                if isinstance(node.func, ast.Name) and node.func.id == "dict":
                    custom.update(kw.arg for kw in node.keywords if kw.arg)
            else:
                continue
            custom.update(
                k.value
                for k in keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            )

        env = {}
        body = tree.body

        def ref(node):
            if isinstance(node, ast.Name):
                return env.get(node.id)
            if isinstance(node, ast.Await):
                return ref(node.value)
            if isinstance(node, ast.Attribute) and _public(node.attr):
                base = ref(node.value)
                if base is None:
                    return None
                if base.fields is None:
                    return _Ref(base.operation + "." + node.attr)
                return _Ref(base.operation, (*base.fields, "." + node.attr))
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                base = ref(node.value)
                key = node.slice.value
                if base and base.fields is not None and _public(key):
                    return _Ref(base.operation, (*base.fields, f"[{key!r}]"))
            if isinstance(node, ast.Call):
                name = ref(node.func)
                if not name:
                    return None
                if name == _Ref("asyncio.run") and len(node.args) == 1:
                    return ref(node.args[0])
                if name.fields is None:
                    operation = name.operation
                elif (
                    len(name.fields) == 1
                    and name.fields[0].startswith(".")
                    and (name.operation.split(".")[-1][:1].isupper())
                ):
                    operation = name.operation + name.fields[0]
                elif (
                    name.fields
                    and name.fields[-1] == ".get"
                    and not node.keywords
                    and len(node.args) in (1, 2)
                    and isinstance(node.args[0], ast.Constant)
                    and _public(node.args[0].value)
                ):
                    return _Ref(
                        name.operation,
                        (*name.fields[:-1], f".get({node.args[0].value!r})"),
                    )
                else:
                    return None
                calls.add(operation)
                return _Ref(operation, ())
            return None

        def see(node):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and (node.func.id == "print" and "print" not in env)
            ):
                for arg in node.args:
                    see(arg)
            elif isinstance(node, ast.JoinedStr):
                for value in node.values:
                    if isinstance(value, ast.FormattedValue):
                        see(value.value)
            elif isinstance(node, (ast.Tuple, ast.List)):
                for arg in node.elts:
                    see(arg)
            else:
                item = ref(node)
                if (
                    not item
                    or not item.fields
                    or item.operation.split(".")[-1][0].isupper()
                ):
                    return
                parts = []
                for step in item.fields:
                    keys = re.findall(r"'([^']+)'", step)
                    if (keys and keys[0] in custom) or step[1:] in custom:
                        break
                    parts.append(step)
                if parts and len(parts) <= 5:
                    reads.add((item.operation, tuple(parts)))

        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                env[stmt.name] = None
                continue
            if not isinstance(
                stmt, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign, ast.Expr)
            ):
                raise TypeError
            if any(
                isinstance(
                    n,
                    (
                        ast.Compare,
                        ast.IfExp,
                        ast.BoolOp,
                        ast.NamedExpr,
                        ast.Lambda,
                        ast.comprehension,
                        ast.Yield,
                        ast.YieldFrom,
                    ),
                )
                or isinstance(n, ast.Name)
                and n.id in _INDIRECT
                for n in ast.walk(stmt)
            ):
                raise ValueError
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for item in stmt.names:
                    if item.name == "*" or getattr(stmt, "level", 0):
                        raise ValueError
                    binding = item.asname or item.name.partition(".")[0]
                    full = (
                        f"{stmt.module}.{item.name}"
                        if isinstance(stmt, ast.ImportFrom)
                        else item.name
                        if item.asname
                        else binding
                    )
                    env[binding] = (
                        _Ref(full) if all(map(_public, full.split("."))) else None
                    )
                continue

            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                value = ref(stmt.value)
                if stmt is body[-1] and value and value.fields:
                    see(stmt.value)
                for target in (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                ):
                    if not isinstance(target, ast.Name):
                        raise TypeError
                    env[target.id] = value
            else:
                see(stmt.value)
    except (SyntaxError, RecursionError, ValueError, TypeError, OverflowError):
        return set(), set()
    return calls, reads


# The same example is considered for many packets. Keep only short public
# access paths in the cache, never source code, inputs, literals or ASTs.
_CACHE = OrderedDict()
_LOCK = Lock()


def _readouts(code, execution):
    if execution is not None and not (
        isinstance(execution, str) and re.fullmatch("[a-f0-9]{64}", execution)
    ):
        return ()
    try:
        key = sha256(code.encode()).digest(), execution
    except UnicodeError:
        return ()
    with _LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    if (
        coverage.external(code)
        or tools.SECRET.search(code)
        or tools.clean(code) != code
    ):
        return ()
    paths = frozenset(_analyze(code, execution)[1])
    with _LOCK:
        _CACHE[key] = paths
        if len(_CACHE) > 512:
            _CACHE.popitem(last=False)
    return paths


def _eligible(page):
    """Only fully bound calls or signatures from the current page can nominate an API."""
    targets = set()
    for sample in [
        *page.get("usage", []),
        *(s.get("usage") for s in page.get("usage_paths", [])),
    ]:
        targets.update(_analyze(sample)[0])
    signatures = set()
    # The signature reader reorders declarations. A short name is only
    # unambiguous when the entire page has exactly one owner for it.
    owners = defaultdict(set)
    lines = (page.get("signatures") or "").splitlines()
    for line in lines:
        match = re.fullmatch(r"from ([\w.]+) import (\w+)", line)
        if match:
            owners[match[2]].add(match[1] + "." + match[2])
    for line in lines:
        match = re.match(r"(?:await )?(\w+)(?:\.(\w+))?\(", line)
        if match and len(owners[match[1]]) == 1:
            (owner,) = owners[match[1]]
            signatures.add(owner + ("." + match[2] if match[2] else ""))
    return targets, signatures


def hints(page, plans) -> list[str]:
    """Preserve the literal access syntax used in previous packets."""
    return _hints(page, plans, scoped=False)


def scoped_hints(page, plans) -> list[str]:
    """Offer read locations, never a key inferred from another configuration."""
    return _hints(page, plans, scoped=True)


def _scope(weights):
    # Key equality or frequency says nothing about branch applicability. Never
    # promote a sample's mapping key to a contract, even in the same document.
    roots = Counter()
    keyed = set()
    for (op, fields), weight in weights.items():
        for index, field in enumerate(fields):
            if field.startswith(("[", ".get(")):
                fields = fields[:index]
                keyed.add((op, fields))
                break
        roots[op, fields] += weight

    # Group by full operation identity and exact AST steps, not textual prefixes.
    # An empty prefix only describes mapping access. It must not hide unrelated
    # public attributes or yield a suggestion to compare the whole response.
    result = Counter()
    containers = set()
    mappings = set()
    for (op, fields), weight in roots.items():
        prefix = next(
            (fields[:i] for i in range(1, len(fields)) if (op, fields[:i]) in roots),
            fields,
        )
        result[op, prefix] += weight
        if prefix != fields:
            containers.add((op, prefix))
        elif (op, fields) in keyed:
            mappings.add((op, prefix))
    return result, containers, mappings


def _hints(page, plans, *, scoped):
    topic = page.get("topic")
    if (
        not isinstance(topic, str)
        or not topic
        or topic.split(".")[0] not in page.get("packages", [])
    ):
        return []
    calls, signatures = _eligible(page)
    known = {x for x in calls | signatures if x.startswith(topic + ".")}
    if not known:
        return []
    docs = {
        r.get("path"): r.get("sha256") for r in page.get("sources", []) if r.get("path")
    }
    weights = Counter()
    for plan in plans:
        if not isinstance(plan, dict):
            continue
        goal = plan.get("goal") or {}
        source = plan.get("source") or {}
        if not isinstance(goal, dict) or not isinstance(source, dict):
            continue
        path = source.get("path")
        if (
            not isinstance(path, str)
            or not re.search(r"(?i)\.(mdx?|txt|rst|adoc)$", path)
            or ".." in path.split("/")
            or path.startswith("/")
        ):
            continue
        if path in docs and docs[path] and source.get("sha256") != docs[path]:
            continue
        if not isinstance(goal.get("topic", topic), str) or not (
            goal.get("topic", topic) + "."
        ).startswith(topic + "."):
            continue
        code = plan.get("program")
        if not isinstance(code, str):
            continue
        for op, fields in _readouts(code, goal.get("execution")):
            if op in known:
                weights[(op, fields)] += 1 + 2 * (path in docs)
    containers = mappings = ()
    if scoped:
        weights, containers, mappings = _scope(weights)
    lines = []
    for (op, fields), _ in sorted(
        weights.items(),
        key=lambda pair: (pair[0][0] not in calls, -pair[1], -len(pair[0][1]), pair[0]),
    ):
        if not fields:
            line = f"{op} → 示例按键取值，按当前配置核对键名，区分缺键与空值"
        else:
            line = f"{op} → out{''.join(fields)}"
            if (op, fields) in mappings:
                line += "（示例取值入口，按当前配置核对键名，区分缺键与空值）"
            elif (op, fields) in containers:
                line += "（示例取值入口，按当前配置核对具体字段）"
        if tools.clean(line) != line or tools.SECRET.search(line):
            continue
        if sum(map(len, lines)) + len(line) + 4 * (1 + len(lines)) <= _CONTEXT:
            lines.append(line)
    return lines
