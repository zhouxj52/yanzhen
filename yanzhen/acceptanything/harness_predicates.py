"""Pure, independently replayable checks over JSON evidence.

This module is copied into the offline reviewer. It must neither import the
target nor invoke a model. A control is a synthetic value, never an observation.
"""

from __future__ import annotations

import ast
import json
import math
import operator
from collections import defaultdict

GUIDE = """checks 是非空数组。一项示例 {"left":"saved","op":"eq","expected":"sample","line":3}。left 必须是最终字典键。右侧为 expected（文档约定的 JSON 值）或 right（另一键）二选一。line 为所据文档正整数行号。op 可用 eq、ne、contains、not_contains、has_key、lacks_key、prefix、gt、gte、lt、lte、once（字符串或列表中某项恰好出现一次，用于重复插入及去重，expected 为该项）、length（长度等于）。对象顶层键存在或缺失用 has_key 或 lacks_key，expected 为非空键名。验证文本请先提取实际字段，不能在整个对象中查找文本。对象 contains 配非空对象检查所有顶层键及完整值，嵌套值类型严格一致，如 {"left":"record","op":"contains","expected":{"active":true},"line":4}。对象 not_contains 只接收一个键值对。对象子集优先用 expected，动态 right 须以独立 eq 确定其完整值。数组 contains 按完整元素匹配。读取左侧顶层字段时同时填 format（json 或 yaml，后者读文件头）和 field。动态相等须另有独立检查约束其中一侧，排除双方同时返回空值。两个读数相等且符合 prefix，仍可能只剩前缀。原文要求后缀非空时，用 ne 排除仅含前缀的值。原文规定完整值或固定长度时，用 eq 或 length 核对。仅约定前缀时，不要自行要求后缀非空。禁止拿观测值倒推预期。"""
_NUMERIC = {
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
}
_OPS = set(_NUMERIC) | {
    "eq",
    "ne",
    "contains",
    "not_contains",
    "has_key",
    "lacks_key",
    "prefix",
    "length",
    "once",
}
_FIELDS = {"left", "op", "line", "expected", "right", "field", "format"}


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _name(x):
    return type(x) is str and bool(x.strip())


def _number(v):
    return type(v) is int or type(v) is float and math.isfinite(v)


def _json(v):
    if v is None or type(v) in (str, bool) or _number(v):
        return True
    if type(v) is dict:
        return all(type(k) is str and _json(x) for k, x in v.items())
    return type(v) is list and all(_json(x) for x in v)


def _expected(op, value):
    _require(_json(value), "判断值必须是有限 JSON 值")
    if op in _NUMERIC:
        _require(_number(value), "大小比较需要有限数字")
    if op == "length":
        _require(type(value) is int and value >= 0, "长度必须为非负整数")
    if op == "prefix":
        _require(type(value) is str and value, "前缀必须是非空字符串")
    if op in ("has_key", "lacks_key"):
        _require(_name(value), "对象键必须是非空字符串")


def validate(checks, keys):
    """Validate before dispatch. The caller binds line numbers to reviewed sources."""
    _require(type(checks) is list and checks, "缺少检查规则")
    try:
        keys = set(keys)
    except TypeError as e:
        raise ValueError("无法确认观测键") from e
    for rule in checks:
        _require(type(rule) is dict and not set(rule) - _FIELDS, "检查规则含未知参数")
        line = rule.get("line")
        _require(type(line) is int and line > 0, "缺少文档依据行号")
        op = rule.get("op")
        _require(_name(op) and op in _OPS, "不支持的比较操作")
        _require(
            ("expected" in rule) != ("right" in rule), "expected 和 right 必须二选一"
        )
        for side in ("left", "right") if "right" in rule else ("left",):
            _require(
                _name(rule.get(side)) and rule[side] in keys, f"{side} 必须引用观测键"
            )
        _require(rule["left"] != rule.get("right"), "不能将同一读数与自身比较")
        if "format" in rule or "field" in rule:
            _require(
                rule.get("format") in ("json", "yaml") and _name(rule.get("field")),
                "字段和格式必须同时指定",
            )
        if "expected" in rule:
            try:
                _expected(op, rule["expected"])
            except RecursionError as e:
                raise ValueError("判断值无法序列化") from e


def fixed_inputs(program):
    """Resolve literal inputs in a straight-line program without executing it.

    Include immutable aliases and ordinary JSON containers. Recheck their
    complete runtime value against this snapshot so in-place mutation cannot
    rewrite the reference. Do not infer expected values from target calls.
    """
    body = ast.parse(program).body
    if (
        not body
        or not isinstance(body[-1], ast.Expr)
        or not isinstance(body[-1].value, ast.Dict)
    ):
        return {}
    unknown = object()
    env = {}

    def literal(node):
        if isinstance(node, ast.Name):
            return env.get(node.id, unknown)
        if isinstance(node, ast.Constant):
            return node.value if _json(node.value) else unknown
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, (ast.UAdd, ast.USub))
            and isinstance(node.operand, ast.Constant)
            and _number(node.operand.value)
        ):
            return (
                -node.operand.value
                if isinstance(node.op, ast.USub)
                else node.operand.value
            )
        if isinstance(node, ast.Subscript):
            container = literal(node.value)
            key = literal(node.slice)
            if type(container) is dict and type(key) is str:
                return container.get(key, unknown)
            if (
                type(container) in (str, list)
                and type(key) is int
                and -len(container) <= key < len(container)
            ):
                return container[key]
            return unknown
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "len"
            and "len" not in env
            and len(node.args) == 1
            and not node.keywords
        ):
            value = literal(node.args[0])
            return len(value) if type(value) in (list, dict, str) else unknown
        if isinstance(node, (ast.List, ast.Tuple)):
            value = [literal(n) for n in node.elts]
            return value if all(v is not unknown for v in value) else unknown
        if isinstance(node, ast.Dict):
            result = {}
            for k, v in zip(node.keys, node.values):
                key = literal(k)
                item = literal(v)
                if type(key) is not str or key in result or item is unknown:
                    return unknown
                result[key] = item
            return result
        return unknown

    for statement in body[:-1]:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            for x in statement.names:
                env[x.asname or x.name.split(".")[0]] = unknown
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            value = literal(statement.value)
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            for dst in targets:
                if isinstance(dst, ast.Name):
                    env[dst.id] = value
                elif (
                    isinstance(dst, (ast.Tuple, ast.List))
                    and type(value) is list
                    and len(dst.elts) == len(value)
                    and all(isinstance(i, ast.Name) for i in dst.elts)
                ):
                    for binding, fixed in zip(dst.elts, value):
                        env[binding.id] = fixed
                else:
                    for n in ast.walk(dst):
                        if isinstance(n, ast.Name):
                            env[n.id] = unknown
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # An undecorated callback declaration binds a name. Independent
            # literals following it are still fixed; earlier aliases are not
            # needed. Never interpret its body, annotations or defaults.
            if statement.decorator_list or any(
                isinstance(n, (ast.Global, ast.Nonlocal, ast.NamedExpr))
                for n in ast.walk(statement)
            ):
                return {}
            env.clear()
            env["len"] = unknown
            env[statement.name] = unknown
        elif not isinstance(statement, ast.Expr):
            return {}
    output = body[-1].value
    return {
        k.value: x
        for k, v in zip(output.keys, output.values)
        if isinstance(k, ast.Constant)
        and _name(k.value)
        and (x := literal(v)) is not unknown
    }


def _components(graph):
    seen = set()
    for root in graph:
        if root in seen:
            continue
        connected = set()
        todo = [root]
        while todo:
            key = todo.pop()
            if key not in connected:
                connected.add(key)
                todo.extend(graph[key] - connected)
        seen.update(connected)
        yield connected


def plan_gaps(checks, frozen=None):
    """Find equality-only groups that cannot reject any shared error."""
    frozen = frozen or {}
    graph = defaultdict(set)
    supported = set()
    messages = []
    for rule in checks:
        left = _probe(rule)
        if rule["left"] in frozen:
            messages.append(f"{rule['left']} 是固定输入，请读取实际操作结果")
        if "right" in rule:
            right = (rule["right"], None, None)
            if rule["right"] in frozen:
                try:
                    _expected(rule["op"], frozen[rule["right"]])
                except ValueError as exc:
                    messages.append(str(exc))
                supported.add(left)
            elif rule["op"] == "eq":
                graph[left].add(right)
                graph[right].add(left)
            else:
                supported.update([left, right])
        else:
            supported.add(left)
    for group in _components(graph):
        if not group & supported:
            names = "、".join(sorted({k[0] for k in group}))
            messages.append(
                f"{names} 只验证彼此相等，无法排除两侧同时出错。请按原文补充独立检查。"
            )
    return messages


def _pairs(items):
    obj = {}
    for k, v in items:
        _require(type(k) is str and k not in obj, "字段名重复或类型不明")
        obj[k] = v
    return obj


def _frontmatter(text):
    import yaml

    class Unique(yaml.SafeLoader):
        def compose_node(self, parent, index):
            _require(
                not self.check_event(yaml.AliasEvent), "不能用 YAML 引用代替实际字段"
            )
            node = super().compose_node(parent, index)
            _require(
                node.tag
                in {
                    "tag:yaml.org,2002:" + kind
                    for kind in ("map", "seq", "null", "bool", "str", "int", "float")
                },
                "不支持该 YAML 类型",
            )
            return node

        def construct_mapping(self, node, deep=False):
            return _pairs(self.construct_pairs(node, deep))

    lines = text.splitlines()
    _require(
        lines and lines[0] == "---" and "---" in lines[1:], "缺少完整的 YAML 文件头"
    )
    try:
        return yaml.load("\n".join(lines[1 : lines.index("---", 1)]), Loader=Unique)
    except (
        yaml.YAMLError,
        KeyError,
        IndexError,
        ValueError,
        TypeError,
        OverflowError,
    ) as e:
        raise ValueError("YAML 文件头解析失败") from e


def _read(rule, raw):
    if "format" not in rule:
        return raw
    if rule["format"] == "yaml":
        _require(type(raw) is str, "YAML 文件头需要原文")
        obj = _frontmatter(raw)
    elif type(raw) is str:
        obj = json.loads(raw, object_pairs_hook=_pairs)
    else:
        obj = raw
    _require(
        type(obj) is dict and _json(obj) and rule["field"] in obj,
        "缺少可核对的顶层字段",
    )
    return obj[rule["field"]]


def _same(a, b):
    # Match verifyagent.oracle.same, including nested boolean vs integer.
    if type(a) is not type(b):
        return False
    if type(a) is list:
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if type(a) is dict:
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return a == b


def _compare(op, a, b, *, mapping_subsets=True, explicit_keys=False):
    _expected(op, b)
    _require(_json(a), "读数不是有限 JSON 值")
    if op in ("eq", "ne"):
        return _same(a, b) == (op == "eq")
    if op == "once":
        if type(a) is list:
            return sum(_same(item, b) for item in a) == 1
        _require(
            type(a) is str and type(b) is str and bool(b),
            "出现次数判断需要列表元素或非空文本",
        )
        return a.count(b) == 1
    if op == "prefix":
        _require(type(a) is str, "前缀检查需要文本")
        return a.startswith(b)
    if op in _NUMERIC:
        _require(_number(a), "大小比较需要有限数字")
        return _NUMERIC[op](a, b)
    if op == "length":
        _require(type(a) in (dict, list, str), "需要可计算长度的读数")
        return len(a) == b
    if op in ("has_key", "lacks_key"):
        _require(type(a) is dict, "仅对象可检查顶层键")
        return (b in a) == (op == "has_key")
    if type(a) is list:
        match = any(_same(item, b) for item in a)
    elif mapping_subsets and type(a) is dict and type(b) is dict:
        # Only the outer object may have additional fields. Nested objects
        # and arrays are values, not recursively weakened constraints.
        _require(b and all(_name(k) for k in b), "对象子集须指定非空键及对应的值")
        _require(
            op == "contains" or len(b) == 1,
            "对象 not_contains 请每项只指定一个键值对，避免混淆部分和全部缺失",
        )
        match = all(k in a and _same(a[k], value) for k, value in b.items())
    else:
        _require(
            not (explicit_keys and type(a) is dict and type(b) is str),
            "对象与文本的包含关系不明确。检查顶层键请用 has_key 或 lacks_key，验证文本请先读取实际字段",
        )
        _require(
            type(a) in (str, dict) and type(b) is str, "包含检查需要数组、对象键或文本"
        )
        _require(type(a) is dict or b, "空字符串不能证明包含关系")
        match = b in a
    return match == (op == "contains")


def _different(value):
    if type(value) is bool:
        return not value
    if type(value) in (int, float):
        return 0 if value else 1
    if type(value) is str:
        return "" if value else "!"
    if type(value) is list:
        return [] if value else [None]
    if type(value) is dict:
        return {} if value else {"changed": None}
    return False


def _wrong(op, a, b):
    """An observation that must fail, without relaxing the expected condition."""
    if op == "eq":
        return _different(b)
    if op in ("ne", "gt", "lt"):
        return b
    if op == "lte":
        return math.floor(b) + 1
    if op == "gte":
        return math.ceil(b) - 1
    if op == "prefix":
        return ""
    if op == "length":
        return type(a)() if b else _different(type(a)())
    if op in ("contains", "once", "has_key"):
        return type(a)()
    if type(a) is list:
        return [b]
    if type(a) is dict and type(b) is dict:
        return dict(b)
    return {b: None} if type(a) is dict else b


def _control(kind, rule, raw, expected, want):
    try:
        result = _compare(rule["op"], _read(rule, raw), expected)
        verdict = "pass" if result else "fail"
    except (ValueError, TypeError, RecursionError, OverflowError):
        verdict = "blocked"
    return {
        "kind": kind,
        "actual": raw,
        "expected": expected,
        "verdict": verdict,
        "ok": verdict == want,
    }


def _document(rule, value, alternate=False):
    if "format" not in rule:
        return value
    obj = {rule["field"]: value}
    if rule["format"] == "json":
        return json.dumps(obj, ensure_ascii=False, indent=2 if alternate else None)
    import yaml

    head = yaml.safe_dump(
        obj, allow_unicode=True, default_style='"' if alternate else None
    )
    return "---\n" + head + "---\n"


def _controls(rule, a, b, result):
    wrong = _document(rule, _wrong(rule["op"], a, b))
    controls = [_control("negative", rule, wrong, b, "fail")]
    if rule["op"] in ("has_key", "lacks_key"):
        # Neither a matching value nor a matching nested key is a top-level
        # key. Explicit null is still a present field.
        other = b + "_"
        for kind, value, present in (
            ("null_value", {b: None}, True),
            ("value_only", {other: b}, False),
            ("nested_only", {other: {b: True}}, False),
        ):
            want = "pass" if present == (rule["op"] == "has_key") else "fail"
            controls.append(_control(kind, rule, _document(rule, value), b, want))
    if (
        rule["op"] in ("contains", "not_contains")
        and type(a) is dict
        and type(b) is dict
    ):
        # Positive and negative probes exercise every mode independently of
        # the observed result. Keeping all but one key exposes any()/keys-only
        # implementations, including absent-key vs explicit null confusion.
        target = min(b)
        absent = dict(b)
        del absent[target]
        changed = {**b, target: _different(b[target])}
        extra = "_probe"
        while extra in b:
            extra += "_"
        for kind, value, matches in (
            ("superset", {**b, extra: None}, True),
            ("missing_key", absent, False),
            ("wrong_value", changed, False),
        ):
            want = "pass" if matches == (rule["op"] == "contains") else "fail"
            controls.append(_control(kind, rule, _document(rule, value), b, want))
        controls.append(
            _control("empty_subset", rule, _document(rule, b), {}, "blocked")
        )
        # Python's True == 1 and False == 0. Check that a matcher using
        # ordinary dictionary equality would fail this control.
        for key in sorted(b):
            value = b[key]
            if type(value) in (bool, int, float) and value in (0, 1):
                substitute = int(value) if type(value) is bool else bool(value)
                want = "fail" if rule["op"] == "contains" else "pass"
                controls.append(
                    _control(
                        "wrong_type",
                        rule,
                        _document(rule, {**b, key: substitute}),
                        b,
                        want,
                    )
                )
                break
    if rule["op"] == "once":
        controls.extend(
            [
                _control(
                    "duplicate",
                    rule,
                    _document(rule, [b, b] if type(a) is list else b + "\n" + b),
                    b,
                    "fail",
                ),
                _control(
                    "positive",
                    rule,
                    _document(rule, [b] if type(a) is list else b),
                    b,
                    "pass",
                ),
            ]
        )
    if "format" in rule:
        wanted = "pass" if result else "fail"
        controls.append(
            _control("equivalent", rule, _document(rule, a, True), b, wanted)
        )
        if rule["format"] == "yaml":
            # Move the field to the body. The parser must not read it there.
            body = "---\n{}\n---\n" + _document(rule, a).split("---\n", 1)[1]
            controls.append(_control("body_only", rule, body, b, "blocked"))
    return controls


def _probe(rule):
    return rule["left"], rule.get("format"), rule.get("field")


def _joint_control(
    kind, rows, connected, affected, replacement, *, mapping_subsets, explicit_keys
):
    """Substitute a single value for every read of the same logical output."""
    rejected, confirmed = [], []
    for i in affected:
        row = rows[i]
        rule = row["rule"]
        left = _probe(rule) in connected
        right = (rule.get("right"), None, None) in connected
        try:
            if not _compare(
                rule["op"],
                replacement if left else row["actual"],
                replacement if right else row["expected"],
                mapping_subsets=mapping_subsets,
                explicit_keys=explicit_keys,
            ):
                rejected.append(i)
            elif (
                kind == "prefix_only"
                and left
                and rule["op"] in ("eq", "length")
                and ("expected" in rule or row.get("frozen_input"))
            ):
                # A specified literal, or a specified length equal to the
                # required prefix length, explicitly permits this exact value.
                confirmed.append(i)
        except (ValueError, TypeError):
            continue
    result = {
        "kind": kind,
        "actual": replacement,
        "expected": replacement,
        "verdict": "fail" if rejected else "pass",
        "ok": bool(rejected or confirmed),
        "rejected_by": rejected,
    }
    if confirmed:
        result["confirmed_by"] = confirmed
    return result


def _joint_controls(rows, frozen, *, mapping_subsets=True, explicit_keys=False):
    """A shared empty value can make all linked comparisons pass by accident.

    Traverse connected observations only once. Evaluate every relevant
    predicate over the jointly corrupted component. A comparison of two
    empty strings can itself be intentional if an independent criterion
    requires them to be empty, so inject a shared nonempty value in that case.
    """
    graph = defaultdict(set)
    dependents = defaultdict(list)
    for i, row in enumerate(rows):
        rule = row["rule"]
        if row["verdict"] == "blocked":
            continue
        left = _probe(rule)
        dependents[left].append(i)
        if "right" in rule:
            right = (rule["right"], None, None)
            dependents[right].append(i)
            if (
                rule["right"] not in frozen
                and rule["op"] == "eq"
                and row["verdict"] == "pass"
            ):
                graph[left].add(right)
                graph[right].add(left)
    for connected in _components(graph):
        affected = sorted({i for k in connected for i in dependents[k]})
        links = [
            i
            for i in affected
            if "right" in rows[i]["rule"]
            and rows[i]["rule"]["right"] not in frozen
            and rows[i]["rule"]["op"] == "eq"
            and rows[i]["verdict"] == "pass"
        ]
        probes = [("co_error", _different(rows[links[0]]["actual"]))]
        # Do not let an unrelated failure certify an underconstrained group.
        # A mismatch on this group remains a real, separately visible result.
        if explicit_keys and all(rows[i]["verdict"] == "pass" for i in affected):
            # All passing prefixes of one value are nested. The longest
            # already excludes every shorter bare prefix, in any rule order.
            prefix = max(
                (
                    rows[i]["expected"]
                    for i in affected
                    if rows[i]["rule"]["op"] == "prefix"
                    and _probe(rows[i]["rule"]) in connected
                    and (rows[i]["rule"].get("right"), None, None) not in connected
                ),
                key=len,
                default=None,
            )
            if prefix is not None:
                probes.append(("prefix_only", prefix))
        for kind, replacement in probes:
            control = _joint_control(
                kind,
                rows,
                connected,
                affected,
                replacement,
                mapping_subsets=mapping_subsets,
                explicit_keys=explicit_keys,
            )
            for i in links:
                rows[i]["controls"].append(control.copy())
                if not control["ok"]:
                    rows[i]["reason"] = (
                        "两个读数都只剩前缀时仍能通过，需复核原文。若要求后缀非空，用 ne 排除该前缀。若规定完整值或固定长度，用 eq 或 length 核对"
                        if kind == "prefix_only"
                        else "两侧同时出错仍能相等，需补充有文档依据的独立约束"
                    )


def _mapping_controls(rows, frozen):
    """A matching pair of live mappings can repeat the same bad answer.

    A literal expected subset is already anchored. For a live right-hand
    mapping require an independent whole-value equality, then check a shared
    mutation against that equality. A check on key presence, or merely the
    size of the mapping, cannot establish what value belongs at that key.
    """
    anchors = defaultdict(list)
    for i, row in enumerate(rows):
        rule = row["rule"]
        if (
            row["verdict"] != "blocked"
            and rule["op"] == "eq"
            and "format" not in rule
            and ("expected" in rule or rule.get("right") in frozen)
            and type(row["expected"]) is dict
        ):
            anchors[rule["left"]].append((i, row["expected"]))
    for row in rows:
        rule = row["rule"]
        right = rule.get("right")
        subset = row["expected"]
        if (
            row["verdict"] == "blocked"
            or rule["op"] not in ("contains", "not_contains")
            or type(row["actual"]) is not dict
            or type(subset) is not dict
            or not right
            or right in frozen
        ):
            continue
        key = min(subset)
        alternate = {**subset, key: _different(subset[key])}
        # A changed value could happen to be the correct one when the real
        # reading failed. Choose a fresh counterexample different from both.
        if any(_same(alternate, expected) for _, expected in anchors[right]):
            alternate = {**subset, key: "_probe"}
            while _same(alternate, subset) or any(
                _same(alternate, expected) for _, expected in anchors[right]
            ):
                alternate[key] += "_"
        actual = {**row["actual"], **alternate}
        if rule["op"] == "not_contains":
            actual.pop(key)
        rejected_by = [
            i
            for i, expected in anchors[right]
            if not _compare("eq", alternate, expected)
        ]
        row["controls"].append(
            {
                "kind": "co_error",
                "actual": actual,
                "expected": alternate,
                "verdict": "fail" if rejected_by else "pass",
                "ok": bool(rejected_by),
                "rejected_by": rejected_by,
            }
        )
        if not rejected_by:
            row["reason"] = (
                "对象子集的右侧读数没有独立依据，请使用文档常量、冻结输入或单独的完整 eq 检查"
            )


def _row(rule, values, frozen, *, mapping_subsets=True, explicit_keys=False):
    row = {
        "rule": rule,
        "actual": None,
        "expected": rule.get("expected"),
        "verdict": "blocked",
        "reason": "",
        "controls": [],
    }
    try:
        _require(type(values) is dict, "缺少执行结果字典")
        _require(rule["left"] not in frozen, "左侧仅为输入，缺少实际操作结果")
        if "right" in rule:
            _require(rule["right"] in values, "缺少右侧读数")
            row["expected"] = values[rule["right"]]
            if rule["right"] in frozen:
                _require(
                    _same(row["expected"], frozen[rule["right"]]),
                    "输入被改写，不能作为冻结的对照",
                )
                row["frozen_input"] = True
        _require(rule["left"] in values, "缺少左侧读数")
        row["actual"] = _read(rule, values[rule["left"]])
        a, b = row["actual"], row["expected"]
        result = _compare(
            rule["op"],
            a,
            b,
            mapping_subsets=mapping_subsets,
            explicit_keys=explicit_keys,
        )
        row["controls"] = _controls(rule, a, b, result)
        if not all(c["ok"] for c in row["controls"]):
            row["reason"] = "对照副本未产生预计的判断"
        row["verdict"] = "pass" if result else "fail"
    except (ValueError, TypeError, RecursionError, OverflowError) as e:
        row.update(
            verdict="blocked",
            reason=str(e) if type(e) is ValueError else "读数格式或解析器不可用",
        )
        for k in ("actual", "expected"):
            try:
                if not _json(row[k]):
                    row[k] = None
            except RecursionError:
                row[k] = None
    return row


def evaluate(checks, values, frozen=None, *, mapping_subsets=True, explicit_keys=False):
    """Recompute a conjunction. Missing required observations never imply success."""
    try:
        # Source binding and declared keys are checked before dispatch. Keep
        # available rows even when one of the required results did not arrive.
        keys = {
            r[k]
            for r in checks
            if type(r) is dict
            for k in ("left", "right")
            if _name(r.get(k))
        }
        validate(checks, keys)
    except (ValueError, TypeError) as exc:
        return {
            "verdict": "blocked",
            "controls_ok": False,
            "rows": [],
            "reason": str(exc),
        }
    frozen = frozen or {}
    rows = [
        _row(
            rule,
            values,
            frozen,
            mapping_subsets=mapping_subsets,
            explicit_keys=explicit_keys,
        )
        for rule in checks
    ]
    _joint_controls(
        rows, frozen, mapping_subsets=mapping_subsets, explicit_keys=explicit_keys
    )
    if mapping_subsets:
        _mapping_controls(rows, frozen)
    ok = all(row["controls"] and all(c["ok"] for c in row["controls"]) for row in rows)
    verdict = (
        "blocked"
        if not ok
        else "fail"
        if any(x["verdict"] == "fail" for x in rows)
        else "pass"
    )
    return {"verdict": verdict, "rows": rows, "controls_ok": ok}
