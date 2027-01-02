"""Portable offline proof. Neither the target nor any generated program is imported here."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import Counter
from datetime import datetime

from . import harness_goals as goals
from . import harness_inputs as fixtures
from . import harness_normalize as normalize
from . import harness_predicates as predicates
from . import harness_rejection as rejection
from . import harness_setup as setup
from . import harness_support as support_text
from . import harness_witness as witness


def digest(value):
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
    ).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sealed(row, key="receipt"):
    return row[key] == digest({k: v for k, v in row.items() if k != key})


def decode(text):
    def pairs(items):
        require(len(dict(items)) == len(items), "JSON 含重名字段")
        return dict(items)

    raw = text.strip()
    if raw.startswith("```") and raw.endswith("```"):
        raw = raw[3:-3].removeprefix("json").strip()
    obj = json.loads(raw, object_pairs_hook=pairs)
    require(type(obj) is dict, "只接受单一 JSON 对象")
    digest(obj)
    return obj


def anchor(code, *, with_waits=False, missing_accessor=None):
    """Bind all operations, including inline calls, to their original readout keys."""
    tree = ast.parse(code)
    result = tree.body[-1].value

    def origin(node):
        # Only the final projection may change. Never drop a call, its receiver,
        # its arguments, or any side effect hidden inside a subscript.
        if isinstance(node, ast.Await):
            node.value = origin(node.value)
        elif isinstance(node, ast.Attribute):
            return origin(node.value)
        elif isinstance(node, ast.Subscript):
            try:
                key = ast.literal_eval(node.slice)
            except (TypeError, ValueError):
                return node
            if type(key) in (int, str):
                return origin(node.value)
        return node

    # This flag is internal to bind(). Only a known failed .get(literal)
    # lookup may be re-expressed as the same unambiguous field projection.
    for i, key in enumerate(result.keys):
        if missing_accessor is not None and key.value == missing_accessor:
            result.values[i] = result.values[i].func.value
    result.values = [origin(value) for value in result.values]
    waits = Counter()

    class Sync(ast.NodeTransformer):
        # Bind an await to a position in the normalized tree. Repeated calls
        # to the same method are distinct, even when they have identical text.
        site = 0

        def visit(self, node):
            if isinstance(node, ast.Await):
                waits[self.site] += 1
                return self.visit(node.value)
            self.site += 1
            return super().visit(node)

    key = digest([ast.dump(Sync().visit(tree)), predicates.fixed_inputs(code)])
    return (key, waits) if with_waits else key


def _has_statement(quote):
    """Exclude structural labels. Semantic support is checked separately."""
    if not isinstance(quote, str):
        return False
    lines = quote.strip().splitlines()
    for index, raw in enumerate(lines):
        if index + 1 < len(lines) and re.fullmatch(
            r"(?:=+|-+)", lines[index + 1].strip()
        ):
            continue
        text = raw.replace("\u200b", "").strip().lstrip("> ").strip()
        text = re.sub(r"^(?:[-*+]|\d+[.)])\s+", "", text)
        if not text or re.match(
            r"(?i)^(?:#|<h[1-6]\b|\.\.\s+\w+|(?:async\s+)?def\s+"
            r"|from\s+\S+\s+import\s+|import\s+|https?://|\x60{3}|~~~)",
            text,
        ):
            continue
        if re.fullmatch(r"!?\[[^]]*\]\([^\n]*\)", text):
            continue
        # Keep inline literals in prose such as "Returns `True`" but reject
        # a bare code span, even one containing plain-language string values.
        prose = re.sub(r"`[^`]*`", " ", text)
        if not any(c.isalpha() for c in prose):
            continue
        text = text.replace("**", "").replace("`", "").strip("*_ \t")
        if re.fullmatch(
            r"(?i)(?:class|function|method|property)\s+[\w.]+(?:\(.*\))?[:：]?", text
        ):
            continue
        if "|" in text:
            cells = [cell.strip() for cell in text.split("|") if cell.strip()]
            if all(
                re.fullmatch(
                    r"(?i)name|type|parameter|description|default|value|参数名?|类型|说明|描述|名称|默认值",
                    cell,
                )
                for cell in cells
            ) or all(re.fullmatch(r"[A-Za-z_][\w.]*", cell) for cell in cells):
                continue
        if re.fullmatch(
            r"[A-Za-z_][\w.]*\s*[(（].*[)）]\s*(?:->\s*[\w.\[\], ]+)?\s*[:：]?", text
        ):
            continue
        # A bare parameter name/type and an empty description convey no rule.
        if re.fullmatch(
            r"(?i)[\w.]+\s*[:：]\s*(?:(?:str|int|float|any|bool|dict|tuple|list|"
            r"string|number|object|array|optional)(?:\[.*\])?)?",
            text,
        ) or re.fullmatch(r"[A-Za-z_][\w.]*\s*(?:\[.*\])?\s*[:：]?", text):
            continue
        if len(text) >= 4 or re.fullmatch(r"(?:返回|输出|默认)\d", text):
            return True
    return False


def _same_member_unwrapped(key, before, after, obs, *, version=3):
    """Resolve a missing accessor on a wrapper without selecting a different field."""
    hint = obs.get("usage_shape")
    if (
        not isinstance(hint, dict)
        or hint.get("output") != key
        or obs.get("error") not in ("TypeError", "AttributeError", "KeyError")
    ):
        return False
    if (hint.get("line"), hint.get("column")) != (before.lineno, before.col_offset):
        return False

    def path(value):
        parts = []
        while isinstance(value, (ast.Attribute, ast.Subscript)):
            if isinstance(value, ast.Attribute):
                parts.append(("object", value.attr))
            elif (
                isinstance(value.slice, ast.Constant) and type(value.slice.value) is str
            ):
                parts.append(("mapping", value.slice.value))
            else:
                return ()
            value = value.value
        if not isinstance(value, ast.Name) or value.id != hint.get("root"):
            return ()
        return tuple(reversed(parts))

    old, new = path(before), path(after)
    recovered = False
    if (
        version >= 4
        and isinstance(before, ast.Call)
        and (
            isinstance(before.func, ast.Attribute)
            and before.func.attr == "get"
            and isinstance(before.func.value, ast.Name)
            and before.func.value.id == hint.get("root")
            and len(before.args) == 1
            and not before.keywords
            and isinstance(before.args[0], ast.Constant)
            and type(before.args[0].value) is str
            and before.args[0].value == hint.get("missing_get")
            and obs.get("error") == "AttributeError"
            and str(obs.get("detail", "")).endswith("has no attribute 'get'")
            and (hint.get("shape") or {}).get("kind") == "object"
        )
    ):
        old = (("mapping", before.args[0].value),)
        recovered = True
    if not old or not new or (old == new and not recovered):
        return False
    # The original field and any qualifying path must survive. Only a single
    # unambiguous observed wrapper path may be inserted.
    if tuple(name for _, name in new[-len(old) :]) != tuple(name for _, name in old):
        return False
    paths = []

    def members(tree, sofar):
        if (
            type(tree) is not dict
            or tree.get("kind") not in ("object", "mapping")
            or type(tree.get("fields")) is not dict
        ):
            return
        for name, child in tree["fields"].items():
            if not isinstance(name, str) or name.startswith("_"):
                continue
            current = (*sofar, (tree["kind"], name))
            if tuple(n for _, n in current[-len(old) :]) == tuple(n for _, n in old):
                paths.append(current)
            members(child, current)

    members(hint.get("shape"), ())
    return paths == [new]


def _protect_readouts(previous, spec, observation):
    """A missing result is not permission to replace an earlier business fact."""
    if observation is None:  # Comparing unexecuted designs.
        return

    def outputs(code):
        tree = ast.parse(code)
        result = tree.body[-1].value
        return {
            key.value: val for key, val in zip(result.keys, result.values, strict=True)
        }

    accessor = None
    old = outputs(previous["program"])
    new = outputs(spec["program"])
    require(old.keys() == new.keys(), "纠错不能删除或替换原读数")
    for key, a in old.items():
        b = new[key]
        if ast.dump(a) == ast.dump(b):
            continue

        # An await may be added without changing the selected field.
        class WithoutWait(ast.NodeTransformer):
            def visit_Await(self, node):
                return self.visit(node.value)

        if ast.dump(WithoutWait().visit(a)) == ast.dump(WithoutWait().visit(b)):
            continue
        # A successful read, including False/None, is an observation. Even
        # another blocked check cannot authorize changing its field.
        require(
            "value" not in observation and "raw" not in observation,
            f"{key} 已取得业务读数，不能在纠错时替换字段",
        )
        if _same_member_unwrapped(
            key, a, b, observation, version=spec.get("protocol", 3)
        ):
            if isinstance(a, ast.Call):
                accessor = key
            continue
        require(
            not observation.get("usage_shape"),
            "只能按已观测的唯一公开路径补齐包装层，原业务字段名不变",
        )
        kind = observation.get("error")
        detail = str(observation.get("detail", ""))

        def leaf(node):
            if isinstance(node, ast.Attribute):
                return node.attr
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                return node.slice.value
            return None

        changed = leaf(a)
        replacement = leaf(b)
        require(
            isinstance(changed, str)
            and isinstance(replacement, str)
            and isinstance(a, (ast.Attribute, ast.Subscript))
            and isinstance(b, (ast.Attribute, ast.Subscript))
            and ast.dump(a.value) == ast.dump(b.value)
            and (
                (
                    kind == "KeyError"
                    and isinstance(a, ast.Subscript)
                    and detail.strip() in (repr(changed), changed)
                )
                or (
                    kind == "AttributeError"
                    and isinstance(a, ast.Attribute)
                    and detail.endswith("has no attribute " + repr(changed))
                )
            ),
            "仅允许按原异常修正不存在的末级字段",
        )
        refs = dict(
            zip(
                dict.fromkeys(r["line"] for r in spec["checks"]),
                spec["sources"],
                strict=True,
            )
        )
        cited = [
            refs[r["line"]]["quote"]
            for r in spec["checks"]
            if key in (r["left"], r.get("right"))
        ]
        require(
            replacement
            and any(
                re.search(
                    r"(?<![a-zA-Z0-9_])" + re.escape(replacement) + r"(?![a-zA-Z0-9_])",
                    text,
                )
                for text in cited
            ),
            "替代字段须在原验收条款中明确列出",
        )

    return accessor


def validate_readouts(body):
    """Apply one privacy contract to both exploratory and formal programs."""
    for step in body:
        for n in ast.walk(step):
            if (
                isinstance(n, ast.alias)
                and (
                    n.name.split(".")[-1] == "response_flags"
                    or n.asname == "response_flags"
                )
                and any(
                    isinstance(x, ast.Call)
                    and isinstance(x.func, ast.Name)
                    and x.func.id == (n.asname or "response_flags")
                    for stmt in body
                    for x in ast.walk(stmt)
                )
            ):
                raise ValueError(
                    "response_flags 已由执行器内置，直接调用，删除导入语句。它不是项目模块。"
                )

    protected_keys = {
        name.id for step in body for assign in ast.walk(step)
        if isinstance(assign, (ast.Assign, ast.AnnAssign))
        and isinstance(assign.value, ast.Constant)
        and isinstance(assign.value.value, str)
        and assign.value.value.lower() == "set-cookie"
        for name in (assign.targets if isinstance(assign, ast.Assign) else [assign.target])
        if isinstance(name, ast.Name)
    }

    def raw_cookie_read(expr):
        key = None
        if isinstance(expr, ast.Subscript):
            key = expr.slice
        elif (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr
            in {"get", "getall", "get_all", "getlist", "get_list", "getheader"}
            and expr.args
        ):
            key = expr.args[0]
        return (isinstance(key, ast.Name) and key.id in protected_keys) or (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and key.value.lower() == "set-cookie"
        )

    if any(raw_cookie_read(n) for step in body for n in ast.walk(step)):
        raise ValueError(
            "完整 Set-Cookie 不可归档。只验证属性名时，末行直接使用内置函数 {'flags': response_flags(response)}，无需导入，按 contains 或 not_contains 核对属性名。涉及值或多条头时保留缺口。"
        )


def bind(
    obj,
    packet,
    previous=None,
    *,
    observation=None,
    additional_usage=(),
    version=3,
    objective=None,
):
    if version >= 6 and type(obj) is dict:
        aim = obj.get("aim")
        obj = {k: v for k, v in obj.items() if k != "aim"}
        if goals.valid(aim):
            obj.setdefault("title", aim["then"])
            obj.setdefault("why", aim["when"] + "，" + aim["then"])
    require(
        type(obj) is dict and set(obj) == {"title", "why", "program", "checks"},
        "只需 title,why,program,checks",
    )
    for name in ("title", "why", "program"):
        require(isinstance(obj[name], str) and obj[name].strip(), f"缺少 {name}")
    if version >= 4:
        obj = {**obj, "program": normalize.program(obj["program"])}
    try:
        body = ast.parse(obj["program"]).body
    except SyntaxError as e:
        raise ValueError(f"程序第{e.lineno}行语法错误 {e.msg}") from e
    require(
        body
        and isinstance(body[-1], ast.Expr)
        and isinstance(body[-1].value, ast.Dict),
        "最后一行必须为字典表达式，不能 print",
    )
    keys = body[-1].value.keys
    require(
        all(isinstance(k, ast.Constant) and type(k.value) is str for k in keys)
        and len({k.value for k in keys}) == len(keys),
        "字典键必须是不同的字符串",
    )
    negative = (
        any(isinstance(r, dict) and r.get("op") == "raises" for r in obj["checks"])
        if isinstance(obj["checks"], list)
        else False
    )
    if negative:
        require(
            len(obj["checks"]) == 1 and type(obj["checks"][0].get("line")) is int,
            "拒绝条件须单独验证并指明来源",
        )
    else:
        predicates.validate(obj["checks"], [k.value for k in keys])
        if version < 4:
            require(
                not any(c["op"] in ("has_key", "lacks_key") for c in obj["checks"]),
                "旧协议不支持键检查",
            )
    positions = list(dict.fromkeys(q["line"] for q in obj["checks"]))
    require(
        all(1 <= i <= len(packet["sources"]) for i in positions),
        "line 必须从原文索引中选择",
    )
    sources = [packet["sources"][i - 1] for i in positions]
    for pos, source in zip(positions, sources, strict=True):
        require(
            _has_statement(source.get("quote")),
            f"引用 {pos} 需包含行为说明，不能只引用标题、签名或参数名",
        )
    if version >= 4 and not negative:
        # A schema can define a default on construction. It cannot, by itself,
        # promise that a different operation wrote and returned the same value.
        # Nested constructors used to prepare a single object do not imply
        # a sequence of independent operations.
        calls = [
            stmt
            for stmt in body
            if any(
                isinstance(n, ast.Call)
                and not (isinstance(n.func, ast.Name) and n.func.id in ("len", "str"))
                for n in ast.walk(stmt)
            )
        ]
        weak = [
            i
            for i, source in zip(positions, sources, strict=True)
            if (
                support_text.needs_behavior(source["quote"])
                or len(calls) > 1
                and support_text.field_only(source["quote"])
            )
        ]
        require(
            not weak,
            f"编号 {weak} 只说明字段，不能证明调用的结果。line 请改引实际操作的行为约定；无依据则返回 gap",
        )
    if version >= 5:
        for index, rule in enumerate(obj["checks"], 1):
            require(
                not (
                    goals.unsupported_input
                    if version >= 6
                    else support_text.unsupported_constant
                )(rule, packet["sources"][rule["line"] - 1]["quote"], obj["program"]),
                f"第 {index} 项预期标识或字段名缺少原文依据。仅保留文档承诺且有独立依据的业务检查，不能臆测状态名。",
            )
    # Presence plus absence of an adjacent duplicate does not test uniqueness.
    for rule in obj["checks"]:
        if rule.get("op") != "not_contains" or not isinstance(
            rule.get("expected"), str
        ):
            continue
        for other in obj["checks"]:
            operand = other.get("expected")
            if (
                other.get("op") == "contains"
                and rule["left"] == other["left"]
                and rule.get("field") == other.get("field")
                and isinstance(operand, str)
                and operand
                and rule["expected"].count(operand) > 1
            ):
                raise ValueError(
                    "排除相邻重复会漏掉隔行或间隔重复，请用 once 校验同一项恰好出现一次"
                )
    if version >= 4:
        by_key = {k.value: v for k, v in zip(keys, body[-1].value.values, strict=True)}
        for rule in obj["checks"]:
            expr = by_key.get(rule.get("left"))
            if isinstance(expr, ast.Attribute) and expr.attr == "__name__":
                name = rule.get("expected")
                require(
                    type(name) is str
                    and name.isidentifier()
                    and not name.startswith("_")
                    and re.search(
                        r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])",
                        packet["sources"][rule["line"] - 1]["quote"],
                    ),
                    "返回类型判断需逐字引用原文明确指定的公开类型",
                )
    if version >= 6:
        goals.scratch_inputs(ast.parse(obj["program"]))
    inputs = fixtures.select(packet, obj["program"])
    if negative:
        require(not inputs, "拒绝条件须由项目自身操作触发")
        rejection.validate(
            obj["program"],
            obj["checks"],
            sources,
            packet["packages"],
            constructors=version >= 6,
        )
    else:
        errors = predicates.plan_gaps(
            obj["checks"], frozen=predicates.fixed_inputs(obj["program"])
        )
        require(not errors, "；".join(errors))
        errors = witness.inspect_program(
            obj["program"],
            obj["checks"],
            packet["packages"],
            inputs,
            public_type=version >= 4,
            advanced=version >= 6,
        )
        require(not errors, "；".join(errors))
    spec = dict(**obj, packet=packet["id"], sources=sources)
    if version >= 4:
        spec["protocol"] = version
    if version >= 6 and "basis_version" in packet:
        require(
            type(packet["basis_version"]) is int and packet["basis_version"] == 1,
            "未知依据复核协议",
        )
        spec["basis_version"] = 1
        if "condition_version" in packet:
            require(type(packet["condition_version"]) is int and packet["condition_version"]==1 and packet.get("scope_version")==1,"未知前置条件核验版本")
            spec["condition_version"]=1
        if "projection_version" in packet:
            require(
                type(packet["projection_version"]) is int
                and packet["projection_version"] == 1,
                "未知投影复核版本",
            )
            spec["projection_version"] = 1

        validate_readouts(body)
        assertions = {}
        for rule in spec["checks"]:
            if rule["op"] != "eq" or "expected" not in rule:
                continue
            key = rule["left"], rule.get("format"), rule.get("field")
            value = digest(rule["expected"])
            require(
                assertions.setdefault(key, value) == value,
                "同一个结果字段不能同时等于不同的值。left 是末行的读数键，field 是该读数中要核对的具体字段。请分别读取各字段并保留所有预期。",
            )
    if inputs:
        spec["inputs"] = inputs
    if previous is not None:
        require(
            all(
                digest(spec[k]) == digest(previous[k])
                for k in ("title", "why", "packet", "sources", "checks")
            ),
            "已执行后不得更改验收目标、依据或规则",
        )
        require(
            spec.get("inputs") == previous.get("inputs"), "已执行后不能改变预置输入"
        )
        if version >= 6:
            require(
                goals.scratch_inputs(ast.parse(previous["program"]))
                == goals.scratch_inputs(ast.parse(spec["program"])),
                "已执行后不能修改工作目录输入",
            )
            if objective and setup.unsupported_option(
                previous["program"],
                spec["program"],
                observation or {},
                packet.get("signatures", ""),
                json.dumps(
                    [
                        objective,
                        previous["title"],
                        previous["why"],
                        previous["sources"],
                        previous["checks"],
                    ],
                    ensure_ascii=False,
                ),
            ):
                return spec
            if (packet.get("projection_version")==1 and setup.move_read_selector(
                    previous["program"], spec["program"], observation or {}, spec["checks"])):
                return spec
            if setup.lifecycle_repair(
                previous["program"],
                spec["program"],
                observation or {},
                [*packet.get("usage", []), *additional_usage],
                packet["packages"],
            ):
                return spec
            bound = goals.bind_receiver(
                previous["program"], observation or {}, packet["packages"]
            )
            if bound and ast.dump(ast.parse(bound)) == ast.dump(
                ast.parse(spec["program"])
            ):
                return spec
        dropped = _protect_readouts(previous, spec, observation)
        before, required = anchor(
            previous["program"], with_waits=True, missing_accessor=dropped
        )
        after, retained = anchor(obj["program"], with_waits=True)
        if before != after and setup.corrected(
            previous["program"], obj["program"], packet["packages"]
        ):
            return spec
        if (
            before != after
            and observation
            and setup.missing_factory(
                previous["program"],
                obj["program"],
                observation,
                [*packet.get("usage", []), *additional_usage],
            )
        ):
            return spec
        if (
            before != after
            and observation
            and observation.get("error") == "TypeError"
            and setup.relocate_keyword(
                previous["program"],
                obj["program"],
                observation,
                [*packet.get("usage", []), *additional_usage],
            )
        ):
            return spec
        if (
            version in (4, 5, 6)
            and observation
            and observation.get("error") == "TypeError"
            and not {"raw", "value", "operation_error"}.intersection(observation)
        ):
            # Both exceptions require a complete diff of the two programs.
            # Never compose edits in a single retry or infer intent from the title.
            if observation.get("await_error") and setup.redundant_await(
                previous["program"], obj["program"], observation
            ):
                return spec
            if before != after and setup.constructor_factory(
                previous["program"],
                obj["program"],
                observation,
                [*packet.get("usage", []), *additional_usage],
            ):
                return spec
        require(
            before == after,
            "修正仅可按证据调整等待、按文档修复缺失的前置工厂、补充独立会话或调整同一结果的字段。不能更换原业务操作、输入或读数来源",
        )
        require(not (required - retained), "修正不能取消或转移已有等待")
    return spec


def assess(spec, obs, packet):
    if spec["checks"][0]["op"] == "raises":
        result, reasons = rejection.assess(
            spec["program"],
            spec["checks"],
            obs,
            packet["packages"],
            constructors=spec.get("protocol") == 6,
        )
        return dict(evaluation=result, reasons=reasons, verdict=result["verdict"])
    if obs.get("error"):
        reasons = [str(obs["error"]) + " " + str(obs.get("detail", ""))]
    else:
        reasons = witness.witness(
            spec["program"],
            spec["checks"],
            packet["packages"],
            obs,
            spec.get("inputs", {}),
            public_type=spec.get("protocol") in (4, 5, 6),
            advanced=spec.get("protocol") == 6,
        )
    result = dict(verdict="blocked", rows=[], controls_ok=False)
    if not reasons:
        result = predicates.evaluate(
            spec["checks"],
            obs.get("value"),
            frozen=predicates.fixed_inputs(spec["program"]),
            mapping_subsets=spec.get("protocol") in (4, 5, 6),
            explicit_keys=spec.get("protocol") in (4, 5, 6),
        )
        if result["verdict"] == "blocked":
            reasons = [
                str(r.get("reason") or "反例未有效区分")
                for r in result["rows"]
                if r["verdict"] == "blocked" or not all(v["ok"] for v in r["controls"])
            ]
            reasons = reasons or [result.get("reason", "反例不足")]
    return dict(evaluation=result, reasons=reasons, verdict=result["verdict"])


def _support_text(fragment, full):
    """Require a meaningful span, not a word prefix or an output caption."""
    if not _has_statement(fragment):
        return False
    if not re.search(
        r"(?<![a-zA-Z0-9_])" + re.escape(fragment.strip()) + r"(?![a-zA-Z0-9_])", full
    ):
        return False
    plain = fragment.strip().casefold().strip(".:：，,。 ")
    if re.fullmatch(
        r"(?:the |expected )?(?:response|result|output)(?: is| follows)?|(?:输出|返回|结果)(?:为|如下)?",
        plain,
    ):
        return False
    # A quote which only announces an example does not contain the result.
    if full.rstrip().endswith((":", "：")) and not re.search(
        r"(?:=>|→|表示|means|must|should|不得|应当|必须)", full, re.I
    ):
        return False
    return True


def describe_unknown_keys(spec, text):
    """Disambiguate a negative test input from an explicit withdrawal of support."""
    if not (
        spec.get("basis_version") == 1
        and len(spec.get("checks", [])) == 1
        and spec["checks"][0].get("op") == "raises"
        and "未定义" in text
    ):
        return text
    # Use the actual declared fields and the literal input at the final call.
    try:
        tree = ast.parse(spec["program"])
        imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        roots = [
            n.module if isinstance(n, ast.ImportFrom) else alias.name
            for n in imports
            for alias in n.names
        ]
        op, args = rejection._program(spec["program"], roots, constructors=True)
        if not op.declared or len(args) != 1 or not isinstance(args[0], dict):
            return text
        fields = {n.targets[0].id for n in op.declared.body}
        unknown = args[0].keys() - fields
        if not unknown:
            return text
    except (
        TypeError,
        KeyError,
        AttributeError,
        SyntaxError,
        ValueError,
        RecursionError,
    ):
        return text

    def subst(m):
        return "输入包含未声明字段" if m[1] in unknown else m[0]

    return re.sub(
        r"(?:输入|字典|参数|对象|数据)(?:字典|对象|数据)?(?:中)?(?:包含|含有|含|带有|带入|传入)\s*"
        r"(?:schema|模型|表单|字段表|结构体|类型|模式)\s*(?:中|里)?未定义的\s*(?:字段|键名?|属性)?\s*"
        r"['`“‘\"]([a-zA-Z_]\w*)['`”’\"]",
        subst,
        text,
        flags=re.I,
    )


def withdrawn_basis(attempt, review):
    if attempt["spec"].get("protocol") not in (5, 6):
        return False

    def withdrawn(text):
        if attempt["spec"].get("protocol") == 6:
            text = re.sub(
                r"(?:调用时|当|若|本次|用户|输入)?未提供(?=可选参数|参数|[a-zA-Z_]\w*参数|输入时|实参|\s*[a-zA-Z_]\w*\s*时)",
                "省略",
                text,
            )
        if attempt["spec"].get("condition_version")==1:
            from .harness_scope import describe_method_condition
            text = describe_method_condition(attempt["spec"], text)
        return support_text.disclaimed(describe_unknown_keys(attempt["spec"], text))

    entries = review.get("support")
    return withdrawn(str(review.get("reason", ""))) or (
        type(entries) is list
        and any(
            isinstance(entry, dict) and withdrawn(str(entry.get("why", "")))
            for entry in entries
        )
    )


def support_gap(attempt, review, *, strict=False):
    """Check attribution, not the truth of the model's interpretation."""
    spec = attempt["spec"]
    checks = spec["checks"]
    lines = dict.fromkeys(q["line"] for q in checks)
    sources = dict(zip(lines, spec["sources"], strict=True))
    if spec.get("protocol") in (4, 5, 6) and attempt.get("verdict") == "fail":
        rows = attempt["evaluation"]["rows"]
        failed = [k for k, r in enumerate(rows, 1) if r["verdict"] == "fail"]
        if not failed or digest(review.get("differences")) != digest(failed):
            return "请独立核对每个实际读数。仅在认可差异及验收依据时，按检查顺序在 differences 列出不符合要求的序号（首项为 1）。比较方法或预期错误时使用 review"
    if (
        spec.get("protocol") in (4, 5, 6)
        and attempt.get("verdict") == "pass"
        and review.get("differences")
    ):
        return "复核指出差异但判据一致。请用 review 保留疑点"
    if withdrawn_basis(attempt, review):
        return "复核说明已指出依据不足，不能确认分项结果。"
    support = review.get("support")
    if type(support) is not list or len(support) != len(checks):
        return "accept 必须按 checks 顺序逐条提供 support，条数须一致"
    for i, (claim, rule) in enumerate(zip(support, checks), 1):
        text = sources[rule["line"]]["quote"]
        if (
            type(claim) is not dict
            or type(claim.get("line")) is not int
            or claim["line"] != rule["line"]
            or claim.get("left") != rule["left"]
            or not isinstance(claim.get("why"), str)
            or not claim["why"].strip()
            or not isinstance(claim.get("quote"), str)
            or not claim["quote"].strip()
            or not any(ch.isalpha() for ch in claim["quote"])
            or len(claim["quote"].strip()) < min(4, len(text.strip()))
            or claim["quote"] not in text
            or strict
            and not _support_text(claim["quote"], text)
        ):
            if (
                spec.get("protocol") in (4, 5, 6)
                and isinstance(claim, dict)
                and isinstance(claim.get("quote"), str)
                and claim.get("quote") not in text
            ):
                return f"第 {i} 条引用与原文不符。保留反引号、大小写和符号，逐字复制原句，不要改写。缺少行为依据时用 review。"
            return f"第 {i} 条 support 缺少支持判断的完整原句或推导。不能只引用标题、字段名或示例的引出语，无法推出预期时应使用 review。"
        if rule.get("op") == "raises" and (
            rule["expected"] not in claim["quote"]
            or claim["quote"].strip() != text.strip()
        ):
            return "拒绝条件必须完整引用含触发条件及异常名的原文"
    return None


def business_record(task, page, *, nullable=False):
    record=goals.ledger(
        task, page, decode, digest, goals.unsupported_input, nullable=nullable
    )
    if page.get("scope_version")==1 and task["attempts"]:
        from . import harness_scope
        last=task["attempts"][-1]
        issues=harness_scope.objections(last["spec"]["sources"],last["spec"]["checks"],last["observed"],last["spec"]["program"])
        if page.get("output_basis_version") == 1:
            issues.extend(harness_scope.status_objections(last["spec"]))
        if issues:
            record["gaps"].extend(issues)
            if record["status"]=="checked":
                record["status"]="partial"
    return record


def needs_alignment(task, record):
    return bool(
        task["attempts"]
        and final(task["attempts"][-1], task.get("review"), version=6, record=record)
        in ("pass", "fail")
    )


def verify_alignment(task, record, active, model):
    required = active and needs_alignment(task, record)
    require(("alignment" in task) == required, "业务目标独立核对缺失或未经授权")
    if not required:
        require("alignment_addendum" not in task, "没有独立复核的补充记录")
        return record
    a = task["attempts"][-1]
    call = task["alignment"]
    request = goals.alignment_input(record, a)
    instruction = goals.alignment_instruction(request)
    wire = goals.control_wire(request)
    require(
        sealed(call)
        and call.get("purpose") == "alignment"
        and call["model"] == model
        and call["action"] == "review"
        and call["packet"] == task["packet"]
        and call["parent"] == a["receipt"]
        and task["turns"][-1]["finished"] <= call["started"] <= call["finished"]
        and call["instruction"] == digest(instruction)
        and call["input"] == digest([instruction, wire]),
        "独立复核与验收目标、执行过程或观测不匹配",
    )
    extra = goals.clarification(record, a, call, decode)
    require(
        ("alignment_addendum" in task) == bool(extra),
        "缺少检查项补充复核或存在未授权补充",
    )
    addition = task.get("alignment_addendum")
    if extra:
        require(
            sealed(addition)
            and addition["model"] == model
            and addition["packet"] == task["packet"]
            and addition["action"] == "review"
            and addition["purpose"] == "alignment"
            and addition["parent"] == a["receipt"]
            and addition["instruction"] == digest(instruction)
            and addition["input"] == digest([instruction, goals.control_wire(extra)])
            and call["finished"] <= addition["started"] <= addition["finished"],
            "检查项补充与原核对请求不一致",
        )
    return goals.apply_alignment(record, a, call, decode, addition)


def final(attempt, review, *, version=1, record=None):
    if not attempt or attempt["verdict"] == "blocked":
        return "blocked"
    if (
        not review
        or version >= 6
        and (not record or record["status"] != "checked")
        or review.get("action") != "accept"
        or not isinstance(review.get("reason"), str)
        or not review["reason"].strip()
        or (version >= 2 and support_gap(attempt, review, strict=version >= 3))
    ):
        return "review"
    return attempt["verdict"]


def status(result):
    return "finished" if result in ("pass", "fail") else result


def summarize(tasks):
    counts = Counter(q.get("verdict", "pending") for q in tasks)
    return dict(
        total=len(tasks),
        **{k: counts[k] for k in ("pass", "fail", "blocked", "review", "pending")},
        executions=sum(len(t["attempts"]) for t in tasks),
        requests=sum(
            len(t["turns"]) + int("alignment" in t) + int("alignment_addendum" in t)
            for t in tasks
        ),
    )


def _source_votes(task, attempt):
    # bind() records sources in *first use* order. Each check.line is an
    # index into the planning packet, not a physical line in the document.
    checks = attempt["spec"]["checks"]
    lines = dict.fromkeys(rule["line"] for rule in checks)
    status = task["verdict"]
    if status not in ("pass", "fail"):
        return dict.fromkeys(lines, "blocked" if status == "blocked" else "review")
    evaluation = attempt.get("evaluation", {})
    rows = evaluation.get("rows", [])
    if (
        evaluation.get("controls_ok") is not True
        or evaluation.get("verdict") != status
        or len(rows) != len(checks)
        or digest([row.get("rule") for row in rows]) != digest(checks)
    ):
        return dict.fromkeys(lines, "blocked")
    votes = dict.fromkeys(lines, "pass")
    for row in rows:
        line = row["rule"]["line"]
        if row.get("verdict") not in ("pass", "fail"):
            return dict.fromkeys(lines, "blocked")
        if row["verdict"] == "fail":
            votes[line] = "fail"
    if ("fail" in votes.values()) != (status == "fail"):
        return dict.fromkeys(lines, "blocked")
    return votes


def projection(tasks, obligations):
    index = {
        (x.get("path"), x.get("line")): x["id"]
        for x in obligations
        if x.get("origin") != "withheld"
    }
    linked = {}
    refs = []
    for t in tasks:
        if not t["attempts"]:
            continue
        last = t["attempts"][-1]
        votes = _source_votes(t, last)
        for ref, vote in zip(last["spec"]["sources"], votes.values(), strict=True):
            refs.append(ref)
            # A checked public promise is traceable even if the old keyword index missed it.
            oid = index.get((ref["path"], ref["line"])) or "clause-" + digest(ref)[:24]
            curr = linked.setdefault(
                oid, {"id": oid, "cases": [], "votes": [], "source": ref}
            )
            if last["id"] not in curr["cases"]:
                curr["cases"].append(last["id"])
            curr["votes"].append(vote)
    for row in linked.values():
        votes = row.pop("votes")
        row["status"] = next(
            v for v in ("fail", "blocked", "review", "pass") if v in votes
        )
    return {
        "summary": summarize(tasks),
        "links": list(linked.values()),
        "references": refs,
    }


def source_register(j):
    from . import harness_scope
    return harness_scope.register(j,decode,_has_statement,goals.intent)


def related_goals(task, page, used, issued, *, version=3):
    """Derive follow-ups from the original planning and review messages.

    Both the runner and verifier mark checked lines as used before calling us.
    In v4 their first planning batch may include other conditions on those
    same lines. Keep a separate record in issued of which lines have already
    had that opportunity. Packet-scoped tuples cannot collide with task IDs.
    """

    def closed(line):
        return (page["id"], line)

    target = task.get("target")
    expanded = page.get("scope_version")==1
    if expanded:
        from . import harness_scope
        original=goals.intent(task,page,decode)
        if original:
            issued.add((page["id"],"objective",harness_scope.target_key(original["goal"])))
            used.add(original["line"])
    if target:
        used.add(target)
    checked = {q["line"] for run in task["attempts"] for q in run["spec"]["checks"]}
    if "proposed" in task:
        checked.update(q["line"] for q in task["proposed"]["checks"])
    used.update(checked)
    discovered = []
    for i, call in enumerate(task["turns"]):
        if call.get("status") != "returned" or call.get("purpose") == "counterexample":
            continue
        try:
            answer = decode(call["answer"])
        except (TypeError, ValueError, KeyError, RecursionError):
            continue
        if not isinstance(answer, dict):
            continue
        items = []
        if call.get("purpose") == "independent_reading":
            if expanded and i == 1:
                fresh, _, _ = harness_scope.second_reading(task, page, decode, _has_statement)
                items.extend(goal for group in fresh.values() for goal in group)
        elif call["action"] == "plan" and isinstance(answer.get("also"), list):
            items.extend(answer["also"])
        if (
            call["action"] == "review"
            and task.get("review")
            and i == len(task["turns"]) - 1
        ):
            items.append({"line": answer.get("next_line"), "goal": answer.get("next")})
        batch = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            pos, goal = item.get("line"), item.get("goal")
            if not (
                type(pos) is int
                and 1 <= pos <= len(page["sources"])
                and type(goal) is str
                and goal.strip()
                and _has_statement(page["sources"][pos - 1]["quote"])
            ):
                continue
            # Permit distinct, later refinements proposed by the original
            # planner. Descendants cannot generate recursive sibling cycles.
            refinement=expanded and not task.get("parent") and call["action"]=="plan"
            if (expanded and call["action"]=="review" and pos in checked
                    and task.get("attempts") and (page["id"],pos,"repair") not in issued):
                last=task["attempts"][-1]
                spec=last["spec"]
                if (spec.get("sources") and spec.get("program") and
                        any(r["line"]==pos for r in spec["checks"]) and
                        harness_scope.objections(spec["sources"],spec["checks"],
                                                  last.get("observed",{}),spec["program"])):
                    refinement=True
                    issued.add((page["id"],pos,"repair"))
            if version >= 4 and closed(pos) in issued and not refinement:
                continue
            if pos in used and not refinement and not (
                version >= 4
                and call["action"] == "plan"
                and pos in checked
                and pos != target
            ):
                continue
            goal = goal.strip()
            if expanded:
                semantic=(page["id"],"objective",harness_scope.target_key(goal))
                if semantic in issued or pos in page.get("history_sources",()):
                    continue
                issued.add(semantic)
            key = digest([page["id"], goal])
            if key in issued:
                continue
            issued.add(key)
            if version >= 4:
                batch.add(pos)
            else:
                used.add(pos)
            discovered.append(
                dict(id=key, focus=goal, target=pos, from_turn=i, parent=task["id"])
            )
        # Close a line after all siblings in the same answer are registered.
        # A replan or a child reusing that source cannot start another batch.
        if batch:
            used.update(batch)
            issued.update(map(closed, batch))
    if version >= 4:
        issued.update(map(closed, checked))
    if page.get("scope_version")==1:
        from . import harness_scope
        for pos in harness_scope.unresolved(task,page,decode,_has_statement):
            if closed(pos) in issued or pos in used:
                continue
            # A missing disposition cannot silently vanish. Carry its exact
            # immutable source through a separate, independently reviewed goal.
            target=page["sources"][pos-1]
            focus=f"补核第 {pos} 条的完整行为，保留触发条件和全部结果。"+target["quote"]
            key=digest([page["id"],focus])
            if key in issued:
                continue
            issued.update([key,closed(pos)])
            used.add(pos)
            discovered.append(dict(id=key,focus=focus,target=pos,from_turn=0,parent=task["id"]))
    return discovered


def coverage(j, obligations, links):
    """Account for each registered location once, not for every matching case.

    Scope here is repository clauses, not completeness of contractual acceptance.
    A candidate may have multiple conditions. Do not credit a successful sibling
    in place of any known missing evidence for that same citation.
    """

    def loc(ref):
        return ref.get("path"), ref.get("line")

    rows = {
        loc(o): "outside"
        for o in obligations
        if o.get("origin") in ("repository", "withheld")
        and o.get("path")
        and type(o.get("line")) is int
    }
    if not rows:
        return {}
    packets = {p["id"]: p for p in j["packets"]}
    for p in packets.values():
        for ref in p["sources"]:
            for line in range(ref["line"],ref.get("end",ref["line"])+1):
                key=ref["path"],line
                if key in rows:
                    rows[key] = "unplanned"
    missing = set()
    for t in j["tasks"]:
        if t["attempts"]:
            continue
        if t.get("target"):
            missing.add(loc(packets[t["packet"]]["sources"][t["target"] - 1]))
        missing.update(loc(r) for r in t.get("proposed", {}).get("sources", []))
    for key in missing & rows.keys():
        rows[key] = "planned"
    for link in links:
        key = loc(link["source"])
        if key in rows:
            result = link["status"]
            rows[key] = "blocked" if key in missing and result == "pass" else result
    counts = Counter(rows.values())
    return dict(
        total=len(rows),
        **{
            k: counts[k]
            for k in (
                "outside",
                "unplanned",
                "planned",
                "blocked",
                "review",
                "pass",
                "fail",
            )
        },
    )


def stagnation(window):
    """Pause only on sustained low yield across independent sources, never on size.

    The window starts after the last independently adjudicated goal. Inspect
    finished tasks only. Neither probes nor unreviewed runs reset this signal.
    """
    if len(window) < 6 or len({t["packet"] for t in window}) < 3:
        return None
    # A stream of actual experiments is valuable even when the outcomes
    # require manual review. Do not pause a healthy execution lane.
    if sum(bool(t["attempts"]) for t in window) * 5 > len(window):
        return None
    if any(t.get("verdict") not in ("review", "blocked") for t in window):
        return None
    rows = [r for t in window for r in t["turns"]]
    if len(rows) < 18:
        return None
    start = min(datetime.fromisoformat(r["started"]) for r in rows)
    end = max(datetime.fromisoformat(r["finished"]) for r in rows)
    elapsed = int((end - start).total_seconds())
    if elapsed < 300:
        return None
    reads = 0
    rejected = 0
    for t in window:
        issues = {d.get("turn") for d in t["diagnostics"] if d.get("reason")}
        for i, r in enumerate(t["turns"]):
            if r["action"] != "plan" or "purpose" in r:
                continue
            try:
                answer = decode(r.get("answer", ""))
            except (ValueError, TypeError, RecursionError):
                answer = {}
            if isinstance(answer, dict) and isinstance(answer.get("read"), str):
                reads += 1
            elif i in issues and not any(a["turn"] == i for a in t["attempts"]):
                rejected += 1
    # Slow, useful observations and legitimate gaps alone never trigger a pause.
    if (reads + rejected) * 2 < len(rows):
        return None
    return {
        "reason": "planning_stalled",
        "tasks": [t["id"] for t in window],
        "seconds": elapsed,
        "requests": len(rows),
        "executed_goals": sum(bool(t["attempts"]) for t in window),
        "reads": reads,
        "rejected": rejected,
    }


def verify_pause(j, supervised):
    pause = j.get("pause")
    waiting = [t for t in j["tasks"] if t["status"] == "pending"]
    if not waiting:
        require("pause" not in j, "没有待执行目标，暂停记录异常")
        return
    require(
        supervised and isinstance(pause, dict) and type(pause.get("tasks")) is list,
        "未执行目标没有暂停依据",
    )
    lookup = {t["id"]: t for t in j["tasks"] if t["status"] != "pending"}
    ids = pause["tasks"]
    require(
        all(type(i) is str and i in lookup for i in ids) and len(set(ids)) == len(ids),
        "暂停依据含重复或未知任务",
    )
    require(
        digest(stagnation([lookup[i] for i in ids])) == digest(pause),
        "暂停与真实执行记录不符",
    )
    for t in waiting:
        require(
            set(t)
            <= {
                "id",
                "topic",
                "packet",
                "status",
                "turns",
                "attempts",
                "diagnostics",
                "focus",
                "target",
                "parent",
                "from_turn",
            }
            and all(t[key] == [] for key in ("turns", "attempts", "diagnostics")),
            "未启动任务中包含执行记录",
        )


def reference_search(page, pages, query, *, window=2400):
    """Find another window of exact references in the sealed inventory.

    Citing an exemplar, model-supplied text or probe output is never permitted.
    Relevance is only for retrieval, never for passing a condition.
    """

    def words(text):
        return {
            word.casefold()
            for word in re.findall(r"[a-zA-Z_]\w+|[一-鿿]{2,}", text)
            if len(word) > 2
            and word.casefold()
            not in {
                "and",
                "the",
                "with",
                "for",
                "from",
                "this",
                "that",
                "are",
                "does",
                "can",
                "will",
                "you",
            }
        }

    terms = words(query)
    if not terms:
        return []
    seen = {digest(q) for q in page["sources"]}
    roots = {x.partition(".")[0] for x in page["packages"]}
    candidates = []
    for other in pages:
        if other["id"] == page["id"] or not roots.intersection(
            x.partition(".")[0] for x in other["packages"]
        ):
            continue
        for n, ref in enumerate(other["sources"], 1):
            quote = ref.get("quote", "")
            if not terms.intersection(words(quote)) or not _has_statement(quote):
                continue
            if not all(
                ref.get(k) for k in ("sha256", "path", "line")
            ) or goals.historical(ref):
                continue
            key = digest(ref)
            if key in seen:
                continue
            seen.add(key)
            score = sum(len(w) for w in terms.intersection(words(quote)))
            candidates.append((-score, other["id"], n, len(quote)))
    out = []
    for _, packet, line, size in sorted(candidates):
        if out and size > window:
            continue
        out.append(dict(packet=packet, line=line))
        window -= size
        if window <= 0:
            break
    return out


def extend_references(page, packets, refs):
    current = list(page["sources"])
    docs = dict(page.get("documents", {}))
    for ref in refs:
        item = packets[ref["packet"]]["sources"][ref["line"] - 1]
        current.append(item)
        docs[str(len(current))] = item["path"]
    return dict(page, sources=current, documents=docs)


def reference_view(t, page, packets, agent):
    """Reproduce lookup order and enforce availability before each check."""
    if agent and "reference_search" in agent:
        require(
            type(agent["reference_search"]) is int
            and agent["reference_search"] == 1
            and agent.get("version") == 3,
            "未知的原文检索协议",
        )
    prior = -1
    for row in t.get("diagnostics", []):
        if "extra_sources" not in row:
            continue
        i = row["turn"]
        require(
            agent
            and agent.get("reference_search") == 1
            and type(i) is int
            and prior < i < len(t["turns"])
            and row["extra_sources"]
            and (not t["attempts"] or i < t["attempts"][0]["turn"]),
            "补充原文没有事前授权或发生在正式执行后",
        )
        turn = t["turns"][i]
        require(
            turn["status"] == "returned"
            and turn["action"] == "plan"
            and not turn.get("purpose")
            and not turn.get("parent"),
            "缺少原文检索请求",
        )
        query = decode(turn["answer"])["read"]
        require(
            type(query) is str
            and row["query"] == query
            and digest(row["extra_sources"])
            == digest(reference_search(page, packets.values(), query)),
            "检索结果与冻结文档不符",
        )
        page = extend_references(page, packets, row["extra_sources"])
        prior = i
    return page


def missing_members(probes, image):
    """Recall missing members even when the original failed turn was compacted.

    This is guidance only. Inputs, object state or an installed extra may
    legitimately affect member availability. Never blacklist a method.
    """
    failures = {}
    for p in reversed(probes):
        if p.get("image") != image:
            continue
        observed = p.get("observed", {})
        if not observed.get("error"):
            break
        if observed["error"] != "AttributeError":
            continue
        missing = re.fullmatch(
            r"'([a-zA-Z][a-zA-Z0-9_]*)' object has no attribute '([a-zA-Z][a-zA-Z0-9_]*)'",
            str(observed.get("detail", "")),
        )
        if not missing:
            continue
        kind, name = missing.groups()
        failures.setdefault(kind, set()).add(name)
    return {k: sorted(v) for k, v in failures.items()}


def environment_images(t, policy, plan):
    """Replay the selected image for every turn; never trust the final image alone."""
    agent = policy.get("agent")
    records = t.get("environments", [])
    require(not records or agent, "未授权的环境变更")
    choices = (agent or {}).get("extras", [])
    current = (agent or {}).get("selected", [])
    recovery = (agent or {}).get("version") == 3
    image = None if recovery and plan.get("strategy") == "build" else plan["image"]
    variants = set()
    by_turn = {e["turn"]: e for e in records}
    require(
        len(by_turn) == len(records)
        and list(by_turn) == sorted(by_turn)
        and all(type(i) is int and 0 <= i < len(t["turns"]) for i in by_turn),
        "环境变更重复或缺少来源",
    )
    images = {}
    for i, call in enumerate(t["turns"]):
        images[i] = image
        if "context_receipt" in call:
            ctx = call["context_receipt"]
            history = ctx["history"]
            exposed = ctx["tools"]
            require(
                agent
                and call["action"] in ("plan", "repair")
                and not call.get("purpose")
                and type(history) is list
                and history == sorted(set(history))
                and all(
                    type(n) is int
                    and 0 <= n < i
                    and t["turns"][n]["status"] == "returned"
                    and not t["turns"][n].get("purpose")
                    for n in history
                )
                and type(exposed) is list
                and len(exposed) == len(set(exposed))
                and set(exposed) <= {"prepare", "lookup", "probe", "execute", "defer"}
                and {"execute", "defer"} <= set(exposed)
                and all(type(n) is int and n > 0 for n in ctx["source_ids"]),
                "实际规划上下文与已完成的调用记录不符",
            )
            missing = missing_members(
                [p for p in t.get("probes", ()) if p["turn"] < i], image
            )
            require(
                ctx["missing_members"] == missing, "未将同环境缺失的调用入口传回模型"
            )
        if "tool" in call:
            tool = call["tool"]
            fields = {
                "execute": "program",
                "defer": "gap",
                "prepare": "extras",
                "lookup": "read",
                "probe": "explore",
            }
            request = decode(call["answer"])
            require(
                agent
                and call["status"] == "returned"
                and not call.get("purpose")
                and call["action"] in ("plan", "repair")
                and tool["name"] in fields
                and (
                    "context_receipt" not in call
                    or tool["name"] in call["context_receipt"]["tools"]
                )
                and fields[tool["name"]] in request
                and tool["arguments"] == digest(request),
                "工具调用与模型请求不符",
            )
        if i not in by_turn:
            continue
        entry = by_turn[i]
        request = decode(call["answer"])
        change = recovery and "profile" in request
        require(
            ("profile" in entry) == change
            and (
                not change
                or request["profile"] in ("full", "runtime")
                and request["profile"] == entry["profile"]
            ),
            "环境类型与模型请求不符",
        )
        switch = "python" in request
        require(
            ("python" in entry) == switch
            and (
                not switch
                or change
                and type(request["python"]) is str
                and request["python"] in agent.get("runtimes", [])
                and re.fullmatch(r"3\.[0-9]+", request["python"])
                and request["python"] == entry["python"]
            ),
            "运行时版本与请求不一致",
        )
        require(
            ("runtime_recipe" in entry) == (switch and "image" in entry)
            and (
                "runtime_recipe" not in entry
                or re.fullmatch("[0-9a-f]{64}", entry["runtime_recipe"])
            ),
            "缺少运行时镜像构建记录",
        )
        variant = (
            entry.get("profile", "full"),
            tuple(entry["extras"]),
            entry.get("python"),
        )
        require(not recovery or variant not in variants, "环境构建重复")
        variants.add(variant)
        require(
            call["status"] == "returned"
            and call["action"] in ("plan", "repair")
            and set(request)
            == (
                ({"extras", "profile"} if change else {"extras"})
                | ({"python"} if switch else set())
            )
            and type(request["extras"]) is list
            and set(request["extras"]) <= set(choices)
            and (not recovery or len(request["extras"]) == len(set(request["extras"])))
            and (change or set(request["extras"]) - set(current))
            and sealed(entry)
            and entry["extras"]
            == sorted(
                set(request["extras"])
                if change
                else set(current) | set(request["extras"])
            )
            and entry["snapshot"] == plan["snapshot"]
            and call["finished"] <= entry["started"] <= entry["finished"]
            and (
                i + 1 == len(t["turns"])
                or entry["finished"] <= t["turns"][i + 1]["started"]
            ),
            "环境变更不符合项目依赖声明或执行时序",
        )
        if "error" in entry:
            require(
                entry["error"] and "image" not in entry and "generated" not in entry,
                "失败的环境不能用于执行",
            )
        else:
            require(
                re.fullmatch("sha256:[0-9a-f]{64}", entry["image"])
                and re.fullmatch("[0-9a-f]{64}", entry["manifest"]),
                "环境缺少镜像及依赖摘要",
            )
            if "generated" in entry:
                artifact = entry["generated"]
                require(
                    recovery
                    and set(artifact) == {"path", "module", "image", "sha256"}
                    and artifact["image"] == entry["image"]
                    and re.fullmatch(
                        r"(?:[a-zA-Z_]\w*/)+_?version\.py", artifact["path"]
                    )
                    and artifact["module"]
                    == artifact["path"].removeprefix("src/")[:-3].replace("/", ".")
                    and re.fullmatch("[a-f0-9]{64}", artifact["sha256"]),
                    "版本模块未绑定当前环境",
                )
            current, image = entry["extras"], entry["image"]
    return images


def verify_reading(t, p):
    from . import harness_scope
    if "output_basis_version" in p:
        require(type(p["output_basis_version"]) is int and p["output_basis_version"] == 1 and p.get("scope_version") == 1,
                "未知的状态码依据核验版本")
    version = p.get("reread_version")
    if "reread_version" in p:
        require(type(version) is int and version == 1 and p.get("scope_version") == 1,
                "未知的独立复读版本")
    turns = t["turns"]
    indexes = [i for i, call in enumerate(turns) if call.get("purpose") == "independent_reading"]
    body = harness_scope.reread_request(t, p, decode, _has_statement)
    require(indexes == ([1] if body else []), "遗漏或重复独立复读")
    if body:
        system = harness_scope.SECOND_READING
        content = json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        step = turns[1]
        require(step["action"] == "plan" and step.get("parent") is None
                and step.get("instruction") == digest(system)
                and step.get("input") == digest([system, content])
                and not any(a.get("turn") == 1 for a in t["attempts"]),
                "独立复读输入或任务用途不一致")


def verify(s):
    auto = s["plan"]["automation"]
    plan = auto["harness"]
    if plan.get("version")==7:
        from . import native_proof
        return native_proof.verify(s)
    policy = plan["journeys"]
    j = s["journeys"]
    require(
        type(j["version"]) is int
        and type(policy["version"]) is int
        and j["version"] == policy["version"] in (1, 2, 3, 4, 5, 6),
        "业务规则版本不一致",
    )
    agent = policy.get("agent")
    if agent is not None:
        require(
            type(agent.get("version")) is int
            and agent["version"] in (1, 2, 3)
            and j["version"] == 6
            and policy.get("supervision_version") == 1
            and agent["extras"] == sorted(s["harness"]["overview"]["extras"])
            and agent["selected"]
            == sorted(
                next(
                    (
                        a["extras"]
                        for a in s["harness"]["attempts"]
                        if a["state"] == "ready"
                    ),
                    [],
                )
            ),
            "可用依赖组与初始环境不符",
        )
    supervised = "supervision_version" in policy
    if agent and ("initial_python" in agent or "runtimes" in agent):
        ready = next((a for a in s["harness"]["attempts"] if a["state"] == "ready"), {})
        require(
            agent.get("initial_python") == ready.get("python")
            and type(agent["runtimes"]) is list
            and len(set(agent["runtimes"])) == len(agent["runtimes"])
            and all(
                type(v) is str and re.fullmatch(r"3\.[0-9]+", v)
                for v in agent["runtimes"]
            )
            and not (
                str(ready.get("python", "")).count(".") == 2 and agent["runtimes"]
            ),
            "运行时版本与初始环境不符",
        )
    nullable = "lookup" if (agent or {}).get("version") in (2, 3) else supervised
    if supervised:
        require(
            type(policy["supervision_version"]) is int
            and policy["supervision_version"] == 1
            and policy.get("alignment_version") == 1,
            "业务执行监督版本不一致",
        )
    if "alignment_version" in policy:
        require(
            j["version"] == 6
            and type(policy["alignment_version"]) is int
            and policy["alignment_version"] == 1,
            "业务目标复核版本不一致",
        )
    pages = j["packets"]
    require(
        [p["id"] for p in pages] == policy["packets"]
        and all(sealed(p, "id") for p in pages),
        "业务材料变动",
    )
    require(digest(j["reading"]) == policy["reading"], "发现清单不一致")
    for p in pages:
        fixtures.validate(p)
        if "scope_version" in p:
            require(type(p["scope_version"]) is int and p["scope_version"]==1,"未知的业务目标依据版本")
            for r in p["sources"]:
                if "section" in r:
                    require(0 < r["section_line"] < r["line"] and
                            re.fullmatch(r"#{1,6}\s+`?"+re.escape(r["section"])+r"`?\s*",r["section_quote"]),
                            "业务主题与标题不一致")
    packets = {p["id"]: p for p in pages}
    tasks = j["tasks"]
    verify_pause(j, supervised)
    if j.get("interventions"):
        known = {t["id"]: t for t in tasks}
        processed = set()
        for record in j["interventions"]:
            ids = record["tasks"]
            require(
                agent
                and len(ids) == len(set(ids))
                and not processed.intersection(ids)
                and set(ids) <= known.keys()
                and digest(stagnation([known[k] for k in ids])) == digest(record),
                "干预记录与真实任务不符",
            )
            processed.update(ids)
    require(
        len(packets) == len(pages) and set(packets) == {t["packet"] for t in tasks},
        "材料未处理",
    )
    seen = set()
    followups = {}
    issued = set()
    used = {key: set() for key in packets}
    targets = {}
    for t in tasks:
        if t.get("focus"):
            targets[t["id"]] = (
                dict(
                    id=t["id"],
                    focus=t["focus"],
                    target=t.get("target"),
                    from_turn=t.get("from_turn"),
                    parent=t.get("parent"),
                )
                if j["version"] >= 3
                else t.get("target")
            )
        else:
            require(t.get("target") is None, "主任务不应另设补测依据")
    for t in tasks:
        p = packets[t["packet"]]
        require(
            t["topic"] == p["topic"]
            and (
                t["status"] == "pending"
                or (sealed(t) and t["status"] in ("finished", "blocked", "review"))
            ),
            "业务任务不完整",
        )
        require(
            t["id"] == digest([p["id"], t["focus"]]) and t["id"] not in seen,
            "业务任务重复或目标改变",
        )
        seen.add(t["id"])
        if j["version"] >= 3 and t.get("focus"):
            require(t["id"] in followups, "补测缺少更早的规划记录")
        if t["status"] == "pending":
            continue
        verify_reading(t, p)
        turns = t["turns"]
        initial = goals.intent(t, p, decode) if j["version"] >= 6 else None
        if j["version"] >= 6:
            for idx, step in enumerate(turns):
                if step.get("purpose") == "decomposition":
                    require(
                        idx == 0
                        and step["action"] == "plan"
                        and not t.get("parent")
                        and step["instruction"] == digest(goals.DECOMPOSE),
                        "目标分析来源异常",
                    )
        for call in turns:
            require(
                sealed(call)
                and call["packet"] == p["id"]
                and call["started"] <= call["finished"]
                and call["model"] == s["harness"]["model"],
                "推理记录不一致",
            )
        # Every intermediate decision must refer to the observation that
        # already existed at that point, including failed support reviews.
        original_packet = p
        p = reference_view(t, p, packets, agent)
        images = environment_images(t, policy, plan)
        by_turn = {a["turn"]: a for a in t["attempts"]}
        require(len(by_turn) == len(t["attempts"]), "同一答复不能产生多次执行")
        parent = None
        previous_end = None
        control_rows = [
            i for i, turn in enumerate(turns) if turn.get("purpose") == "counterexample"
        ]
        if control_rows:
            require(
                j["version"] >= 6
                and t["attempts"]
                and control_rows == [t["attempts"][0]["turn"] + 1],
                "反例复核必须在首次正式执行前完成",
            )
            revision = turns[control_rows[0]]
            plan_turn = turns[control_rows[0] - 1]
            first_try = t["attempts"][0]
            require(
                revision["action"] == "plan"
                and revision["parent"] is None
                and revision["instruction"] == digest(goals.CONTROL)
                and plan_turn["finished"]
                <= revision["started"]
                <= revision["finished"]
                <= first_try["frozen"],
                "反例复核与原方案或执行时序不符",
            )
        for turn_index, call in enumerate(turns):
            if turn_index in control_rows:
                continue  # Separate falsification call, bound to the original turn above.
            require(
                call.get("parent") == parent
                and (previous_end is None or previous_end <= call["started"])
                and (
                    call["action"] == "plan"
                    if parent is None
                    else call["action"] in ("repair", "review")
                ),
                "中间推理记录与执行时间或原始读数不符",
            )
            attempt = by_turn.get(turn_index)
            if attempt:
                parent = attempt["receipt"]
                previous_end = attempt["finished"]
            else:
                previous_end = call["finished"]
        supplements = {}
        for note in t.get("diagnostics", []):
            if "public_routes" in note:
                pos = note["turn"]
                require(
                    j["version"] >= 6
                    and type(pos) is int
                    and 0 <= pos < len(turns)
                    and turns[pos]["status"] == "returned"
                    and (
                        turns[pos]["action"] == "plan"
                        or agent
                        and turns[pos]["action"] == "repair"
                    ),
                    "入口检索缺少规划请求",
                )
                for hint in note["public_routes"]:
                    other = packets.get(hint["packet"])
                    require(
                        other
                        and other["id"] != p["id"]
                        and other["topic"].partition(".")[0]
                        in {x.partition(".")[0] for x in p["packages"]}
                        and hint["entries"]
                        and all(
                            e in other.get("public_entries", [])
                            or e in other.get("signatures", "").splitlines()
                            for e in hint["entries"]
                        ),
                        "补充调用入口不在冻结材料中",
                    )
            if "related_usage" not in note:
                continue
            pos = note["turn"]
            require(
                type(pos) is int
                and 0 <= pos < len(turns)
                and turns[pos]["status"] == "returned",
                "补读缺少原始请求",
            )
            for hint in note["related_usage"]:
                related = packets.get(hint["packet"])
                require(
                    related
                    and hint["topic"] == related["topic"]
                    and hint["usage"] in related["usage"],
                    "补读内容不在冻结材料中",
                )
                supplements.setdefault(pos, []).append(hint["usage"])
        last = None
        if t.get("target"):
            used[p["id"]].add(t["target"])
        if "proposed" in t:
            require(
                (not plan["image"] or plan["strategy"] == "build")
                and (
                    not agent
                    or agent.get("version") != 3
                    or not images.get(len(turns) - 1)
                )
                and not t["attempts"]
                and turns
                and turns[-1]["action"] == "plan"
                and turns[-1]["status"] == "returned",
                "无效的未执行方案",
            )
            proposal = decode(turns[-1]["answer"])
            if j["version"] >= 3:
                proposal.pop("also", None)
            if agent and "program" in proposal:
                proposal["program"] = normalize.result_expression(proposal["program"])
            proposed = bind(proposal, p, version=j["version"])
            require(
                not t.get("target")
                or t["target"] in {r["line"] for r in proposed["checks"]},
                "未执行计划丢失补测目标",
            )
            require(digest(proposed) == digest(t["proposed"]), "未执行方案与模型不符")
        for a in t["attempts"]:
            require(
                sealed(a)
                and a["snapshot"] == plan["snapshot"]
                and a["image"] == images.get(a["turn"])
                and a["task"] == t["id"],
                "执行回执或版本不符",
            )
            require(a["previous"] == (last or {}).get("receipt"), "修正丢失原记录")
            require(
                a["id"] == digest([t["id"], a["spec"], a["previous"]]), "判据摘要不符"
            )
            require(
                images.get(a["turn"])
                and (plan["strategy"] != "build" or agent and agent.get("version") == 3)
                and type(a["turn"]) is int
                and a["turn"] >= 0,
                "执行条目无有效运行环境或计划",
            )
            call = turns[a["turn"]]
            require(
                call["parent"] == a["previous"]
                and call["action"] == ("repair" if last else "plan"),
                "调用来源不符",
            )
            require(
                call["status"] == "returned"
                and call["finished"] <= a["frozen"] <= a["started"] <= a["finished"]
                and call["action"] in ("plan", "repair"),
                "执行前没有冻结规则",
            )
            if last:
                require(
                    last["finished"] <= call["started"]
                    and last["verdict"] == "blocked",
                    "不允许改写已有差异",
                )
            got = decode(call["answer"])
            if j["version"] >= 3 and not last:
                got.pop("also", None)
            if last:
                require(set(got) == {"program"}, "未授权修订")
                got = {k: last["spec"][k] for k in ("title", "why", "checks")} | got
            if agent and "program" in got:
                got["program"] = normalize.result_expression(got["program"])
            spec = bind(
                got,
                p,
                last["spec"] if last else None,
                observation=last["observed"] if last else None,
                objective=goals.frozen_objective(t, p, decode)
                if last and agent and agent.get("version") in (2, 3)
                else None,
                version=j["version"],
                additional_usage=[
                    text
                    for pos, items in supplements.items()
                    if pos < a["turn"]
                    for text in items
                ],
            )
            require(digest(spec) == digest(a["spec"]), "执行方案未绑定模型原始设计")
            if j["version"] >= 6:
                require(
                    not call.get("purpose")
                    and (
                        not initial
                        or initial["line"] in {q["line"] for q in spec["checks"]}
                    ),
                    "执行脱离原目标",
                )
            require(
                not t.get("target")
                or t["target"] in {q["line"] for q in spec["checks"]},
                "没有验证补测目标",
            )
            used[p["id"]].update(q["line"] for q in spec["checks"])
            if last:
                intervening = [
                    turns[i]
                    for i in range(last["turn"] + 1, a["turn"])
                    if i not in control_rows
                ]
                require(
                    intervening
                    and intervening[0]["action"] == "review"
                    and all(
                        other["action"] == "repair"
                        and other["parent"] == last["receipt"]
                        for other in intervening[1:]
                    ),
                    "修正链不连续",
                )
                decision = next(
                    (
                        v
                        for v in reversed(turns[: a["turn"]])
                        if v["action"] == "review"
                    ),
                    {},
                )
                require(
                    decision.get("action") == "review"
                    and decision["parent"] == last["receipt"]
                    and decision["status"] == "returned"
                    and last["finished"]
                    <= decision["started"]
                    <= decision["finished"]
                    <= call["started"]
                    and decode(decision["answer"]).get("action") == "repair",
                    "修正决定没有关联原尝试",
                )
            replay = assess(spec, a["observed"], p)
            require(
                all(digest(a[k]) == digest(v) for k, v in replay.items()),
                "对照或读数复核不通过",
            )
            last = a
        review = t.get("review")
        if review:
            r = turns[-1]
            require(
                last
                and r["action"] == "review"
                and r["status"] == "returned"
                and r["started"] >= last["finished"]
                and r["parent"] == last["receipt"]
                and digest(decode(r["answer"])) == digest(review)
                and review["action"] in ("accept", "review", "repair"),
                "模型复核未绑定最近执行",
            )
            if j["version"] < 3 and review.get("next"):
                n = review.get("next_line")
                key = digest([p["id"], review["next"]])
                if (
                    type(n) is int
                    and 1 <= n <= len(p["sources"])
                    and n not in used[p["id"]]
                    and key not in followups
                ):
                    require(not t.get("deferred"), "不应跳过未处理的引用")
                    followups[key] = n
                else:
                    require(t.get("deferred") or key in followups, "重复的补测目标")
        if j["version"] >= 3:
            for child in related_goals(
                t, original_packet, used[p["id"]], issued, version=j["version"]
            ):
                followups[child["id"]] = child
        record = None
        if j["version"] >= 6:
            record = business_record(t, p, nullable=nullable)
            record = verify_alignment(
                t, record, policy.get("alignment_version") == 1, s["harness"]["model"]
            )
            if control_rows:
                spec = t["attempts"][0]["spec"]
                aim = record["original"]["aim"]
                inputs = goals.control_request(aim, spec)
                wire = goals.control_wire(inputs)
                require(
                    not goals.controls(aim, spec, nullable=nullable)
                    and goals.independent_control_input(t, aim, spec, decode)
                    and all(p["finished"] <= revision["started"] for p in t.get("probes", []))
                    and revision["input"] == digest([goals.CONTROL, wire]),
                    "反例复核未绑定原始目标、操作和判据",
                )
            require(
                digest(t.get("coverage")) == digest(record),
                "业务目标或反例证据与原始规划不符",
            )
            seen_probes = set()
            for probe in t.get("probes", []):
                pos = probe["turn"]
                require(
                    type(pos) is int
                    and 0 <= pos < len(turns)
                    and pos not in seen_probes
                    and pos not in by_turn,
                    "探索和正式验收的来源混淆",
                )
                seen_probes.add(pos)
                turn = turns[pos]
                require(
                    sealed(probe)
                    and probe["task"] == t["id"]
                    and probe["image"] == images.get(pos)
                    and images.get(pos)
                    and probe["snapshot"] == plan["snapshot"]
                    and (
                        turn["action"] == "plan"
                        or agent
                        and turn["action"] == "repair"
                        and turn.get("parent")
                    )
                    and turn["status"] == "returned"
                    and turn["finished"] <= probe["started"] <= probe["finished"]
                    and (
                        pos + 1 == len(turns)
                        or probe["finished"] <= turns[pos + 1]["started"]
                    )
                    and probe.get("source", "explore") in ("program", "explore")
                    and (
                        normalize.result_expression(
                            decode(turn["answer"])[probe.get("source", "explore")]
                        )
                        if agent
                        else decode(turn["answer"])[probe.get("source", "explore")]
                    )
                    == probe["program"]
                    and (
                        (record["original"] and record["original"]["turn"] <= pos)
                        or (
                            agent
                            and agent.get("version") in (2, 3)
                            and record.get("intent")
                            and probe.get("source") == "explore"
                        )
                    ),
                    "隔离探索缺少先决目标或时序不符",
                )
                goals.inspect_probe(probe["program"], p["packages"])
        require(
            t["status"] == status(t["verdict"])
            and t["verdict"]
            == final(last, review, version=j["version"], record=record),
            "本次程序判断与业务结论不一致",
        )
        if not last:
            require(bool(t.get("gap")), "缺少未执行原因")
    require(all(digest([p["id"], ""]) in seen for p in pages), "独立计划丢失")
    require(digest(targets) == digest(followups), "遗留任务没有处理或任务缺少依据")
    if any(p.get("scope_version")==1 for p in pages):
        require(digest(j.get("source_register"))==digest(source_register(j)),
                "原文、目标、执行事件与缺口清单不一致")
    from .harness_scope import reassess_status
    v = projection(tasks, auto["discovery"]["obligations"])
    reconsider = reassess_status(tasks)
    if reconsider:
        v["reassessed_status"] = reconsider
    require(
        v["summary"] == j["summary"] and v["links"] == j["links"],
        "业务统计与关联不一致",
    )
    if j["version"] >= 4:
        counts = coverage(j, auto["discovery"]["obligations"], v["links"])
        if counts:
            v["coverage"] = counts
    return v
