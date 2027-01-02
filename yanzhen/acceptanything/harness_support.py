"""Conservative recognition of SDK parameter and result descriptions.

Neither predicate determines that a claim is true. A local field rule can
justify a field test without establishing any link between two operations.
Only a recognisable field declaration is downgraded here. Other text still
needs the independent support review. No model, project or runtime dependencies.
"""

from __future__ import annotations

import ast
import re


def unsupported_constant(rule, quote, program):
    """Flag short label/enum guesses, not derived templates or numeric formulae.

    A lexical match is a necessary condition for this narrow family only.
    Require an exact token in the cited contract or a value actually supplied
    to an operation. Never treat the output label or a comment as input.
    """
    value = rule.get("expected")
    if rule.get("op") not in ("eq", "has_key", "lacks_key") or not isinstance(
        value, str
    ):
        return False
    if not re.fullmatch(r"[^\W\d][\w-]*", value):
        return False
    if re.search(r"(?<![a-zA-Z0-9_])" + re.escape(value) + r"(?![a-zA-Z0-9_])", quote):
        return False
    if rule["op"] != "eq":
        return True
    tree = ast.parse(program)
    aliases = {}

    def contains(node):
        if isinstance(node, ast.Constant):
            return node.value == value
        if isinstance(node, ast.Name):
            return aliases.get(node.id, False)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(contains(v) for v in node.elts)
        if isinstance(node, ast.Dict):
            return any(contains(v) for v in node.values)
        return False

    for step in tree.body:
        for call in ast.walk(step):
            if not isinstance(call, ast.Call):
                continue
            if isinstance(call.func, ast.Attribute) and call.func.attr == "get":
                continue
            if any(
                contains(n) for n in [*call.args, *(kw.value for kw in call.keywords)]
            ):
                return False
        if isinstance(step, ast.Assign):
            supplied = contains(step.value)
            for target in step.targets:
                if isinstance(target, ast.Name):
                    aliases[target.id] = supplied
    return True


def disclaimed(text):
    """Explicit withdrawal of the basis invalidates a concurrent accept vote."""
    return bool(
        re.search(
            r"(?:未(?:明确)?(?:规定|承诺|保证|说明|给出|定义|约定|提供|提及)|"
            r"(?:无(?:法)?|不能|不足以)(?:直接|明确|独立|据此)?(?:推出|推断|确定|证明|验证|支持)|"
            r"(?:缺少|缺乏|没有|无)(?:明确|足够|独立|可靠|直接|文档|原文|有效|的){0,5}(?:依据|支撑|证据)|"
            r"(?:证据|依据|支撑)不足|(?:断言|判据|推导|假设)(?:错误|无效|不成立)|"
            r"\b(?:does not|doesn't|cannot|can't|not|never|no|insufficient|lacks?)\s+"
            r"(?:(?:explicitly|clearly|enough|direct|documented|sufficient|independent)\s+)*"
            r"(?:specif(?:y|ied)|define[ds]?|imply|guarantee[ds]?|supported|support|evidence|establish|justify|justified|infer|documented)\b)",
            text,
            re.I,
        )
    )


_NAME = r"(?:[A-Za-z_][\w.-]*|[\u4e00-\u9fff]{1,12})"
_FIELD = re.compile(
    rf"^(?P<name>{_NAME})\s*(?:[(（](?P<type>.+?)[)）]\s*)?[:：]\s*(?P<body>.*)$"
)
_TYPED = re.compile(rf"^(?P<name>{_NAME})\s*[(（](?P<type>[\w.,，、 |[\]<>]+)[)）]$")
_PARAM = re.compile(
    r"^:(?:param(?:eter)?|arg(?:ument)?|key|keyword|ivar|var|type|attr(?:ibute)?)\s+([^:]+):\s*(.*)$",
    re.IGNORECASE,
)
_TYPE = re.compile(
    r"(?:[A-Za-z_][\w.]*)(?:\[.*\])?(?:[\s,，|/]+(?:[A-Za-z_][\w.]*|可选|必填))*"
)
_CAPTION = re.compile(
    r"(?i)^(?:returns?|raises?|throws?|example[s]?|e\.g\.|usage|note|warning|behavior|behaviour|"
    r"constraints?|conditions?|effects?|request|response|input|output|result|expected|actual|"
    r"error|exception|default|format|rule|Q|A|parameters?|arguments?|预期输出|示例|举例|例如|样例|返回值?|输出|输入|结果|预期|"
    r"注意|说明|提示|约束|规则|行为|异常|错误|条件|默认值?|格式)$"
)
# A property of the field alone can still be tested: a bound, literal,
# uniqueness requirement, default, wire format, enumeration or other constraint.
_PROPERTY = re.compile(
    r"(?ix)\b(?:defaults?|mandatory|required|must|shall|cannot|non[- ]?(?:null|empty|negative)|unique(?:ness)?|"
    r"formats?|patterns?|regex|uuid|iso[- ]?8601|rfc[- ]?\d+|utf[- ]?8|json|"
    r"joined\s+with|separated\s+by|delimited\s+by|highest|lowest|minimum|maximum|min|max|limit(?:ed)?|range|between|at\s+(?:least|most)|"
    r"(?:positive|negative)\s+(?:number|integer|value)|one\s+of|either|only|allowed\s+values?|"
    r"valid\s+values?|literal|enum|true|false|null|none|examples?|e\.g\.)\b|"
    r"默认|必填|必须|禁止|首次.{0,12}为|通配符|(?:用|以).{1,16}连接|包含.{1,48}字段|最高|最低|不能|不能为空|不得|非空|不允许|唯一|自动生成|格式|编码|正则|"
    r"范围|限于|长度为|不能超过|大于|小于|至少|至多|最小|最大|枚举|仅限|只能|取值|"
    r"可选值|支持的值|值为|如\s*[\"“]|二选一|为正|正整数|非负|例如|示例|样例|比如|支持.{0,20}(?:种|、)|"
    r"\bsuch\s+as\b|\bsupports\b|\bcan\s+be\b|\be\.g\.|\b(?:ISO|RFC)[-\s]?\d+|\d+\s*(?:to|[-—~至])\s*\d+|"
    r"\b(?:length|up\s+to|no\s+more\s+than|no\s+less\s+than|exactly)\s+\d+|"
    r"(?:<=?|>=?|==|≠|≤|≥)\s*[-+]?\d|"
    r"(?:^|[:：]\s*)[-+]?\d+(?:[.]\d+)?(?:\s*[\w%]+)?[。.]?$"
)
# A relationship is stronger than a noun phrase describing an input or output.
# In particular, 'number of items to return' and 'ID returned by the server'
# are nominal descriptions. 'read() returns the same ID' is an operation.
_OPERATION = re.compile(
    r"(?ix)(?:=>|→|->|⟶)|"
    r"\b(?:returns|yields|raises|throws|rejects|fails|retrieves|fetches|"
    r"reads|stores|saves|writes|preserves|updates|changes|overwrites|replaces|"
    r"removes|deletes|triggers|skips|filters|sorts|appends|increments|"
    r"clears|resets|limits|truncates|overrides|retains|aggregates|merges|converts|reuses|keeps)\b|"
    r"\b(?:before|after|when|if|unless|on|once)\b.{0,80}\b(?:save|restore|clear|return|load|"
    r"merge|reject|store|persist|discard|read|write|overwrite|skip|fail|raise|apply|ignore|"
    r"preserve|truncate|trigger|enable|disable|filter|no\s+update|no\s+change)\b|"
    r"\b(?:will\s+be|must\s+be|is|are)\s+(?:filled|injected|hashed|appended|"
    r"converted|written|read|suppressed|enabled|disabled|applied|skipped|removed)\b|"
    r"\b(?:same\s+(?:as|value)|equal\s+to)\b.{0,50}\b(?:input|provided|passed|supplied|written|saved)\b|"
    r"\b(?:will|must|shall|does|do|should|can|never|always|otherwise|then)"
    r"(?:\s+not)?\s+(?:return|raise|throw|reject|read|save|create|write|"
    r"store|set|replace|remove|preserve|keep|overwrite|change|update|skip|apply|trigger|use)\b|"
    r"\b(?:after|before|upon|once)\s+(?:the\s+)?(?:calling|saving|reading|writing|updating|inserting|deleting|\w+\()|"
    r"\b(?:created\s+automatically|(?:attempts?|tries)\s+to\s+infer)\b|"
    r"\b(?:raised|thrown|rejected|ignored|persisted|stored|returned|overwritten|preserved)\s+(?:if|when|after|before|on)\b|"
    r"\b(?:is|are|will\s+be|must\s+be)\s+(?:persisted|ignored|stored|overwritten|preserved|truncated)\b|"
    r"(?:返回|读取|写入|查询|保存|设置|获取|生成|调用|创建|更新|重启|重置|删除|执行|提交|传入)(?:之后|后|前)|"
    r"(?:如果|若|当|为|未|无效|不合法|为空|否则).{0,48}(?:时|则|会|，|,).{0,32}(?:返回|拒绝|清空|截断|保存|忽略|跳过|读取|写入|删除|持久化|覆盖|更新|过滤|替换|触发|启用|禁用)|"
    r"自动创建|时发出|后调用|抛出|报错|会被(?:保存|截断|忽略|移除|清空|覆盖)|(?:重新|再次|随后|后续)(?:读取|获取|查询)|"
    r"将.{1,32}(?:写入|保存|覆盖|转换为|复用为|截断|设为|设置为|替换为)|"
    r"时(?:生效|失效|自动注入)|(?:等于|与).{0,36}(?:写入|传入|保存|设置).{0,20}(?:一致|相同|的值)|"
    r"(?:直接|应当|将|会|仍|始终|自动|必须|不|可|时|后|[)）])\s*(?:返回|保存|写入|读取|覆盖|清空|删除|触发|忽略|替换|更新|跳过|拒绝)|"
    r"(?:^|[，。；:：])\s*(?:返回|保存|读取|写入|移除|拒绝|过滤|触发|删除|清空|覆盖|忽略|替换)(?!的)"
)


def _field(text):
    """Return the description and any explicit local constraint, or no field."""
    text = re.sub(r"^(?:[-+*]|\d+[.)])\s+", "", text.strip().lstrip("> ").strip())
    marked = text.startswith(("**", "`", "__"))
    if re.search(r"(?:=>|→|->)\s*\S|`[a-zA-Z_][\w.]*\([^)]*\)`", text):
        return None
    plain = text.replace("**", "").replace("`", "").strip()
    if plain.startswith("|"):
        if re.search(r"\w+\([^)]*\)", plain):
            return None
        parts = [s.strip() for s in re.split(r"(?<!\\)\|", plain.strip("|"))]
        if (
            len(parts) < 2
            or not re.fullmatch(_NAME, parts[0])
            or _CAPTION.fullmatch(parts[0])
        ):
            return None
        if len(parts) > 2 and _TYPE.fullmatch(parts[1]):
            kind = parts[1]
            body = " | ".join(parts[2:])
        elif re.match(r"\|\s*(?:`|\*\*)", text) or re.fullmatch(
            r"(?i)field|parameter|name|参数名?|字段名?", parts[0]
        ):
            kind = ""
            body = " ".join(parts[1:])
        else:
            return None
        return body, kind
    if param := _PARAM.fullmatch(plain):
        return param[2], param[1]
    if m := _FIELD.fullmatch(plain):
        name = m["name"]
        if (
            _CAPTION.fullmatch(name)
            and not text.startswith("`")
            and (not m["type"] or not name.isascii() and name != "返回值")
        ):
            return None
        if ("." in name and m["type"]) or (
            name.startswith(("获取", "设置", "写入", "调用", "返回"))
            and name not in {"返回值", "返回码", "返回结果"}
        ):
            return None
        if not m["type"] and (
            not name.isascii()
            and not re.fullmatch(
                r"(?:字段|参数|名称|姓名|状态码|用户|订单|账号|版本|标识|编号|类型|数据|地址|消息|内容|结果){1,3}",
                name,
            )
            or m["body"].count("。") + m["body"].count(". ") > 1
            and not re.fullmatch(r"[a-z_]\w*", name)
        ):
            return None
        if m["type"] and ("(" in m["type"] or ")" in m["type"]):
            return None
        return m["body"], m["type"] or ""
    if (m := _TYPED.fullmatch(plain)) and re.search(
        r"(?i)^(?:str|bool|int|float|list|array|object|dict|bytes|string|number|any)\b",
        m["type"],
    ):
        return "", m["type"]
    if marked and re.fullmatch(_NAME, plain) and not _CAPTION.fullmatch(plain):
        return "", ""
    return None


def _is_field(quote, *, accept_properties):
    if not isinstance(quote, str) or not quote.strip():
        return False
    for line in quote.splitlines():
        if not line.strip():
            continue
        field = _field(line)
        if not field:
            return False
        body, kind = field
        if _OPERATION.search(body):
            return False
        if not accept_properties and (
            _PROPERTY.search(body)
            or re.search(
                r"(?i)\b(?:literal|required|mandatory|default|enum)\b|默认|必填|枚举",
                kind,
            )
            or re.search(
                r"""(?:["'].*["'][。.]?$)|(?:^|[:：]\s*)[\w-]+(?:\s*[,|、]\s*[\w-]+)+[。.]?$""",
                body,
            )
            or re.search(r"[:：]\s*`[^`]+`[。.]?$", line)
            or re.search(r"`[^`]+`\s*(?:、|或|or|,)\s*`[^`]+`", line)
            or (
                not line.lstrip("> ").startswith("|")
                and re.search(r"`[^`]+`\s*\|\s*`[^`]+`", line)
            )
        ):
            return False
    return True


def describes_action(quote: str) -> bool:
    """Retrieval cue only. Never sufficient to prove a promise."""
    return bool(isinstance(quote, str) and _OPERATION.search(quote))


def needs_behavior(quote: str) -> bool:
    """True only for a bare definition with no testable rule of its own."""
    return _is_field(quote, accept_properties=False)


def field_only(quote: str) -> bool:
    """True for field metadata, including constraints, lacking operation semantics."""
    return _is_field(quote, accept_properties=True)
