"""A narrow, independently replayable contract for one documented rejection.

Only the last, direct project operation may earn credit for an explicit raise.
A model must still justify that the tested input exercises the cited condition.
No exception message, import failure or failed preparation is a success.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import json
import re
from typing import NamedTuple

_MARKER = {"outcome": "returned"}
_FIELDS = ("line", "column", "end_line", "end_column")
_NOT_DOMAIN = re.compile(
    r"(?i)^(?:base|internal|unknown|system|config(?:uration)?|authentication|authorization|"
    r"permission|network|connection|runtime|timeout|dependency|environment|import|"
    r"module|setup|unavailable|protocol|resource|io|os|infrastructure|tool|server|"
    r"uninitialized|missingdependency|notimplemented|notconfigured|test|assertion).*Error$"
)
_RAISE = re.compile(r"(?i)\b(?:raises?|raised|throws?|thrown)\b|抛出|引发")
_CONDITION = re.compile(
    r"(?i)\b(?:when(?:ever)?|if|unless|for|on)\s+[^\s:,.]+|"
    r"\b(?:invalid|negative|nonpositive|out.of.range|missing|duplicate|empty|malformed|"
    r"exceeds?|less than|greater than|unsupported|unknown|zero|below|above)\b|"
    r"若|如果|当.+时|[\u4e00-\u9fff]时|为空|无效|负数|负值|重复|缺失|越界|超出|"
    r"超过|低于|大于|小于|不为|不存在|不合法|不支持|[<>=≤≥]\s*-?\d"
)
_UNCERTAIN = re.compile(
    r"(?i)\b(?:may|might|can|could|sometimes|never|no|not)\s+(?:be\s+)?(?:raise[ds]?|throw[s]?|thrown)\b"
    r"|\b(?:may|might|could|can)\b|\b(?:not|never)\s+(?:be\s+)?(?:raised|thrown)\b"
    r"|\b(?:no|without)\s+(?:a\s+|an\s+)?\w+Error\b|\b(?:never|not)\s+\w+Error\b"
    r"|可能|不会|不应|不得|禁止|不再|避免|无需|不抛出"
)


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _domain(name):
    return name == "ValueError" or (
        type(name) is str
        and re.fullmatch(r"[A-Z][A-Za-z0-9]*Error", name) is not None
        and name not in vars(builtins)
        and not _NOT_DOMAIN.search(name)
    )


def _rule(checks):
    _require(
        type(checks) is list and len(checks) == 1 and type(checks[0]) is dict,
        "拒绝用例只允许一项检查",
    )
    rule = checks[0]
    _require(
        set(rule) == {"left", "op", "expected", "line"}
        and rule["left"] == "outcome"
        and rule["op"] == "raises"
        and type(rule["line"]) is int
        and rule["line"] > 0
        and _domain(rule["expected"]),
        "拒绝条件须指明原文中明确的业务异常名，不能以运行错误作为通过依据",
    )
    return rule


def _documented(quote, expected):
    if not isinstance(quote, str):
        return False
    # Sphinx cross-references can name one error twice. Collapse only a
    # syntactically bound label and target with the identical final name.
    quote = re.sub(
        r":(?:py:)?(?:exc|class):`([A-Z][A-Za-z0-9]*Error)\s+<~?(?:[A-Za-z_]\w*\.)+\1>`",
        r"\1",
        quote,
    )
    for part in re.split(r"[\n。；;!?！？]|(?<!\d)\.(?=\s|$)", quote):
        text = part.strip(" -*\t>").replace("`", "").replace("*", "")
        if (
            not text
            or text.startswith(("#", "<", "..", "def ", "class "))
            or _UNCERTAIN.search(text)
        ):
            continue
        errors = re.findall(
            r"(?<![a-zA-Z0-9_])[A-Z][A-Za-z0-9]*Error(?![a-zA-Z0-9_])", text
        )
        if errors != [expected] or not _RAISE.search(text):
            continue
        if re.search(r"(?i)\braise\s+\w+Error\s*\(|\bassertRaises\b", text):
            continue
        condition = text.replace(expected, " ")
        if _CONDITION.search(condition) and not re.search(
            r"(?i)\b(?:if|when)\s+(?:needed|necessary|appropriate|applicable)\b"
            r"|\b(?:for|on)\s+(?:errors?|failure|exceptions?)\b|出错时|发生异常时",
            condition,
        ):
            return True
    return False


class _Action(NamedTuple):
    package: str
    name: str
    call: ast.Call
    constructor: ast.Call | None
    declared: ast.ClassDef | None = None


def _symbol(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    _require(isinstance(node, ast.Name), "拒绝测试必须直接调用公开接口")
    parts.append(node.id)
    _require(all(not p.startswith("_") for p in parts), "不能调用内部成员")
    return tuple(reversed(parts))


def _literal(node, constants):
    if isinstance(node, ast.Name):
        _require(
            node.id in constants, "测试输入必须是原始常量，不能使用其他调用的返回值"
        )
        return constants[node.id]
    value = ast.literal_eval(node)
    json.dumps(value, allow_nan=False)
    _require(
        not any(isinstance(n, ast.Call) for n in ast.walk(node)),
        "不能使用嵌套调用生成拒绝条件",
    )
    return value


def _arguments(call, constants):
    _require(
        all(k.arg and not k.arg.startswith("_") for k in call.keywords),
        "不能展开参数或操作内部字段",
    )
    return [
        _literal(arg, constants)
        for arg in (*call.args, *(k.value for k in call.keywords))
    ]


def _program(program, packages, *, constructors=False):
    _require(
        type(program) is str
        and type(packages) is list
        and packages
        and all(type(p) is str for p in packages),
        "缺少目标程序或项目包",
    )
    roots = {p.split(".")[0] for p in packages}
    tree = ast.parse(program)
    compile(
        tree,
        "<rejection>",
        "exec",
        flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
        dont_inherit=True,
    )
    body = tree.body
    _require(
        len(body) >= 3
        and isinstance(body[-1], ast.Expr)
        and ast.dump(body[-1].value)
        == ast.dump(ast.parse(repr(_MARKER), mode="eval").body),
        "程序末行必须是固定字典 {'outcome':'returned'}",
    )
    _require(
        isinstance(body[-2], ast.Expr),
        "倒数第二行须单独调用目标操作，不可记录或改写其结果",
    )
    call = body[-2].value
    if isinstance(call, ast.Await):
        call = call.value
    _require(isinstance(call, ast.Call), "缺少独立的目标调用")
    imports = {}
    constants = {}
    instance = None
    declaration = None
    reserved = set(vars(builtins))
    for node in body[:-2]:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _require(not getattr(node, "level", 0), "请直接使用项目包")
            for item in node.names:
                path = tuple(item.name.split("."))
                if isinstance(node, ast.ImportFrom):
                    path = (*node.module.split("."), *path)
                    alias = item.asname or item.name
                else:
                    alias = item.asname or path[0]
                    if not item.asname:
                        path = path[:1]
                _require(
                    path[0] in roots
                    and all(p.isidentifier() and not p.startswith("_") for p in path)
                    and alias not in reserved
                    and not alias.startswith("_"),
                    "禁止外部导入、内部接口或覆盖已有变量",
                )
                imports[alias] = path
                reserved.add(alias)
            continue
        if constructors and isinstance(node, ast.ClassDef):
            _require(
                not declaration
                and not instance
                and len(node.bases) == 1
                and not node.keywords
                and not node.decorator_list
                and not getattr(node, "type_params", None)
                and node.name not in reserved
                and not node.name.startswith("_"),
                "输入模型只能继承一个项目公开类型",
            )
            base = _symbol(node.bases[0])
            _require(base[0] in imports and base[-1][0].isupper(), "缺少项目公开基类")
            for field in node.body:
                _require(
                    isinstance(field, ast.Assign)
                    and len(field.targets) == 1
                    and isinstance(field.targets[0], ast.Name)
                    and not field.targets[0].id.startswith("_")
                    and isinstance(field.value, ast.Call),
                    "输入字段不能实现逻辑",
                )
                kind = _symbol(field.value.func)
                _require(
                    kind[0] in imports
                    and kind[-1][0].isupper()
                    and imports[kind[0]][0] == imports[base[0]][0],
                    "必须使用项目公开字段类型",
                )
                _arguments(field.value, constants)
            declaration = node
            imports[node.name] = (*imports[base[0]], *base[1:])
            reserved.add(node.name)
            continue
        _require(
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name),
            "只允许常量和一次接收对象构造，不能捕获或自行抛出异常",
        )
        alias = node.targets[0].id
        _require(
            alias not in reserved and not alias.startswith("_"),
            "测试变量不能覆盖现有对象",
        )
        reserved.add(alias)
        if isinstance(node.value, ast.Call):
            ctor = node.value
            symbol = _symbol(ctor.func)
            _require(
                instance is None and symbol[0] in imports, "只允许构造一个项目接收对象"
            )
            _require(
                not declaration or symbol == (declaration.name,),
                "拒绝操作未使用刚声明的输入模型",
            )
            target = (*imports[symbol[0]], *symbol[1:])
            _require(
                len(target) > 1 and target[-1][0].isupper(),
                "接收对象须由项目公开类直接构造",
            )
            _arguments(ctor, constants)
            instance = (alias, target, ctor)
        else:
            constants[alias] = _literal(node.value, constants)
    symbol = _symbol(call.func)
    _require(not declaration or instance, "应在声明的输入模型上进行拒绝验证")
    if instance:
        alias, path, ctor = instance
        _require(
            len(symbol) == 2 and symbol[0] == alias,
            "必须在刚构造的项目对象上执行拒绝操作",
        )
        operation = _Action(
            path[0], path[-1] + "." + symbol[1], call, ctor, declaration
        )
    else:
        _require(symbol[0] in imports, "目标操作须从本地项目导入")
        path = (*imports[symbol[0]], *symbol[1:])
        _require(
            len(path) > 1 and (constructors or not path[-1][0].isupper()),
            "需要目标函数，不得把构造失败当作操作拒绝",
        )
        operation = _Action(
            path[0],
            path[-1] + (".__init__" if path[-1][0].isupper() else ""),
            call,
            None,
        )
    inputs = _arguments(call, constants)
    _require(
        inputs and all(v is not None for v in inputs),
        "需要明确的触发输入，不能以 None 代替业务数据",
    )
    return operation, inputs


def validate(program, checks, sources, packages, *, constructors=False):
    """Preflight the cited trigger and restrict the guest to one operation."""
    try:
        rule = _rule(checks)
        _require(
            type(sources) is list
            and len(sources) == 1
            and isinstance(sources[0], dict)
            and _documented(sources[0].get("quote"), rule["expected"]),
            "同一条文档说明须明确触发条件以及必定抛出的异常名称",
        )
        op, args = _program(program, packages, constructors=constructors)
        quote = sources[0]["quote"]
        if op.declared and re.search(
            r"(?i)unknown (?:field|key)|no matching (?:field|key)|未知(?:字段|键)",
            quote,
        ):
            names = {field.targets[0].id for field in op.declared.body}
            _require(
                len(args) == 1 and type(args[0]) is dict and set(args[0]) - names,
                "拒绝未知字段必须提交未声明的字段",
            )
        if op.name.endswith(".__init__"):
            field = op.call.keywords[0].arg if len(op.call.keywords) == 1 else None
            _require(
                op.name.split(".")[0] in quote
                or field
                and re.search(r"(?<!\w)" + re.escape(field) + r"(?!\w)", quote),
                "构造器拒绝须明确引用类或触发参数",
            )
            if field:
                match = re.search(
                    r"\[\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\]", quote
                )
                if match and re.search(r"(?i)out.of.range|越界|超出", quote):
                    v = _literal(op.call.keywords[0].value, {})
                    _require(
                        type(v) in (int, float)
                        and not float(match[1]) <= v <= float(match[2]),
                        "实际输入没有越界",
                    )
        if len(args) == 1 and re.search(
            r"(?i)(?<!non-)\bnegative\b|负数|负值|小于\s*0", quote
        ):
            _require(
                type(args[0]) in (int, float) and args[0] < 0,
                "实际输入未触发文档规定的负值条件",
            )
    except (
        SyntaxError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise ValueError("拒绝用例的原文或程序结构无效") from exc


def _site(event):
    point = tuple(event[k] for k in _FIELDS)
    _require(all(type(v) is int for v in point), "没有精确的调用位置")
    return point


def _position(call):
    return call.lineno, call.col_offset, call.end_lineno, call.end_col_offset


def _local(filename, package):
    parts = filename.removesuffix(".py").split("/")
    return (
        filename.endswith(".py")
        and all(p.isidentifier() for p in parts)
        and (
            parts[0] == package
            or (parts[0] == "src" and len(parts) > 1 and parts[1] == package)
        )
    )


def _entry(obs, action):
    journal = obs.get("journal")
    _require(
        type(journal) is dict and journal.get("complete") is True,
        "缺少完整项目调用记录",
    )
    events = journal.get("events")
    _require(
        type(events) is list
        and events
        and type(journal.get("count")) is int
        and len(events) == journal["count"],
        "项目调用记录数量不符",
    )
    digest = hashlib.sha256()
    calls = {}
    constructed = False
    initializing = action.name.endswith(".__init__")
    for i, event in enumerate(events, 1):
        _require(
            type(event) is dict
            and type(event.get("seq")) is int
            and event["seq"] == i
            and event["kind"] in ("call", "construct")
            and type(event.get("direct")) is bool,
            "调用记录不连续或存在未等待操作",
        )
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
        if event["kind"] == "call":
            calls[event["function"]] = event["line"]
        if i < len(events):
            if initializing:
                _require(
                    i == 1
                    and len(events) == 2
                    and "error" not in obs
                    and event["kind"] == "call"
                    and event.get("function", "").endswith(":" + action.name)
                    and _site(event) == _position(action.call),
                    "构造调用混入其他操作",
                )
                continue
            if action.declared:
                sites = {_position(v.value) for v in action.declared.body} | {
                    _position(action.declared)
                }
                if _site(event) in sites:
                    _require(
                        _local(event["function"].split(":")[0], action.package),
                        "声明中存在项目外调用",
                    )
                    continue
                if (
                    _site(event) == _position(action.constructor)
                    and event["kind"] == "call"
                    and event["direct"]
                    and event["function"].endswith(
                        ":" + action.name.split(".")[0] + ".__init__"
                    )
                    and _local(event["function"].split(":")[0], action.package)
                ):
                    constructed = True
                    continue
            _require(
                action.constructor and _site(event) == _position(action.constructor),
                "前置记录包含其他操作",
            )
            if event["kind"] == "construct":
                file, _, name = event["function"].partition(":")
                _require(
                    not constructed
                    and event["direct"]
                    and _local(file, action.package)
                    and name == action.name.split(".")[0],
                    "构造对象与目标项目不一致",
                )
                constructed = True
    _require(digest.hexdigest() == journal.get("sha256"), "调用记录摘要不符")
    _require(
        obs.get("calls") == [{"function": k, "caller": v} for k, v in calls.items()],
        "目标操作调用摘要不符",
    )
    event = events[-1]
    if initializing and "error" not in obs:
        _require(
            len(events) == 2
            and event["kind"] == "construct"
            and event["direct"]
            and _site(event) == _position(action.call)
            and event["function"]
            == events[0]["function"].split(":")[0] + ":" + action.name.split(".")[0],
            "未确认项目对象构造完成",
        )
        event = events[0]
    _require(
        (not action.constructor or constructed)
        and event["kind"] == "call"
        and event["direct"]
        and _site(event) == _position(action.call),
        "未实际进入最后一个目标项目操作",
    )
    file, n, name = event["function"].split(":", 2)
    _require(
        _local(file, action.package)
        and n.isdigit()
        and int(n) > 0
        and name == action.name,
        "执行函数与原程序的项目操作不符",
    )
    return event, file, int(n), name


def _observed(obs, action):
    event, file, definition, name = _entry(obs, action)
    if "error" not in obs:
        _require(
            "operation_error" not in obs
            and obs.get("value") == _MARKER
            and obs.get("channel") == "value"
            and obs.get("structural") is False
            and type(obs.get("source_modules")) is int
            and obs["source_modules"] > 0,
            "缺少操作正常返回的结果证据",
        )
        return "returned"
    err = obs.get("operation_error")
    _require(
        type(err) is dict
        and "value" not in obs
        and _domain(obs["error"])
        and err.get("type") == obs["error"]
        and err.get("prior_complete") is True,
        "异常未证实来自目标业务操作，依赖、类型和执行错误不计作拒绝",
    )
    _require(
        _site(err) == _site(event)
        and type(err["seq"]) is int
        and err["seq"] == event["seq"]
        and err["file"] == file
        and err["function"] == name
        and type(err["definition"]) is int
        and err["definition"] == definition
        and type(err["raised"]) is int
        and err["raised"] >= definition,
        "抛出位置与实际目标调用不一致",
    )
    if "propagation" in err:
        frames = err["propagation"]
        _require(
            action.declared is not None
            and type(frames) is list
            and frames
            and all(
                _local(row["file"], action.package)
                and type(row["line"]) is int
                and row["line"] > 0
                and row["function"]
                and all(x.isidentifier() for x in row["function"].split("."))
                for row in frames
            )
            and frames[-1]["line"] == err.get("origin_line"),
            "异常传播链离开项目或缺少原始抛出位置",
        )
    return err["type"]


def _verdict(actual, expected):
    if actual is None:
        return "blocked"
    return "pass" if actual == expected else "fail"


def assess(program, checks, obs, packages, *, constructors=False):
    """Evaluate a previously bound rejection rule against the real guest journal."""
    try:
        rule = _rule(checks)
        operation, _ = _program(program, packages, constructors=constructors)
        actual = _observed(obs, operation)
    except (
        ValueError,
        TypeError,
        SyntaxError,
        IndexError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as exc:
        reason = str(exc) if type(exc) is ValueError else "业务拒绝证据不完整或格式无效"
        return {"verdict": "blocked", "controls_ok": False, "rows": []}, [reason]
    expected = rule["expected"]
    other = "ValueError" if expected != "ValueError" else "InvalidInputError"
    controls = []
    for kind, probe, want in (
        ("wrong_exception", other, "fail"),
        ("returned", "returned", "fail"),
        ("missing_evidence", None, "blocked"),
        ("expected_exception", expected, "pass"),
    ):
        if kind == "missing_evidence":
            # Preserve the apparent outcome but withhold the call journal.
            stripped = {key: value for key, value in obs.items() if key != "journal"}
            try:
                probe = _observed(stripped, operation)
            except ValueError:
                probe = None
        result = _verdict(probe, expected)
        controls.append(
            {
                "kind": kind,
                "synthetic": True,
                "actual": probe,
                "expected": expected,
                "verdict": result,
                "ok": result == want,
            }
        )
    ok = all(c["ok"] for c in controls)
    verdict = _verdict(actual, expected) if ok else "blocked"
    row = {
        "rule": rule,
        "actual": actual,
        "expected": expected,
        "verdict": verdict,
        "reason": "",
        "controls": controls,
    }
    return {"verdict": verdict, "controls_ok": ok, "rows": [row]}, (
        [] if ok else ["业务拒绝规则未通过反例核对"]
    )
