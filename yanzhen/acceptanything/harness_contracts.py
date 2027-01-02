"""Turn public documentation into verifiable tasks without importing the target.

Keep the requested behaviour, execution recipe and observed result distinct.
Neither the agent nor a successful run supplies the expected value.
"""

from __future__ import annotations

import ast
import doctest
import re
import textwrap
from collections import defaultdict

from ..verifyagent.schema import digest
from . import harness_tools as tools
from .formats import require

FENCES = re.compile(
    r"(?im)^[ \t]*```(python3?|py|pycon|doctest)?[ \t]*\n([\s\S]*?)^[ \t]*```"
)
UNSTABLE = re.compile(
    r"(?i)Traceback \(most recent|<BLANKLINE>|0x[0-9a-f]{6,}|\.\.\.|…|\d{4}-\d{2}-\d{2}[ T]\d\d:|<[^>]+ object |[0-9a-f]{8}-[0-9a-f]{4}-"
)


def dynamic_print(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
        and not node.keywords
        and any(
            isinstance(t, ast.Name) and isinstance(t.ctx, ast.Load)
            for arg in node.args
            for t in ast.walk(arg)
        )
    )


def interactive(source, original):
    """Compile an independent prefix per REPL readout. Preserve physical line spans."""
    prefix = []
    points = []
    gaps = []
    try:
        examples = doctest.DocTestParser().get_examples(source)
    except ValueError:
        return "", [], ["invalid_transcript"]
    for sample in examples:
        prefix.append(sample.source)
        if not sample.want.strip():
            continue
        pos = sample.lineno + len(sample.source.splitlines())
        last = pos + len(sample.want.splitlines())
        expected = "\n".join(original[pos:last])
        try:
            tree = ast.parse("".join(prefix))
            tail = tree.body[-1]
            if (
                isinstance(tail, ast.If)
                and ast.unparse(tail.test) == "__name__ == '__main__'"
                and not tail.orelse
            ):
                tree.body[-1:] = tail.body
                tail = tree.body[-1]
            if not isinstance(tail, ast.Expr) or not any(
                isinstance(n, ast.Name) for n in ast.walk(tail)
            ):
                gaps.append("not_expression")
                continue
            if (
                sample.exc_msg
                or sample.options
                or UNSTABLE.search(expected)
                or not expected.strip()
            ):
                gaps.append("non_literal_output")
                continue
            if (
                isinstance(tail.value, ast.Call)
                and ast.unparse(tail.value.func) == "print"
                and not dynamic_print(tail.value)
            ):
                gaps.append("constant_print")
                continue
            # Only the last prompt may produce the reference display. The guest
            # captures prints from this prompt, never output from prerequisites.
            points.append((ast.unparse(tree), pos + 1, expected, last))
        except (SyntaxError, ValueError, RecursionError, IndexError):
            gaps.append("invalid_prompt")
    if not points and not gaps and prefix:
        # A prompt without a displayed result is a valid exploration, never an oracle.
        from .harness_coverage import projection

        physical = [
            v.lineno + i + 1
            for v in examples
            for i in range(len(v.source.splitlines()))
        ]
        try:
            for code, rel, _ in projection("".join(prefix)):
                pos = physical[rel - 1]
                points.append((code, pos, None, pos))
        except (SyntaxError, RecursionError, IndexError, ValueError):
            gaps.append("invalid_prompt")
    return "".join(prefix), points, gaps


def supplements(docs, items):
    """Keep translations addressable and include fragments continued across fences."""
    from .harness_coverage import missing

    indexed = {(x["path"], x["start"]) for x in items}
    # The very same tail may operate on a completely different earlier binding.

    for path, body in docs.items():
        from .harness_inputs import rst_blocks
        from itertools import chain

        blocks = (
            (body.count("\n", 0, m.start(2)) + 1, m[1], m[2])
            for m in FENCES.finditer(body)
        )
        for line, lang, raw in chain(blocks, rst_blocks(body)):
            if tools.SECRET.search(raw) or tools.clean(raw) != raw:
                continue
            if re.search(r"(?m)^\s*>>> ", raw):
                code, points, gaps = interactive(textwrap.dedent(raw), raw.splitlines())
                if (path, line) in indexed:
                    continue
                yield dict(
                    path=path,
                    start=line,
                    end=line + len(raw.splitlines()) - 1,
                    line=points[0][1] + line - 1 if points else line,
                    kind="transcript",
                    code=code,
                    points=points,
                    issues=gaps,
                )
            elif lang:
                code = textwrap.dedent(raw)
                start = line + len(code) - len(code.lstrip("\n"))
                code = code.strip("\n")
                if (path, start) in indexed or not code.strip():
                    continue
                try:
                    tree = ast.parse(code)
                    if not missing(code) or not any(
                        isinstance(node, ast.Call) for node in ast.walk(tree)
                    ):
                        continue
                except (SyntaxError, RecursionError, ValueError):
                    continue
                # Do not deduplicate importless fragments. Their bindings differ by context.
                yield dict(
                    path=path,
                    start=start,
                    line=start + len(code.splitlines()) - 1,
                    kind="fragment",
                    code=code,
                )


def section(lines, start):
    for i in range(start - 2, -1, -1):
        if re.match(r"^\s*#{1,6}\s+\S", lines[i]):
            if tools.clean(lines[i]) == lines[i]:
                return dict(line=i + 1, quote=lines[i])
            break
    return {}


def attach(spec, module, row, lines, basis, context, *, end=None):
    tree = ast.parse(spec["program"])
    operations = list(
        dict.fromkeys(
            ast.unparse(n.func)
            for n in sorted(
                (n for n in ast.walk(tree) if isinstance(n, ast.Call)),
                key=lambda x: (x.lineno, x.col_offset),
            )
            if ast.unparse(n.func)
            not in {
                "print",
                "asyncio.run",
                "str",
                "repr",
                "len",
                "dict",
                "list",
                "super",
            }
        )
    )
    goal = dict(
        topic=module,
        section=section(lines, row["start"]),
        start=row["start"],
        end=end or row["end"],
        prerequisites=context,
        operations=operations,
        readout=ast.unparse(tree.body[-1].value),
        basis=basis,
        execution=digest(ast.dump(tree)),
    )
    title = goal["section"].get("quote", "").lstrip("# ").strip() or module
    spec.update(goal=goal, title=f"{title} · 第 {spec['source']['line']} 行")
    spec["id"] = digest({k: v for k, v in spec.items() if k != "id"})
    return spec


def continuations(rows, cases):
    """Index real data dependencies, not merely nearby code or matching filenames."""
    bounds = defaultdict(list)
    for row in rows:
        for k in row["cases"]:
            bounds[(row["path"], row["start"])].append(k)
    links = defaultdict(list)
    for spec in cases:
        for start in spec["goal"]["prerequisites"]:
            for id_ in bounds[(spec["source"]["path"], start)]:
                if id_ != spec["id"] and spec["id"] not in links[id_]:
                    links[id_].append(spec["id"])
    return dict(links)


def matches(value, expected, basis):
    if basis == "transcript":
        return type(value) is str and value == textwrap.dedent(expected)
    # In particular, the strings "True" and "3" cannot satisfy typed checks.
    try:
        import json

        return json.dumps(value, sort_keys=True, allow_nan=False) == json.dumps(
            ast.literal_eval(expected), sort_keys=True, allow_nan=False
        )
    except (TypeError, ValueError, RecursionError, SyntaxError, OverflowError):
        return False


def inputs(spec):
    """Offer real argument leaves only, never a modified API or assertion."""
    tree = ast.parse(spec["program"])
    options = []

    def visit(node, label):
        if isinstance(node, ast.Constant) and type(node.value) in (
            str,
            int,
            float,
            bool,
        ):
            if isinstance(node.value, str) and (
                UNSTABLE.search(node.value) or re.search(r"[/\\\n${}]|://", node.value)
            ):
                return
            options.append((node, label))
        elif isinstance(node, (ast.List, ast.Tuple)):
            for i, arg in enumerate(node.elts):
                visit(arg, f"{label}[{i}]")
        elif isinstance(node, ast.Dict):
            for key, arg in zip(node.keys, node.values):
                if isinstance(key, ast.Constant):
                    visit(arg, f"{label}[{key.value!r}]")

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        op = ast.unparse(n.func)
        if op in {
            "print",
            "repr",
            "str",
            "getattr",
            "hasattr",
            "open",
            "isinstance",
            "range",
        } or op.startswith(("os.", "sys.")):
            continue
        for idx, arg in enumerate(n.args):
            visit(arg, f"{op}({idx + 1})")
        for kw in n.keywords:
            if kw.arg and not re.search(
                r"(?i)path|file|host|url|port|token|secret|password|key", kw.arg
            ):
                visit(kw.value, f"{op}({kw.arg})")
    return tree, options


def variant(parent, index, text):
    import json

    from .harness_coverage import external

    tree, opts = inputs(parent)
    require(type(index) is int and 1 <= index <= len(opts), "选择所列输入编号")
    node, label = opts[index - 1]
    old = node.value
    require(isinstance(text, str), "请填写替换后的单个输入值")
    if isinstance(old, str):
        # JSON-encoded string values must be decoded once, including "".
        # Keep non-quoted strings verbatim, especially numeric identifiers.
        new = json.loads(text) if text.strip().startswith('"') else text
        require(
            isinstance(new, str) and not re.search(r"[/\\\n\x00]|://", new),
            "只修改普通文本输入",
        )
    else:
        new = json.loads(text)
        require(type(new) is type(old), "保持原输入类型")
        json.dumps(new, allow_nan=False)
    require(new != old, "请改变该输入")
    node.value = new
    code = ast.unparse(tree)
    require(not external(code) and tools.clean(code) == code, "不能引入外部操作或凭据")
    return code, dict(
        kind="variant", slot=index, label=label, old=old, new=new, encoding="typed-v1"
    )


def remedies(t):
    """Only environment activation or a concrete public read are refinements."""
    obs = t["observed"]
    if t["case"].get("lineage", {}).get("kind") == "refine":
        return []
    if (
        obs.get("error") == "RuntimeError"
        and "no running event loop" in obs.get("detail", "").lower()
    ):
        if "asyncio.run(" not in t["case"]["program"]:
            return ["event_loop"]
    if t["case"]["expected"] is not None:
        return []
    if obs.get("error") in {"ObjectView", "MissingCall"}:
        raw = obs.get("raw", {})
        if raw.get("structural") and (raw.get("calls") or raw.get("constructors")):
            return [
                "." + s
                for s in raw["value"].get("readable_fields", [])
                if isinstance(s, str) and s.isidentifier() and not s.startswith("_")
            ]
    return []


def refine(parent, choice):
    require(choice in remedies(parent), "该错误没有这个可验证的修正方式")
    code = parent["case"]["program"]
    if choice != "event_loop":
        tree = ast.parse(code)
        tree.body[-1].value = ast.Attribute(
            value=tree.body[-1].value, attr=choice[1:], ctx=ast.Load()
        )
        code = ast.unparse(tree)
    return code, dict(kind="refine", selection=choice)


def derived(parent, title, code, change):
    require(
        isinstance(title, str) and title.strip() and tools.clean(title) == title,
        "必须说明业务目的",
    )
    inspecting = change["kind"] == "refine"
    same = inspecting and change["selection"] == "event_loop"
    tools.check_program(
        code, transcript=parent.get("goal", {}).get("basis") == "transcript"
    )
    spec = dict(
        title=title,
        program=code,
        source=parent["source"],
        expected=parent["expected"] if same else None,
        lineage=dict(parent=parent["id"], **change),
    )
    if same and parent.get("goal"):
        spec["goal"] = parent["goal"]
    return dict(id=digest(spec), **spec)


def menu(c, topic):
    ids = {k for idx in c.groups[topic] for k in c.inventory[idx]["cases"]}
    choices = {}
    for n, spec in enumerate(c.ledger["plans"], 1):
        if spec["id"] not in ids:
            continue
        _, opts = inputs(spec)
        if opts:
            choices[n] = dict(
                plan=n,
                heading=spec["goal"]["section"].get("quote"),
                path=spec["source"]["path"],
                line=spec["source"]["line"],
                action=spec["goal"]["readout"],
                example=spec["source"]["quote"],
                oracle=spec["expected"],
                values=[
                    dict(slot=i, argument=label, value=node.value)
                    for i, (node, label) in enumerate(opts, 1)
                ],
            )
    return sorted(
        choices.values(), key=lambda r: (not r["oracle"], abs(len(str(r)) - 370))
    )


def issue(t):
    """Classify what is missing, never promote execution errors to defects."""
    obs = t["observed"]
    error = obs.get("error")
    if error in {"ObjectView", "NoReadout", "MissingCall"}:
        return {
            "ObjectView": "缺少可读取的业务状态",
            "NoReadout": "缺少返回值或有效输出",
            "MissingCall": "缺少项目入口调用证据",
        }[error]
    if error in {
        "FileNotFoundError",
        "ModuleNotFoundError",
        "PermissionError",
        "ConnectionError",
        "TimeoutError",
    }:
        return "缺少依赖、运行资源或服务"
    if error:
        return "调用未完成，需核对文档、输入或运行条件"
    if t["state"] == "difference":
        return "文档输出与现场记录不一致，待复核"
    if t["state"] == "constructed":
        return "仅记录到项目类型构造，未证实业务行为"
    if not t["case"].get("expected"):
        return "缺少可判定的原文预期"
    return "已按公开示例核对"


def ends_with_display(code):
    tree = ast.parse(code)
    return bool(
        tree.body
        and isinstance(tree.body[-1], ast.Expr)
        and dynamic_print(tree.body[-1].value)
    )


def boundary_pages(c):
    """Page every unvaried, executed reference with a comparable result."""
    rows = c.ledger["trials"]
    available = {
        t["case"]["id"]: t
        for t in rows
        if t.get("state") in ("consistent", "difference")
    }
    used = {t["case"].get("lineage", {}).get("parent") for t in rows}
    used.discard(None)
    for topic in c.ledger["agenda"]:
        page = []
        size = 0
        for choice in menu(c, topic):
            baseline = c.ledger["plans"][choice["plan"] - 1]
            key = baseline["id"]
            if not choice["oracle"] or key not in available or key in used:
                continue
            used.add(key)
            changeable = [
                x
                for x in choice["values"]
                if not re.search(
                    r"(?i)template|_id\b|schema|connection|model_name|secret",
                    x["argument"],
                )
            ]
            if not changeable:
                continue
            info = dict(
                plan=choice["plan"],
                section=choice["heading"],
                operation=choice["action"],
                original=choice["oracle"],
                baseline=available[key]["state"],
                values=changeable,
            )
            add = len(str(info))
            if page and size + add > 3600:
                yield topic, page
                page = []
                size = 0
            page.append(info)
            size += add
        if page:
            yield topic, page
