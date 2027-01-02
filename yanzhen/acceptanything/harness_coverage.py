"""Compile public Python examples into reviewable, source-bound work items.

No import or execution of the target takes place in this module. Tasks without
an explicit, literal oracle are observations only.
"""

from __future__ import annotations

import ast
import builtins
import json
import re
import symtable
import textwrap
from collections import Counter

from ..verifyagent.schema import digest
from . import harness_contracts as contracts
from . import harness_tools as tools
from .formats import require
from .python_package import local_module


def missing(code):
    table = symtable.symtable(code, "<example>", "exec")

    def read(scope):
        for name in scope.get_symbols():
            if name.is_referenced() and name.is_global():
                yield name.get_name()
        for child in scope.get_children():
            yield from read(child)

    defined = {
        n.get_name() for n in table.get_symbols() if n.is_assigned() or n.is_imported()
    }
    return sorted(set(read(table)) - defined - set(dir(builtins)))


def literal(text):
    try:
        value = ast.literal_eval(text)
        if isinstance(value, (tuple, set, bytes, complex)):
            return None
        if json.loads(json.dumps(value, allow_nan=False)) != value:
            return None
        return text
    except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
        return None


def family(tree, root):
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and not node.level and node.module:
            names = [node.module]
        elif isinstance(node, ast.Import):
            names = [n.name for n in node.names]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            if (
                local_module(root, top)
                or (root / top).is_dir()
                or (root / "src" / top).is_dir()
            ):
                return name
    return None


def offline_inputs(code):
    """Reserved origins are test inputs in an offline, network-disabled worker."""
    if not external(code):
        return True
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return False
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and type(node.value) in (str, bytes)
            and (type(node.value) is str or node.value.isascii())
            and re.fullmatch(
                r"https?://(?:[a-zA-Z0-9-]+\.)*(?:example\.(?:org|com|net)|[a-zA-Z0-9-]+\.(?:test|invalid|example))/?",
                node.value.decode("ascii") if type(node.value) is bytes else node.value,
            )
        ):
            node.value = "reserved_origin"
    return not external(ast.unparse(tree))


def external(code):
    # Never derive authority to contact infrastructure from an example.
    return re.search(
        r"(?i)https?://|(?:127\.0\.0\.1|localhost):|(?:api[_-]?key|password|access_token)\b|os\.(?:getenv|environ)|\b(?:subprocess|socket|requests|httpx|aiohttp|webbrowser|paramiko)\b|(?:\.connect|\.listen|\.serve_forever|\.run_server|\.system|\.popen|eval|exec|__import__)\s*\(",
        code,
    )


def destinations(node):
    if isinstance(node, ast.Assign):
        return [n.id for n in node.targets if isinstance(n, ast.Name)]
    if (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.value
    ):
        return [node.target.id]
    return []


def projection(code):
    """Yield independent expression checkpoints. Never use the RHS as an observation."""
    tree = ast.parse(code)
    prefix = []
    checks = []
    last = None
    for n in tree.body:
        if (
            isinstance(n, ast.If)
            and ast.unparse(n.test) == "__name__ == '__main__'"
            and not n.orelse
        ):
            # The guest defines __name__ as __main__.
            nodes = n.body
        else:
            nodes = [n]
        for node in nodes:
            expected = None
            value = None
            if isinstance(node, ast.Assert):
                test = node.test
                if (
                    isinstance(test, ast.Compare)
                    and len(test.ops) == 1
                    and isinstance(test.ops[0], ast.Eq)
                ):
                    value = test.left
                    expected = literal(
                        ast.get_source_segment(code, test.comparators[0]) or ""
                    )
                if not expected:
                    return checks
            elif isinstance(node, ast.Expr):
                v = node.value
                if (
                    isinstance(v, ast.Call)
                    and isinstance(v.func, ast.Name)
                    and v.func.id == "print"
                ):
                    if len(v.args) == 1 and not v.keywords:
                        value = v.args[0]
                        comment = (
                            code.splitlines()[node.end_lineno - 1]
                            .encode()[node.end_col_offset :]
                            .decode()
                            .strip()
                        )
                        if isinstance(value, ast.JoinedStr):
                            parts = [
                                v
                                for v in value.values
                                if isinstance(v, ast.FormattedValue)
                            ]
                            if (
                                len(parts) == 1
                                and parts[0].conversion == -1
                                and not parts[0].format_spec
                            ):
                                value = parts[0].value
                        if comment.startswith("#"):
                            text = re.sub(
                                r"^(?:输出|结果|output|returns?)\s*[:：]\s*",
                                "",
                                comment[1:].strip(),
                                flags=re.I,
                            )
                            expected = literal(text)
                            if isinstance(v.args[0], ast.JoinedStr) and not expected:
                                # No output contract. Retain the actual formatted read.
                                value = v.args[0]
                elif isinstance(
                    v, (ast.Call, ast.Await, ast.Subscript, ast.Attribute, ast.Name)
                ):
                    value = v
            elif destinations(node) and isinstance(
                node.value, (ast.Call, ast.Await, ast.Subscript, ast.Attribute)
            ):
                value = ast.Name(id=destinations(node)[0], ctx=ast.Load())
            if (
                value is not None
                and any(
                    isinstance(v, (ast.Name, ast.Call, ast.Attribute))
                    for v in ast.walk(value)
                )
                and not isinstance(value, ast.Constant)
            ):
                body = prefix + ([node] if destinations(node) else [])
                program = ast.unparse(
                    ast.Module(body=body + [ast.Expr(value=value)], type_ignores=[])
                )
                point = (program, node.end_lineno, expected)
                if expected:
                    checks.append(point)
                elif not destinations(node):
                    last = point
                elif last is None or last[1] < node.end_lineno:
                    last = point
            # Don't erase assertions containing side effects from a later check.
            if isinstance(node, ast.Assert):
                if any(
                    isinstance(x, (ast.Call, ast.NamedExpr, ast.Await))
                    for x in ast.walk(node)
                ):
                    # Replay the user operation, never the assert or its expected value.
                    prefix.append(ast.Expr(value=value))
            else:
                prefix.append(node)
    return checks or ([last] if last else [])


def blocks(body):
    """Recover prerequisite declarations only from earlier blocks in the same document."""
    out = []
    from .harness_inputs import python_blocks

    for line, raw in python_blocks(body):
        code = textwrap.dedent(raw).strip("\n")
        if (
            not code
            or tools.SECRET.search(code)
            or tools.clean(code) != code
            or external(code)
        ):
            continue
        start = line + len(raw) - len(raw.lstrip("\n"))
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in tree.body:
            defined = set(destinations(node))
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                defined.update(n.asname or n.name.split(".")[0] for n in node.names)
            elif isinstance(
                node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                defined.add(node.name)
            mutations = set()
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                receiver = node.value.func
                while isinstance(receiver, ast.Attribute):
                    receiver = receiver.value
                if isinstance(receiver, ast.Name) and isinstance(
                    node.value.func, ast.Attribute
                ):
                    mutations.add(receiver.id)
            if defined or mutations:
                out.append((start, defined, mutations, ast.unparse(node)))
    return out


def restore(program, start, previous):
    # Each assignment starts a new binding. Follow the definitions that were
    # visible at each statement, retaining later configuration of objects
    # shared with other components. Never use statements after the snippet.
    latest = {}
    dependent = {}
    mutations = {}
    for i, (line, defined, mutates, setup) in enumerate(previous):
        if line >= start:
            break
        dependent[i] = {latest[name] for name in missing(setup) if name in latest}
        for name in mutates:
            if name in latest:
                mutations.setdefault(latest[name], set()).add(i)
        latest.update(dict.fromkeys(defined, i))
    todo = {latest[n] for n in missing(program) if n in latest}
    selected = set()
    while todo:
        node = todo.pop()
        if node in selected:
            continue
        selected.add(node)
        todo.update(dependent[node])
        todo.update(mutations.get(node, ()))
    chunks = [previous[i][3] for i in sorted(selected)]
    return "\n".join([*chunks, program]), sorted({previous[i][0] for i in selected})


def documented_output(body, item, rel):
    # Only bind a single literal after an explicit output caption. Do not infer
    # expected values from log lines, API implementations or test results.
    if rel != len(item["code"].splitlines()):
        return None
    lines = body.splitlines()
    end = item["start"] + rel - 1
    if end >= len(lines) or lines[end].strip() != "```":
        return None
    group = [
        (n + 1, line.strip())
        for n, line in enumerate(lines[end + 1 : end + 12], end + 1)
        if line.strip()
    ]
    if len(group) < 4 or not re.search(
        r"(?i)输出|结果|打印|output|result", group[0][1]
    ):
        return None
    if not group[1][1].startswith("```") or group[3][1] != "```":
        return None
    no, text = group[2]
    if literal(text):
        return no, text


def plan(root, docs, items):
    cases = []
    rows = []
    seen = {}
    prev = {}
    lines_by_path = {}
    for item in items:
        code = item["code"]
        row = dict(
            path=item["path"],
            start=item["start"],
            end=item.get("end", item["start"] + len(code.splitlines()) - 1),
            kind=item.get("kind", "script"),
            snippet=digest(code),
            topic=None,
            cases=[],
        )
        rows.append(row)
        try:
            path = item["path"]
            if path not in lines_by_path:
                lines_by_path[path] = docs[path].splitlines()
            lines = lines_by_path[path]
            if item.get("issues"):
                row["transcript_gaps"] = item["issues"]
            if "points" in item:
                projections = item["points"]
                # A broken late prompt must not invalidate a usable earlier one.
                if not projections:
                    row["reason"] = "no_checkpoint"
                    continue
                module = None
            else:
                module = family(ast.parse(code), root)
                row["topic"] = module
                if not module and row["kind"] != "fragment":
                    row["reason"] = "no_local_import"
                    continue
                if external(code):
                    row["reason"] = "external"
                    continue
                projections = [(*p, p[1]) for p in projection(code)]
            if not projections:
                row["reason"] = "no_checkpoint"
                continue
            obstacles = []
            for program, line, expected, last_line in projections:
                used = []
                basis = "transcript" if "points" in item and expected else "observation"
                if expected and basis != "transcript":
                    basis = (
                        "assertion"
                        if lines[item["start"] + line - 2].strip().startswith("assert ")
                        else "comment"
                    )
                if missing(program):
                    if item["path"] not in prev:
                        prev[item["path"]] = blocks(docs[item["path"]])
                    program, used = restore(program, item["start"], prev[item["path"]])
                    if used:
                        row["context"] = used
                module = family(ast.parse(program), root)
                if module:
                    row["topic"] = row["topic"] or module
                else:
                    obstacles.append("no_local_import")
                    continue
                free = missing(program)
                if free:
                    row["missing"] = free
                    obstacles.append("incomplete")
                    continue
                if external(program) or any(
                    isinstance(n, ast.Constant) and n.value is Ellipsis
                    for n in ast.walk(ast.parse(program))
                ):
                    obstacles.append("placeholder")
                    continue
                no = item["start"] + line - 1
                if (
                    "points" not in item
                    and not expected
                    and item["code"]
                    .splitlines()[line - 1]
                    .lstrip()
                    .startswith("print(")
                ):
                    target = documented_output(docs[item["path"]], item, line)
                    if target:
                        no, expected = target
                        basis = "output_block"
                args = dict(
                    title=f"{module} · 示例第 {no} 行",
                    path=item["path"],
                    line=no,
                    code=program,
                    expected=expected,
                )
                try:
                    spec = tools.case(
                        root,
                        docs,
                        args,
                        end=item["start"] + last_line - 1
                        if basis == "transcript"
                        else no,
                        transcript=basis == "transcript",
                    )
                    contracts.attach(spec, module, row, lines, basis, used)
                except (ValueError, TypeError, IndexError, SyntaxError, RecursionError):
                    obstacles.append("invalid")
                    continue
                if tools.clean(program) != program:
                    obstacles.append("invalid")
                    continue
                key = tools.behavior(spec)
                if key not in seen:
                    cases.append(spec)
                    seen[key] = spec["id"]
                    row["reason"] = "planned"
                row.setdefault("reason", "duplicate")
                if seen[key] not in row["cases"]:
                    row["cases"].append(seen[key])
            if obstacles:
                row.setdefault("reason", obstacles[0])
                row["gaps"] = obstacles
        except (
            ValueError,
            OSError,
            SyntaxError,
            RecursionError,
            TypeError,
            IndexError,
            UnicodeError,
        ):
            row.setdefault("reason", "invalid")
    return rows, cases


def group(row):
    return ".".join((row["topic"] or "").split(".")[:3])


def topics(rows):
    out = {}
    for i, row in enumerate(rows):
        if group(row) and row["reason"] not in {"external", "placeholder"}:
            out.setdefault(group(row), []).append(i)
    return out


def freeze(c):
    """Commit the exhaustive worklist and the agent's independent choices together."""
    ledger = c.ledger
    if not c.inventory:
        return
    order = list(dict.fromkeys([*ledger.get("priority", []), *topics(c.inventory)]))
    ledger.update(
        inventory=c.inventory,
        agenda=order,
        continuations=contracts.continuations(c.inventory, c.queue),
    )
    specs = {s["id"]: s for s in c.queue}
    seen = {tools.behavior(s): s["id"] for s in c.queue}
    independent = [s for s in ledger["plans"] if tools.behavior(s) not in seen]
    ids = dict.fromkeys(
        k for topic in order for i in c.groups[topic] for k in c.inventory[i]["cases"]
    )
    ids.update(dict.fromkeys(specs))
    ledger["compiled"] = list(ids)
    ledger["plans"] = independent + [specs[k] for k in ids]


def propose(c, topic):
    # Give the model a gap and a usable example rather than a page of file names.
    # The remaining material stays addressable via lookup.
    indices = c.groups[topic]
    picks = sorted(
        indices,
        key=lambda i: (
            c.inventory[i]["reason"] != "incomplete",
            len(c.examples[i]["code"]),
        ),
    )
    good = sorted(
        (i for i in indices if c.inventory[i]["cases"]),
        key=lambda i: (
            not any(
                s["expected"] for s in c.queue if s["id"] in c.inventory[i]["cases"]
            ),
            abs(len(c.examples[i]["code"]) - 480),
        ),
    )
    context = []
    for i in dict.fromkeys([*good[:1], *picks[:1]]):
        item = c.examples[i]
        row = c.inventory[i]
        context.append(
            dict(
                path=item["path"],
                section=contracts.section(
                    c.index.docs[item["path"]].splitlines(), item["start"]
                )
                if hasattr(c, "index")
                else {},
                start=item["start"],
                line=item["line"],
                code=item["code"][:1650],
                missing=row.get("missing", []),
                replay=bool(row["cases"]),
            )
        )
    return dict(
        topic=topic,
        focus=[
            x.strip()
            for x in re.split("[；;\\n]", c.ledger.get("focus", ""))
            if topic.split(".")[-1].casefold() in x.casefold()
        ],
        examples=context,
        counts=dict(Counter(c.inventory[i]["reason"] for i in indices)),
    )


def validate(c, spec):
    """Keep model extensions separate from literal replays and prior receipts."""
    program = spec["program"]
    require(not external(program), "需要离线的业务调用")
    tree = ast.parse(program)
    value = tree.body[-1].value
    require(
        any(isinstance(n, ast.Name) for n in ast.walk(value)),
        "请观察接口的真实返回值或状态",
    )
    if getattr(c, "active", None):
        local = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
                require(
                    not local,
                    "不要用自己构造的异常代替项目行为。请调用真实接口，并捕获真实异常",
                )
        require(
            not any(
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id in {"eval", "exec", "compile", "__import__"}
                for n in ast.walk(tree)
            ),
            "请直接使用公开调用",
        )
        require(
            not any(
                isinstance(n, ast.ImportFrom)
                and n.module
                and "mock" in n.module.split(".")
                for n in ast.walk(tree)
            ),
            "请调用真实接口",
        )

        ref = spec["source"]
        require(ref["path"] in c.active["paths"], "请引用当前任务的原文")
        if hasattr(c, "groups") and "topic" in c.active:
            topic = c.active["topic"]
            require(
                any(
                    c.inventory[i]["path"] == ref["path"]
                    and c.inventory[i]["start"] <= ref["line"] <= c.inventory[i]["end"]
                    for i in c.groups[topic]
                ),
                "请使用当前模块示例的确切行号",
            )
            require(
                any(
                    name == topic or name.startswith(topic + ".")
                    for node in ast.walk(tree)
                    for name in (
                        [node.module]
                        if isinstance(node, ast.ImportFrom) and node.module
                        else [n.name for n in node.names]
                        if isinstance(node, ast.Import)
                        else []
                    )
                ),
                "需要实际导入当前任务的接口",
            )
            require(
                not any(
                    isinstance(n, ast.Call)
                    and ast.unparse(n.func)
                    in {
                        "dir",
                        "vars",
                        "hasattr",
                        "type",
                        "id",
                        "isinstance",
                        "callable",
                        "repr",
                    }
                    for n in ast.walk(value)
                ),
                "接口清单、类型或存在性不能作为业务结果",
            )
            require(
                not any(
                    isinstance(n, ast.Attribute) and n.attr.startswith("_")
                    for n in ast.walk(tree)
                ),
                "仅使用公开接口",
            )
        require(
            spec["expected"] is None,
            "新输入不沿用示例输出，请省略 expected。原有判定保留",
        )
    key = ast.dump(tree)
    known = [
        *c.ledger.get("plans", []),
        *(t["case"] for t in c.ledger["trials"] if t.get("origin") != "planned"),
    ]
    require(
        all(ast.dump(ast.parse(s["program"])) != key for s in known),
        "该操作已在执行清单中，请更改输入或操作序列，不能只改标题或预期",
    )


async def task(c, topic, parent=None, candidates=None):
    paths = {c.inventory[i]["path"] for i in c.groups[topic]}
    variants = []
    if candidates:
        variants = candidates
        info = dict(topic=topic, variants=variants)
        goal = (
            "从已公开的业务流程中选出值得补测的输入，用 vary 实测。plan 和 slot 原样复制，value 给出新值。"
            "前提、操作顺序和读数均不变。请在 title 说明原目的、变化以及要观察的业务影响。"
            "只改变影响结果的业务数据，不改标识绑定、模板、字段名或外部连接。原文只约束基准样例。"
            "原样例已经单独执行，不能以它的期望值判定新输入。没有有意义的变化时说明原因。"
        )
    elif parent:
        info = dict(
            topic=topic,
            original=parent["case"]["title"],
            source=parent["case"]["source"],
            action=parent["case"]["program"][-1600:],
            failure=parent["observed"],
            options=contracts.remedies(parent),
        )
        goal = (
            "原操作与输入已锁定。依据业务目标使用 refine 选择一个可验证修正，selection 从 options 原样复制。"
            "event_loop 保持原程序并提供异步上下文，.字段 只读取原对象实际属性。没有相关选项时直接说明缺口。"
        )
    else:
        info = propose(c, topic)
        variants = contracts.menu(c, topic)
        if variants:
            info["variants"] = []
            for v in variants:
                if info["variants"] and len(str(info["variants"])) + len(str(v)) > 1900:
                    break
                info["variants"].append(v)
            info["other_plans"] = len(variants) - len(info["variants"])
            info["next_offset"] = len(info["variants"]) if info["other_plans"] else None
            info["examples"] = info["examples"][:1]
        goal = (
            "理解原文描述的业务目的，针对风险设计并执行新用例。优先用 vary 在 variants 中选择 plan 和 slot，"
            "保留原始调用链，自行设计边界输入。title 说明改变了什么、要检查的具体影响。"
            "没有合适变体时使用 probe 实际调用示例中的公开 API，验证操作后的业务值，不能用常量、内部属性或接口列表代替。"
            "本轮先执行，再根据结果查证。probe 的 path 和 line 原样引用示例。结果不继承原标准。缺少依据时说明缺口。"
        )
    if parent and not info["options"]:
        # Preserve an evidence-grounded diagnosis without granting a rewrite.
        goal = "分析原业务目标、实际错误和缺少的条件。缺少可验证的等价修正，不得替换操作。请给出基于证据的简短诊断。"
    before = len(c.ledger["rounds"])
    c.active = dict(
        topic=topic,
        parent=parent,
        candidates=bool(candidates),
        variants={v["plan"] for v in variants},
        paths=paths,
        receipts=[],
        errors=set(),
        start=len(c.ledger["steps"]),
    )
    try:
        await c.reason(
            "feedback", goal + tools.clean(json.dumps(info, ensure_ascii=False))
        )
    finally:
        if len(c.ledger["rounds"]) > before:
            c.ledger["rounds"][-1].update(
                topic=topic,
                kind=("repair" if info["options"] else "diagnose")
                if parent
                else "boundary"
                if candidates
                else "explore",
                offered=[v["plan"] for v in candidates] if candidates else [],
                parent=parent["case"]["id"] if parent else None,
                executed=c.active["receipts"],
            )
        c.active = None


async def execute(c):
    """Workers bound concurrent containers only. Never truncate the approved plan."""
    import asyncio

    ledger = c.ledger
    pending = iter(ledger["plans"])

    async def worker():
        for spec in pending:
            await c.trial(spec, "planned")

    async def explore():
        for topic in ledger["agenda"]:
            await task(c, topic)

    async with asyncio.TaskGroup() as tg:
        for _ in range(3):
            tg.create_task(worker())
        tg.create_task(explore())
    # Follow through on every source-grounded operation rather than choosing
    # a single example per module. Model context pages partition the work,
    # not the scope. Only the original baseline has an expected result.
    if getattr(c, "index", None):
        from .harness_contracts import boundary_pages

        for topic, grouped in boundary_pages(c):
            await task(c, topic, candidates=grouped)
    # One immutable parent per revision, including failed model variants.
    owners = {k: group(r) for r in ledger["inventory"] for k in r["cases"]}
    owners.update(
        {k: r["topic"] for r in ledger["rounds"] for k in r.get("executed", [])}
    )
    diagnosed = set()
    for trial in list(ledger["trials"]):
        topic = owners.get(trial["case"]["id"])
        if not topic or trial["state"] != "unresolved":
            continue
        error = trial["observed"].get("error")
        if contracts.remedies(trial):
            await task(c, topic, trial)
        elif error in {
            "TypeError",
            "AttributeError",
            "ValidationError",
            "WorkflowError",
            "ImportError",
        }:
            cause = (topic, error, trial["observed"].get("detail", "").split("\n")[0])
            if cause not in diagnosed:
                diagnosed.add(cause)
                await task(c, topic, trial)


def qualify(spec, data):
    """An imported module, an opaque object, and a signal are different evidence."""
    if "error" in data:
        return data
    calls = data.get("calls", [])
    if not calls and not data.get("constructors"):
        # Python's profiler cannot attest C extension calls or property-only reads.
        return dict(
            error="MissingCall",
            detail="仅加载了源码，缺少项目入口调用记录。请直接调用公开接口",
            raw=data,
        )
    if data.get("structural"):
        return dict(
            error="ObjectView",
            detail="只取得对象结构。请依据文档读取具体状态或调用其方法",
            raw=data,
        )
    if data.get("value") is None and spec["expected"] is None:
        return dict(
            error="NoReadout", detail="调用返回空值，需改为观察执行后的状态", raw=data
        )
    return data
