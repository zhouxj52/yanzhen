"""Read-only review of frozen observations. No new pass/fail decisions.

The execution record remains the source of truth. Signals below describe
display differences and provenance, never override a result or edit a goal.
"""

from __future__ import annotations

import ast
import io
import re
import textwrap
import tokenize
from collections import defaultdict
from itertools import zip_longest

from ..verifyagent.schema import digest
from .formats import require

OBJECT = re.compile(r"<[^<>\n]+ object at 0x[\da-fA-F]+>")


def _notation(line):
    """Compare syntax of printed literals while preserving type and data."""
    try:
        tree = ast.parse(line.strip(), mode="eval")
        ast.literal_eval(tree)
        return ast.dump(tree)
    except (ValueError, SyntaxError, TypeError, RecursionError, OverflowError):
        return None


def _display_tokens(line):
    """Retain every space outside quoted strings, including line separators."""
    pieces = []
    end = 0
    try:
        for t in tokenize.generate_tokens(io.StringIO(line).readline):
            if t.type == tokenize.STRING:
                node = ast.parse(t.string, mode="eval").body
                if not isinstance(node, ast.Constant) or type(node.value) is not str:
                    return None
                pieces.append((line[end : t.start[1]], node.value))
                end = t.end[1]
    except (ValueError, SyntaxError, tokenize.TokenError, RecursionError):
        return None
    return (pieces, line[end:]) if pieces else None


def _presentation(a, b):
    for x, y in zip_longest(a.split("\n"), b.split("\n")):
        if x is None or y is None:
            return False
        if x != y:
            lhs = _notation(x)
            if lhs is not None and lhs == _notation(y):
                continue
            tokens = _display_tokens(x)
            if not tokens or tokens != _display_tokens(y):
                return False
    return True


def report_signal(t):
    """Describe the observable discrepancy. Do not use the title as evidence."""
    obs = t["observed"]
    c = t["case"]
    value = obs.get("value")
    expected = c["expected"]
    if t["state"] == "unresolved":
        return "no_result"
    if t["state"] == "constructed":
        return "construction_only"
    if t["state"] == "observed":
        if type(value) is str and OBJECT.fullmatch(value.strip()):
            return "object_display"
        return "no_oracle"
    if t["state"] == "consistent":
        return "matches"
    if c.get("goal", {}).get("basis") == "transcript" and type(value) is str:
        expected = textwrap.dedent(expected)
        if value.startswith(expected + "\n"):
            return "additional_lines"
        if _presentation(expected, value):
            return "display_notation"
        if re.search(r"(?<![A-Za-z])x{4,}(?![A-Za-z])", expected, re.I):
            return "possible_placeholder"
    return "different_value"


def operation_id(c):
    """Index candidates for human comparison across translated documents.

    Only ignore static text in *intermediate* standalone print statements.
    Never use this index as identity for authorizing changes or counting passes.
    """
    tree = ast.parse(c["program"])
    for n in tree.body[:-1]:
        if not isinstance(n, ast.Expr) or not isinstance(n.value, ast.Call):
            continue
        expr = n.value
        if (
            not isinstance(expr.func, ast.Name)
            or expr.func.id != "print"
            or expr.keywords
        ):
            continue
        for arg in expr.args:
            if isinstance(arg, ast.Constant) and type(arg.value) is str:
                arg.value = ""
            elif isinstance(arg, ast.JoinedStr):
                for v in arg.values:
                    if isinstance(v, ast.Constant) and type(v.value) is str:
                        v.value = ""
    return digest([ast.dump(tree), c["expected"], c.get("goal", {}).get("basis")])


def _bound(row, label):
    require(
        digest({k: v for k, v in row.items() if k != label}) == row[label],
        "证据摘要不符",
    )


def compare_repeats(ledger, run, repeats):
    """Verify original links and independently recalculate all repeat outcomes."""
    from .harness_tools import result

    records = ledger["trials"]
    grouped = defaultdict(dict)
    for row in repeats:
        _bound(row, "receipt")
        n = row["index"]
        require(type(n) is int and 1 <= n <= len(records), "复测序号无效")
        base = records[n - 1]
        _bound(base, "receipt")
        _bound(base["case"], "id")
        require(
            base["origin"] == "planned" and base["case"]["expected"] is not None,
            "复测缺少预设标准",
        )
        order = row["attempt"]
        require(
            type(order) is int and order > 0 and order not in grouped[n],
            "复测轮次无效或重复",
        )
        require(
            row["run"] == run
            and base["receipt"] == row["original"]
            and row["image"] == base["image"]
            and row["case"] == base["case"]["id"]
            and row["snapshot"] == base["snapshot"] == ledger["snapshot"],
            "复测引用或运行条件不一致",
        )
        for t in (base, row):
            require(result(base["case"], t["observed"]) == t["state"], "复测结论不符")
        grouped[n][order] = row
    output = []
    for n, group in sorted(grouped.items()):
        base = records[n - 1]
        c = base["case"]
        series = [base] + [group[k] for k in sorted(group)]
        values = [
            digest(x["observed"].get("value"))
            for x in series
            if "error" not in x["observed"]
        ]
        output.append(
            dict(
                index=n,
                operation=operation_id(c),
                signal=report_signal(base),
                states=[x["state"] for x in series],
                references=[x["receipt"] for x in series],
                distinct_values=len(set(values)),
                complete=len(values) == len(series),
            )
        )
    return output


def review_variant(t, original):
    """Identify what was actually edited and how much evidence it provides.

    Natural-language titles are untrusted proposals. Emit the real operation
    even if the claimed purpose is unrelated to the program.
    """
    import json

    from .harness_contracts import inputs, variant

    c = t["case"]
    link = c["lineage"]
    base = original["case"]
    require(
        link["kind"] == "variant"
        and link["parent"] == base["id"]
        and c["source"] == base["source"]
        and c["expected"] is None
        and not c.get("goal"),
        "变体必须关联原程序且不能继承预期",
    )
    encoded = json.dumps(link["new"], ensure_ascii=False, allow_nan=False)
    rebuilt, details = variant(base, link["slot"], encoded)
    require(
        rebuilt == c["program"]
        and digest({k: v for k, v in link.items() if k != "parent"}) == digest(details),
        "变体与记录的输入或原程序不一致",
    )
    tree, options = inputs(base)
    leaf, label = options[link["slot"] - 1]
    parents = {k: p for p in ast.walk(tree) for k in ast.iter_child_nodes(p)}
    cursor = leaf
    while cursor in parents and not isinstance(parents[cursor], ast.Call):
        cursor = parents[cursor]
    call = parents[cursor]
    flags = []
    if (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "get"
        and len(call.args) == 2
        and cursor is call.args[1]
    ):
        flags.append("fallback_only")
    if isinstance(cursor, ast.keyword):
        named = {k.arg for k in call.keywords if k.arg}
        # Flag only a specific named argument that the title says was changed.
        declared = re.search(
            r"(?:将|把)\s*[`'\"“]?([A-Za-z_][A-Za-z_0-9]*)[`'\"”]?\s*(?:从|(?:修?改|替换|设)(?:为|成|置))",
            c["title"],
        )
        if declared and declared[1] in named and declared[1] != cursor.arg:
            flags.append("different_argument")
    if (
        isinstance(parents.get(leaf), (ast.List, ast.Tuple))
        and type(link["new"]) is str
        and link["new"].strip() in ("[]", "()", "{}")
    ):
        flags.append("text_in_sequence")
    observation = t["observed"]
    parent_output = original["observed"].get("value")
    if (
        original["observed"].get("channel") == "transcript"
        and observation.get("channel") == "value"
    ):
        if isinstance(parent_output, str) and "\n" in parent_output:
            flags.append("missing_transcript")
    if observation.get("error"):
        flags.append("no_result")
    elif t["state"] == "constructed":
        flags.append("construction_only")
    elif report_signal(t) == "object_display":
        flags.append("object_display")
    return dict(
        argument=label,
        before=link["old"],
        after=link["new"],
        line=leaf.lineno,
        readout=ast.unparse(tree.body[-1].value),
        flags=flags,
        expected=None,
    )


def validate_variant_intent(spec, base):
    """Stop a contradicted instruction before execution. Do not judge old records."""
    detail = review_variant(
        dict(case=spec, state="observed", observed={}),
        dict(case=base, observed={}),
    )
    flags = detail["flags"]
    label = detail["argument"]
    require(
        "different_argument" not in flags,
        f"选中的位置是 {label}，与标题中指定的参数冲突，请重选。",
    )
    require(
        "text_in_sequence" not in flags
        or re.search(r"(?:文本|字符串|字面量|literal|string)", spec["title"], re.I),
        f"{label} 只改变序列内的一个文本，不能清空容器。如要测试字面文本，请明确说明。",
    )
    require(
        "fallback_only" not in flags
        or re.search(r"(?:默认|缺省|回退|兜底|fallback|default)", spec["title"], re.I),
        f"{label} 可能只改变查询缺省值。请明确验证缺省行为，或改选实际传入的参数。",
    )


def observation_mode(spec, plans):
    """Keep the parent readout channel when exploring a changed input."""
    link = spec.get("lineage", {})
    source = spec
    if link.get("kind") == "variant":
        source = next((p for p in plans if p["id"] == link["parent"]), None)
        require(source is not None, "缺少原计划，无法还原取值方式")
    if source.get("goal", {}).get("basis") == "transcript":
        return "transcript"
    return "observe" if spec["expected"] is None else "value"


def _compare_journeys(state, policy, ledger):
    """Recompute the separate model-designed lane without changing SDK counts."""
    from .harness_proof import verify

    if policy["version"]==7:
        proof=verify(state)
        projection={key:proof[key] for key in ("summary","links","coverage")}
        require(digest(projection)==digest(state["acceptance"]["journeys"]),"业务执行证据与汇总不符")
        return projection
    require(
        "journeys" in policy
        and "journeys" in state
        and state.get("request", {}).get("authorized") is True
        and state.get("project_decision") == "inconclusive"
        and policy["snapshot"] == state["plan"]["project"]["source_sha256"]
        and policy["cases"] == ledger["plans"],
        "第六版记录缺少冻结清单或运行授权",
    )
    discovery = {k: v for k, v in ledger.items() if k != "summary"}
    discovery["trials"] = []
    require(
        digest(discovery) == policy["design"]
        and all(
            row["phase"] == "discovery"
            for k in ("rounds", "steps", "calls")
            for row in ledger[k]
        )
        and all(t["origin"] == "planned" for t in ledger["trials"]),
        "第六版只允许重放原始示例",
    )
    for case in policy["cases"]:
        _bound(case, "id")
        require(
            (case["expected"] is None) == (case["goal"]["basis"] == "observation")
            and not case.get("lineage"),
            "示例依据与原始计划不一致",
        )
    proof = verify(state)
    projection = {key: proof[key] for key in ("summary", "links", "coverage") if key in proof}
    require(
        digest(projection) == digest(state.get("acceptance", {}).get("journeys")),
        "业务任务与汇总不一致",
    )
    return projection


def compare_archive(archive, repeats=()):
    """Read a local proof, never import a checkout or run submitted code."""
    import hashlib
    import json
    import zipfile
    from collections import Counter

    with zipfile.ZipFile(archive) as z:
        require(len(z.namelist()) == len(set(z.namelist())), "归档包含重名文件")
        manifest = json.loads(z.read("manifest.json"))
        content = z.read("workflow.json")
        require(
            manifest["files"]["workflow.json"]
            == {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
            "工作流摘要不符",
        )
    state = json.loads(content)
    plan = state["plan"]
    require(
        manifest["format_version"] == "fusion-v1"
        and manifest["id"] == state["id"]
        and "interruption" not in state
        and state["approval"]["approved"] is True
        and manifest["digest"] == state["approval"]["digest"] == digest(plan),
        "需要有审批记录和完整工作流的验收归档",
    )
    ledger = state["harness"]
    policy = plan["automation"]["harness"]
    require(
        type(policy["version"]) is int
        and policy["version"] in (5, 6, 7)
        and ledger["snapshot"] == policy["snapshot"],
        "需要第五版或第六版业务记录",
    )
    records = ledger["trials"]
    expected_cases = policy["cases"]
    extra = {}
    if policy["version"] in (6,7):
        extra["journeys"] = _compare_journeys(state, policy, ledger)
        if policy["version"]==7 or not policy["image"] or policy["strategy"] == "build":
            expected_cases = []
        extra["examples"] = {
            "planned": len(policy["cases"]),
            "executed": len(records),
            "not_run": len(policy["cases"]) - len(records),
            "observation_only": sum(c["expected"] is None for c in policy["cases"]),
            "with_expectation": sum(c["expected"] is not None for c in policy["cases"]),
        }
    else:
        require(
            "journeys" not in state
            and "journeys" not in policy
            and "journeys" not in (state.get("acceptance") or {}),
            "第五版记录不能包含第六版任务",
        )
    summary = ledger.get("summary", {})
    require(
        [t["case"] for t in records if t["origin"] == "planned"] == expected_cases
        and digest(dict(Counter(t["state"] for t in records))) == digest(summary),
        "原始用例或统计不完整",
    )
    from .harness_tools import result

    groups = defaultdict(list)
    by_id = {v["case"]["id"]: v for v in records}
    output = []
    info = compare_repeats(ledger, state["id"], repeats)
    more = {r["index"]: r for r in info}
    for i, t in enumerate(records, 1):
        _bound(t, "receipt")
        c = t["case"]
        _bound(c, "id")
        require(
            t["snapshot"] == ledger["snapshot"] == t.get("readonly_tree", t["snapshot"])
            and t["image"] == policy["image"]
            and t["state"] == result(c, t["observed"]),
            "原始观测和状态不符",
        )
        record = dict(
            index=i, signal=report_signal(t), receipt=t["receipt"], state=t["state"]
        )
        change = c.get("lineage", {})
        if change.get("kind") == "variant":
            record["variant"] = review_variant(t, by_id[change["parent"]])
        if i in more:
            record["recheck"] = more[i]
        if c["expected"] is not None:
            groups[operation_id(c)].append(i)
        output.append(record)
    return dict(
        id=state["id"],
        decision=state["decision"],
        summary=summary,
        signals=dict(Counter(r["signal"] for r in output)),
        compare_candidates=[idx for idx in groups.values() if len(idx) > 1],
        repeat_groups=len(info),
        rows=output,
        **extra,
    )


def main():
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="只读提取原始结果、差异类别和复测摘要。完整复核使用 review_fusion.py。"
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("--repeats", type=Path, help="原程序的追加复测记录，逐行 JSON")
    opt = parser.parse_args()
    if opt.repeats:
        with opt.repeats.open(encoding="utf-8") as stream:
            result = compare_archive(opt.archive, (json.loads(line) for line in stream))
    else:
        result = compare_archive(opt.archive)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
