"""Attributable capability gaps and actor-scoped handoff between acceptance stages.

A pause is a model's diagnosis of what it cannot do. It neither changes the
approval, marks a case attempted, nor establishes a product defect.
"""

from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, StrictInt

from ..verifyagent.schema import Strict, digest
from .exploration import safe
from .formats import require
from .surfaces import surface_safe

GUIDE = (
    "先依据已执行分项 prior_trials、各身份的可达入口与实际操作能力判断哪些目标能推进。"
    "prior_trials 是本次已执行的局部观察，linked_views 仅验证两条已有记录的分组和异组对照，"
    "lookup 仅核实检索命中、反例和重读。已有样本不表示所需业务状态齐全。"
    "seen_pages 给出每个身份曾看到的表单、可提交操作和跳转，以当前 choices 为准。"
    "observed_page 是此身份确实打开过的页面，可直接返回，无需从首页重走。"
    "优先选择能改变或读取业务状态并做独立对照的流程，先完成这条链再换目标。"
    "进入同类详情页、寻找已被排除的控件或轮换无权限身份不能代替验证。不要尝试索要凭据或外部渠道。"
    "相同障碍可用 defer 一次列出明确受影响的其他目标编号、缺口和继续条件，没有则填空数组。"
    "只列尚未暂停的编号，不含当前目标，互不重复。不能把资料不足的推断当成产品问题。"
    "如果没有动作可增加证据，用 goal=0、choice=0 并说明其余目标为何不能继续。"
)


class Pause(Strict):
    goals: list[StrictInt] = Field(min_length=1, strict=True)
    state: Literal[
        "missing_basis",
        "missing_identity",
        "missing_data",
        "missing_entry",
        "environment",
        "external",
        "no_progress",
    ]
    observation: str = Field(min_length=2, max_length=240)
    required: str = Field(min_length=2, max_length=220)


def pauses(move, available, call, redact):
    """Validate the entire response first so one bad entry cannot suppress work."""
    selected = set(available)
    selected.discard(move.goal)
    entries = {}
    for block in move.defer:
        require(
            all(
                t.strip() and safe(t) and redact(t) == t
                for t in (block.observation, block.required)
            ),
            "暂缓依据为空或包含敏感内容",
        )
        for i in block.goals:
            require(i in selected, "暂缓目标与当前操作冲突、已暂停、重复或不存在")
            selected.remove(i)
            entries[i] = {
                "goal": i,
                "call": call,
                "state": block.state,
                "observation": block.observation,
                "required": block.required,
            }
    require(
        not (move.state == "observed" and not move.goal and entries),
        "有未完成目标，不能声称全组已有观察",
    )
    return entries


def prior_trials(state):
    """Only transfer frozen, locally attributable facts, never page bodies."""
    plan = state["plan"]
    auto = plan["automation"]
    rows = []
    discovery = auto["discovery"]
    for case in discovery.get("cases", []):
        if case.get("kind") != "linked-views":
            continue
        key = case["id"]
        flow = case.get("view_draft")
        actions = [a for a in state.get("actions", []) if a["contract_id"] == key]
        expected = (plan.get("scenarios", {}).get(key) or {}).get("actions", [])
        if (
            not flow
            or not expected
            or not all(a.get("ok") is True for a in actions)
            or [a["action"] for a in actions] != expected
            or [a["id"] for a in expected] != case["steps"]
            or not all(
                a["actor"] == "anonymous" and a["kind"] in ("navigate", "reload")
                for a in expected
            )
            or state.get("executed", {}).get(key) != "pass"
        ):
            continue
        rows.append(
            {
                "kind": "linked_views",
                "goal": flow,
                "case": key,
                "actor": "anonymous",
                "actions": len(actions),
                "checks": len(case["assertions"]),
                "result": "sample_only",
            }
        )
    lookup = auto.get("lookup") or {}
    result = state.get("lookup_result") or {}
    if (
        lookup.get("protocol") == 2
        and lookup.get("contract")
        and result.get("verdict") == "pass"
        and result.get("parent") == digest(plan)
        and result.get("contract") == digest(lookup["contract"])
    ):
        choice = lookup["selection"]["choice"]
        opt = lookup["options"][choice - 1]
        rows.append(
            {
                "kind": "lookup",
                "actor": opt["actor"],
                "entry": opt.get("entry", "/"),
                "phases": lookup["contract"]["phases"],
                "result": "sample_only",
            }
        )
    return rows


def accessible(path):
    if not isinstance(path, str) or "//" in path:
        return False
    # A previously witnessed creation page can be *read*, not submitted.
    # The unchanged local form policy rechecks each field before any write.
    stem, _, last = path.rstrip("/").rpartition("/")
    return surface_safe(path) or (
        last in {"new", "add", "create"}
        and path.startswith("/")
        and len(path) <= 159
        and not path.endswith("//")
        and (not stem or surface_safe(stem) and not stem.endswith("/"))
    )


def observed_pages(discovery, actor, excluded, policy, redact):
    seen = set(excluded)
    for n, row in enumerate(discovery.get("interaction", {}).get("steps", []), 1):
        path = row.get("path")
        if (
            row.get("actor") != actor
            or row.get("status") != 200
            or row.get("denied")
            or row.get("mode") == "collection"
            or not accessible(path)
            or path in seen
            or not safe(path)
            or redact(path) != path
            or not path.startswith(policy.path_prefix)
        ):
            continue
        dest = policy.validate(path)
        if urlsplit(dest).path != path:
            continue
        seen.add(path)
        yield {
            "kind": "open",
            "source": "observed_page",
            "visit": n,
            "label": path,
            "path": path,
        }


def seen_pages(steps):
    """Group real observations, not guesses. Exclude query values, fragments and text."""
    rows = {}
    for step in steps:
        before = step["before"]
        path = before.get("path", "")
        if (
            not (path == "/" or accessible(path))
            or before.get("browser_error")
            or "view_id" in before
        ):
            continue
        key = (step["actor"], path)
        if key not in rows:
            rows[key] = {"actor": key[0], "path": path, "visits": 0, "redirects": []}
        item = rows[key]
        item["visits"] += 1
        item["forms"] = (before.get("scene") or {}).get("forms", 0)
        item["offered"] = sorted(
            {
                x["kind"]
                for x in step["choices"]
                if x["kind"]
                in {
                    "create",
                    "enter",
                    "fill",
                    "search",
                    "create_api",
                    "read_api",
                    "compare_accounts",
                    "revisit",
                    "compare_pages",
                    "compare_json",
                }
            }
        )
        after = step.get("after") or {}
        if (
            step["status"] == "executed"
            and step["action"]["kind"] == "open"
            and step["action"]["path"] != after.get("path")
            and step["actor"] == after.get("actor")
        ):
            dest = after.get("path", "")
            if accessible(dest) and dest not in item["redirects"]:
                item["redirects"].append(dest)
    return list(rows.values())
