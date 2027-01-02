"""A document statement can require several independently executable conditions."""

import asyncio
import copy
import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_journeys as jobs
from yanzhen.acceptanything import harness_proof as proof


def packet(topic="store"):
    page = {
        "topic": topic,
        "focus": "",
        "packages": ["sample"],
        "usage": [],
        "sources": [
            {
                "quote": "Reading a saved value returns its original content. Empty keys raise ValueError. Missing keys return null."
            },
            {"quote": "Writes update existing values but reject duplicate inputs."},
            {"quote": "### Details"},
        ],
    }
    page["id"] = proof.digest(page)
    return page


def goal(line, text):
    return {"line": line, "goal": text}


def message(answer, action="plan"):
    return {"answer": json.dumps(answer), "action": action, "status": "returned"}


def make_task(page, *answers, checked=(), target=None):
    task = jobs.work(page, "child" if target else "", target)
    task["turns"] = [message(a) for a in answers]
    if checked:
        task["attempts"] = [{"spec": {"checks": [{"line": n} for n in checked]}}]
    return task


def test_first_plan_batch_keeps_distinct_conditions_and_original_source():
    page = packet()
    first = [
        goal(1, "空键"),
        goal(1, "缺少键"),
        goal(1, " 缺少键 "),
        goal(True, "布尔行"),
        goal(0, "越界"),
        goal(3, "标题"),
        goal(1, "   "),
        None,
    ]
    another = [goal(1, "无键时"), goal(2, "改写"), goal(2, "重复输入")]
    t = make_task(page, {"also": first}, {"also": another}, checked=[1])
    # The real runner has already marked the main check as used before it
    # dispatches additional conditions from the planner.
    used, issued = {1}, set()
    children = proof.related_goals(t, page, used, issued, version=4)
    assert [(x["focus"], x["target"], x["from_turn"]) for x in children] == [
        ("空键", 1, 0),
        ("缺少键", 1, 0),
        ("改写", 2, 1),
        ("重复输入", 2, 1),
    ]
    assert all(x["parent"] == t["id"] for x in children)
    assert used == {1, 2}
    assert not proof.related_goals(t, page, used, issued, version=4)


def test_v3_and_default_remain_single_goal_per_unchecked_line():
    p = packet()
    t = make_task(
        p,
        {"also": [goal(1, "空键"), goal(2, "改写"), goal(2, "重复输入")]},
        checked=[1],
    )
    args = (t, p, set(), set())
    old = proof.related_goals(*args)
    assert [x["focus"] for x in old] == ["改写"]
    assert args[-1] == {old[0]["id"]}
    assert old == proof.related_goals(t, p, set(), set(), version=3)


def test_children_can_expand_new_sources_but_never_reopen_ancestor_lines():
    p = packet()
    root = make_task(p, {"also": [goal(1, "空键")]}, checked=[1])
    used, issued = set(), set()
    assert len(proof.related_goals(root, p, used, issued, version=4)) == 1
    child = make_task(
        p,
        {"also": [goal(1, "另一种空键"), goal(2, "冲突"), goal(2, "替换")]},
        checked=[1, 2],
        target=1,
    )
    children = proof.related_goals(child, p, used, issued, version=4)
    assert [x["focus"] for x in children] == ["冲突", "替换"]
    grandchild = make_task(
        p,
        {"also": [goal(1, "返回上一级"), goal(2, "自己重试")]},
        checked=[1, 2],
        target=2,
    )
    assert proof.related_goals(grandchild, p, used, issued, version=4) == []
    # The identical line number of an independent packet stays eligible.
    p2 = packet("another")
    t2 = make_task(p2, {"also": [goal(1, "空键")]}, checked=[1])
    assert len(proof.related_goals(t2, p2, set(), issued, version=4)) == 1


def test_review_next_still_requires_a_new_statement():
    p = packet()
    t = make_task(p, {}, checked=[1])
    t["review"] = {"next": "另一项", "next_line": 1}
    t["turns"].append(message(t["review"], "review"))
    assert proof.related_goals(t, p, set(), set(), version=4) == []
    t["review"]["next_line"] = 2
    t["turns"][-1] = message(t["review"], "review")
    assert len(proof.related_goals(t, p, set(), set(), version=4)) == 1


def test_no_fixed_goal_count_or_line_count():
    p = packet()
    goals = [goal(1, f"输入 {i} 的行为") for i in range(1025)]
    t = make_task(p, {"gap": "主操作不可用", "also": goals}, checked=[])
    children = proof.related_goals(t, p, set(), set(), version=4)
    assert [x["focus"] for x in children] == [q["goal"] for q in goals]


def scheduled(monkeypatch):
    """Run the real queue and verifier with local pre-recorded-style answers only."""
    p = packet()
    state = {
        "harness": {"model": "fixture"},
        "automation": {
            "harness": {"image": None, "strategy": "build"},
            "discovery": {"obligations": []},
        },
    }
    state["plan"] = {"automation": state["automation"]}
    ctx = SimpleNamespace(
        config={},
        inventory=[],
        ledger=state["harness"],
        progress=lambda: None,
        job=SimpleNamespace(
            state=state,
            scope=SimpleNamespace(report={"obligations": []}),
            gap=lambda *a, **kw: None,
        ),
    )
    jobs.register(ctx, [p], {})
    calls = []

    async def plan(model, config, t, action, body):
        calls.append(t["focus"])
        assert action == "plan"
        if not t["focus"]:
            answer = {
                "title": "正常读取",
                "why": "读取返回保存值",
                "program": "from sample import read\nx=read('a')\n{'result':x}",
                "checks": [{"left": "result", "op": "eq", "expected": "a", "line": 1}],
                "also": [goal(1, "空键拒绝"), goal(1, "不存在的键")],
            }
        elif t["focus"] == "空键拒绝":
            answer = {
                "gap": "缺少条件",
                "also": [goal(1, "再查空键"), goal(2, "改写"), goal(2, "重复")],
            }
        else:
            answer = {"gap": "缺少条件", "also": [goal(1, "重试"), goal(2, "重写")]}
        row = {
            **message(answer),
            "packet": p["id"],
            "model": "fixture",
            "parent": None,
            "started": 1,
            "finished": 2,
        }
        row["receipt"] = proof.digest(row)
        t["turns"].append(row)
        return row

    monkeypatch.setattr(jobs.planner, "make_model", lambda _: None)
    monkeypatch.setattr(jobs.planner, "invoke", plan)
    asyncio.run(jobs.run(ctx, state["automation"]["harness"]))
    assert calls == ["", "空键拒绝", "不存在的键", "改写", "重复"]
    return state


def test_online_dispatch_and_archive_review_agree_on_exact_lineage(monkeypatch):
    s = scheduled(monkeypatch)
    tasks = s["journeys"]["tasks"]
    assert tasks[0]["proposed"]["checks"][0]["line"] == 1
    assert tasks[3]["parent"] == tasks[4]["parent"] == tasks[1]["id"]
    assert proof.verify(s)["summary"]["blocked"] == 5
    for key, value in [("parent", tasks[2]["id"]), ("from_turn", 2), ("target", 1)]:
        changed = copy.deepcopy(s)
        child = changed["journeys"]["tasks"][3]
        child[key] = value
        child.pop("receipt")
        child["receipt"] = proof.digest(child)
        with pytest.raises(ValueError):
            proof.verify(changed)
    tasks.pop()
    s["journeys"]["summary"] = proof.summarize(tasks)
    with pytest.raises(ValueError):
        proof.verify(s)
