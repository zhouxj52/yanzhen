"""Intervention receipts, progress boundaries and archive compatibility."""

import asyncio
import copy
import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_goals as goals
from yanzhen.acceptanything import harness_journeys as jobs
from yanzhen.acceptanything import harness_progress as monitor
from yanzhen.acceptanything import harness_proof as proof


def context(count):
    pages = []
    for i in range(count):
        p = {
            "topic": f"store{i}",
            "focus": "",
            "packages": ["sample"],
            "usage": [],
            "sources": [
                {
                    "quote": "Reading a saved item returns the original value. Unknown keys raise ValueError."
                }
            ],
        }
        p["id"] = proof.digest(p)
        pages.append(p)
    state = {
        "automation": {
            "harness": {"image": None, "strategy": "build"},
            "discovery": {"obligations": []},
        },
        "harness": {"model": "fixture"},
    }
    state["plan"] = {"automation": state["automation"]}
    gaps = []
    ctx = SimpleNamespace(
        config={},
        inventory=[],
        ledger=state["harness"],
        progress=lambda: None,
        index=SimpleNamespace(docs={}),
        job=SimpleNamespace(
            state=state,
            scope=SimpleNamespace(report={"obligations": []}),
            thread=asyncio.to_thread,
            gap=lambda *a, **kw: gaps.append(a),
        ),
    )
    jobs.register(ctx, pages, {}, independent_goals=True)
    return ctx, state, gaps


def feed(monkeypatch, reply):
    async def plan(model, config, t, action, body):
        answer = reply(t, body)
        row = {
            "packet": t["packet"],
            "action": action,
            "model": "fixture",
            "parent": None,
            "started": f"2027-01-01T00:{len(t['turns']) * 2:02}:00+00:00",
            "finished": f"2027-01-01T00:{len(t['turns']) * 2 + 2:02}:00+00:00",
            "status": "returned",
            "answer": json.dumps(answer),
        }
        row["receipt"] = proof.digest(row)
        t["turns"].append(row)
        return row

    monkeypatch.setattr(jobs.planner, "make_model", lambda _: None)
    monkeypatch.setattr(jobs.planner, "invoke", plan)


def test_unchanged_search_forces_action_and_retains_unstarted_goals(monkeypatch):
    c, s, gaps = context(15)
    c.index.docs = {"a.md": "sample.save(value)\nsample.save(data)"}

    def reply(t, body):
        n = len(t["turns"])
        if n == 2:
            assert "停止检索" in body["instruction"]
        return {"read": f"save query{n}"}

    feed(monkeypatch, reply)
    asyncio.run(jobs.run(c, s["automation"]["harness"]))
    j = s["journeys"]
    assert len(gaps) == 1 and "暂停" in gaps[0][1]
    assert j["pause"]["reads"] == 18
    assert j["summary"]["pending"] in {8, 9}
    assert j["summary"]["blocked"] + j["summary"]["pending"] == 15
    assert all(
        len(t["turns"]) == 3 and t["diagnostics"][-1]["intervention"] == "stop"
        for t in j["tasks"]
        if "receipt" in t
    )
    assert proof.verify(s)["summary"] == j["summary"]
    for mode in ("omit", "inflate", "reuse", "fabricate"):
        bad = copy.deepcopy(s)
        view = bad["journeys"]
        if mode == "omit":
            del view["pause"]
        if mode == "inflate":
            view["pause"]["reads"] += 1
        if mode == "reuse":
            view["pause"]["tasks"][-1] = view["pause"]["tasks"][0]
        if mode == "fabricate":
            view["tasks"][-1]["verdict"] = "pass"
        with pytest.raises(ValueError):
            proof.verify(bad)


def test_sources_interleave_and_siblings_do_not_starve_others(monkeypatch):
    c, s, _ = context(4)
    order = []

    def reply(t, _):
        order.append((t["topic"], t["focus"]))
        return (
            {"read": "save", "also": [{"line": 1, "goal": "second condition"}]}
            if not t["focus"]
            else {"read": "read"}
        )

    feed(monkeypatch, reply)

    async def handle(c, model, t, page, policy, used, seen):
        await jobs.planner.invoke(model, {}, t, "plan", {})
        t["gap"] = "missing input"

    monkeypatch.setattr(jobs, "handle", handle)
    asyncio.run(jobs.run(c, s["automation"]["harness"]))
    assert [focus for _, focus in order] == [""] * 4 + ["second condition"] * 4
    assert proof.verify(s)["summary"]["blocked"] == 8


def test_no_page_limit_and_observation_clock(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    w = monitor.Progress()
    for i in range(1000):
        assert w.read(f"method{i}", [f"service.method{i}(value)"]) == "continue"
    assert w.read("method0", ["another sentence."]) == "act"
    clock[0] += 181
    assert w.overdue()
    assert w.observe("x = api.read(1)", {"value": {"record": 1}})
    assert not w.overdue()
    assert not w.observe("y = api.read(2)", {"value": {"record": 2}})
    assert w.request_action
    assert not w.rejected("invalid", ("read",))
    assert w.rejected("invalid", ("read",))
    assert w.observe("y = api.read(2)", {"value": {"record": {"key": 2}}})
    assert not w.rejected("invalid", ("read",))


def test_real_execution_or_credible_failure_does_not_count_as_stagnation():
    task = {
        "turns": [
            {
                "action": "plan",
                "answer": '{"read":"method"}',
                "started": "2027-01-01T00:00:00+00:00",
                "finished": "2027-01-01T00:06:00+00:00",
            }
        ]
        * 3,
        "diagnostics": [],
        "verdict": "blocked",
        "attempts": [],
    }
    window = [dict(task, id=i, packet=i) for i in range(6)]
    assert proof.stagnation(window)
    window[0]["verdict"] = "fail"
    assert not proof.stagnation(window)
    window[0]["verdict"] = "review"
    window[0]["attempts"] = window[1]["attempts"] = [{"turn": 0}]
    assert not proof.stagnation(window)


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("x.id if x else None", [1]),
        ("x.id if x is not None else None", [1]),
        ("x.id if other else None", []),
        ("x.id", []),
        ("'ok' if x else None", []),
        ("x.id if x else 0", []),
        ("x.id if x else 'bad'", []),
    ],
)
def test_nullable_counterexample_is_expression_bound(expr, expected):
    spec = {
        "program": "x=fetch()\n{'identifier':" + expr + "}",
        "checks": [{"left": "identifier", "op": "eq", "expected": "sample", "line": 1}],
    }
    assert goals.controls({"wrong": {"identifier": None}}, spec) == []
    assert (
        goals.controls({"wrong": {"identifier": None}}, spec, nullable=True) == expected
    )
    assert goals.controls({"wrong": {"identifier": False}}, spec, nullable=True) == []
    assert goals.controls({"wrong": {}}, spec, nullable=True) == []


def test_live_receipt_is_visible_before_inference_and_cancel_is_unknown():
    c, s, _ = context(1)
    c.config = {"model": "fixture"}
    j = s["journeys"]
    task = j["tasks"][0]
    captured = []
    c.progress = lambda: captured.append(copy.deepcopy(j))

    async def invoke(messages, *, timeout):
        assert captured[-1]["summary"]["requests"] == 1
        assert captured[-1]["tasks"][0]["turns"][0]["status"] == "unknown"
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            jobs.planner.invoke(
                SimpleNamespace(invoke=invoke),
                jobs.request_config(c, task),
                task,
                "plan",
                {"goal_protocol": 6},
            )
        )
    assert len(captured) == 1
    assert proof.sealed(task["turns"][0])
    assert task["turns"][0]["status"] == "unknown"
    jobs.request_config(c, task)["on_request"](
        {"purpose": "alignment", "status": "unknown"}
    )
    assert captured[-1]["summary"]["requests"] == 2
    assert captured[-1]["tasks"][0]["alignment"]["status"] == "unknown"


def test_slow_goal_receives_correction_before_yielding_to_next(monkeypatch):
    ctx, state, _ = context(2)
    clock = [0.0]
    # Replace only the module clock, not the event loop clock.
    monkeypatch.setattr(monitor, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def reply(t, body):
        clock[0] += 181
        if t["turns"]:
            assert "停止检索" in body["instruction"]
        return {"read": "lookup"}

    feed(monkeypatch, reply)
    ctx.index.docs = {"a.md": "item.lookup(value)"}
    asyncio.run(jobs.run(ctx, state["automation"]["harness"]))
    assert proof.verify(state)["summary"]["blocked"] == 2
    for t in state["journeys"]["tasks"]:
        assert len(t["turns"]) == 2
        assert [d["intervention"] for d in t["diagnostics"] if "intervention" in d] == [
            "act",
            "stop",
        ]
