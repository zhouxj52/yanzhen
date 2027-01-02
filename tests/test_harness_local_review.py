import asyncio
import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_contracts as contracts
from yanzhen.acceptanything import harness_diagnosis as diag
from yanzhen.acceptanything.harness_review import review_variant
from yanzhen.verifyagent.schema import digest


def target():
    t = dict(
        state="unresolved",
        case=dict(
            title="清空历史",
            source={"quote": "history.clear()"},
            program="history.clear()",
        ),
        observed=dict(error="TypeError", detail="missing required argument: name"),
    )
    return dict(t, receipt=digest(t))


def test_diagnose_does_not_execute_model_text():
    info = diag.facts(1, target())
    with pytest.raises(ValueError):
        diag.read_diagnoses(
            "<tool_call><function=shell></function></tool_call>", {1: info}
        )
    item = dict(i=1, quote="required argument", reason="缺少参数，操作中断。")
    assert diag.read_diagnoses(json.dumps([item]), {1: info}) == {1: item}
    for items in (
        [dict(item, i=2)],
        [item, item],
        [dict(item, quote="different")],
        [dict(item, reason="已通过验收")],
    ):
        assert not diag.read_diagnoses(json.dumps(items), {1: info})


@pytest.mark.parametrize("no_reply", [False, True])
def test_production_diagnosis_is_bound_to_the_error(monkeypatch, no_reply):
    llm = pytest.importorskip("openjiuwen.core.foundation.llm")
    from yanzhen.acceptanything.jiuwen_harness import Controller

    calls = []

    class Local:
        def __init__(self, *args):
            pass

        async def invoke(self, messages):
            calls.append(messages)
            text = (
                "<tool_call>"
                if no_reply or len(calls) == 1
                else json.dumps(
                    [
                        dict(
                            i=1,
                            quote="required argument",
                            reason="缺少参数，无法清空历史。",
                        )
                    ]
                )
            )
            return SimpleNamespace(content=text, tool_calls=[])

    monkeypatch.setattr(llm, "Model", Local)
    row = target()
    row["case"]["id"] = "p"
    row["case"]["expected"] = None
    row["receipt"] = digest({k: v for k, v in row.items() if k != "receipt"})
    engine = object.__new__(Controller)
    engine.active = {"parent": row, "start": 0}
    engine.config = dict(
        enabled=True, model="local", base_url="http://127.0.0.1:8235/v1"
    )
    engine.ledger = dict(trials=[row], steps=[], rounds=[], calls=[])
    engine.seen = set()
    engine.lookups = set()
    engine.read_ranges = {}
    engine.progress = lambda: None
    gaps = []
    engine.job = SimpleNamespace(
        identifier="review", gap=lambda *args, **kw: gaps.append(args)
    )
    asyncio.run(engine.reason("feedback", "核对失败原因"))
    assert len(calls) == 2 and not engine.ledger["steps"]
    record = engine.ledger["rounds"][0]
    assert all(r["status"] == "returned" for r in engine.ledger["calls"])
    if no_reply:
        assert record["state"] == "interrupted" and gaps
    else:
        assert (
            record["state"] == "returned"
            and record["diagnosis"]["parent"] == row["receipt"]
            and not gaps
        )
    assert row["state"] == "unresolved"


@pytest.mark.parametrize(
    "code,title,new,flag",
    [
        ("f(count=2, size=1)", "将 size 改为 5", "5", "different_argument"),
        ("f(args=['name'])", "切换参数", "[]", "text_in_sequence"),
        ("payload.get('x',1)", "修改缺省值", "2", "fallback_only"),
    ],
)
def test_scope_of_variant(code, title, new, flag):
    parent = dict(program=code, id="a", source={"quote": "call"}, expected=None)
    n = 2 if flag == "fallback_only" else 1
    changed, link = contracts.variant(parent, n, new)
    child = dict(
        title=title,
        program=changed,
        source=parent["source"],
        expected=None,
        lineage=dict(parent="a", **link),
    )
    t = dict(case=child, state="observed", observed=dict(value="ok"))
    result = review_variant(t, dict(case=parent, observed={}))
    assert result["flags"] == [flag] and result["expected"] is None
    with pytest.raises(ValueError):
        review_variant(
            dict(t, case=dict(child, program="g()")), dict(case=parent, observed={})
        )


@pytest.mark.parametrize(
    "code,slot,value,contradiction,correct",
    [
        ("f(left=1,right=2)", 1, "3", "将 right 改成 3", "将 left 改成 3"),
        ("f(items=['item'])", 1, "[]", "把 items 改为空列表", "测试元素为字符串 []"),
        ("mapping.get('value',0)", 2, "3", "把输入值改成 3", "缺省值改成 3"),
    ],
)
def test_guard_adaptive_input_and_replay_channel(
    code, slot, value, contradiction, correct
):
    from yanzhen.acceptanything.harness_review import (
        observation_mode,
        validate_variant_intent,
    )

    base = dict(
        program=code,
        id="x",
        source={"quote": "old"},
        expected="old",
        goal={"basis": "transcript"},
    )
    new_code, link = contracts.variant(base, slot, value)
    child = dict(
        program=new_code,
        title=contradiction,
        source=base["source"],
        expected=None,
        lineage=dict(parent="x", **link),
    )
    with pytest.raises(ValueError):
        validate_variant_intent(child, base)
    validate_variant_intent(dict(child, title=correct), base)
    assert observation_mode(child, [base]) == "transcript" and child["expected"] is None
    with pytest.raises(ValueError):
        observation_mode(child, [])
    assert (
        observation_mode(child, [dict(base, goal={"basis": "assertion"})]) == "observe"
    )
