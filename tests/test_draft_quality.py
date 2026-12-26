"""Model responses are deterministic fixtures. No external calls."""

import asyncio
import runpy

import pytest

from yanzhen.acceptanything import blueprints, obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent.security import Redactor

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
    "verify_drafts"
]

FLOW = {
    "sources": [1],
    "title": "查看记录",
    "roles": ["未指定"],
    "preconditions": [],
    "steps": ["通过 GET /records 查看记录", "刷新后再次查看"],
    "expected": "读回同一记录",
    "counterexample": "找不到刚才的记录",
}


def plan(tmp_path, *responses):
    scope = Scope(tmp_path)
    obligations.register(
        scope,
        obligations.external(
            "用户可以通过 GET /records 查看记录。\n用户可以 POST /articles 新增文章。"
        ),
    )
    calls, receipts, prompts = [], [], []

    class Model:
        max_calls = 0

        async def complete(self, task, data, schema):
            payload = {"flows": responses[len(calls)]}
            prompts.append(data)
            leaf = {"status": "completed", "request_sent": True, "index": len(calls)}
            calls.append(
                {
                    "task": task,
                    "status": "completed",
                    "underlying_call": leaf,
                    "runtime": {"framework": "openjiuwen"},
                }
            )
            receipts.append(
                {"metadata": leaf, "unvalidated_model_candidate": Redactor()(payload)}
            )
            return schema.model_validate(payload)

    model = Model()
    model.calls = calls
    asyncio.run(blueprints.plan(scope, model, lambda: None))
    assert len(calls) == len(responses) == model.max_calls
    s = {"model": {"calls": calls}, "design_review": receipts}
    verify(s, scope.report)
    return s, scope.report, prompts


@pytest.mark.parametrize(
    "bad",
    [
        {"roles": [" 角色 "]},
        {"steps": ["操作。"]},
        {"title": "业务目标"},
        {"counterexample": FLOW["expected"]},
        {"sources": [1, 1]},
        {"steps": ["发送 POST /records"]},
        {"steps": ["提交 POST /articles"]},
        {"steps": ["调用 POST `/records`"]},
        {"steps": ["使用 /record"]},
        {"steps": ["执行 `list records`"]},
        {"steps": ["访问 https://other.example/records"]},
        {"expected": "可观察结果"},
        {"preconditions": ["前置数据"]},
    ],
)
def test_repair_only_unusable_batch(tmp_path, bad):
    s, d, prompts = plan(tmp_path, [dict(FLOW, **bad)], [FLOW])
    assert prompts[1]["correction"] == [d["draft_batches"][0]["declined"][0]["reason"]]
    assert prompts[1]["passages"] == prompts[0]["passages"]
    assert [b["flow"] for b in d["blueprints"]] == [FLOW]
    assert not d["cases"]
    s["model"]["calls"][0]["underlying_call"]["outcome"] = "unknown"
    with pytest.raises(ValueError):
        verify(s, d)


def test_mixed_batch_and_material_change(tmp_path):
    invalid = {"token": "dummy"}
    s, d, _ = plan(
        tmp_path, [invalid, FLOW, dict(FLOW, title="业务目标"), None, "步骤"]
    )
    b = d["draft_batches"][0]
    assert [item["index"] for item in b["declined"]] == [0, 2, 3, 4]
    assert d["blueprints"][0]["index"] == 1
    b["declined"][0]["index"] = 1
    with pytest.raises(ValueError):
        verify(s, d)
    b["declined"][0]["index"] = 0
    d["obligations"][0]["text"] += "补写来源"
    with pytest.raises(ValueError):
        verify(s, d)


def test_no_retry_for_abstention_and_bounded_correction(tmp_path):
    _, d, _ = plan(tmp_path, [])
    assert d["draft_status"] == "no_plan"
    _, d, _ = plan(tmp_path, [{}], [{}])
    assert d["draft_status"] == "no_plan"
    assert not d["blueprints"]


def test_documented_method_and_slash_separated_text():
    group = {1: {"text": 'Given I send a "GET" request to "/records"'}}
    flow = blueprints.Outline.model_validate(
        dict(FLOW, preconditions=["核实普通用户/SSO用户"])
    )
    assert blueprints.problem(flow, group) is None
    group[1]["text"] = 'Given I send a "POST" request to "/records"'
    assert blueprints.problem(flow, group)
