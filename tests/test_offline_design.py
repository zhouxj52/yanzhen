"""Offline regression cases for the independent reading and planning path.

These use a recorded-client double; no external inference is claimed here.
"""

import asyncio
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import blueprints, exploration, obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent.schema import digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
PASSAGE = "Users must be able to retrieve a saved event via GET /events."
CLAIM = {
    "source": 1,
    "quote": "",
    "role": "用户",
    "entity": "事件",
    "condition": "已保存",
    "action": "查看",
    "effect": "返回已保存的事件",
    "polarity": "allow",
    "counterexample": "已保存的事件未返回",
}
FLOW = {
    "sources": [1],
    "title": "重新读取已保存事件",
    "expected": "同一个事件在列表中可见",
    "counterexample": "查询另一个编号时仍返回相同事件",
    "roles": ["用户"],
    "preconditions": ["已有指定编号的事件"],
    "steps": ["记录事件编号", "访问 GET /events 核对事件编号"],
}


class Recorded:
    def __init__(self, *replies):
        self.max_calls = 0
        self.calls = []
        self.records = []
        self.prompts = []
        self.replies = iter(replies)

    async def complete(self, task, request, schema):
        self.prompts.append(deepcopy(request))
        leaf = {
            "index": len(self.calls),
            "task": task,
            "status": "completed",
            "request_sent": True,
        }
        rec = {
            "task": task,
            "status": "completed",
            "runtime": {"framework": "openjiuwen"},
            "underlying_call": leaf,
        }
        self.calls.append(rec)
        raw = next(self.replies)
        if isinstance(raw, Exception):
            leaf.update(status="error", outcome="unknown")
            rec.update(status="error")
            raise raw
        answer = schema.model_validate(raw)
        self.records.append({"metadata": leaf, "unvalidated_model_candidate": raw})
        return answer

    def review(self, report):
        state = {"model": {"calls": self.calls}, "design_review": self.records}
        REVIEW["verify_reading"](state, report)
        REVIEW["verify_drafts"](state, report)


def design(path, model, *, executable=False, facts=None, prior=None, brief=""):
    scope = Scope(path)
    obligations.register(scope, obligations.external(brief))
    asyncio.run(
        exploration.interpret(
            scope,
            model,
            executable=executable,
            blocked_facts=facts,
            previous=prior,
        )
    )
    report = scope.report
    report["reading_gaps"] = [
        {"state": b["state"], "sources": b["sources"], "rejected": b.get("rejected", 0)}
        for b in report["reading"]
        if b["state"] != "read" or b["rejected"]
    ]
    asyncio.run(blueprints.plan(scope, model, lambda: None))
    model.review(report)
    assert not report["cases"]
    return report


def test_same_model_inputs_and_drafts_without_application(tmp_path):
    (tmp_path / "README.md").write_text(PASSAGE)
    replies = ({"claims": [CLAIM]}, {"flows": [FLOW]})
    offline, online = Recorded(*replies), Recorded(*replies)
    d = design(tmp_path, offline)
    assert d == design(tmp_path, online, executable=True)
    assert offline.prompts == online.prompts
    item = d["obligations"][0]
    assert item["origin"] == "repository" and not item["required"]
    assert d["semantics"][0]["item"] == item["id"]
    assert d["blueprints"][0]["refs"] == [item["id"]]
    assert d["blueprints"][0]["state"] == "unbound"
    assert d["blueprints"][0]["flow"]["counterexample"] == FLOW["counterexample"]
    assert d["draft_coverage"]["basis"] == {
        "operator": 0,
        "required": 0,
        "candidate": 1,
    }
    assert d["draft_coverage"]["referenced"] == 1
    assert not d["draft_coverage"]["unplanned"]


@pytest.mark.parametrize("failure", [True, False])
def test_diagnostic_decline_and_failure_do_not_filter_business_inputs(
    tmp_path, failure
):
    (tmp_path / "README.md").write_text(PASSAGE)
    handoff = (
        TimeoutError()
        if failure
        else {"diagnosis": "服务未启动", "next_evidence": "检查入口", "batches": []}
    )
    m = Recorded({"claims": [CLAIM]}, handoff, {"flows": [FLOW]})
    d = design(tmp_path, m, facts={"diagnostics": "test-runtime-marker"})
    assert d["handoff"]["state"] == ("unavailable" if failure else "declined")
    assert [r["task"] for r in m.calls] == [
        "interpret_requirements",
        "environment_handoff",
        "business_outline",
    ]
    assert all("test-runtime-marker" not in str(p) for p in m.prompts[::2])
    assert d["blueprints"][0]["flow"] == FLOW
    assert d["draft_status"] == "unbound"


def test_invalid_answer_rows_do_not_discard_other_quoted_claims(tmp_path):
    (tmp_path / "README.md").write_text(PASSAGE)
    m = Recorded(
        {"claims": [None, 2, "invalid", dict(CLAIM, source=99), CLAIM]},
        {"flows": [FLOW]},
    )
    d = design(tmp_path, m)
    assert d["reading"][0]["declined"] == [0, 1, 2, 3]
    assert d["reading"][0]["selected"] == [4]
    assert d["semantics"][0]["quote"] == PASSAGE
    assert d["draft_coverage"]["eligible"] == 1


def test_unconfirmed_read_is_not_repeated_but_other_batches_continue(
    tmp_path, monkeypatch
):
    before = {"path": "manual.md", "line": 1, "text": "Users must see their alerts."}
    after = {"path": "manual.md", "line": 3, "text": PASSAGE}
    prior = digest([dict(**before, item=None, version=digest(before["text"]))])
    monkeypatch.setattr(
        exploration,
        "reading_groups",
        lambda rows: [{1: before}, {1: after}],
    )
    m = Recorded({"claims": [CLAIM]}, {"flows": [FLOW]})
    d = design(tmp_path, m, prior={prior: {"unknown": True}})
    assert d["reading"][0]["reason"] == "unknown_prior"
    assert d["reading"][1]["state"] == "read"
    assert d["semantics"][0]["line"] == 3
    assert len(m.calls) == 2


def test_unknown_outline_never_reissued_and_sources_remain_visible(tmp_path):
    m = Recorded({"claims": []}, TimeoutError())
    d = design(tmp_path, m, brief=PASSAGE)
    assert len(m.calls) == 2 and not d["blueprints"]
    assert d["draft_batches"][0]["unknown"]
    coverage = d["draft_coverage"]
    assert coverage["basis"]["operator"] == 1
    assert coverage["unplanned"][0]["item"] == d["obligations"][0]["id"]
    assert "未知" in coverage["unplanned"][0]["reason"]


def test_no_sources_no_requests_or_invented_plans(tmp_path):
    m = Recorded()
    d = design(tmp_path, m)
    assert d["draft_status"] == "no_basis"
    assert "独立要求" in d["draft_coverage"]["reason"]
    assert not d["blueprints"] and not m.calls


def test_authority_remains_separate_and_conflicts_are_excluded(tmp_path):
    (tmp_path / "spec.md").write_text("Readers must see published articles.")
    m = Recorded({"claims": []}, {"flows": []})
    d = design(tmp_path, m, brief="Editors must publish an approved article.")
    assert not d["blueprints"]
    stats = d["draft_coverage"]
    assert stats["basis"] == {"operator": 1, "required": 1, "candidate": 0}
    assert {r["item"] for r in stats["unplanned"]} == {
        r["id"] for r in d["obligations"]
    }
    bad = Recorded({"claims": [CLAIM, dict(CLAIM, polarity="deny")]})
    conflict = design(tmp_path, bad)
    assert "冲突" in conflict["draft_coverage"]["reason"]
    assert not conflict["blueprints"] and len(bad.calls) == 1


def test_quote_in_middle_of_authored_scenario_uses_exact_start_line(tmp_path):
    (tmp_path / "guide.md").write_text("Event lookup\n" + PASSAGE)
    scope = Scope(tmp_path)
    row = {
        "path": "guide.md",
        "line": 1,
        "text": "Event lookup\n" + PASSAGE,
        "item": "authored",
    }
    scope.report["obligations"] = [
        {
            "id": row["item"],
            "origin": "feature",
            "path": row["path"],
            "line": row["line"],
            "text": row["text"],
            "cases": [],
            "required": False,
        }
    ]
    single_line = exploration.Claim.model_validate(dict(CLAIM, quote=PASSAGE))
    claim = exploration.ground(scope, single_line, {1: row})
    again = exploration.ground(scope, single_line, {1: row})
    assert claim["line"] == 2
    assert again == claim
    original, phrase = scope.report["obligations"]
    assert original["line"] == 1
    assert phrase["id"] == claim["item"] and phrase["line"] == 2
    assert phrase["origin"] == "semantic" and not phrase["required"]
