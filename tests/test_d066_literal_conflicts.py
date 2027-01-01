"""Offline and live discovery must see the same contradictory expectations."""

import asyncio
from copy import deepcopy
from runpy import run_path

import pytest

from yanzhen.acceptanything import blueprints, exploration, obligations
from yanzhen.acceptanything.discovery import Scope

REVIEW = run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


class EmptyAnswers:
    """No semantic opinions, so conflicts must follow from the written text."""

    max_calls = 0

    def __init__(self):
        self.calls = []
        self.records = []

    async def complete(self, task, request, schema):
        payload = {
            "interpret_requirements": {"claims": []},
            "business_outline": {"flows": []},
        }[task]
        leaf = dict(
            task=task, status="completed", request_sent=True, index=len(self.calls)
        )
        self.calls.append(
            dict(
                task=task,
                status="completed",
                underlying_call=leaf,
                runtime={"framework": "openjiuwen"},
            )
        )
        self.records.append(dict(metadata=leaf, unvalidated_model_candidate=payload))
        return schema.model_validate(payload)

    def verify(self, report):
        state = dict(model=dict(calls=self.calls), design_review=self.records)
        REVIEW["verify_reading"](state, report)
        REVIEW["verify_drafts"](state, report)


def draft(path, brief):
    scope = Scope(path)
    obligations.register(scope, obligations.external(brief))
    model = EmptyAnswers()
    asyncio.run(exploration.interpret(scope, model))
    asyncio.run(blueprints.plan(scope, model, lambda: None))
    model.verify(scope.report)
    return scope, model


@pytest.mark.parametrize(
    "brief,field",
    [
        ('heading /notes is "A"\n页面标题 /notes 为 “B”', "heading"),
        ("[A] GET /notes returns 200\n[B] GET /notes 返回 404", "status"),
    ],
)
def test_contradictions_skip_drafting_before_service_and_remain_auditable(
    tmp_path, brief, field
):
    scope, model = draft(tmp_path, brief)
    d = scope.report
    assert not d["cases"] and not d["draft_batches"]
    assert d["draft_coverage"]["eligible"] == 0
    assert "冲突" in d["draft_coverage"]["reason"]
    assert [r["task"] for r in model.calls] == ["interpret_requirements"]
    assert obligations.reconcile(d, [], False)["counts"] == {"conflict": 2}
    records = deepcopy(d["conflicts"])
    assert len(records) == 1 and records[0]["property"] == field
    assert records[0]["items"] == [i["id"] for i in d["obligations"]]

    # Reentering either independent binding path must not rewrite the ledger.
    asyncio.run(exploration.plan_links(scope, None, None, lambda: None))
    assert "explorations" not in d
    obligations.literals(scope)
    obligations.attach(scope)
    blueprints.bind(d)
    assert d["conflicts"] == records
    assert all(case["conflict"] for case in d["cases"])
    model.verify(d)


def test_feature_and_operator_conflict_does_not_exclude_other_properties(tmp_path):
    (tmp_path / "notes.feature").write_text(
        "Feature: Public notes\n"
        "  Scenario: List notes\n"
        "    Given I am a guest\n"
        "    When I GET /notes\n"
        "    Then the response status is 200\n"
    )
    scope, model = draft(
        tmp_path,
        '[A] GET /notes returns 404\n[B] heading /notes is "Notes"\n'
        '[C] heading /notes is "Notes"\n[D] GET /other returns 404',
    )
    d = scope.report
    assert {i["origin"] for i in d["obligations"] if i.get("conflict")} == {
        "operator",
        "feature",
    }
    assert d["draft_batches"][0]["sources"] == ["user-B", "user-C", "user-D"]
    assert d["draft_coverage"]["eligible"] == 3
    obligations.literals(scope)
    obligations.attach(scope)
    blueprints.bind(d)
    model.verify(d)


def test_composite_statement_cannot_contradict_itself(tmp_path):
    scope, _ = draft(tmp_path, "GET /notes returns 200; GET /notes returns 404")
    d = scope.report
    assert not d["draft_batches"]
    assert d["conflicts"][0]["items"] == [d["obligations"][0]["id"]]
    assert obligations.reconcile(d, [], False)["counts"] == {"conflict": 1}
