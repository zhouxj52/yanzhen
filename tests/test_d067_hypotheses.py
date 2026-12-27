import asyncio
from copy import deepcopy
import runpy

import pytest

from yanzhen.acceptanything import blueprints
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
text = "Users can save a record for an account."
hint = dict(
    item="a",
    quote=text,
    role="未指定",
    action="保存记录",
    effect="能重新打开",
    condition="存在输入材料",
    polarity="allow",
    counterexample="其他记录出现",
)
a = dict(
    id="a",
    origin="semantic",
    cases=[],
    path="README.md",
    required=False,
    line=1,
    text=text,
    version=digest(text),
)
b = dict(
    a, id="b", line=2, text="Review this article", version=digest("Review this article")
)


def test_per_passage_claims():
    report = {
        "semantics": [
            hint,
            dict(hint, item="b"),
            dict(hint, quote="not in passage"),
            dict(hint, item="outside"),
            dict(hint, action=""),
        ]
    }
    group = {1: b, 2: a}
    expected = {k: v for k, v in hint.items() if k not in ("item", "quote")}
    assert blueprints.hypotheses(report, group) == [dict(expected, source=2)]
    assert not blueprints.hypotheses(report, {1: b})


def test_review_requires_original_notes(tmp_path):
    scope = Scope(tmp_path)
    scope.report.update(semantics=[hint], obligations=[deepcopy(a)])
    calls = []
    receipts = []

    class Model:
        max_calls = 0

        async def complete(self, task, data, schema):
            assert data["hypotheses"][0]["action"] == hint["action"]
            assert "controls" not in str(data)
            raw = {"flows": []}
            meta = dict(
                index=1,
                request_sent=True,
                status="completed",
                input_digest=digest(data),
            )
            calls.append(
                dict(
                    task=task,
                    status="completed",
                    runtime={"framework": "openjiuwen"},
                    input_digest=digest(data),
                    underlying_call=meta,
                )
            )
            receipts.append(dict(metadata=meta, unvalidated_model_candidate=raw))
            return schema.model_validate(raw)

    model = Model()
    model.calls = calls
    asyncio.run(blueprints.plan(scope, model, lambda: None))
    s = dict(model={"calls": calls}, design_review=receipts)
    d = scope.report
    review["verify_drafts"](s, d)
    assert not d["blueprints"] and d["draft_status"] == "no_plan"
    assert not d["obligations"][0]["required"]
    for key in (
        "action",
        "effect",
        "quote",
        "item",
        "role",
        "condition",
        "polarity",
        "counterexample",
    ):
        modified = deepcopy(d)
        modified["semantics"][0][key] = "wrong"
        with pytest.raises(ValueError):
            review["verify_drafts"](s, modified)
    for key in ("input_digest", "correction"):
        modified = deepcopy(d)
        modified["draft_batches"][0][key] = "wrong"
        with pytest.raises(ValueError):
            review["verify_drafts"](s, modified)


def test_contributions_not_promoted(tmp_path):
    (tmp_path / "README.md").write_text(
        "- Answer questions in the forum and share your knowledge with new users."
    )
    scope = Scope(tmp_path)
    scope.report["obligations"] = []
    blueprints.declarations(scope)
    assert not scope.report["obligations"]
