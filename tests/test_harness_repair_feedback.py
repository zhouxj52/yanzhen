"""The planner needs positive evidence for the only allowed execution edit."""

import pytest
from yanzhen.acceptanything import harness_journeys as journey
from yanzhen.acceptanything import harness_proof as proof

CODE = "from sample import read\nrows = await read('a')\n{'saved': rows}"
PAGE = {
    "id": "case",
    "packages": ["sample"],
    "sources": [
        {"path": "doc.md", "line": 5, "quote": "Reading a key returns the saved value."}
    ],
}
REQUEST = {
    "program": CODE,
    "title": "取回记录",
    "why": "读取指定键返回保存的值",
    "checks": [{"left": "saved", "line": 1, "op": "eq", "expected": "value"}],
}
RECEIPT = {"error": "TypeError", "await_error": {"line": 2, "column": 13}}


def body(obs, version=4):
    spec = proof.bind(REQUEST, PAGE, version=version)
    attempt = dict(spec=spec, observed=obs, **proof.assess(spec, obs, PAGE))
    return journey.review_body(PAGE, attempt, {1})


@pytest.mark.parametrize("version", [3, 4])
def test_require_specific_evidence_before_asking_for_a_retry(version):
    obj = body(RECEIPT, version)
    assert ("await_error" in obj) == (version == 4)
    for obs in (
        dict(RECEIPT, value={"saved": "value"}),
        dict(RECEIPT, error="KeyError"),
        dict(RECEIPT, operation_error=True),
        dict(error="TypeError"),
    ):
        assert "await_error" not in body(obs, version)


def test_context_is_kept_for_all_later_retries():
    assert journey.execution_mode([]) == "journey"
    assert journey.execution_mode([{"observed": {"error": "TypeError"}}]) == "journey"
    assert (
        journey.execution_mode([{"observed": RECEIPT}, {"observed": {}}])
        == "loop-journey"
    )


def test_missing_session_constructor_requires_matching_documents():
    obs = {
        "error": "TypeError",
        "detail": "Context.__init__() missing 1 required positional argument: 'context'",
    }
    assert "上下文" in body(obs)["reading_policy"]
    assert "上下文" not in body(obs, 3)["reading_policy"]
    assert "上下文" not in body(dict(obs, error="ValueError"))["reading_policy"]


def test_text_or_unverified_marker_does_not_allow_removal():
    before = proof.bind(REQUEST, PAGE, version=4)
    for obs in (
        RECEIPT,
        {
            "error": "TypeError",
            "detail": "object str can't be used in 'await' expression",
        },
    ):
        with pytest.raises(ValueError, match="等待"):
            journey.design(
                {"program": CODE.replace("await ", "")},
                PAGE,
                before,
                observation=obs,
                version=4,
            )


def test_cannot_rewrite_actuals_or_business_inputs_even_if_model_wants_repair(
    monkeypatch,
):
    before = proof.bind(REQUEST, PAGE, version=4)
    changed = {"program": CODE.replace("await ", "")}
    monkeypatch.setattr(proof.setup, "redundant_await", lambda *args: True)
    assert (
        journey.design(changed, PAGE, before, observation=RECEIPT, version=4)["checks"]
        == before["checks"]
    )
    for k in ("operation_error", "value", "raw"):
        with pytest.raises(ValueError, match="等待"):
            journey.design(
                changed, PAGE, before, observation={**RECEIPT, k: {}}, version=4
            )
    with pytest.raises(ValueError, match="仅可修正程序"):
        journey.design(
            dict(changed, checks=[]), PAGE, before, observation=RECEIPT, version=4
        )
