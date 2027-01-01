"""A missing service or model answer cannot change reading/outline history."""

import runpy
from copy import deepcopy

import pytest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
digest = REVIEW["digest"]
verify_reading = REVIEW["verify_reading"]
verify_drafts = REVIEW["verify_drafts"]
TEXT = "Readers can list published notes."
SOURCE = {"line": 1, "path": "guide.md", "text": TEXT, "version": digest(TEXT)}


def call(task="interpret_requirements", *, sent=True, unknown=False):
    leaf = {
        "status": "error",
        "request_sent": sent,
        "task": task,
        "call_record": "one.json",
    }
    if unknown:
        leaf["outcome"] = "unknown"
    return {"task": task, "status": "error", "underlying_call": leaf}


def state(*calls):
    for i, row in enumerate(calls):
        leaf = row.get("underlying_call") or {}
        if "call_record" in leaf:
            leaf["call_record"] = f"{i}.json"
    return {
        "model": {"calls": list(calls)},
        "design_review": [
            {"metadata": deepcopy(c["underlying_call"])}
            for c in calls
            if c.get("underlying_call")
        ],
    }


def discovery(*batches):
    rows = [{"sources": [SOURCE], **b} for b in batches]
    return {
        "reading_version": 2,
        "reading": rows,
        "obligations": [],
        "semantics": [],
        "reading_gaps": [
            {"sources": b["sources"], "rejected": 0, "state": b["state"]}
            for b in rows
            if b["state"] != "read"
        ],
    }


@pytest.mark.parametrize(
    "batch",
    [
        {"state": "deferred", "reason": "unknown_prior", "unknown": True},
        {"state": "unavailable", "error": "ModelUnavailable"},
    ],
)
def test_completed_empty_read_may_not_be_relabeled_as_missing(batch):
    s = state(
        {
            "status": "completed",
            "task": "interpret_requirements",
            "runtime": {"framework": "openjiuwen"},
            "underlying_call": {"status": "completed", "request_sent": True},
        }
    )
    s["design_review"][0]["unvalidated_model_candidate"] = {"claims": []}
    record = {
        "state": "read",
        "call": 1,
        "accepted": 0,
        "rejected": 0,
        "declined": [],
        "selected": [],
    }
    verify_reading(s, discovery(record))
    with pytest.raises(ValueError):
        verify_reading(s, discovery({"call": 1, **batch}))
    s["model"]["calls"][0]["outcome"] = "unknown"
    with pytest.raises(ValueError):
        verify_reading(s, discovery(record))


def test_call_not_sent_and_invalid_checkpoint_are_distinct():
    b = {"state": "unavailable", "error": "ModelUnavailable", "call": 1}
    s = state(call(sent=False))
    verify_reading(s, discovery(b))
    verify_reading(
        state({"task": "interpret_requirements", "status": "error"}), discovery(b)
    )
    with pytest.raises(ValueError):
        verify_reading(s, discovery({**b, "unknown": True}))
    with pytest.raises(ValueError):
        verify_reading(s, discovery({**b, "checkpoint": {}}))
    invalid = {"state": "unavailable", "error": "invalid_checkpoint"}
    verify_reading(state(), discovery(invalid))
    with pytest.raises(ValueError):
        verify_reading(state(), discovery({**invalid, "unknown": True}))
    with pytest.raises(ValueError):
        verify_reading(state(), discovery({"state": "unavailable"}))


@pytest.mark.parametrize("reason", [None, "environment_unavailable"])
def test_preserve_deferred_history_but_forbid_new_environment_exclusions(reason):
    b = {"state": "deferred"}
    if reason:
        b["reason"] = reason
    verify_reading(state(), discovery(b))
    with pytest.raises(ValueError):
        verify_reading(state(), {**discovery(b), "draft_coverage": {}})
    with pytest.raises(ValueError):
        verify_reading(state(), discovery({**b, "checkpoint": {}}))


def test_unknown_material_kept_other_batches_still_run():
    b = {
        "state": "unavailable",
        "error": "TimeoutError",
        "call": 1,
        "unknown": True,
    }
    deferred = {"state": "deferred", "reason": "unknown_prior", "unknown": True}
    after = {
        "state": "unavailable",
        "error": "JSONDecodeError",
        "call": 2,
        "sources": [{**SOURCE, "line": 15}],
    }
    s = state(call(unknown=True), call())
    verify_reading(s, discovery(b, deferred, after))
    with pytest.raises(ValueError):
        verify_reading(s, discovery({**b, "unknown": False}, deferred, after))
    with pytest.raises(ValueError):
        verify_reading(s, discovery(b, {**deferred, "unknown": False}, after))
    with pytest.raises(ValueError):
        verify_reading(s, discovery(b, {**after, "sources": [SOURCE]}))
    s["model"]["calls"][0]["underlying_call"].pop("outcome")
    with pytest.raises(ValueError):
        verify_reading(s, discovery({**b, "unknown": False}, after))


def test_draft_unknown_marker_bound_to_provider_even_on_no_flows():
    item = {"id": "i", "origin": "repository", "required": False, **SOURCE}
    batch = {
        "sources": ["i"],
        "call": 1,
        "attempt": 1,
        "material": digest([{"id": "i", **SOURCE}]),
        "state": "unavailable",
        "error": "TimeoutError",
        "unknown": True,
        "declined": [],
        "rejected": 0,
    }
    d = {
        "draft_version": 2,
        "draft_batches": [batch],
        "obligations": [item],
        "blueprints": [],
        "draft_coverage": {
            "eligible": 1,
            "referenced": 0,
            "unplanned": [{"item": "i", "reason": "未知"}],
            "basis": {"operator": 0, "required": 0, "candidate": 1},
        },
    }
    s = state(call("business_outline", unknown=True))
    verify_drafts(s, d)
    with pytest.raises(ValueError):
        verify_drafts(state(call("business_outline", sent=False)), d)
    del batch["unknown"]
    with pytest.raises(ValueError):
        verify_drafts(s, d)
    del d["draft_coverage"]
    verify_drafts(s, d)
    batch["unknown"] = False
    with pytest.raises(ValueError):
        verify_drafts(s, d)
