"""Only independent, unbound plans can outlive a sealed run."""

import asyncio
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import blueprints, checkpoint, obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.workflow import Submission
from yanzhen.verifyagent.schema import digest

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
    "verify_drafts"
]
project = {
    "source_sha256": "b" * 64,
    "provenance": {
        "repository": "https://github.com/example/catalog.git",
        "commit": "5" * 40,
    },
}
state_id = "1" * 32
req = {
    "repository": "https://github.com/example/catalog",
    "ref_kind": "commit",
    "ref": "5" * 40,
    "authorized": True,
}
text = "成员可以通过 GET /records 查看记录。"
flow = {
    "sources": [1],
    "title": "查看记录",
    "roles": ["成员"],
    "preconditions": ["有两条记录"],
    "steps": ["查看记录", "刷新后核对两条记录"],
    "expected": "两条记录都可见",
    "counterexample": "第一条记录消失",
}


def test_opt_in_and_fixed_commit():
    assert not Submission(**req, resume_reading=state_id).resume_design
    assert Submission(**req, resume_reading=state_id, resume_design=True).resume_design
    with pytest.raises(ValueError):
        Submission(**req, resume_design=True)
    with pytest.raises(ValueError):
        Submission(
            **dict(req, ref_kind="branch", ref="main"),
            resume_reading=state_id,
            resume_design=True,
        )
    with pytest.raises(ValueError):
        Submission(**req, resume_reading=state_id, resume_design="false")


def exercise(tmp_path, previous=None, brief=text, *, note=None):
    scope = Scope(tmp_path)
    obligations.register(scope, obligations.external(brief))
    scope.report["reading_version"] = 2
    calls = []
    receipts = []

    class Client:
        max_calls = 0

        async def complete(self, task, data, schema):
            response = {"flows": [deepcopy(flow)]}
            meta = {
                "call_id": "a" * 32,
                "request_id": "x-1",
                "task": task,
                "outcome": "completed",
                "request_sent": True,
                "status": "completed",
                "input_digest": digest(data),
                "answer_digest": digest(response),
            }
            calls.append(
                {
                    "task": task,
                    "status": "completed",
                    "runtime": {"framework": "openjiuwen"},
                    "input_digest": digest(data),
                    "underlying_call": meta,
                }
            )
            receipts.append({"metadata": meta, "unvalidated_model_candidate": response})
            return schema.model_validate(response)

    model = Client()
    model.calls = calls
    asyncio.run(blueprints.plan(scope, model, lambda: None, previous=previous))
    assert model.max_calls == len(calls)
    discovery = scope.report
    plan = {"project": deepcopy(project), "automation": {"discovery": discovery}}
    request = (
        dict(**req, resume_reading=state_id, resume_design=True)
        if previous
        else dict(req)
    )
    state = {
        "id": "2" * 32 if previous else state_id,
        "model": {"calls": calls},
        "design_review": receipts,
        "sha256": "e" * 64,
        "approval": {"digest": digest(plan), "approved": True},
        "workflow_state": "COMPLETED",
        "status": "blocked",
        "digest": digest(plan),
        "plan": plan,
        "request": request,
    }
    if note is not None:
        discovery["resume"] = note
        state["request"]["resume_design"] = note["design"]
        sealed(state)
    verify(state, discovery)
    return state, discovery


def index(tmp_path):
    old, d = exercise(tmp_path)
    assert old["model"]["calls"] and len(d["blueprints"]) == 1
    assert d["blueprints"][0]["state"] == "unbound"
    previous = checkpoint.designs(old, project)
    assert len(previous) == 1
    return previous


def test_historical_design_no_rebill_or_reuse_of_effects(tmp_path):
    previous = index(tmp_path)
    current, d = exercise(tmp_path, previous)
    assert d["blueprints"][0]["call"].startswith("sealed:")
    assert not current["model"]["calls"] and current["design_review"] == []
    assert d["blueprints"][0]["cases"] == []
    assert not checkpoint.designs(current, project)
    changed, new = exercise(tmp_path, previous, text + " 刷新后仍能读到。")
    assert len(changed["model"]["calls"]) == 1
    assert "checkpoint" not in new["draft_batches"][0]


@pytest.mark.parametrize(
    "case",
    [
        "archive",
        "number",
        "request",
        "claim",
        "digest",
        "scope",
        "wrong_source",
        "duplicate",
        "call",
        "event",
        "result",
        "alias",
    ],
)
def test_audit_refuses_substitution(tmp_path, case):
    s, d = exercise(tmp_path, index(tmp_path))
    b = d["draft_batches"][0]
    r = b["checkpoint"]
    if case == "archive":
        r["archive"] = "b" * 64
    if case == "number":
        r["number"] = 4
    if case == "request":
        s["request"]["resume_design"] = False
    if case == "claim":
        d["blueprints"][0]["flow"]["title"] = "改动"
    if case == "digest":
        b["input_digest"] = "1" * 64
    if case == "scope":
        s["plan"]["project"]["source_sha256"] = "2" * 64
    if case == "wrong_source":
        s["request"]["resume_reading"] = "d" * 32
    if case == "duplicate":
        s["model"]["calls"].append(deepcopy(r["call"]))
    if case == "call":
        b["call"] = 1
    if case == "event":
        r["call"]["underlying_call"]["outcome"] = "unknown"
    if case == "result":
        d["blueprints"][0]["state"] = "related"
    if case == "alias":
        d["blueprints"][0]["call"] = "sealed:bad"
    with pytest.raises((KeyError, ValueError)):
        verify(s, d)


@pytest.mark.parametrize(
    "case",
    [
        "unknown",
        "not_sent",
        "unapproved",
        "incomplete",
        "corruption",
        "wrong_source",
        "wrong_repo",
        "wrong_revision",
        "duplicate_record",
        "no_digest",
        "malformed",
        "new_input",
    ],
)
def test_cannot_import_bad_receipt(tmp_path, case):
    old, _d = exercise(tmp_path)
    item = old["model"]["calls"][0]["underlying_call"]
    if case in ("unknown", "not_sent"):
        item["outcome"] = case
    if case == "unapproved":
        old["approval"]["approved"] = False
    if case == "incomplete":
        old["workflow_state"] = "INTERRUPTED"
    if case == "corruption":
        old["digest"] = "b" * 64
    if case == "duplicate_record":
        old["design_review"] *= 2
    if case == "no_digest":
        del item["answer_digest"]
    if case == "new_input":
        item["input_digest"] = "0" * 64
    if case == "malformed":
        old["design_review"][0]["unvalidated_model_candidate"]["flows"] = []
    alt = deepcopy(project)
    if case == "wrong_source":
        alt["source_sha256"] = "6" * 64
    if case == "wrong_repo":
        alt["provenance"]["repository"] += ".wrong"
    if case == "wrong_revision":
        alt["provenance"]["commit"] = "3" * 40
    if case in (
        "wrong_source",
        "wrong_repo",
        "wrong_revision",
        "unapproved",
        "incomplete",
        "corruption",
    ):
        with pytest.raises(ValueError):
            checkpoint.designs(old, alt)
    else:
        assert checkpoint.designs(old, alt) == {}


verify_resume = runpy.run_path(
    "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
)["verify_resume"]


def sealed(s):
    s["digest"] = s["approval"]["digest"] = digest(s["plan"])
    return s


def reuse(old, target=project, *, design=True):
    entry = Submission(**req, resume_reading=old["id"], resume_design=design)

    def loader(job, check):
        assert job == old["id"] and check is True
        return old

    return checkpoint.restore(loader, entry, target)


def prior_hold(path, *, retry=False):
    old, d = exercise(path)
    b = d["draft_batches"][0]
    b.update(unknown=True, error="Timeout", state="unavailable")
    if retry:
        b.update(attempt=2, correction=["重新生成"])
    b.pop("answer")
    outer = old["model"]["calls"][0]
    outer["status"] = "error"
    outer["underlying_call"].update(status="error", outcome="unknown")
    outer["underlying_call"].pop("answer_digest")
    old["design_review"][0].pop("unvalidated_model_candidate")
    d["blueprints"].clear()
    d["draft_coverage"] = blueprints._draft_coverage(d)
    return sealed(old)


@pytest.mark.parametrize("design", [True, False])
@pytest.mark.parametrize("retry", [True, False])
def test_suspend_only_exact_unresolved_draft_material(tmp_path, design, retry):
    old = prior_hold(tmp_path, retry=retry)
    readings, table, note = reuse(old, design=design)
    assert not readings
    assert note["archive"] == old["sha256"]
    out, d = exercise(tmp_path, previous=table, note=note)
    row = d["draft_batches"][0]
    assert not out["model"]["calls"] and not d["blueprints"]
    assert "call" not in row and row["state"] == "deferred"
    assert row["pending_origin"]["origin"]["request_id"] == "x-1"
    verify_resume(out, d)
    verify(out, d)
    _, next_table, next_note = reuse(sealed(out), design=design)
    assert next_note["parent"] == out["id"]
    assert (
        next(iter(next_table.values()))["pending_origin"]["origin"]["parent"]
        == old["id"]
    )
    fresh, refreshed = exercise(tmp_path, previous=table, brief=text + " 新要求。")
    assert len(fresh["model"]["calls"]) == 1
    assert refreshed["draft_batches"][0]["state"] == "read"


@pytest.mark.parametrize(
    "field",
    [
        "archive",
        "parent",
        "material",
        "origin",
        "seal",
        "orphan",
        "answer",
        "declined",
        "call",
        "reason",
    ],
)
def test_pending_material_cannot_be_credited_or_disguised(tmp_path, field):
    old = prior_hold(tmp_path)
    _, table, note = reuse(old)
    out, d = exercise(tmp_path, previous=table, note=note)
    row = d["draft_batches"][0]
    marker = row["pending_origin"]
    if field in marker:
        marker[field] = {
            "archive": "6" * 64,
            "parent": "0" * 32,
            "material": "5" * 64,
            "origin": {"parent": "0" * 32},
            "seal": "1" * 64,
        }[field]
    elif field == "orphan":
        del d["resume"]
    else:
        row[field] = {"answer": "3" * 64, "declined": [{}], "call": 1, "reason": "new"}[
            field
        ]
    with pytest.raises((KeyError, TypeError, ValueError)):
        verify_resume(out, d)
        verify(out, d)


@pytest.mark.parametrize(
    "miss",
    [
        "repository",
        "requirements",
        "parent",
        "revision",
        "approval",
        "snapshot",
        "version",
        "scope",
    ],
)
def test_explicit_cache_miss_keeps_fresh_path(tmp_path, miss):
    old, d = exercise(tmp_path)
    target = deepcopy(project)
    if miss == "repository":
        old["request"]["repository"] += "2"
    if miss == "requirements":
        old["request"]["brief"] = "changed"
    if miss == "parent":
        old["id"] = "f" * 32
    if miss == "revision":
        target["provenance"]["commit"] = "a" * 40
    if miss == "approval":
        old["approval"]["approved"] = False
    if miss == "snapshot":
        target["source_sha256"] = "5" * 64
    if miss == "version":
        d["reading_version"] = 5
    if miss == "scope":
        old["request"]["scope_confirmed"] = True
    entry = Submission(**req, resume_reading=state_id, resume_design=True)
    readings, table, note = checkpoint.restore(lambda *a: sealed(old), entry, target)
    assert not readings and not table
    assert note.get("fallback", note.get("design_fallback")) == miss
    check = {"id": "4" * 32, "request": entry.model_dump(), "plan": {"project": target}}
    verify_resume(check, {"resume": note})
    with pytest.raises(ValueError):
        verify_resume(
            check,
            {
                "resume": note,
                "draft_batches": [{"checkpoint": {"archive": old["sha256"]}}],
            },
        )


def test_resume_failure_exposes_no_provider_or_local_error(tmp_path):
    entry = Submission(**req, resume_reading=state_id, resume_design=True)

    def loader(*args):
        raise OSError("local-private-file")

    assert checkpoint.restore(loader, entry, project) == (
        {},
        {},
        {"version": 1, "parent": state_id, "design": True, "fallback": "archive"},
    )
