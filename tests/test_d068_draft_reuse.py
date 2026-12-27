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
project = dict(
    source_sha256="b" * 64,
    provenance=dict(
        repository="https://github.com/example/catalog.git", commit="5" * 40
    ),
)
state_id = "1" * 32
req = dict(
    repository="https://github.com/example/catalog",
    ref_kind="commit",
    ref="5" * 40,
    authorized=True,
)
text = "成员可以通过 GET /records 查看记录。"
flow = dict(
    sources=[1],
    title="查看记录",
    roles=["成员"],
    preconditions=["有两条记录"],
    steps=["查看记录", "刷新后核对两条记录"],
    expected="两条记录都可见",
    counterexample="第一条记录消失",
)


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


def exercise(tmp_path, previous=None, brief=text):
    scope = Scope(tmp_path)
    obligations.register(scope, obligations.external(brief))
    scope.report["reading_version"] = 2
    calls = []
    receipts = []

    class Client:
        max_calls = 0

        async def complete(self, task, data, schema):
            response = dict(flows=[deepcopy(flow)])
            meta = dict(
                call_id="a" * 32,
                request_id="x-1",
                task=task,
                outcome="completed",
                request_sent=True,
                status="completed",
                input_digest=digest(data),
                answer_digest=digest(response),
            )
            calls.append(
                dict(
                    task=task,
                    status="completed",
                    runtime=dict(framework="openjiuwen"),
                    input_digest=digest(data),
                    underlying_call=meta,
                )
            )
            receipts.append(dict(metadata=meta, unvalidated_model_candidate=response))
            return schema.model_validate(response)

    model = Client()
    model.calls = calls
    asyncio.run(blueprints.plan(scope, model, lambda: None, previous=previous))
    assert model.max_calls == len(calls)
    discovery = scope.report
    plan = dict(project=deepcopy(project), automation=dict(discovery=discovery))
    request = (
        dict(**req, resume_reading=state_id, resume_design=True)
        if previous
        else dict(req)
    )
    state = dict(
        id="2" * 32 if previous else state_id,
        model=dict(calls=calls),
        design_review=receipts,
        sha256="e" * 64,
        approval=dict(digest=digest(plan), approved=True),
        workflow_state="COMPLETED",
        status="blocked",
        digest=digest(plan),
        plan=plan,
        request=request,
    )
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
    old, d = exercise(tmp_path)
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
