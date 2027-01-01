"""A partial run is explainable and reviewable without promoting any outcome."""

import json
import os
import runpy
import shutil
from copy import deepcopy

import pytest

from yanzhen.acceptanything import bridge, gates, results
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
explain = review["verify_gate_explanation"]


def make(
    status="passed",
    *,
    present=True,
    configured=True,
    task_present=True,
    missing_metric=False,
):
    tasks = (
        [
            {
                "id": "native-a",
                "state": "completed",
                "report_ref": "native.json",
                "report": {
                    "complete": status in ("passed", "failed"),
                    "tests": [{"id": "unit", "name": "case", "status": status}],
                    "metrics": {}
                    if missing_metric
                    else {"tests.failed": int(status == "failed")},
                },
            }
        ]
        if task_present
        else []
    )
    policy = bridge.rules_for({"runners": {"a": {}}}, None) if configured else []
    evaluated = gates.evaluate(policy, tasks) if tasks else []
    plan = {"rules": policy, "gate_explanation_version": 1}
    record = {
        "id": "run",
        "status": "completed",
        "tasks": tasks,
        "decision": "inconclusive",
        "rules": evaluated,
        "rules_config": policy,
        "business_record": "present" if present else "absent",
    }
    state = {
        "id": "run",
        "plan": plan,
        "result": results.project(record, verified=present),
        "integrity": present,
    }
    files = {
        "record.json": record,
        "gate-input.json": {"rules": deepcopy(evaluated), "integrity": present},
    }
    if present:
        files["web.zip"] = b""
    explain(state, files)
    return state, files


def codes(s):
    return [(r["code"], r["source"]) for r in s["result"]["gate"]["reasons"]]


@pytest.mark.parametrize("status", ["skipped", "error"])
@pytest.mark.parametrize("present", [True, False])
def test_distinguish_unknown_from_missing_rule(status, present):
    state, files = make(status, present=present)
    observed = codes(state)
    assert observed == [
        ("incomplete_report", "native-a"),
        ("rule_undetermined", "no-failures"),
    ] + ([] if present else [("no_business_record", "run")])
    assert files["record.json"]["rules"][0]["status"] == "unknown"
    assert not state["result"]["findings"]["counts"]
    assert state["result"]["coverage"]["state"] == "partial"
    assert state["result"]["gate"]["decision"] == "inconclusive"


@pytest.mark.parametrize("status", ["passed", "failed"])
def test_evaluable_native_rule_not_business_evidence(status):
    s, f = make(status, present=False)
    assert codes(s) == [("no_business_record", "run")]
    assert f["record.json"]["rules"][0]["status"] == status
    assert s["result"]["gate"]["decision"] == "inconclusive"
    assert not s["result"]["findings"]["counts"]


@pytest.mark.parametrize(
    "flags,wanted",
    [
        ({"configured": False}, [("missing_rule", "rules")]),
        ({"missing_metric": True}, [("rule_undetermined", "no-failures")]),
        (
            {"task_present": False},
            [
                ("missing_task", "tasks"),
                ("rule_undetermined", "no-failures"),
                ("missing_task", "rules_config.tasks"),
            ],
        ),
    ],
)
def test_explanation_is_specific(flags, wanted):
    state, _ = make(**flags)
    assert codes(state) == wanted


@pytest.mark.parametrize(
    "op",
    [
        "claim",
        "message",
        "omit",
        "duplicate",
        "metric",
        "count",
        "threshold",
        "type",
        "reason",
        "status",
        "state",
        "result",
        "config",
        "version",
        "web",
        "promote",
        "archive",
        "opa",
        "extra",
    ],
)
def test_mutation_even_when_already_inconclusive(op):
    state, f = make(
        "failed" if op in ("count", "metric", "type") else "skipped", present=False
    )
    record = f["record.json"]
    rules = record["rules"]
    why = state["result"]["gate"]["reasons"]
    if op == "claim":
        why[1]["code"] = "missing_rule"
    if op == "message":
        why[0]["message"] = "不需要复核"
    if op == "omit":
        why.pop()
    if op == "duplicate":
        why.append(why[0])
    if op == "metric":
        record["tasks"][0]["report"]["metrics"]["tests.failed"] = 0
    if op == "count":
        rules[0]["actual"] = 0
    if op == "type":
        rules[0]["actual"] = True
    if op == "threshold":
        rules[0]["expected"]["threshold"] = 1.0
    if op == "reason":
        rules[0]["reason"] = "unchanged"
    if op == "status":
        rules[0]["status"] = "passed"
    if op == "state":
        record["tasks"][0]["report"]["complete"] = True
    if op == "result":
        rules.clear()
    if op == "config":
        record["rules_config"][0]["threshold"] = 1
    if op == "version":
        state["plan"]["gate_explanation_version"] = True
    if op == "web":
        f["web.zip"] = b""
    if op == "promote":
        state["result"]["gate"]["decision"] = "allow"
    if op == "archive":
        record["business_record"] = "present"
    if op == "opa":
        f["gate-input.json"]["rules"][0]["reason"] = "changed"
    if op == "extra":
        rules[0]["override"] = True
    if op != "opa":
        f["gate-input.json"]["rules"] = deepcopy(rules)
    state["result"]["coverage"]["blocking_reasons"] = deepcopy(why)
    with pytest.raises(ValueError):
        explain(state, f)


def test_old_version_does_not_require_new_record():
    s, f = make("error")
    del s["plan"]["gate_explanation_version"]
    with pytest.raises(ValueError):
        explain(s, f)
    del f["record.json"]["business_record"]
    explain(s, f)


def test_business_verification_failure_requires_separate_reason():
    s, f = make("passed")
    s["integrity"] = f["gate-input.json"]["integrity"] = False
    s["result"] = results.project(f["record.json"], verified=False)
    assert codes(s) == [("invalid_evidence", "run")]
    explain(s, f)


def test_native_only_real_opa_archive(tmp_path):
    if not shutil.which(os.getenv("YZ_OPA_BIN", "opa")):
        pytest.skip("requires opa")
    sample, files = make("skipped", present=False)
    p = sample["plan"]
    p.update(policy=bridge.policy_hash(), project={})
    sample.update(
        native=files["record.json"]["tasks"],
        digest=digest(p),
        approval={"digest": digest(p)},
        gaps=[],
    )
    sample["result"] = bridge.decide(sample, tmp_path, None, None, {})
    evidence = {
        name: json.loads((tmp_path / name).read_bytes())
        for name in ["record.json", "gate-input.json", "gate-result.json"]
    }
    assert (
        evidence["gate-result.json"]["result"][0]["expressions"][0]["value"]
        == "inconclusive"
    )
    assert not evidence["gate-input.json"]["contract_ready"]
    assert ("rule_undetermined", "no-failures") in codes(sample)
    assert ("no_business_record", "run") in codes(sample)
    assert not any(k == "missing_rule" for k, _ in codes(sample))
    explain(sample, evidence)


def test_invalid_rule_identifier_and_missing_task_are_not_accepted():
    _, f = make()
    record = f["record.json"]
    record["rules_config"] *= 2
    record["rules"][0]["id"] = "unexpected"
    items = {(r["code"], r["source"]) for r in results.gate_blockers(record)}
    assert items >= {
        ("missing_rule", "rules_config"),
        ("invalid_identity", "rules_config"),
        ("rule_undetermined", "no-failures"),
    }
