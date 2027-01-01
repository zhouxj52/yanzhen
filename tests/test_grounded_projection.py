"""The public result contract distinguishes observations from grounded requirements."""

from copy import deepcopy
from pathlib import Path
from runpy import run_path

import pytest

from yanzhen.acceptanything import bridge, results


def coverage(basis="direct", verdict="pass"):
    check = dict(
        id="c:a",
        contract_id="c",
        predicate_id="a",
        group="postconditions",
        basis=basis,
        verdict=verdict,
        evidence=[dict(id="proof", ok=True)],
        ambiguous=False,
    )
    return [
        dict(
            id="req-1",
            text="An object must be readable.",
            unlinked_text="",
            state="verified" if verdict == "pass" else "failed",
            checks=[check],
        )
    ]


def record(rows):
    failed = rows[0]["state"] == "failed"
    t = dict(id="c:a", name="c:a", status="failed" if failed else "passed")
    tasks = [
        dict(
            id="web-c",
            state="completed",
            report_ref="web.zip",
            report=dict(complete=True, tests=[t]),
        )
    ]
    return dict(
        id="r",
        status="completed",
        tasks=tasks,
        decision="reject" if failed else "allow",
        rules=[dict(id="rule", status=t["status"])],
        universal_generation=dict(
            evidence_policy=bridge.EVIDENCE_POLICY,
            requirements=bridge.requirement_projection(rows),
        ),
    )


def test_grounded_requirement_falsified_is_verified_but_never_passes():
    r = record(coverage(verdict="fail"))
    v = results.project(r, verified=True)
    assert v["gate"]["decision"] == "reject"
    assert v["coverage"]["requirement_counts"] == dict(
        total=1, verified=1, excluded=0, not_verified=0
    )
    assert v["execution"]["test_counts"] == {"failed": 1}
    assert v["findings"]["counts"] == {}
    assert (
        results.project(r, verified=False)["coverage"]["requirement_counts"]["verified"]
        == 0
    )


def test_native_test_cannot_serve_as_business_criterion():
    r = record(coverage())
    ok = results.project(r, verified=True)
    assert ok["gate"]["decision"] == "allow"
    assert ok["coverage"]["state"] == "complete"
    t = deepcopy(r["tasks"][0])
    t.update(id="native-unit", report_ref="unit.xml")
    r["tasks"].insert(0, t)
    ok = results.project(r, verified=True)
    assert ok["coverage"]["state"] == "complete"
    assert not ok["observations"][0]["requirement_ids"]
    r["tasks"].pop()
    v = results.project(r, verified=True)
    assert v["coverage"]["requirement_counts"]["not_verified"] == 1
    assert v["gate"]["decision"] == "inconclusive"


@pytest.mark.parametrize(
    "patch",
    [
        dict(basis="assumption"),
        dict(ambiguous=True),
        dict(operation_gaps=["write"]),
        dict(evidence=[]),
        dict(evidence=[dict(id="proof", ok=False)]),
        dict(group="preconditions"),
        dict(verification_note="protected"),
        dict(verdict="not_run"),
        dict(verdict="fail"),
        dict(id="c:b"),
    ],
)
def test_ineligible_checks_never_count_as_business_coverage(patch):
    rows = coverage()
    rows[0]["checks"][0].update(patch)
    r = record(rows)
    before = deepcopy(r)
    assert results.gate_blockers(r)
    v = results.project(r, verified=True)
    assert r == before
    assert v["observations"][0]["outcome"] == "passed"
    assert v["requirements"][0]["disposition"] == "unresolved"
    assert v["coverage"]["requirement_counts"]["verified"] == 0
    assert v["gate"]["decision"] == "inconclusive"


@pytest.mark.parametrize(
    "damage",
    [
        "duplicate",
        "unknown",
        "partial",
        "delete",
        "wrong_owner",
        "changed_id",
        "excluded",
    ],
)
def test_strict_projection_rejects_damaged_links(damage):
    r = record(coverage())
    gen = r["universal_generation"]
    req = gen["requirements"][0]
    task = r["tasks"][0]
    if damage == "duplicate":
        req["cases"] *= 2
    if damage == "unknown":
        gen["evidence_policy"] = "future"
    if damage == "partial":
        task["report"]["complete"] = False
    if damage == "delete":
        del req["disposition"]
    if damage == "wrong_owner":
        task["id"] = "web-other"
    if damage == "changed_id":
        task["report"]["tests"][0]["id"] = "new"
    if damage == "excluded":
        req["disposition"] = "excluded"
    assert results.gate_blockers(r)
    v = results.project(r, verified=True)
    assert v["gate"]["decision"] == "inconclusive"
    assert v["coverage"]["requirement_counts"]["verified"] == 0


def test_missing_basis_retains_original_observations():
    rows = coverage()
    rows[0]["unlinked_text"] = "after refresh"
    v = results.project(record(rows), verified=True)
    assert v["requirements"][0]["case_ids"] == ["c:a"]
    assert v["gate"]["reasons"][0]["code"] == "missing_basis"
    assert v["gate"]["reasons"].count(v["gate"]["reasons"][0]) == 1


def test_reviewer_no_findings_without_failure():
    reviewer = run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )
    r = record(coverage())
    r["tasks"][0]["id"] = "native-unit"
    r["tasks"][0]["report_ref"] = "unit.json"
    r.update(
        decision="inconclusive",
        scope_digest="abc",
        context=dict(snapshot_digest="src"),
        artifacts=[dict(id="policy", name="policy.rego", sha256="abc")],
    )
    r["universal_generation"]["requirements"] = []
    v = results.project(r, verified=False)
    s = dict(
        id=r["id"],
        result=v,
        plan=dict(
            policy="abc",
            evidence_policy="grounded-v1",
            project=dict(source_sha256="src"),
        ),
        digest="abc",
        integrity=False,
    )
    f = {"record.json": r}
    assert reviewer["verify_projection"](s, f)["grounded"] == 0
    s["findings"] = [dict(id="native-unit", status="confirmed")]
    with pytest.raises(ValueError, match="缺陷"):
        reviewer["verify_projection"](s, f)
