"""Run the actual planner compiler, HTTP tools, oracle and standalone reviewer offline."""

import asyncio
import json
import runpy
from io import BytesIO
from zipfile import ZipFile

import httpx
import pytest

from yanzhen import store
from yanzhen.acceptanything import bridge, discovery, obligations
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.verifyagent import engine, projects, repository
from yanzhen.verifyagent.schema import Run, RunInput, Target

BRIEF = "[R1] GET /orders/42 应返回 200 且 JSON /lines/0/active 等于 true"
CLI = "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
ORIGIN = "http://127.0.0.1:37429"


@pytest.fixture(scope="module")
def standalone():
    return runpy.run_path(CLI)


@pytest.fixture
def target(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path / "local")
    monkeypatch.setattr(projects, "MANAGED_ORIGINS", {ORIGIN})
    return Target(
        name="offline",
        base_url=ORIGIN + "/",
        interface="api",
        environment="test",
        authorized=True,
    )


def authored(tmp_path, text=BRIEF):
    scope = discovery.Scope(tmp_path)
    obligations.register(scope, obligations.external(text))
    obligations.literals(scope)
    return scope


def model_independent(scope, target):
    obligations.attach(scope)
    requirements, catalog = scope.finish()
    job = scope.report["cases"][0]
    selection = JourneyPlan(
        cases=[
            {
                "requirement": "req-1",
                "title": "核对订单状态",
                "steps": job["steps"],
                "counterexample": "状态码正确但业务状态错误",
            }
        ]
    )
    bundle = compile_journeys(requirements, catalog, target, selection)
    obligations.qualify(bundle, scope)
    bundle.provider = "manual"
    bundle.discovery["basis"] = scope.report["cases"]
    scenario = bundle.discovery["design"]["scenarios"][0]
    scenario["contract"] = bundle.contracts[0].model_dump(mode="json")
    bundle.digest = bundle.calculate_digest()
    return bundle, scenario["actions"]


def execute(tmp_path, target, monkeypatch, replies, text=BRIEF):
    scope = authored(tmp_path, text)
    requests = []

    def serve(request):
        requests.append(request)
        return httpx.Response(
            replies[0],
            content=replies[1],
            headers={
                "content-type": replies[2] if len(replies) > 2 else "application/json",
                "set-cookie": "id=out-of-scope",
            },
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(**{**kw, "transport": httpx.MockTransport(serve)}),
    )
    bundle, actions = model_independent(scope, target)
    repository.save_target(target)
    repository.save_bundle(bundle)
    bundle = repository.freeze(
        bundle.id, bundle.digest, "offline-test", accept_assumptions=False
    )
    run = Run(
        bundle_id=bundle.id,
        target_id=target.id,
        contract_digest=bundle.digest,
        planner="manual",
    )
    directory = repository.path("runs", run.id)
    directory.mkdir(parents=True)
    store.write_json(directory / "contract.json", bundle.model_dump(mode="json"))
    run_input = RunInput(
        bundle_id=bundle.id,
        planner="manual",
        manual_actions_by_contract={"req-1": actions},
    )
    asyncio.run(engine.execute(run, run_input, None))
    assert run.status == "completed", run.error
    archive = (directory / "evidence.zip").read_bytes()
    with ZipFile(BytesIO(archive)) as z:
        for name in z.namelist():
            assert b"id=out-of-scope" not in z.read(name)
        frozen = json.loads(z.read("contract.json"))
        report = json.loads(z.read("report.json"))
        coverage = json.loads(z.read("requirement-coverage.json"))
    plan = {
        "target": target.model_dump(mode="json"),
        "bundle_id": bundle.id,
        "contracts": frozen["contracts"],
        "contract_digest": bundle.digest,
        "project": None,
        "parent_run": None,
        "input": {"requirements": bundle.requirements},
        "scenarios": {"req-1": {"actions": actions}},
        "actions": [],
    }
    status = {
        "run_id": run.id,
        "actions": report["trace"],
        "results": report["results"],
        "approvals": [],
        "coverage": coverage["requirements"],
        "decision": "inconclusive",
        "plan": plan,
    }
    status["request"] = {"brief": text}
    (req,) = requests
    assert req.method == "GET" and req.url == ORIGIN + "/orders/42"
    assert (
        not req.content
        and "cookie" not in req.headers
        and "authorization" not in req.headers
    )
    assert req.headers["cache-control"] == "no-cache"
    return archive, plan, status, scope.report


GOOD = (200, b'{"lines":[{"active":true}]}')
NUMBER = "GET /orders/42 returns 200 and JSON /amount equals 45"
STRING = 'GET /orders/42 must return HTTP 200 and JSON /state equals "shipped".'


@pytest.mark.parametrize(
    "brief,reply,expected",
    [
        (BRIEF, GOOD, "pass"),
        (BRIEF, (200, b'{"lines":[[]]}'), "fail"),
        (BRIEF, (200, b'{"lines":[{"active":null}]}'), "fail"),
        (STRING, (200, b'{"state":"' + b"a" * 16000 + b'"}'), "blocked"),
        (BRIEF, (200, b'{"lines":[{"active":1}]}'), "fail"),
        (BRIEF, (200, b'{"lines":[]}'), "fail"),
        (BRIEF, (200, b'{"lines":[{"active":false}]}'), "fail"),
        (BRIEF, (302, b""), "fail"),
        (BRIEF, (404, b"{}"), "fail"),
        (BRIEF, (503, b"{}"), "blocked"),
        (BRIEF, (408, b"{}"), "blocked"),
        (BRIEF, (425, b"{}"), "blocked"),
        (BRIEF, (429, b"{}"), "blocked"),
        (BRIEF, (200, b'{"lines":[],"lines":[{"active":true}]}'), "blocked"),
        (NUMBER, (200, b'{"amount":45}'), "pass"),
        (NUMBER, (200, b'{"amount":"45"}'), "fail"),
        (STRING, (200, b'{"state":"shipped"}'), "pass"),
        (STRING, (200, b'{"state":"ship[REDACTED]ped"}'), "blocked"),
        (STRING.replace("/state", "/text"), (200, b"shipped", "text/plain"), "blocked"),
    ],
)
def test_written_receipt(
    tmp_path, target, monkeypatch, standalone, brief, reply, expected
):
    archive, plan, status, report = execute(tmp_path, target, monkeypatch, reply, brief)
    standalone["verify_operator_json"](status, plan, report)
    standalone["verify_web"](archive, plan, status)
    ledger = obligations.reconcile(report, status["results"], True, status["coverage"])
    assert ledger["counts"] == {expected: 1}
    assert ledger["complete"] is (expected != "blocked")
    (row,) = bridge.requirement_projection(status["coverage"])
    assert row["disposition"] == ("unresolved" if expected == "blocked" else "required")
    assert len(row["cases"]) == 2
    assert report["cases"][0]["counterexample"]["executed"] is False
    plan["input"].update(brief=brief, scope_confirmed=True)
    plan["automation"] = {"baseline": obligations.external(brief), "discovery": report}
    status["request"].update(scope_confirmed=True)
    status.update(
        acceptance=ledger,
        automation=plan["automation"],
        integrity=True,
        project_decision="reject" if expected == "fail" else "inconclusive",
    )
    standalone["verify_inventory"](status, plan)
    if expected == "pass":
        assert obligations.reconcile(
            report, status["results"], False, status["coverage"]
        )["counts"] == {"blocked": 1}


@pytest.mark.parametrize(
    "change",
    [
        "route",
        "authority",
        "boolean",
        "quote",
        "reference",
        "drop",
        "pointer",
        "control",
        "origin",
        "rename",
    ],
)
def test_independent_review_rejects_edits(
    tmp_path, target, monkeypatch, standalone, change
):
    archive, plan, status, report = execute(tmp_path, target, monkeypatch, GOOD)
    c = report["cases"][0]
    contract = plan["contracts"][0]
    if change == "route":
        plan["scenarios"]["req-1"]["actions"][0]["url"] = "other"
    elif change == "authority":
        c["assertions"][1]["basis"] = "assumption"
    elif change == "boolean":
        contract["postconditions"][1]["expected"] = 1
        c["assertions"][1]["expected"] = 1
        with pytest.raises(ValueError):
            standalone["verify_web"](archive, plan, status)
    elif change == "quote":
        status["request"]["brief"] = BRIEF.replace("true", "false")
    elif change == "reference":
        c["basis"][0]["sha256"] = "0" * 64
    elif change == "drop":
        c["assertions"].pop()
        contract["probes"].pop()
        contract["postconditions"].pop()
    elif change == "pointer":
        contract["probes"][1]["pointer"] = "/body/lines/1/active"
    elif change == "control":
        c["assertions"][1]["control"]["perturbed"] = 0
    elif change == "origin":
        report["obligations"][0]["origin"] = "repository"
    elif change == "rename":
        c["kind"] = "literal-get"
        plan["scenarios"]["req-1"]["actions"][0]["value"] = None
    with pytest.raises(ValueError):
        standalone["verify_operator_json"](status, plan, report)


@pytest.mark.parametrize(
    "text",
    [
        BRIEF + " ，且用户已登录",
        BRIEF.replace("GET ", "POST "),
        BRIEF.replace("/orders/42", "/orders/delete"),
        BRIEF.replace("/orders/42", "/orders/../../other"),
        BRIEF.replace("/orders/42", "https://example.invalid/orders"),
        BRIEF.replace("/orders/42", "/orders/42?x=1"),
        BRIEF.replace("/lines/0", "/lines/01"),
        BRIEF.replace("active", "token"),
        BRIEF.replace("200", "204"),
        BRIEF.replace("true", "null"),
        BRIEF.replace("true", "TRUE"),
        BRIEF.replace("true", "true or false"),
        BRIEF.replace("true", '"{{session}}"'),
        BRIEF.replace("true", '"' + "a" * 341 + '"'),
    ],
)
def test_unusable_clause_never_falls_back_to_status_only(tmp_path, text):
    scope = authored(tmp_path, text)
    assert not scope.report["cases"]
    assert obligations.reconcile(scope.report, [], True, [])["counts"] == {
        "unmapped": 1
    }


def test_no_inference_from_repository(tmp_path):
    (tmp_path / "README.md").write_text(BRIEF)
    scope = authored(tmp_path, "")
    assert not scope.report["cases"]


@pytest.mark.parametrize(
    "other",
    [
        "GET /orders/42 返回 404",
        BRIEF.replace("[R1]", "[R2]").replace("true", "1"),
    ],
)
def test_conflicting_text_remains_unresolved(tmp_path, other):
    scope = authored(tmp_path, BRIEF + "\n" + other)
    obligations.attach(scope)
    assert len(scope.report["cases"]) == 2
    assert all(c["conflict"] for c in scope.report["cases"])
    assert obligations.reconcile(scope.report, [], True, [])["counts"] == {
        "conflict": 2
    }


@pytest.mark.parametrize(
    "change", ["route", "drop", "type", "other_role", "tamper_basis"]
)
def test_compile_rechecks_pair_not_just_each_field(tmp_path, target, change):
    scope = authored(tmp_path)
    bundle, actions = model_independent(scope, target)
    contract = bundle.contracts[0]
    if change == "route":
        actions[0]["url"] = "unrelated"
    elif change == "drop":
        contract.postconditions.pop()
        contract.probes.pop()
    elif change == "type":
        contract.postconditions[1].expected = 1
    elif change == "other_role":
        actions[0]["actor"] = "staff"
    elif change == "tamper_basis":
        scope.report["cases"][0]["basis"][0]["quote"] = "GET /orders/42 returns 200"
    obligations.qualify(bundle, scope)
    assert all(rule.source.basis == "assumption" for rule in contract.postconditions)


@pytest.mark.parametrize("change", ["legacy", "no-steps", "duplicate", "missing-id"])
def test_incomplete_or_ambiguous_plan_has_no_direct_field_authority(tmp_path, target, change):
    from types import SimpleNamespace

    scope = authored(tmp_path)
    bundle, _ = model_independent(scope, target)
    scenarios = bundle.discovery["design"]["scenarios"]
    if change == "legacy":
        bundle = SimpleNamespace(contracts=bundle.contracts)
    elif change == "no-steps":
        scenarios[0].pop("actions")
    elif change == "missing-id":
        scenarios[0].pop("contract")
    else:
        scenarios.append(dict(scenarios[0]))
    obligations.qualify(bundle, scope)
    assert all(p.source.basis == "assumption" for p in bundle.contracts[0].postconditions)
    assert all(a["authority"] == "assumption" for a in scope.report["cases"][0]["assertions"])


def test_conflicting_controls_replayed(tmp_path, target, standalone):
    brief = BRIEF + "\n" + BRIEF.replace("[R1]", "[R2]").replace("true", "1")
    scope = authored(tmp_path, brief)
    obligations.attach(scope)
    text, catalog = scope.finish()
    answers = JourneyPlan(
        cases=[
            {
                "requirement": c["id"],
                "title": "核对状态",
                "steps": c["steps"],
                "counterexample": "响应状态相反",
            }
            for c in scope.report["cases"]
        ]
    )
    bundle = compile_journeys(text, catalog, target, answers)
    obligations.qualify(bundle, scope)
    plan = {
        "contracts": [c.model_dump(mode="json") for c in bundle.contracts],
        "scenarios": {
            x["contract"]["id"]: x for x in bundle.discovery["design"]["scenarios"]
        },
    }
    status = {"request": {"brief": brief}}
    standalone["verify_operator_json"](status, plan, scope.report)
    assert all(
        r.source.basis == "assumption"
        for c in bundle.contracts
        for r in c.postconditions
    )
    for item in scope.report["obligations"] + scope.report["cases"]:
        item["conflict"] = False
    with pytest.raises(ValueError, match="冲突"):
        standalone["verify_operator_json"](status, plan, scope.report)
