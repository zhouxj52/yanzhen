"""Run the actual planner compiler, HTTP tools, oracle and standalone reviewer offline."""

import asyncio
import json
import runpy
from copy import deepcopy
from io import BytesIO
from zipfile import ZipFile

import httpx
import pytest

from yanzhen import store
from yanzhen.acceptanything import discovery, documented_openapi, obligations
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.verifyagent import engine, projects, repository
from yanzhen.verifyagent.openapi_receipt import TOOL, summarize
from yanzhen.verifyagent.schema import Run, RunInput, Target, digest

PUBLIC = "/docs/v2/openapi.yaml"
DOC = (
    "> OpenAPI 3.1 spec is available at\n"
    "> [API documentation](spec/openapi.yaml).\n"
    ">\n"
    "> A running instance serves its description at GET " + PUBLIC
)
YAML = b"""openapi: 3.1.2
info:
  title: "synthetic-title-do-not-journal"
  version: "do-not-journal"
paths:
  /accounts:
    post:
      responses:
        '201': {description: done}
components:
  schemas:
    Item: {$ref: 'https://example.invalid/do-not-journal'}
"""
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


def authored(tmp_path, text=DOC):
    root = tmp_path / "docs-only"
    root.mkdir()
    (root / "api.md").write_text(text, encoding="utf-8")
    scope = discovery.Scope(root)
    obligations.register(scope, [])
    return scope


def model_independent(scope, target):
    obligations.attach(scope)
    requirements, catalog = scope.finish()
    job = scope.report["cases"][0]
    selection = JourneyPlan(
        cases=[
            {
                "requirement": "req-1",
                "title": "读取规范两次",
                "steps": job["steps"],
                "counterexample": "非规范的 HTML 也可能返回 200",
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


def execute(tmp_path, target, monkeypatch, replies, text=DOC):
    scope = authored(tmp_path, text)
    requests = []
    remaining = iter(replies)

    def serve(request):
        requests.append(request)
        response = next(remaining)
        if isinstance(response, BaseException):
            raise response
        return httpx.Response(
            response[0],
            content=response[1],
            headers={
                "content-type": response[2],
                "set-cookie": "sid=ignored",
                "location": "https://example.invalid/denied",
            },
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(**{**kw, "transport": httpx.MockTransport(serve)}),
    )
    documented_openapi.register(scope)
    bundle, actions = model_independent(scope, target)
    repository.save_target(target)
    repository.save_bundle(bundle)
    bundle = repository.freeze(
        bundle.id, bundle.digest, "offline-test", accept_assumptions=True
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
            assert b"do-not-journal" not in z.read(name)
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
    assert requests and all(
        req.method == "GET"
        and req.url == ORIGIN + "/" + actions[0]["url"]
        and not req.content
        and "cookie" not in req.headers
        and "authorization" not in req.headers
        and req.headers.get("cache-control") == "no-cache"
        for req in requests
    )
    return archive, plan, status, frozen, report


GOOD = (200, YAML, "application/yaml; charset=utf-8")


@pytest.mark.parametrize(
    "second, expected",
    [
        (GOOD, "pass"),
        ((200, YAML.replace(b"3.1.2", b"3.0.1"), "text/yaml"), "fail"),
        ((200, b"<html>OpenAPI 3.1.2</html>", "text/html"), "fail"),
        ((200, b"openapi: 3.1.2\n", "application/yaml"), "fail"),
        ((200, YAML + b"openapi: 3.1.2\n", "application/yaml"), "fail"),
        ((200, YAML + b"bad: [", "text/plain"), "fail"),
        ((200, YAML + b"bad: &some alias\n", "text/plain"), "blocked"),
        ((302, YAML, "text/yaml"), "fail"),
        ((403, YAML, "text/yaml"), "fail"),
        ((500, YAML, "text/yaml"), "fail"),
        ((206, YAML, "text/yaml"), "fail"),
        (httpx.ReadTimeout("no response"), "blocked"),
        ((200, b"A" * 131073, "text/yaml"), "blocked"),
    ],
)
def test_execution_and_standalone_replay(
    tmp_path, target, monkeypatch, standalone, second, expected
):
    raw, plan, status, frozen, report = execute(
        tmp_path, target, monkeypatch, [GOOD, second]
    )
    assert len(report["trace"]) == 2
    assert report["results"][0]["verdict"] == expected
    result = standalone["verify_web"](raw, plan, status)
    assert len(result) == 4
    assert all(v == "passed" for v in result.values()) == (expected == "pass")
    if expected == "blocked":
        assert all(v == "error" for v in result.values())
    assert all(
        q["source"]["basis"] == "assumption"
        for q in frozen["contracts"][0]["postconditions"]
    )


@pytest.mark.parametrize(
    "first", [(302, YAML, "application/yaml"), httpx.ReadTimeout("unavailable")]
)
def test_blocked_first_request_is_never_retried(
    tmp_path, target, monkeypatch, standalone, first
):
    raw, plan, status, _, report = execute(tmp_path, target, monkeypatch, [first])
    assert len(report["trace"]) == 1 and report["results"][0]["verdict"] == "blocked"
    assert set(standalone["verify_web"](raw, plan, status).values()) == {"error"}


@pytest.mark.parametrize(
    "text",
    [
        "OpenAPI 3.1 API documentation",
        "GET /spec.yml is available",
        "GET /spec.yml returns 3.1",
        "OpenAPI 3.1 will be unsupported at GET /spec.yml",
        DOC.replace("GET", "POST"),
        DOC.replace("3.1", "3.1.x"),
        DOC.replace("3.1", "3.1.1-preview"),
        DOC.replace("GET ", "GET //"),
        DOC.replace(PUBLIC, PUBLIC + "?redirect=/"),
        DOC.replace(PUBLIC, "/api/cleanup/openapi.yaml"),
        DOC.replace(PUBLIC, "/api/users/17"),
        DOC.replace(PUBLIC, "/docs/../spec.yml"),
        DOC.replace(PUBLIC, "/docs//spec.yml"),
        DOC + "\nGET /api/spec.yml",
        DOC + "\nPOST /api/create",
        DOC + "\nhttps://example.invalid/foreign",
        DOC + "\n Login required",
        DOC + "\n\n" + DOC.replace("3.1", "3.0"),
        DOC + "\n\n" + DOC.replace("serves", "does not serve"),
        "# Planned API\n\n" + DOC,
        "~~~\n" + DOC + "\n~~~",
        "<!--\n\n" + DOC + "\n\n-->",
        "Status: Draft\n\n" + DOC,
        "## Examples\n\n" + DOC,
    ],
)
def test_no_independent_contract_or_unsafe_address(tmp_path, text):
    scope = authored(tmp_path, text)
    documented_openapi.register(scope)
    assert not scope.operations and not scope.report["cases"]


def test_scope_discovery_without_live_spec_and_no_api_expansion(tmp_path, monkeypatch):
    scope = authored(tmp_path)
    seen = []

    def missing(request):
        seen.append(request.url.path)
        return httpx.Response(404, text="unavailable")

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(**kw, transport=httpx.MockTransport(missing)),
    )
    text, catalog = asyncio.run(discovery.discover(scope, ORIGIN, False))
    assert text and catalog and PUBLIC not in seen
    assert scope.report["operations"] == [] and scope.report["unmapped"] == []
    assert [x.action.method for x in catalog.operations] == ["GET", "GET"]
    assert all(x.action.url == PUBLIC[1:] for x in catalog.operations)


@pytest.mark.parametrize(
    "format_,expected", [("3.0.5", "pass"), ("3.0.4", "fail"), ("3.0.50", "fail")]
)
def test_explicit_patch_version_json(
    tmp_path, target, monkeypatch, standalone, format_, expected
):
    text = "GET /api/spec.json 返回 OpenAPI 3.0.5 规范"
    data = {
        "openapi": format_,
        "info": {"title": "示例", "version": "1"},
        "paths": {"/books": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    ok = (200, json.dumps(data).encode(), "application/json")
    raw, plan, status, _, report = execute(
        tmp_path, target, monkeypatch, [ok, ok], text
    )
    assert report["results"][0]["verdict"] == expected
    assert all(
        v == "passed" for v in standalone["verify_web"](raw, plan, status).values()
    ) == (expected == "pass")


@pytest.mark.parametrize(
    "payload",
    [
        b'{"openapi":"3.1.0","openapi":"3.1.0"}',
        b'{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/n":{"get":null}}}',
        b'{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"n":{"get":{}}}}',
        YAML + b"---\nopenapi: 3.1.0",
        YAML + b"info: {title: other, version: '1'}",
        YAML + b"other: {key: 1, key: 2}",
        YAML + b"unsafe: !invalid-tag arbitrary",
        YAML.replace(b"post:", b"get: []\n    post:"),
        YAML.replace(b"  /accounts:", b"  $ref:"),
        YAML.replace(b"3.1.2", b"3.1.2.0"),
        YAML.replace(b"post:", b"x-no-operation:"),
        b"---\n",
    ],
)
def test_untrusted_payload_never_leaks_or_determines_version(payload):
    proof = summarize(payload, "application/yaml", PUBLIC, 200, "c1_read")
    assert not {"series", "version", "operations"}.intersection(proof)
    assert "do-not-journal" not in json.dumps(proof)


def test_independent_review_rejects_changed_ledger(
    tmp_path, target, monkeypatch, standalone
):
    _raw, plan, _status, frozen, report = execute(
        tmp_path, target, monkeypatch, [GOOD, GOOD]
    )
    independent = standalone["verify_descriptions"]

    def check(p, b, r):
        independent(p, b, r, {e["evidence_id"]: e for e in r["evidence"]})

    check(plan, frozen, report)
    for fault in (
        "source",
        "remove_source",
        "source_path",
        "release",
        "issuer",
        "repeat",
        "prior",
        "truncated",
        "response_first",
        "version",
        "raw",
        "shape",
        "request",
        "relabel",
        "steps",
        "duplicate_id",
        "checkpoint",
        "expected",
        "promotion",
        "hidden_mutation",
        "altered_summary",
        "contradictory_source",
    ):
        p, b, r = deepcopy((plan, frozen, report))
        case = b["discovery"]["basis"][0]
        first, last = r["trace"]
        actions = p["scenarios"][case["id"]]["actions"]
        contract = b["contracts"][0]
        body = last["observed_value"]["body"]
        if fault == "source":
            case["basis"][0]["quote"] = DOC.replace("3.1", "3.0")
        elif fault == "remove_source":
            case["basis"].clear()
        elif fault == "source_path":
            case["basis"][0]["quote"] = DOC.replace(PUBLIC, "/api/other.json")
            case["description"]["source"] = digest(case["basis"][0]["quote"])
        elif fault == "release":
            case["description"]["release"] = "3.0"
        elif fault == "issuer":
            actions[0]["actor"] = first["action"]["actor"] = "member"
        elif fault == "repeat":
            r["trace"] = [first, first]
        elif fault == "prior":
            r["trace"].reverse()
        elif fault == "truncated":
            r["trace"].pop()
        elif fault == "response_first":
            last["observed_value"] = first["observed_value"]
        elif fault == "version":
            body["series"] = "3.0"
        elif fault == "raw":
            body["sha256"] = "a" * 64
        elif fault == "shape":
            body["operations"] = 0
            body["binding"] = digest(
                [
                    TOOL,
                    last["action"]["id"],
                    PUBLIC,
                    200,
                    {k: v for k, v in body.items() if k != "binding"},
                ]
            )
        elif fault == "request":
            last["observed_value"]["url"] += "?from-other-run"
        elif fault == "relabel":
            case["kind"] = "literal-get"
        elif fault == "steps":
            actions[1]["depends_on"].clear()
        elif fault == "duplicate_id":
            last["evidence_id"] = first["evidence_id"]
        elif fault == "checkpoint":
            contract["probes"][0]["after_action_id"] = actions[1]["id"]
        elif fault == "expected":
            contract["postconditions"][1]["expected"] = "3.0"
        elif fault == "promotion":
            contract["postconditions"][1]["source"]["basis"] = "direct"
        elif fault == "altered_summary":
            case["requirement"] += "发布成功"
        elif fault == "contradictory_source":
            case["basis"][0]["quote"] = DOC.replace("serves", "does not serve")
            case["description"]["source"] = digest(case["basis"][0]["quote"])
        elif fault == "hidden_mutation":
            actions[1]["method"] = last["action"]["method"] = "POST"
        else:
            pytest.fail(fault)
        with pytest.raises(ValueError):
            check(p, b, r)


def test_incomplete_assay_needs_failure_evidence(
    tmp_path, target, monkeypatch, standalone
):
    _, p, _, b, r = execute(
        tmp_path, target, monkeypatch, [GOOD, httpx.ReadTimeout("no response")]
    )
    review = standalone["verify_descriptions"]
    proof = {e["evidence_id"]: e for e in r["evidence"]}
    review(p, b, r, proof)
    assert len(r["trace"]) == 2 and r["trace"][1]["ok"] is False
    r["trace"][1]["error"] = None
    with pytest.raises(ValueError):
        review(p, b, r, proof)


def test_unapproved_request_rejected_before_a_client_exists(target):
    from yanzhen.verifyagent.executor import ToolExecutor
    from yanzhen.verifyagent.security import PolicyError, TargetPolicy

    tool = ToolExecutor(
        target,
        Run(
            bundle_id="offline",
            target_id=target.id,
            contract_digest="offline",
            planner="manual",
        ),
        TargetPolicy(target),
    )
    path = PUBLIC[1:]
    with pytest.raises(PolicyError):
        asyncio.run(tool.request("anonymous", "GET", path, description=True))
    tool.bindings = True
    for actor, method, url, body in (
        ("member", "GET", path, None),
        ("anonymous", "POST", path, {}),
        ("anonymous", "GET", path, {"comment": "not allowed"}),
        ("anonymous", "GET", "https://example.invalid/openapi.yaml", None),
        ("anonymous", "GET", "api/user/reset/openapi.yaml", None),
        ("anonymous", "GET", path + "?load=1", None),
    ):
        with pytest.raises(PolicyError):
            asyncio.run(tool.request(actor, method, url, body, description=True))
    assert not tool.clients


def test_missing_structural_information_is_not_a_release():
    for replacement in (b"{}", b"{'200': {}}", b"{'unknown': {description: ok}}"):
        payload = YAML.replace(
            b"\n        '201': {description: done}", b" " + replacement
        )
        assert "version" not in summarize(
            payload, "application/yaml", PUBLIC, 200, "first"
        )


def test_history_before_description_protocol_unchanged(standalone):
    # Legacy snapshots without the new kind or action marker do not acquire
    # new GETs, new documents or retrospective coverage obligations.
    standalone["verify_descriptions"](
        {"scenarios": {"req-1": {"actions": [{"kind": "http_request"}]}}},
        {"discovery": {"basis": [{"id": "req-1", "kind": "literal-get"}]}},
        {"trace": [{"action": {"kind": "http_request"}}]},
        {},
    )


def test_runtime_requires_ordered_observations(tmp_path, target):
    from yanzhen.verifyagent.oracle import operation_gaps

    scope = authored(tmp_path)
    documented_openapi.register(scope)
    bundle, steps = model_independent(scope, target)
    contract = bundle.contracts[0]
    first, second = [{"ok": True, "action": s} for s in steps]
    assert not operation_gaps(contract, [first, second])
    for sequence in (
        [first],
        [first, first],
        [second, first],
        [first, {**second, "ok": False}],
    ):
        assert operation_gaps(contract, sequence)
    # Old non-versioned observations keep their original comparison semantics.
    legacy = deepcopy(first)
    legacy["action"]["value"] = None
    assert not operation_gaps(contract, [legacy])


def test_unavailable_response_cannot_erase_the_original(
    tmp_path, target, monkeypatch, standalone
):
    _, p, _, b, r = execute(
        tmp_path, target, monkeypatch, [(302, YAML, "application/yaml")]
    )
    review = standalone["verify_descriptions"]
    proof = {e["evidence_id"]: e for e in r["evidence"]}
    review(p, b, r, proof)
    partial = {k: v for k, v in proof.items() if v["source_type"] != "http_response"}
    with pytest.raises(ValueError):
        review(p, b, r, partial)
