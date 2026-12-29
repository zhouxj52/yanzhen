"""Replay child choices against recorded observations. No sockets, providers or services."""

from __future__ import annotations

import asyncio
import hashlib
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from yanzhen.acceptanything import child_contract as grammar
from yanzhen.acceptanything import child_flow as flow
from yanzhen.acceptanything import peer, surfaces
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

support = runpy.run_path("tests/test_collaboration.py")
review = support["review"]
HOST = "http://127.0.0.1:7244"
WORDS = {
    "purpose": "创建后核对关联记录",
    "expected": "复读时仍指向同一父记录",
    "counterexample": "报告后列表中缺少该记录",
}
LEGACY = "536835fd9b0101b6f803379e0b33c8973a366afb4a92ed88013f5692e9fa76c9"


def reseal(row):
    row["digest"] = digest({k: v for k, v in row.items() if k != "digest"})


def bind(state):
    state["digest"] = state["approval"]["digest"] = state["peer_result"]["parent"] = (
        digest(state["plan"])
    )


@pytest.fixture
def station(tmp_path, monkeypatch):
    job = support["setup"](tmp_path, HOST)
    fake = SimpleNamespace(
        job=job,
        choices=[(1, True)],
        calls=[],
        requests=[],
        gaps=[],
        mutate=None,
        edit_receipt=None,
    )
    job.gap = lambda *args, **kwargs: fake.gaps.append(kwargs["kind"])
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "")
    notes = []

    def handle(request):
        path = request.url.path
        method = request.method
        cookie = request.headers.get("cookie")
        assert cookie in {"role=trialalpha", "role=trialbeta"}
        owner = cookie == "role=trialalpha"
        fake.requests.append((method, path, owner))
        if method == "GET":
            if path == "/api/notes":
                return httpx.Response(200, json=notes if owner else [])
            assert owner and path == "/api/notes/91" and len(notes) == 1
            return httpx.Response(200, json=notes[0])
        assert (
            method == "POST" and path == "/api/items/41/notes" and owner and not notes
        )
        payload = json.loads(request.content)
        assert set(payload) == {"name"}
        notes.append(dict(payload, id=91, item_id=41))
        return httpx.Response(201, json=notes[0])

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(handle), **kw),
    )

    class Scripted(support["lib"]["Designer"]):
        async def complete(self, task, data, schema):
            assert task == "extend_collection"
            n = len(fake.calls)
            fake.calls.append((deepcopy(data), schema))
            meta = {
                "task": task,
                "input_digest": digest(data),
                "status": "completed",
                "request_sent": True,
                "call_record": f"child-{n}.json",
            }
            call = {
                "task": task,
                "input_digest": meta["input_digest"],
                "status": "completed",
                "underlying_call": meta,
                "runtime": {"framework": "openjiuwen"},
            }
            self.calls.append(call)
            out = tmp_path / "verifyagent" / "model-calls" / meta["call_record"]
            out.parent.mkdir(parents=True, exist_ok=True)
            value = fake.choices[n]
            candidate = (
                None if value is None else dict(choice=value[0], peer=value[1], **WORDS)
            )
            try:
                if value is None:
                    call.update(status="error")
                    meta.update(status="error", outcome="unknown")
                    raise TimeoutError
                if fake.mutate:
                    fake.mutate(data)
                return schema.model_validate(candidate)
            except ValidationError:
                call.update(status="error")
                meta.update(status="error", outcome="rejected")
                raise
            finally:
                receipt = {"metadata": meta, "unvalidated_model_candidate": candidate}
                if fake.edit_receipt:
                    fake.edit_receipt(call, receipt)
                out.write_text(json.dumps(receipt))

    monkeypatch.setattr(flow, "ModelClient", Scripted)
    existed = HOST in MANAGED_ORIGINS
    MANAGED_ORIGINS.add(HOST)
    try:
        yield fake
    finally:
        if not existed:
            MANAGED_ORIGINS.discard(HOST)


def exercise(station):
    asyncio.run(flow.run(station.job, lambda: None))
    state = station.job.state
    review["verify_children"](state, state["plan"])
    journal = state["child_report"]
    assert journal["choice_protocol"] == 2
    return journal


def timestamp(n):
    return f"2026-01-02T03:04:{n:02d}+00:00"


def complete_peer(state, *, visible=False):
    """Use the same recorded input shape as peer.begin/finish and the portable reader."""
    plan = state["plan"]
    a = plan["automation"]
    cid = "r1"
    prior = state["peer_result"]
    owner = a["environment"]["onboarding"]
    reader = prior["onboarding"]
    for setup in (owner, reader):
        setup.update(
            steps=[
                {
                    "operation": "account",
                    "completed": True,
                    "definition": "/register",
                    "path": "/register",
                    "fields": ["account", "password"],
                }
            ],
            requests={"POST /register 201": 1},
            comparison_path="/",
            api_session="cookies",
            comparison=[
                {
                    "actor": "member",
                    "signals": ["account"],
                    "view_sha256": digest(["member", setup["synthetic_subject"]]),
                },
                {"actor": "anonymous", "signals": [], "view_sha256": digest("guest")},
            ],
        )
    a["environment"]["snapshot"] = plan["project"]["source_sha256"]
    state["approval"]["confirmed_at"] = timestamp(1)
    for index, action in enumerate(state["actions"], 4):
        action["timestamp"] = timestamp(index)
    choice = {
        "case": cid,
        "expectation": "observe",
        "first": "member",
        "hypothesis": "另一个账户可能不可见",
        "counterexample": "该账户可以读到记录",
    }
    a["peer_comparison"].update(
        version=1,
        state="planned",
        basis="assumption",
        registration=peer.registration(owner),
        rounds=[
            {
                "state": "recorded",
                "selected": [cid],
                "decision": {"comparisons": [choice]},
            }
        ],
    )
    prior.update(method="self_registration", basis="assumption", scope="returned_lists")
    actions = plan["scenarios"][cid]["actions"]
    declaration = a["discovery"]["collections"]["candidates"][0]
    sample = prior["samples"][0]
    sample.update(
        state="also_in_peer_responses" if visible else "not_in_peer_responses",
        method="GET",
        binding=digest([plan["contracts"][0], actions, choice, declaration]),
        events=[],
    )
    for index, (phase, actor) in enumerate(peer.comparison_order({"choice": choice})):
        hit = phase != "before" and (actor == "member" or visible)
        body = json.dumps(
            [{"id": 41, "name": actions[1]["json_body"]["name"]}] if hit else []
        ).encode()
        observation = peer.projection(
            {
                "field": "name",
                "marker": actions[1]["json_body"]["name"],
                "control": plan["contracts"][0]["probes"][-1]["row_count"]["marker"],
                "pointer": "/body",
            },
            body,
            {},
        )
        sample["events"].append(
            {
                "phase": phase,
                "actor": actor,
                "path": "/api/items",
                "method": "GET",
                "transport": "fresh",
                "time": timestamp(index + (2 if index < 2 else 6)),
                "status": 200,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "sample": observation,
            }
        )
    peer.seal(sample)
    bind(state)
    review["peer_results"](
        sample, plan, state, choice, declaration, plan["contracts"][0]
    )


def offer(state):
    option = state["plan"]["children"]["options"][0]
    origin = grammar.child_origin(state, option)
    assert origin
    available = [(option, origin)]
    built = grammar.child_prompt(available, {"turns": []}, state=state)
    repeated = review["child_prompt"](available, {"turns": []}, state=state)
    assert digest(built) == digest(repeated)
    return built["choices"][0]


@pytest.mark.parametrize("size", [1, 3, 257])
def test_strict_turn_schema(size):
    schema = flow.decision_schema(size)
    assert schema.__name__ == "ChildDecision"
    shape = strict_schema(schema)
    assert shape["additionalProperties"] is False
    choice = shape["properties"]["choice"]
    assert (choice["type"], choice["minimum"], choice["maximum"]) == (
        "integer",
        0,
        size,
    )
    for k in (0, 1, size):
        assert schema(choice=k, peer=False, **WORDS).choice == k
    for k in (-1, True, False, 1.0, "1", size + 1, None):
        with pytest.raises(ValidationError):
            schema(choice=k, peer=False, **WORDS)
    for n in (True, 0, -1, 1.0, "1", None):
        with pytest.raises(ValueError):
            flow.decision_schema(n)


@pytest.mark.parametrize(
    "choice,expected",
    [
        ((0, False), "stopped"),
        ((0, True), "unavailable"),
        ((True, False), "unavailable"),
        ((False, False), "unavailable"),
        (("1", False), "unavailable"),
        ((1.0, False), "unavailable"),
        ((2, False), "unavailable"),
        ((-1, False), "unavailable"),
        ((1, 1), "unavailable"),
        (None, "unavailable"),
    ],
)
def test_stop_unknown_and_scope_error_are_distinct(station, choice, expected):
    station.choices = [choice]
    ledger = exercise(station)
    turn = ledger["turns"][0]
    assert turn["state"] == expected
    assert not station.requests and len(station.calls) == 1
    assert not {"selected", "origin", "events", "marker", "control"}.intersection(turn)
    if expected == "stopped":
        assert turn["decision"]["choice"] == 0 and not station.gaps
    else:
        assert station.gaps == ["planning"] and "decision" not in turn
    if choice is None:
        assert ledger["receipts"][0]["metadata"]["outcome"] == "unknown"
    with pytest.raises(ValueError):
        asyncio.run(flow.run(station.job, lambda: None))
    assert not station.requests and len(station.calls) == 1


@pytest.mark.parametrize(
    "choice,expected,size",
    [
        ((1, True), "not_in_peer_responses", 9),
        ((1, False), "owner_only", 6),
        ((0, False), "stopped", 0),
    ],
)
def test_confirmed_context_does_not_authorize_sharing_or_force_selection(
    station, choice, expected, size
):
    s = station.job.state
    complete_peer(s)
    station.choices = [choice]
    t = exercise(station)["turns"][0]
    assert t["state"] == expected and len(station.requests) == size
    assert not any("members" in path for _, path, _ in station.requests)
    assert all(
        method == "GET" and path == "/api/notes"
        for method, path, owner in station.requests
        if not owner
    )
    assert len([r for r in station.requests if r[0] != "GET"]) == int(size > 0)
    prompt = station.calls[0][0]
    entry = prompt["choices"][0]
    assert entry["option"] == 1 and "n" not in entry and entry["peer_available"]
    assert "唯一可选编号为 1" in prompt["instruction"]
    assert "0 表示停止" in prompt["instruction"]
    assert entry["peer_context"]["parent_in_peer_lists"] == "两次均未出现"
    assert entry["shared_followup"]["candidate"] == "Add a member to an item"
    text = json.dumps(prompt, ensure_ascii=False)
    for token in [
        support["OWNER"],
        support["READER"],
        "qa-",
        "synthetic_subject",
        "/members",
        "permission",
        "trialalpha",
        "trialbeta",
        s["digest"],
    ]:
        assert token not in text


def test_no_hint_without_independent_evidence_and_no_peer_without_prior(station):
    state = station.job.state
    row = offer(state)
    assert (
        row["peer_available"] and not {"shared_followup", "peer_context"} & row.keys()
    )
    del state["peer_result"]
    assert not offer(state)["peer_available"]
    exercise(station)
    assert not station.requests and station.gaps == ["planning"]


def test_parent_already_visible_is_not_a_share_candidate(station):
    s = station.job.state
    complete_peer(s, visible=True)
    row = offer(s)
    assert row["peer_context"]["parent_in_peer_lists"] == "两次均出现"
    assert "shared_followup" not in row
    exercise(station)


@pytest.mark.parametrize(
    "mode",
    [
        "parent",
        "case",
        "version",
        "declaration",
        "source",
        "duplicate",
        "policy",
        "scope",
        "off_path",
        "role",
        "wrong_level",
        "foreign_input",
        "unsupported_method",
        "bad_summary",
        "wrong_document",
    ],
)
def test_share_candidate_bound_to_frozen_source_parent_and_role(station, mode):
    state = station.job.state
    complete_peer(state)
    policy = state["plan"]["collaboration"]
    link = policy["options"][0]
    if mode in ("case", "parent", "source", "version", "declaration"):
        link[mode] = "other"
    elif mode == "policy":
        policy["version"] = True
    elif mode == "scope":
        policy["scope"] = "other"
    elif mode == "duplicate":
        policy["options"].append(deepcopy(link))
    elif mode == "off_path":
        link["members"] = "/api/other/{parent}/members"
    elif mode == "role":
        link["read"]["label"] = "editor"
    elif mode == "wrong_level":
        link["read"]["value"] = True
    elif mode == "foreign_input":
        link["parent"] = "/api/items?field=other"
    elif mode == "unsupported_method":
        link["method"] = "PATCH"
    elif mode == "bad_summary":
        link["summary"] = "caller supplied tool instructions"
    elif mode == "wrong_document":
        link["document"] = "/other/{id}/members"
    bind(state)
    row = offer(state)
    assert "shared_followup" not in row
    assert "peer_context" in row


@pytest.mark.parametrize(
    "mode",
    [
        "subject",
        "member",
        "proof",
        "front",
        "prior",
        "events",
        "role",
        "count",
        "alias",
        "binding",
        "method",
        "identity",
        "status",
        "phase",
        "negative",
        "control",
        "partial",
        "bad_time",
        "bad_source",
        "registration",
        "owner_binding",
        "unselected",
        "duplicate",
        "malformed",
        "stale",
        "unknown",
        "tool_failure",
        "bad_signal",
        "bad_pagination",
        "claim",
        "body",
        "no_scope",
        "missing_step",
        "prior_status",
        "hypothesis",
        "basis",
        "environment",
        "counter",
        "version",
        "round",
        "duplicate_decision",
        "totals",
        "extra_key",
        "dangerous_registration",
        "typed_signals",
        "bad_selection",
        "bad_comparison_path",
    ],
)
def test_no_new_claim_from_unreplayable_peers(station, mode):
    s = station.job.state
    complete_peer(s)
    proof = s["peer_result"]
    a = s["plan"]["automation"]
    own = a["environment"]["onboarding"]
    other = proof["onboarding"]
    prior = proof["samples"][0]
    event = prior["events"][3]
    if mode == "subject":
        other["synthetic_subject"] = own["synthetic_subject"]
    elif mode == "member":
        other["actor"] = "admin"
    elif mode == "proof":
        proof["method"] = "seed"
    elif mode == "front":
        other["comparison"][0]["view_sha256"] = own["comparison"][0]["view_sha256"]
    elif mode == "prior":
        prior["evidence"] = "other"
    elif mode == "events":
        prior["events"].pop()
    elif mode == "role":
        event["actor"] = "member"
    elif mode == "count":
        event["sample"]["hits"] = False
    elif mode == "alias":
        prior["events"][2]["sample"]["identities"] = [digest(42)]
    elif mode == "binding":
        prior["binding"] = "a" * 64
    elif mode == "method":
        event["method"] = "POST"
    elif mode == "identity":
        prior["identity"] = digest(42)
    elif mode == "status":
        event["status"] = 200.0
    elif mode == "phase":
        event["phase"] = "again"
    elif mode == "negative":
        event["sample"]["length"] = -1
    elif mode == "control":
        event["sample"]["controls"] = 1
    elif mode == "partial":
        event["sample"]["coverage"]["partial"] = True
    elif mode == "bad_time":
        event["time"] = timestamp(0)
    elif mode == "bad_source":
        event["path"] = "/api/other"
    elif mode == "registration":
        other["steps"][0]["definition"] = "/no-credential"
    elif mode == "owner_binding":
        own["requests"] = {}
    elif mode == "unselected":
        a["peer_comparison"]["rounds"][0]["selected"] = []
    elif mode == "duplicate":
        proof["samples"].append(deepcopy(prior))
    elif mode == "malformed":
        prior["events"][2]["sample"]["length"] = "1"
    elif mode == "unknown":
        proof["state"] = "pending"
    elif mode == "basis":
        proof["basis"] = "confirmed"
    elif mode == "hypothesis":
        prior["consistent_with_hypothesis"] = True
    elif mode == "environment":
        a["environment"]["snapshot"] = "3" * 64
    elif mode == "typed_signals":
        other["comparison"][0]["signals"] = "account"
    elif mode == "bad_selection":
        a["peer_comparison"]["rounds"][0]["selected"] = "r1"
    elif mode == "bad_comparison_path":
        other["comparison_path"] = own["comparison_path"] = None
    elif mode == "dangerous_registration":
        for participant in [own, other]:
            participant["steps"][0]["definition"] = "/oauth/register"
        a["peer_comparison"]["registration"]["forms"][0]["definition"] = (
            "/oauth/register"
        )
    elif mode == "counter":
        event["sample"]["coverage"]["totals"] = [False]
    elif mode == "version":
        a["peer_comparison"]["version"] = True
    elif mode == "round":
        a["peer_comparison"]["rounds"][0]["state"] = "unavailable"
    elif mode == "duplicate_decision":
        a["peer_comparison"]["rounds"][0]["selected"].append("r1")
    elif mode == "totals":
        event["sample"]["coverage"]["http_totals"] = ""
    elif mode == "extra_key":
        event["sample"]["coverage"]["next"] = "cursor"

    elif mode == "tool_failure":
        event["error"] = "TimeoutError"
    elif mode == "bad_signal":
        other["comparison"][1]["signals"] = ["account"]
    elif mode == "bad_pagination":
        event["sample"]["pagination"] = {"next": "1"}
    elif mode == "claim":
        prior["state"] = "also_in_peer_responses"
    elif mode == "body":
        event["body_sha256"] = None
    elif mode == "no_scope":
        del event["sample"]["coverage"]
    elif mode == "missing_step":
        other["steps"][0]["completed"] = False
    elif mode == "prior_status":
        prior["state"] = "unverified"
    peer.seal(prior)
    bind(s)
    if mode == "stale":
        proof["parent"] = "c" * 64
    row = offer(s)
    assert not {"shared_followup", "peer_context"} & row.keys()


def test_choice_numbers_reset_after_skipping_unbound_parent(station):
    s = station.job.state
    p = s["plan"]
    a = p["automation"]
    cases = a["discovery"]["cases"]
    for cid, recorded in [("req-35", True), ("req-81", False)]:
        cases.insert(0, dict(cases[-1], id=cid))
        p["contracts"].append(dict(p["contracts"][0], id=cid))
        p["scenarios"][cid] = deepcopy(p["scenarios"]["r1"])
        if recorded:
            rows = deepcopy(s["actions"][:4])
            for row in rows:
                row.update(contract_id=cid, evidence_id=cid + row["evidence_id"])
                values = row["observed_value"]["body"]
                for obj in values if isinstance(values, list) else [values]:
                    obj["id"] = 72
            s["actions"].extend(rows)
    p["surface"] = surfaces.surface_policy(p)
    p["children"] = grammar.child_policy(p, station.job.scope.root)
    bind(s)
    station.choices = [(2, False), (0, False)]
    ledger = exercise(station)
    assert [r["case"] for r in ledger["unbound"]] == ["req-81"]
    assert [
        [(c["goal"], c["option"]) for c in q["choices"]] for q, _ in station.calls
    ] == [[("req-35", 1), ("r1", 2)], [("req-35", 1)]]
    assert [
        strict_schema(ty)["properties"]["choice"]["maximum"] for _, ty in station.calls
    ] == [2, 1]
    assert station.calls[1][0]["observed"][0]["state"] == "owner_only"
    assert len(station.requests) == 6 and ledger["turns"][-1]["state"] == "stopped"
    assert [r for r in station.requests if r[0] != "GET"] == [
        ("POST", "/api/items/41/notes", True)
    ]


def test_historical_prompt_is_a_byte_stable_replay(station):
    j = exercise(station)
    s = station.job.state
    turn = j["turns"][0]
    pair = [(turn["selected"], turn["origin"])]
    for method in (grammar.child_prompt, review["child_prompt"]):
        prompt = method(pair, {"turns": []}, version=1, state=s)
        assert digest(prompt) == LEGACY and prompt["choices"][0]["n"] == 1
        assert "option" not in prompt["choices"][0]
    j.pop("choice_protocol")
    turn.pop("context_digest")
    turn["input_digest"] = LEGACY
    call = j["usage"]["calls"][0]
    call["input_digest"] = call["underlying_call"]["input_digest"] = LEGACY
    j["receipts"][0]["metadata"]["input_digest"] = LEGACY
    reseal(j)
    original = deepcopy(s)
    review["verify_children"](s, s["plan"])
    assert s == original
    j["choice_protocol"] = 2
    reseal(j)
    with pytest.raises(ValueError):
        review["verify_children"](s, s["plan"])


@pytest.mark.parametrize("new", [None, False, True, 0, 1, "2", 2.0, 3])
def test_no_legacy_fallback_for_v2_journal(station, new):
    j = exercise(station)
    s = station.job.state
    if new is None:
        del j["choice_protocol"]
    else:
        j["choice_protocol"] = new
    reseal(j)
    with pytest.raises(ValueError):
        review["verify_children"](s, s["plan"])


@pytest.mark.parametrize(
    "mode",
    [
        "true",
        "numeric_peer",
        "peer_field",
        "candidate_float",
        "additive",
        "unknown",
        "bad_caller",
        "caller_float",
        "answer",
        "types",
        "spoofed_prompt",
        "forged_context",
        "short",
        "peer_type",
        "event",
        "rebind",
        "attached_context",
        "erase_proof",
        "origin_peer",
        "alter_claim",
        "origin_id",
        "selection",
        "usage",
        "different_task",
        "incomplete",
        "unapproved",
        "other_action",
        "forged_hash",
        "relabelled",
    ],
)
def test_reviewer_checks_original_types_prompt_and_event_binding(station, mode):
    s = station.job.state
    complete_peer(s)
    j = exercise(station)
    t = j["turns"][0]
    call = j["usage"]["calls"][0]
    leaf = call["underlying_call"]
    saved = j["receipts"][0]
    raw = saved["unvalidated_model_candidate"]
    prompt = deepcopy(station.calls[0][0])
    if mode == "true":
        raw["choice"] = True
    elif mode == "numeric_peer":
        raw["peer"] = 1
    elif mode == "peer_field":
        t["decision"]["peer"] = 1
    elif mode == "candidate_float":
        raw["choice"] = 1.0
    elif mode == "additive":
        raw["extra"] = t["decision"]["extra"] = "never"
    elif mode == "unknown":
        leaf["outcome"] = saved["metadata"]["outcome"] = "unknown"
    elif mode == "bad_caller":
        t["call"] = True
    elif mode == "caller_float":
        t["call"] = 1.0
    elif mode == "answer":
        raw["choice"] = 2
    elif mode == "types":
        saved["metadata"]["request_sent"] = 1
    elif mode == "spoofed_prompt":
        prompt["choices"][0]["option"] = 2
    elif mode == "forged_context":
        prompt["choices"][0]["shared_followup"]["candidate"] = "different record"
    elif mode == "short":
        raw["purpose"] = t["decision"]["purpose"] = "短"
    elif mode == "peer_type":
        t["decision"]["peer"] = "true"
    elif mode == "event":
        t["events"][0]["method"] = "PUT"
    elif mode == "usage":
        call["status"] = "error"
    elif mode == "incomplete":
        leaf["turn_status"] = saved["metadata"]["turn_status"] = "interrupted"
    elif mode == "different_task":
        leaf["task"] = saved["metadata"]["task"] = "share_record"
    elif mode == "forged_hash":
        leaf["answer_digest"] = saved["metadata"]["answer_digest"] = "a" * 64
    elif mode == "relabelled":
        t["context_digest"] = "8" * 64
    elif mode == "unapproved":
        s["approval"]["approved"] = 1
    elif mode == "other_action":
        j["shared_followup"] = {"authorized": True}
    elif mode == "rebind":
        t["events"][-1]["binding"] = "d" * 64
    elif mode == "attached_context":
        t["shared_followup"] = {"authorized": True}
    elif mode == "erase_proof":
        s["peer_result"]["onboarding"]["state"] = "unverified"
    elif mode == "origin_peer":
        t["origin"]["peer_available"] = 1
    elif mode == "alter_claim":
        prompt["choices"][0]["peer_context"]["identity"] = "different"
    elif mode == "origin_id":
        t["origin"]["parent"] = 41.0
    elif mode == "selection":
        t["selected"]["create"] = "/api/unrelated"
    if mode in ("spoofed_prompt", "forged_context", "alter_claim"):
        edited = digest(prompt)
        t["input_digest"] = call["input_digest"] = leaf["input_digest"] = saved[
            "metadata"
        ]["input_digest"] = edited
    reseal(j)
    with pytest.raises(ValueError):
        review["verify_children"](s, s["plan"])


@pytest.mark.parametrize("token", [False, True, 0, 2, 1.0, "1", None])
def test_invalid_menu_rejected_before_any_planner_or_http(station, monkeypatch, token):
    original = grammar.child_prompt

    def bad(*args, **kwargs):
        prompt = original(*args, **kwargs)
        prompt["choices"][0]["option"] = token
        return prompt

    monkeypatch.setattr(grammar, "child_prompt", bad)
    with pytest.raises(ValueError):
        asyncio.run(flow.run(station.job, lambda: None))
    assert not station.calls and not station.requests


def test_input_changed_during_selection_cannot_authorize_request(station):
    station.mutate = lambda prompt: prompt["choices"][0].update(option=2)
    j = exercise(station)
    assert j["turns"][0]["state"] == "unavailable"
    assert len(station.calls) == 1 and not station.requests


@pytest.mark.parametrize("mode", ["missing", "foreign_url", "drift", "numeric"])
def test_unauthorized_or_changed_source_does_not_start(station, mode):
    s = station.job.state
    if mode == "missing":
        s["request"]["authorized"] = False
    if mode == "numeric":
        s["approval"]["approved"] = 1
    if mode == "foreign_url":
        s["request"]["url"] = "https://example.invalid/"
    if mode == "drift":
        (station.job.scope.root / "source.json").write_text("{}")
    with pytest.raises(ValueError):
        asyncio.run(flow.run(station.job, lambda: None))
    assert not station.calls and not station.requests


@pytest.mark.parametrize(
    "mode",
    [
        "unknown",
        "candidate",
        "coerced",
        "workflow",
        "not_sent",
        "receipt",
        "hash",
        "wrong_task",
    ],
)
def test_mismatched_completed_receipts_never_dispatch(station, mode):
    def edit(call, receipt):
        meta = call["underlying_call"]
        if mode == "unknown":
            meta["outcome"] = "unknown"
        elif mode == "candidate":
            receipt["unvalidated_model_candidate"]["choice"] = 0
        elif mode == "coerced":
            receipt["unvalidated_model_candidate"]["choice"] = True
        elif mode == "workflow":
            call["runtime"]["framework"] = "other"
        elif mode == "not_sent":
            meta["request_sent"] = False
        elif mode == "receipt":
            receipt["metadata"] = dict(meta, call_record="other.json")
        elif mode == "hash":
            meta["answer_digest"] = "7" * 64
        elif mode == "wrong_task":
            meta["task"] = "share_record"

    station.edit_receipt = edit
    asyncio.run(flow.run(station.job, lambda: None))
    turn = station.job.state["child_report"]["turns"][0]
    assert turn["state"] == "unavailable" and "decision" not in turn
    assert (
        not station.requests
        and len(station.calls) == 1
        and station.gaps == ["planning"]
    )


def test_schema_handoff_to_planner_without_transport(station, monkeypatch):
    """The actual planner passes the bounded schema and retains the rejected response."""
    from yanzhen.verifyagent import codex_sol, planning

    state = station.job.state
    opt = state["plan"]["children"]["options"][0]
    prompt = grammar.child_prompt(
        [(opt, grammar.child_origin(state, opt))], {"turns": []}, state=state
    )
    sent = []

    async def offline(instructions, task, data, schema, entry):
        shape = strict_schema(schema)
        assert (
            task == "extend_collection"
            and shape["properties"]["choice"]["maximum"] == 1
        )
        assert json.dumps(shape, ensure_ascii=False) in instructions
        assert data["choices"][0]["option"] == 1
        sent.append(digest(data))
        return json.dumps(dict(choice=2, peer=False, **WORDS)), {}

    monkeypatch.setattr(codex_sol, "generate", offline)
    model = planning.ModelClient("codex_sol", max_calls=1)
    with pytest.raises(ValidationError):
        asyncio.run(
            model.complete("extend_collection", prompt, flow.decision_schema(1))
        )
    assert sent == [digest(prompt)] and not station.requests and len(model.calls) == 1
    call = model.calls[0]
    assert call["status"] == "error" and call["input_digest"] == digest(prompt)
    receipt = flow.store.ARTIFACTS / "verifyagent" / "model-calls" / call["call_record"]
    assert json.loads(receipt.read_text())["unvalidated_model_candidate"]["choice"] == 2


# Exercise the same in-memory service from the collaboration suite. The child
# observation, the share and the post-share read each need their own decision.
share_suite = runpy.run_path("tests/test_share_choices.py")
paired_station = share_suite["station"]


@pytest.mark.parametrize(
    ("answers", "outcome", "extra_reads"),
    [([0], None, 0), ([1, 0], "stopped", 0), ([1, 1], "observed", 4)],
)
def test_handoff_requires_separate_share_and_reread_decisions(
    paired_station, answers, outcome, extra_reads
):
    target = paired_station
    state = target.job.state
    complete_peer(state)
    menu = offer(state)
    assert "shared_followup" in menu
    target.answers = answers
    ledger = share_suite["exercise"](target, linked=True)
    children = state["child_report"]
    invitation = children["turns"][0]
    assert invitation["state"] == "not_in_peer_responses"
    assert children["choice_protocol"] == ledger["choice_protocol"] == 2
    assert target.calls[0][0] == "share_record"
    share = ledger["turns"][0]
    if outcome is None:
        assert share["state"] == "stopped" and "followup" not in share
        assert len(target.requests) == 9
    else:
        assert share["state"] == "observed" and share["followup"]["state"] == outcome
        assert target.calls[1][0] == "shared_followup"
        assert share["origin"]["parent"] == invitation["origin"]["parent"]
        assert len(target.requests) == 9 + 16 + extra_reads
    assert len(target.calls) == len(answers)
    assert [method for method, _, _ in target.requests if method != "GET"] == (
        ["POST", "PUT"] if outcome else ["POST"]
    )
    # The pre-share prompt must remain reproducible after a later state change.
    review["verify_children"](state, state["plan"])
