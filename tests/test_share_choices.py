"""Offline regression: numbered model choices are scoped to the current eligible set."""

import asyncio
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from yanzhen.acceptanything import child_flow
from yanzhen.acceptanything import collaboration as flow
from yanzhen.acceptanything import collaboration_contract as protocol
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

support = runpy.run_path("tests/test_collaboration.py")
review = support["review"]
HOST = "http://127.0.0.1:7142"  # Test identity for the lease. No socket is used.
BASE = {
    "first": "reader",
    "purpose": "核验关联记录",
    "expected": "双方可见",
    "counterexample": "读者不可见",
}


def reseal(journal):
    journal["digest"] = digest({k: v for k, v in journal.items() if k != "digest"})


@pytest.fixture
def station(tmp_path, monkeypatch):
    job = support["setup"](tmp_path, HOST)
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    monkeypatch.setattr(child_flow, "ModelClient", support["lib"]["Designer"])
    # Register only the synthetic origin and send all HTTP through an in-memory transport.
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "")
    manifest = SimpleNamespace(job=job, requests=[], calls=[], answers=[1], gaps=[])
    job.gap = lambda *args, **kw: manifest.gaps.append(kw["kind"])
    owner = {"id": 51, "username": support["OWNER"]}
    reader = {"id": 53, "username": support["READER"]}
    marker = job.state["actions"][1]["observed_value"]["body"]["name"]
    item = {"id": 41, "name": marker, "owner": owner}
    members, children = [], []

    def respond(request):
        path = request.url.path
        method = request.method
        cookie = request.headers["cookie"]
        assert cookie in {"role=trialalpha", "role=trialbeta"}
        own = cookie == "role=trialalpha"
        manifest.requests.append((method, path, own))
        if method == "GET":
            return httpx.Response(
                200,
                json={
                    "/api/me": owner if own else reader,
                    "/api/items/41": item,
                    "/api/items": [item] if own or members else [],
                    "/api/items/41/members": members,
                    "/api/notes": children if own or members else [],
                    "/api/notes/91": children[0] if children else None,
                }[path],
            )
        body = json.loads(request.content)
        assert own
        if path == "/api/items/41/notes":
            assert not children and method == "POST"
            children.append(dict(body, id=91, item_id=41))
            return httpx.Response(201, json=children[0])
        assert method == "PUT" and path == "/api/items/41/members" and not members
        assert body == {"username": reader["username"], "role": "reader"}
        members.append(dict(reader, role=body["role"]))
        return httpx.Response(201, json=members[0])

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(respond), **kw),
    )

    class Scripted(support["Designer"]):
        async def complete(self, task, data, schema):
            index = len(manifest.calls)
            manifest.calls.append((task, deepcopy(data), schema))
            value = manifest.answers[index]
            metadata = {
                "task": task,
                "input_digest": digest(data),
                "request_sent": True,
                "status": "completed",
                "call_record": f"share-{index}.json",
            }
            call = {
                "task": task,
                "input_digest": digest(data),
                "status": "completed",
                "underlying_call": metadata,
                "runtime": {"framework": "openjiuwen"},
            }
            self.calls.append(call)
            out = tmp_path / "verifyagent" / "model-calls" / metadata["call_record"]
            out.parent.mkdir(parents=True, exist_ok=True)
            payload = None if value is None else {"choice": value, **BASE}
            try:
                if value is None:
                    metadata.update(status="error", outcome="unknown")
                    call.update(status="error")
                    raise TimeoutError
                return schema.model_validate(payload)
            except ValidationError:
                metadata.update(status="error", outcome="rejected")
                call.update(status="error")
                raise
            finally:
                out.write_text(
                    json.dumps(
                        {"metadata": metadata, "unvalidated_model_candidate": payload}
                    )
                )

    monkeypatch.setattr(flow, "ModelClient", Scripted)
    existed = HOST in MANAGED_ORIGINS
    MANAGED_ORIGINS.add(HOST)
    try:
        yield manifest
    finally:
        if not existed:
            MANAGED_ORIGINS.discard(HOST)


def exercise(station, *, linked=False):
    s = station.job.state
    if linked:
        asyncio.run(child_flow.run(station.job, lambda: None))
        review["verify_children"](s, s["plan"])
    asyncio.run(flow.run(station.job, lambda: None))
    review["verify_share"](s, s["plan"])
    journal = s["share_report"]
    assert journal["choice_protocol"] == 2
    assert s["plan"]["collaboration"]["version"] == 1
    for i, (_, prompt, schema) in enumerate(station.calls):
        assert [it["option"] for it in prompt["choices"]] == [1]
        assert "0 表示" in prompt["instruction"]
        assert strict_schema(schema)["properties"]["choice"]["maximum"] == 1
        assert journal["receipts"][i]["metadata"]["input_digest"] == digest(prompt)
    return journal


def test_only_eligible_choices_are_numbered_and_renumbered(station):
    src = station.job.state["plan"]["collaboration"]["options"][0]
    choices = [
        (dict(src, case=f"req-{k}", parent=f"/api/v{k}/items", read={"value": 2}), {})
        for k in (2, 81, 101)
    ]
    snapshot = deepcopy(choices)
    prompt = protocol.share_offer(choices, [])
    assert [v["option"] for v in prompt["choices"]] == [1, 2, 3]
    assert "case" in prompt["instruction"] and "权限" in prompt["instruction"]
    assert choices == snapshot
    # Only req-2 now qualifies. The resource and access number 2 do not select it.
    prompt = protocol.share_offer(choices[:1], [])
    assert [
        (v["option"], v["case"], v["read"]["value"]) for v in prompt["choices"]
    ] == [(1, "req-2", 2)]
    assert prompt == review["share_offer"](choices[:1], [], version=2)
    assert (
        "option" not in protocol.share_offer(choices[:1], [], version=1)["choices"][0]
    )


@pytest.mark.parametrize("size", [1, 2, 123])
def test_per_turn_conformance(size):
    schema = flow.decision_schema(size)
    assert schema.__name__ == "CollaborationDecision"
    shape = strict_schema(schema)
    assert shape["additionalProperties"] is False
    choice = shape["properties"]["choice"]
    assert (choice["type"], choice["minimum"], choice["maximum"]) == (
        "integer",
        0,
        size,
    )
    for valid in (0, 1, size):
        assert schema(choice=valid, **BASE).choice == valid
    for invalid in (True, False, "1", 1.0, -1, size + 1, None):
        with pytest.raises(ValidationError):
            schema(choice=invalid, **BASE)
    with pytest.raises(ValueError):
        flow.decision_schema(0)


@pytest.mark.parametrize(
    "choice,error",
    [
        (2, "ValidationError"),
        (True, "ValidationError"),
        (None, "TimeoutError"),
        (0, None),
    ],
)
def test_no_dispatch_or_replay_on_invalid_unknown_or_stopped(station, choice, error):
    station.answers = [choice]
    journal = exercise(station)
    turn = journal["turns"][0]
    assert not station.requests and len(station.calls) == 1
    assert not {"events", "origin", "selected", "followup"}.intersection(turn)
    if error:
        assert turn["error"] == error and turn["state"] == "unavailable"
        assert "decision" not in turn and station.gaps == ["planning"]
        receipt = journal["receipts"][0]
        if choice is None:
            assert receipt["metadata"]["outcome"] == "unknown"
        else:
            assert receipt["unvalidated_model_candidate"]["choice"] == choice
    else:
        assert (
            turn["state"] == "stopped"
            and turn["decision"]["choice"] == 0
            and not station.gaps
        )
    with pytest.raises(ValueError):
        asyncio.run(flow.run(station.job, lambda: None))
    assert not station.requests and len(station.calls) == 1


@pytest.mark.parametrize(
    "followup,state",
    [(1, "observed"), (0, "stopped"), (2, "unavailable"), (None, "unavailable")],
)
def test_followup_scoped_separately_and_never_replays_parent(station, followup, state):
    station.answers = [1, followup]
    journal = exercise(station, linked=True)
    turn = journal["turns"][0]
    assert turn["state"] == "observed" and len(turn["events"]) == 16
    assert turn["followup"]["state"] == state
    assert len(turn["followup"].get("events", [])) == (4 if followup == 1 else 0)
    assert [task for task, _, _ in station.calls] == ["share_record", "shared_followup"]
    assert "choice" not in station.calls[1][1]["decision"]
    assert [method for method, _, _ in station.requests if method != "GET"] == [
        "POST",
        "PUT",
    ]
    assert len(station.requests) == 9 + 16 + (4 if followup == 1 else 0)


def test_unversioned_v1_report_remains_reviewable(station):
    # Hard-coded digests come from the unmodified v1 producer for these two synthetic prompts.
    legacy_offer = "ec9c0a1c87c953af23159625a3223bf7d97d58ad065327950934b610cd3fb353"
    legacy_follow = "08c053c8859ab6ea374f150c8cd5a00a41360cbf5ddc1a3b005ddf6a822dd53c"
    exercise(station)
    s = deepcopy(station.job.state)
    j = s["share_report"]
    j.pop("choice_protocol")
    t = j["turns"][0]
    original = [(t["selected"], t["origin"])]
    assert digest(protocol.share_offer(original, [], version=1)) == legacy_offer
    t["input_digest"] = legacy_offer
    call = j["usage"]["calls"][0]
    call["underlying_call"]["input_digest"] = call["input_digest"] = legacy_offer
    j["receipts"][0]["metadata"]["input_digest"] = legacy_offer
    reseal(j)
    review["verify_share"](s, s["plan"])
    # Pre-numbering followups carried the parent's choice verbatim.
    parent = {
        "decision": dict(choice=7, **BASE),
        "events": [
            {
                "actor": "member",
                "phase": "catalog",
                "status": 200,
                "observation": "same",
            }
        ],
    }
    links = [{"path": "/api/v2/notes", "summary": "List notes"}]
    for rule in (protocol.share_continuation, review["share_continuation"]):
        assert digest(rule(parent, links, version=1)) == legacy_follow
        updated = rule(parent, links, version=2)
        assert (
            "choice" not in updated["decision"] and updated["choices"][0]["option"] == 1
        )
        assert parent["decision"]["choice"] == 7
    # Selector can't rescue a v1 payload by trying both versions after a failed hash.
    j["choice_protocol"] = 2
    reseal(j)
    with pytest.raises(ValueError, match="模型输入"):
        review["verify_share"](s, s["plan"])


@pytest.mark.parametrize("version", [None, False, True, "2", 2.0, 3, 1])
def test_v2_journal_never_falls_back_to_unnumbered_input(station, version):
    exercise(station)
    s = deepcopy(station.job.state)
    j = s["share_report"]
    if version is None:
        del j["choice_protocol"]
    else:
        j["choice_protocol"] = version
    reseal(j)
    with pytest.raises(ValueError):
        review["verify_share"](s, s["plan"])


@pytest.mark.parametrize(
    "alter",
    ["offer", "followup", "candidate_bool", "candidate_float", "raw_choice", "unknown"],
)
def test_v2_wrong_digest_or_receipt_rejected(station, alter):
    station.answers = [1, 1]
    exercise(station, linked=True)
    s = deepcopy(station.job.state)
    j = s["share_report"]
    t = j["turns"][0]
    i = int(alter == "followup")
    call = j["usage"]["calls"][i]
    receipt = j["receipts"][i]
    if alter in ("offer", "followup"):
        prompt = deepcopy(station.calls[i][1])
        prompt["choices"][0]["option"] = 2
        edited = digest(prompt)
        (t["followup"] if i else t)["input_digest"] = edited
        call["underlying_call"]["input_digest"] = call["input_digest"] = edited
        receipt["metadata"]["input_digest"] = edited
    elif alter == "unknown":
        call["underlying_call"]["outcome"] = receipt["metadata"]["outcome"] = "unknown"
    else:
        receipt["unvalidated_model_candidate"]["choice"] = {
            "candidate_bool": True,
            "candidate_float": 1.0,
            "raw_choice": 2,
        }[alter]
    reseal(j)
    with pytest.raises(ValueError):
        review["verify_share"](s, s["plan"])


def test_unauthorized_lease_rejected_before_call(station):
    station.job.state["request"]["authorized"] = False
    with pytest.raises(ValueError):
        asyncio.run(flow.run(station.job, lambda: None))
    assert (
        not station.calls
        and not station.requests
        and "share_report" not in station.job.state
    )


def test_unbound_option_filtered_and_remaining_numbers_reset(station):
    """One missing owner receipt, two eligible choices, then only one remaining."""
    from yanzhen.acceptanything import peer, surfaces

    job = station.job
    s = job.state
    p = s["plan"]
    auto = p["automation"]
    cases = auto["discovery"]["cases"]
    for name, bound in [("req-77", True), ("req-46", False)]:
        cases.insert(0, dict(cases[-1], id=name))
        auto["peer_comparison"]["cases"].append(name)
        p["scenarios"][name] = deepcopy(p["scenarios"]["r1"])
        p["contracts"].append(dict(p["contracts"][0], id=name))
        if bound:
            s["actions"].extend(
                dict(row, contract_id=name, evidence_id=name + row["evidence_id"])
                for row in deepcopy(s["actions"][:4])
            )
            receipt = dict(
                s["peer_result"]["samples"][0], case=name, evidence=name + "v1"
            )
            peer.seal(receipt)
            s["peer_result"]["samples"].append(receipt)
    p["surface"] = surfaces.surface_policy(p)
    p["collaboration"] = protocol.share_policy(p, job.scope.root)
    s["digest"] = s["approval"]["digest"] = s["peer_result"]["parent"] = digest(p)
    station.answers = [2, 0]
    asyncio.run(flow.run(job, lambda: None))
    review["verify_share"](s, p)
    journal = s["share_report"]
    assert journal["unbound"] == ["req-46"]
    assert [
        [(r["case"], r["option"]) for r in data["choices"]]
        for _, data, _ in station.calls
    ] == [[("req-77", 1), ("r1", 2)], [("req-77", 1)]]
    assert [
        strict_schema(rule)["properties"]["choice"]["maximum"]
        for _, _, rule in station.calls
    ] == [2, 1]
    assert journal["turns"][0]["selected"]["case"] == "r1"
    assert journal["turns"][1]["state"] == "stopped"
    assert [v[0] for v in station.requests if v[0] != "GET"] == ["PUT"]


@pytest.mark.parametrize("option", [0, 2, True, None])
def test_numbering_errors_stop_before_dispatch(station, option):
    model = flow.ModelClient("openjiuwen", 0)
    turn = {}
    prompt = {"choices": [{"option": option}]}
    result = asyncio.run(
        flow.decide(station.job, model, "share_record", turn, prompt, lambda: None)
    )
    assert result is None and turn["state"] == "unavailable"
    assert not station.calls and not station.requests


def test_planner_uses_bounded_output_schema_and_preserves_rejected_candidate(
    station, monkeypatch
):
    """Exercise the real schema handoff while replacing the transport before it could dispatch."""
    from yanzhen.verifyagent import codex_sol, planning

    sent = []

    async def offline(instructions, task, data, schema, entry):
        shape = codex_sol.strict_schema(schema)
        assert task == "share_record" and shape["properties"]["choice"]["maximum"] == 1
        assert json.dumps(shape, ensure_ascii=False) in instructions
        assert data["choices"][0]["option"] == 1
        sent.append(digest(data))
        return json.dumps({"choice": 2, **BASE}), {}

    monkeypatch.setattr(codex_sol, "generate", offline)
    s = station.job.state
    opt = s["plan"]["collaboration"]["options"][0]
    prompt = protocol.share_offer([(opt, protocol.share_origin(s, opt))], [])
    model = planning.ModelClient("codex_sol", max_calls=0)
    turn = {}
    result = asyncio.run(
        flow.decide(station.job, model, "share_record", turn, prompt, lambda: None)
    )
    assert (
        result is None
        and turn["state"] == "unavailable"
        and turn["error"] == "ValidationError"
    )
    assert len(model.calls) == 1 and sent == [turn["input_digest"]]
    assert model.calls[0]["input_digest"] == digest(prompt)
    assert model.calls[0]["status"] == "error"
    receipt = (
        flow.store.ARTIFACTS
        / "verifyagent"
        / "model-calls"
        / model.calls[0]["call_record"]
    )
    assert json.loads(receipt.read_text())["unvalidated_model_candidate"]["choice"] == 2
    assert not station.requests
