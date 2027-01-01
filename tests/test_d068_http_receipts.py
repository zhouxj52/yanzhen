"""A local parse failure, an upstream refusal, and a missing terminal are different."""

import asyncio
from copy import deepcopy
import json
import runpy

import httpx
import pytest

from yanzhen import store
from yanzhen.acceptanything.pilot import PilotDecision
from yanzhen.verifyagent import openbmb
from yanzhen.verifyagent.planning import ModelClient

VERIFY = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")["verify_sol_calls"]
STOP = dict(goal=1, choice=0, state="missing_identity", purpose="等待已登录账户",
            evidence="访客页面没有账户资料", alternatives=[], next_requirement="一个隔离身份")


def receipt(root, client):
    entry, = client.calls
    origin = entry.get("underlying_call") or entry
    path = root / "verifyagent/model-calls" / origin["call_record"]
    raw = json.loads(path.read_bytes())
    assert raw["metadata"] == origin
    if "underlying_call" not in entry:
        entry = dict(task=origin["task"], runtime=dict(
            model_provider=origin["provider"], framework="openjiuwen", http_protocol=1, native_tools=[],
            nodes=[dict(node=n, state=s) for n in ("request", "model_planning", "schema_validation", "return")
                   for s in ("started", "completed")]),
            provider="openjiuwen", status=origin["status"], underlying_call=origin, usage=origin.get("usage", {}))
    return dict(model=dict(calls=[entry]), design_review=[raw])


@pytest.mark.parametrize("result, outcome", [
    ("success", "completed"), ("parse", "rejected"), ("schema", "rejected"), ("short", "rejected"),
    (429, "rejected"), (401, "rejected"), (504, "unknown"), (500, "unknown"),
    ("timeout", "unknown"), ("truncated", "unknown"), ("cancel", "unknown"), ("other", "unknown"),
])
def test_no_implicit_retry_or_delivery_credit(tmp_path, monkeypatch, result, outcome):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.delenv("YZ_OPENCODE_API_KEY", raising=False)
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "0")
    sent = []

    def reply(request):
        sent.append(request)
        if result == "timeout":
            raise httpx.ReadTimeout("test")
        if result == "cancel":
            raise asyncio.CancelledError
        if result == "truncated":
            return httpx.Response(200, text="{")
        if isinstance(result, int):
            return httpx.Response(result)
        text = "{" if result == "parse" else "{}" if result == "schema" else json.dumps(STOP)
        return httpx.Response(200, json=dict(
            model="other" if result == "other" else "deepseek-v4.1-flash-free", id="remote-id",
            choices=[dict(finish_reason="length" if result == "short" else "stop", message=dict(content=text))],
        ))

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as transport:
            client = ModelClient("opencode_free", client=transport)
            fn = client.complete("autonomous_business", {}, PilotDecision)
            if result != "success":
                with pytest.raises((ValueError, httpx.ReadTimeout, asyncio.CancelledError)):
                    await fn
            else:
                assert (await fn).model_dump() == STOP
            return client

    client = asyncio.run(run())
    assert len(sent) == client.dispatched_call_count() == 1
    if result == "success":
        assert client.calls[0]["request_id"] == client.calls[0]["response_id"] == "remote-id"
    assert client.calls[0]["outcome"] == outcome
    state = receipt(tmp_path, client)
    VERIFY(state)
    leaf = state["model"]["calls"][0]["underlying_call"]
    leaf["outcome"] = "unknown" if outcome != "unknown" else "rejected"
    state["design_review"][0]["metadata"] = leaf
    with pytest.raises(ValueError):
        VERIFY(state)


@pytest.mark.parametrize("reply, outcome", [
    ("no_transport", "not_sent"), ("server_failure", "rejected"), ("gateway", "unknown"),
    ("lost", "unknown"), ("success", "completed"), ("invalid_schema", "rejected"),
])
def test_model_event_identity_and_transport(tmp_path, monkeypatch, reply, outcome):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    sent = []

    async def generate(prompt, entry):
        if reply == "no_transport":
            raise httpx.ConnectError("offline")
        sent.append(1)
        entry.update(request_sent=True, model=openbmb.MODEL, identity_source="space /health",
                     prompt_sha256="c" * 64, http_status=504 if reply == "gateway" else 200)
        if reply == "gateway":
            raise httpx.ReadTimeout("late")
        entry["request_id"] = "d" * 32
        if reply == "lost":
            raise ValueError("lost")
        if reply == "server_failure":
            entry["response_event"] = "error"
            raise ValueError("failure")
        entry.update(response_event="complete", response_sha256="e" * 64)
        return json.dumps(STOP if reply == "success" else {})

    monkeypatch.setattr(openbmb, "generate", generate)
    client = ModelClient("openbmb_free")
    fn = client.complete("autonomous_business", {"demo": True}, PilotDecision)
    if outcome == "completed":
        assert asyncio.run(fn).choice == 0
    else:
        with pytest.raises(ValueError):
            asyncio.run(fn)
    assert len(sent) == int(outcome != "not_sent")
    state = receipt(tmp_path, client)
    assert client.calls[0]["outcome"] == outcome
    VERIFY(state)
    if outcome == "completed":
        for key, value in [
            ("http_protocol", True), ("request_id", "bad"), ("http_status", 429),
            ("answer_digest", "a" * 64), ("response_event", "error"), ("model", "other"),
        ]:
            bad = deepcopy(state)
            leaf = bad["model"]["calls"][0]["underlying_call"]
            leaf[key] = value
            bad["design_review"][0]["metadata"] = leaf
            with pytest.raises(ValueError):
                VERIFY(bad)
        state["model"]["calls"] *= 2
        with pytest.raises(ValueError):
            VERIFY(state)
