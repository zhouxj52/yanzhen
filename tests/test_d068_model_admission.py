"""Cross-provider admission and process-loss contracts."""

import asyncio
import json
import runpy
from copy import deepcopy
from email.utils import formatdate
from types import SimpleNamespace

import httpx
import pytest

from yanzhen import store
from yanzhen.acceptanything.pilot import PilotDecision
from yanzhen.verifyagent import dispatch, http_admission, openbmb
from yanzhen.verifyagent.planning import ModelClient

CHECK = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
STOP = dict(
    goal=1,
    choice=0,
    state="missing_identity",
    purpose="等待已登录账户",
    evidence="访客页面没有账户资料",
    alternatives=[],
    next_requirement="一个隔离身份",
)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "0")
    monkeypatch.delenv("YZ_OPENCODE_API_KEY", raising=False)
    return tmp_path / "fusion" / ("1" * 32)


def wrap(folder, leaf):
    raw = json.loads(
        (
            folder.parent.parent / "verifyagent/model-calls" / leaf["call_record"]
        ).read_bytes()
    )
    assert raw["metadata"] == leaf
    return dict(
        status=leaf["status"],
        task=leaf["task"],
        provider="openjiuwen",
        underlying_call=leaf,
        usage=leaf.get("usage", {}),
        runtime=dict(
            nodes=[
                dict(node=n, state=s)
                for n in ("request", "model_planning", "schema_validation", "return")
                for s in ("started", "completed")
            ],
            model_provider=leaf["provider"],
            framework="openjiuwen",
            native_tools=[],
            http_protocol=1,
        ),
    ), [raw]


def interrupted(folder, calls=None):
    s = dict(
        status="interrupted",
        id=folder.name,
        decision="inconclusive",
        project_decision="inconclusive",
        integrity=False,
        workflow_state="RUNNING",
        gaps=[],
        model=dict(calls=calls or []),
    )
    dispatch.preserve(s, folder)
    assert s["model_interruption"]["version"] == 2 and not s["gaps"]
    CHECK["verify_interrupted_dispatch"](s)
    return s


def call(folder, responder, success=False, provider="opencode_free"):
    async def execute():
        activity = {}
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(responder)
        ) as client:
            m = ModelClient(provider, client=client)
            with dispatch.attached(folder, activity):
                action = m.complete("autonomous_business", {}, PilotDecision)
                if success:
                    await action
                else:
                    with pytest.raises((ValueError, httpx.HTTPError)):
                        await action
            (leaf,) = m.calls
            assert not activity
            row, records = wrap(folder, leaf)
            CHECK["verify_http_call"](row, leaf, records, set())
            return row

    return asyncio.run(execute())


@pytest.mark.parametrize(
    "value,delay",
    [
        (None, None),
        ("-1", None),
        ("123.5", None),
        ("30", 30),
        (" 0 ", 0),
        ("1" * 400, None),
        ("someday", None),
        (formatdate(10040, usegmt=True), 40),
        (formatdate(9999, usegmt=True), 0),
    ],
)
def test_wait_header(value, delay):
    assert http_admission.retry_seconds(value, 10000) == delay


def test_limit_rejection_and_no_dispatch_until_actual_reset(folder, monkeypatch):
    clock = SimpleNamespace(time=lambda: 10000)
    monkeypatch.setattr(http_admission, "time", clock)
    network = []

    def refusal(req):
        network.append(req)
        return httpx.Response(429, headers={"Retry-After": "60"})

    x = call(folder, refusal)
    a = x["underlying_call"]
    assert (
        a["outcome"] == "rejected"
        and a["http_status"] == 429
        and a["retry_not_before"] == 10060
    )
    y = call(folder, refusal)
    b = y["underlying_call"]
    assert (
        b["outcome"] == "not_sent"
        and not b["request_sent"]
        and b["cooldown"]["remaining"] == 60
    )
    assert len(network) == 1
    assert not http_admission.location(
        dict(provider="openbmb_free", requested_model=openbmb.MODEL)
    ).exists()
    http_admission.observe(
        deepcopy(a), httpx.Response(429, headers={"Retry-After": "5"})
    )
    assert http_admission.deadline(http_admission.location(a)) == 10060
    log = interrupted(folder, [x, y])["model_interruption"]
    assert (
        not log["unknown"]
        and len(log["records"]) == 1
        and log["records"][0]["stage"] == "rejected"
    )
    clock.time = lambda: 10061
    z = call(folder, refusal)
    assert len(network) == 2 and z["underlying_call"]["retry_not_before"] == 10121
    records = interrupted(folder, [x, y, z])["model_interruption"]["records"]
    assert len(records) == 2 and len({q["call_id"] for q in records}) == 2


@pytest.mark.parametrize(
    "status,stage",
    [
        (504, "unknown"),
        (401, "rejected"),
        ("lost", "unknown"),
        ("invalid", "terminal"),
        ("complete", "terminal"),
    ],
)
def test_terminal_is_not_a_validation_or_a_retry(folder, status, stage):
    requests = []

    def answer(req):
        requests.append(req)
        assert dispatch.read(folder)[0]["stage"] == "sending"
        if status == "lost":
            raise httpx.ReadTimeout("read timed out")
        if type(status) is int:
            return httpx.Response(status)
        return httpx.Response(
            200,
            json=dict(
                id="abc",
                model="deepseek-v4.1-flash-free",
                choices=[
                    dict(
                        finish_reason="stop",
                        message=dict(
                            content=json.dumps(STOP) if status == "complete" else "{}"
                        ),
                    )
                ],
            ),
        )

    row = call(folder, answer, success=status == "complete")
    s = interrupted(folder, [row])
    (event,) = s["model_interruption"]["records"]
    assert len(requests) == 1 and event["stage"] == stage
    assert bool(s["model_interruption"]["unknown"]) == (stage == "unknown")
    assert not (
        set(event)
        & {"thread_id", "answer", "prompt_sha256", "request_id", "response_id"}
    )
    if status == "invalid":
        assert (
            event["response_event"] == "complete"
            and row["underlying_call"]["outcome"] == "rejected"
        )
    for key, val in (
        ("model", "other"),
        ("task", "other"),
        ("job", ""),
        ("prompt_digest", "0" * 64),
        ("request_id", "1" * 32),
        ("replayed", True),
    ):
        changed = deepcopy(s)
        changed["model_interruption"]["records"][0][key] = val
        with pytest.raises(ValueError):
            CHECK["verify_interrupted_dispatch"](changed)


@pytest.mark.parametrize("outcome", ["success", "disconnect", "limit", "bad", "unexpected_202", "nonterminal_stream"])
def test_queued_public_stream_keeps_the_actual_event_id(folder, monkeypatch, outcome):
    sent = []

    def handle(request):
        sent.append(request.method)
        key = "b" * 32
        if request.url.path == "/health":
            if outcome == "limit":
                return httpx.Response(429, headers={"Retry-After": "10"})
            return httpx.Response(200, json=dict(model=openbmb.MODEL, status="ok"))
        if request.method == "POST":
            assert dispatch.read(folder)[0]["stage"] == "sending"
            return httpx.Response(
                202 if outcome == "unexpected_202" else 200, json={"event_id": key}
            )
        assert request.url.path.endswith("/" + key)
        assert dispatch.read(folder)[0]["request_id"] == key
        if outcome == "disconnect":
            return httpx.Response(200, text="event: generating\n")
        return httpx.Response(
            202 if outcome == "nonterminal_stream" else 200,
            text="event: complete\ndata: "
            + json.dumps([json.dumps(STOP if outcome == "success" else {})])
            + "\n",
        )

    monkeypatch.setattr(
        openbmb.httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(handle)
    )
    row = call(folder, handle, success=outcome == "success", provider="openbmb_free")
    if outcome == "limit":
        assert row["underlying_call"]["outcome"] == "not_sent" and not dispatch.read(
            folder
        )
        again = call(folder, handle, provider="openbmb_free")
        assert again["underlying_call"]["cooldown"]["remaining"] > 0 and sent == ["GET"]
        return
    if outcome == "unexpected_202":
        assert sent == ["GET", "POST"]
        state = interrupted(folder, [row])
        assert state["model_interruption"]["unknown"] == [row["underlying_call"]["call_id"]]
        return
    assert sent == ["GET", "POST", "GET"]
    state = interrupted(folder, [row])
    (item,) = state["model_interruption"]["records"]
    assert item["request_id"] == "b" * 32 and ("thread_id" not in item)
    missing = outcome in {"disconnect", "nonterminal_stream"}
    assert item["stage"] == ("unknown" if missing else "terminal")
    if missing:
        assert state["model_interruption"]["unknown"] == [item["call_id"]]
        changed = deepcopy(state)
        changed["model_interruption"]["unknown"] = []
        with pytest.raises(ValueError):
            CHECK["verify_interrupted_dispatch"](changed)


def test_corrupt_checkpoint_never_implies_a_known_conclusion(folder):
    entry = dict(
        provider="opencode_free",
        requested_model="deepseek-v4.1-flash-free",
        call_id="d" * 32,
        task="autonomous_business",
        prompt_sha256="a" * 64,
    )
    with dispatch.attached(folder):
        dispatch.http_mark(entry, "sending")
    s = interrupted(folder)
    assert s["model_interruption"]["unknown"] == [entry["call_id"]]
    path = next((folder / "dispatch").glob("*.json"))
    row = json.loads(path.read_bytes())
    row["request_id"] = "c" * 32
    path.write_text(json.dumps(row))
    state = {"gaps": []}
    dispatch.preserve(state, folder)
    assert "model_interruption" not in state and state["gaps"]
