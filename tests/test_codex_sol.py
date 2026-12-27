"""Protocol fixtures have no CLI dependency, model account or network."""

from __future__ import annotations

import asyncio
import json
import runpy

import pytest

from yanzhen.acceptanything.blueprints import Blueprints
from yanzhen.acceptanything.recovery import RecoveryChoice
from yanzhen.verifyagent import codex_sol as sol, planning
from yanzhen.verifyagent.schema import digest

audit = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
    "verify_sol_calls"
]


def valid():
    return dict(
        model=sol.MODEL,
        modelProvider="openai",
        approvalPolicy="never",
        reasoningEffort="medium",
        sandbox={"type": "readOnly", "networkAccess": False},
        thread=dict(id="thread", ephemeral=True),
    )


@pytest.mark.parametrize(
    "override",
    [
        dict(model="other"),
        dict(modelProvider="custom"),
        dict(approvalPolicy="on-request"),
        dict(thread={"ephemeral": False}),
        dict(sandbox={"type": "readOnly", "networkAccess": True}),
    ],
)
def test_decline_fallback_and_unverified_session(override):
    assert sol.identity(valid()) == "thread"
    with pytest.raises(sol.TransportError):
        sol.identity({**valid(), **override})


def test_preflight_requires_disabled_tools():
    config = dict(
        features=dict.fromkeys(sol.DISABLED, False),
        model_provider="openai",
        web_search="disabled",
        project_doc_max_bytes=0,
        mcp_servers={"probe": {"enabled": False}},
    )
    sol.preflight(config, dict(data=[]))
    for status in [
        dict(data=[], nextCursor="more"),
        dict(data=[dict(tools=["tool"])]),
        dict(data=[dict(runtimeStatus="running")]),
    ]:
        with pytest.raises(sol.TransportError):
            sol.preflight(config, status)
    for setting in [
        dict(mcp_servers={"local": {}}),
        dict(features={}),
        dict(web_search="online"),
        dict(notify=["cmd"]),
    ]:
        with pytest.raises(sol.TransportError):
            sol.preflight({**config, **setting}, dict(data=[]))


def test_strict_shape_does_not_require_optional_fields():
    class Optional(RecoveryChoice):
        note: str = ""

    assert sol.strict_schema(RecoveryChoice)
    assert sol.strict_schema(Blueprints)
    assert not sol.strict_schema(Optional)


class Pipe:
    def __init__(self, *lines):
        self.lines = [json.dumps(x).encode() + b"\n" for x in lines]
        self.stdin = self.stdout = self
        self.sent = []

    async def readline(self):
        return self.lines.pop(0) if self.lines else b""

    async def drain(self):
        pass

    def write(self, raw):
        self.sent.append(json.loads(raw))


def test_no_resubmission_on_lost_ack_or_approval():
    for events in [[], [dict(id=1, method="item/commandExecution/requestApproval")]]:
        x = sol.Exchange(Pipe(*events), {})
        with pytest.raises(sol.TransportError):
            asyncio.run(x.rpc("turn/start", {}))
        assert len(x.proc.sent) == 1
        assert x.entry == dict(request_sent=True, outcome="unknown")


def test_tool_mismatch_and_incomplete_are_never_answers():
    x = sol.Exchange(None, dict(request_sent=True, outcome="unknown"))
    x.thread = "T"
    x.turn = "R"
    base = dict(threadId="T", turnId="R")
    for event, data in [
        ("item/started", dict(item=dict(type="commandExecution"))),
        (
            "item/completed",
            dict(item=dict(type="agentMessage", id="a", text="{}"), turnId="other"),
        ),
        ("turn/completed", dict(turn=dict(id="R", status="completed"))),
        ("model/rerouted", {}),
    ]:
        with pytest.raises(sol.TransportError):
            x.observe(event, {**base, **data})
    x.observe(
        "item/completed", {**base, "item": dict(type="agentMessage", id="a", text="{}")}
    )
    assert x.observe(
        "turn/completed", dict(threadId="T", turn=dict(id="R", status="completed"))
    )
    with pytest.raises(sol.TransportError):
        x.observe(
            "item/completed",
            {**base, "item": dict(type="agentMessage", id="b", text="{}")},
        )


def test_local_rejection_does_not_become_unknown(tmp_path, monkeypatch):
    from yanzhen import store

    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)

    async def answer(*args):
        args[-1].update(request_sent=True, outcome="rejected", turn_status="completed")
        return '{"choice":"bogus"}', {}

    monkeypatch.setattr(sol, "generate", answer)
    c = planning.ModelClient("codex_sol")
    with pytest.raises(ValueError):
        asyncio.run(c.complete("test", {}, RecoveryChoice))
    assert c.calls[0]["outcome"] == "rejected"
    assert c.calls[0]["status"] == "error"


def test_opt_in_only_and_no_metered_fallback(monkeypatch):
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "deepseek")
    with pytest.raises(sol.TransportError):
        asyncio.run(sol.generate("", "", {}, RecoveryChoice, {}))
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "codex_sol")
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "1")
    with pytest.raises(sol.TransportError):
        asyncio.run(sol.generate("", "", {}, RecoveryChoice, {}))


def receipt():
    item = {"choice": 1, "purpose": "health"}
    leaf = dict(
        provider="codex_sol",
        task="t",
        requested_model=sol.MODEL,
        call_id="a" * 32,
        call_record="a" * 32 + ".json",
        outcome="completed",
        request_sent=True,
        profile=sol.PROFILE,
        tools=[],
        ephemeral=True,
        auth="chatgpt",
        effort="medium",
        inference_provider="openai",
        model=sol.MODEL,
        prompt_digest=digest("x"),
        status="completed",
        turn_status="completed",
        thread_id="t",
        request_id="r",
        response_id="i",
        answer_digest=digest(item),
        usage={},
    )
    nodes = [
        dict(node=x, state=y)
        for x in ("request", "model_planning", "schema_validation", "return")
        for y in ("started", "completed")
    ]
    call = dict(
        underlying_call=leaf,
        task="t",
        provider="openjiuwen",
        status="completed",
        usage={},
        runtime=dict(
            framework="openjiuwen",
            native_tools=[],
            model_provider="codex_sol",
            nodes=nodes,
        ),
    )
    return dict(
        model={"calls": [call]},
        design_review=[
            dict(
                metadata=leaf,
                source="model_candidate",
                unvalidated_model_candidate=item,
            )
        ],
    )


@pytest.mark.parametrize(
    "change",
    [
        dict(turn_status="failed"),
        dict(tools=["exec"]),
        dict(request_id=""),
        dict(outcome="unknown"),
        dict(model="gpt-other"),
        dict(answer_digest=digest("changed")),
    ],
)
def test_offline_review_rejects_bad_terminal_even_when_metadata_agrees(change):
    state = receipt()
    audit(state)
    state["design_review"][0]["metadata"].update(change)
    with pytest.raises(ValueError):
        audit(state)


def test_offline_review_rejects_reused_turn():
    state = receipt()
    state["pilot"] = dict(usage=state["model"], receipts=state["design_review"])
    with pytest.raises(ValueError):
        audit(state)


def test_turn_notices_before_ack_are_checked_and_replayed():
    turn = dict(id="r", status="inProgress")
    answer = dict(id="a", type="agentMessage", text="{}")
    pipe = Pipe(
        dict(method="turn/started", params=dict(threadId="t", turn=turn)),
        dict(
            method="item/completed", params=dict(threadId="t", turnId="r", item=answer)
        ),
        dict(id=1, result=dict(turn=turn)),
        dict(
            method="turn/completed",
            params=dict(threadId="t", turn=dict(id="r", status="completed")),
        ),
    )
    worker = sol.Exchange(pipe, {})
    worker.thread = "t"
    response = asyncio.run(worker.rpc("turn/start", {}))
    assert asyncio.run(worker.finish(response)) == ("{}", {})
    assert worker.entry["request_id"] == worker.entry["early_turn_id"] == "r"
    assert worker.entry["early_notifications"] == 2 and len(pipe.sent) == 1


@pytest.mark.parametrize("id", ["", "another"])
def test_turn_conflict_remains_unknown(id):
    pipe = Pipe(
        dict(method="turn/started", params=dict(threadId="t", turn=dict(id="early"))),
        dict(id=1, result=dict(turn=dict(id=id))),
    )
    worker = sol.Exchange(pipe, {})
    worker.thread = "t"
    response = asyncio.run(worker.rpc("turn/start", {}))
    with pytest.raises(sol.TransportError):
        asyncio.run(worker.finish(response))
    assert worker.entry["outcome"] == "unknown" and not worker.entry.get("request_id")


@pytest.mark.parametrize("sent", [True, False])
def test_only_predispatch_outages_can_restart(monkeypatch, sent):
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "codex_sol")
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "0")

    async def exchange(env, entry, row, prompt, shape):
        if row["attempt"] == 1:
            entry["request_sent"] = sent
            raise ConnectionError
        entry["request_sent"] = True
        return '{"choice":1,"purpose":"核实准备"}', {}

    async def no_wait(_):
        pass

    monkeypatch.setattr(sol, "exchange", exchange)
    monkeypatch.setattr(sol.asyncio, "sleep", no_wait)
    metadata = {}
    probe = sol.generate("n", "t", {}, RecoveryChoice, metadata)
    if sent:
        with pytest.raises(ConnectionError):
            asyncio.run(probe)
    else:
        assert asyncio.run(probe)[0]
    assert [r["dispatched"] for r in metadata["connections"]] == (
        [True] if sent else [False, True]
    )


def test_reviewer_refuses_duplicate_dispatch_or_unknown_early_turn():
    state = receipt()
    meta = state["design_review"][0]["metadata"]
    meta["connections"] = [
        dict(attempt=i + 1, dispatched=True, elapsed_ms=5) for i in range(2)
    ]
    with pytest.raises(ValueError):
        audit(state)
    meta["connections"].pop()
    meta.update(early_turn_id="another", early_notifications=1)
    with pytest.raises(ValueError):
        audit(state)


def test_only_a_confirmed_quota_refusal_pauses_new_requests(monkeypatch):
    from yanzhen.verifyagent.codex_quota import Circuit

    circuit = Circuit()
    monkeypatch.setattr(sol, "circuit", circuit)
    worker = sol.Exchange(None, {})
    worker.thread, worker.turn = "a", "b"
    notice = dict(
        threadId="a",
        turnId="b",
        error=dict(codexErrorInfo="usageLimitExceeded"),
        willRetry=True,
    )
    worker.observe("error", notice)
    circuit.admit({}, sol.TransportError)
    with pytest.raises(sol.TransportError):
        worker.observe(
            "turn/completed",
            dict(
                threadId="a",
                turn={"id": "b", "status": "failed", "error": notice["error"]},
            ),
        )
    record = {}
    with pytest.raises(sol.TransportError):
        circuit.admit(record, sol.TransportError)
    assert record["outcome"] == "not_sent" and not record["request_sent"]
    assert record["quota"]["status"] == "cooldown"
    assert worker.entry["outcome"] == "rejected"
    assert worker.entry["turn_status"] == "failed"


def test_quota_refresh_checks_authenticated_budget_and_blocks_concurrent_retries(
    monkeypatch,
):
    from yanzhen.verifyagent import codex_quota
    from types import SimpleNamespace

    now = [103.0]
    monkeypatch.setattr(
        codex_quota,
        "time",
        SimpleNamespace(monotonic=lambda: now[0], time=lambda: now[0]),
    )
    clock = codex_quota.Circuit()
    clock.reject()
    now[0] += 61
    logs = []

    async def rpc(task, params):
        assert (task, params) == ("account/rateLimits/read", {})
        with pytest.raises(sol.TransportError):
            clock.admit({}, sol.TransportError)
        logs.append(task)
        return {"rateLimits": {"primary": {"usedPercent": 100, "resetsAt": 250}}}

    record = {}
    with pytest.raises(sol.TransportError):
        asyncio.run(clock.check(record, rpc, sol.TransportError))
    assert record["quota"]["resets_at"] == 250
    now[0] = 249.0
    with pytest.raises(sol.TransportError):
        asyncio.run(clock.check({}, rpc, sol.TransportError))
    now[0] = 251.0
    clear = {}
    asyncio.run(clock.check(clear, rpc, sol.TransportError))
    assert clear["quota"]["status"] == "rechecked"
    asyncio.run(clock.check({}, rpc, sol.TransportError))
    assert len(logs) == 2
