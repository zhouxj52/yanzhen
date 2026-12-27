"""No duplicate transport requests, including a crash at each observable boundary."""

import asyncio
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace
from uuid import uuid4

import pytest

from yanzhen import store
from yanzhen.acceptanything import workflow
from yanzhen.acceptanything.api import Fusion
from yanzhen.acceptanything.recovery import RecoveryChoice
from yanzhen.verifyagent import codex_sol as sol
from yanzhen.verifyagent import dispatch
from yanzhen.verifyagent.schema import digest


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "codex_sol")
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "0")
    return workflow.Job(
        workflow.Submission(
            repository="https://github.com/not-a-real/project", authorized=True
        ),
        None,
    )


@pytest.fixture(scope="module")
def check():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def record():
    return dict(
        model=sol.MODEL,
        task="autonomous_business",
        thread_id=uuid4().hex,
        prompt_digest=digest("PRIVATE_PROMPT"),
        call_id=uuid4().hex,
        answer="NO_ANSWER_CONTENT",
    )


class Script:
    def __init__(self, *items):
        self.items = list(items)
        self.stdin = self.stdout = self
        self.writes = []

    def write(self, raw):
        self.writes.append(json.loads(raw))

    async def readline(self):
        if not self.items:
            await asyncio.Event().wait()
        event = self.items.pop(0)
        return json.dumps(event).encode() + b"\n"

    async def drain(self):
        pass


def test_accepted_and_terminal_are_immutable_snapshots(job):
    e = record()
    tid = e["thread_id"]
    msg = dict(threadId=tid, turnId="turn", itemId="answer")
    pipe = Script(
        dict(id=1, result=dict(turn=dict(id="turn"))),
        dict(
            method="item/agentMessage/delta",
            params=dict(**msg, delta="DONT-STORE-THIS"),
        ),
        dict(
            method="item/completed",
            params=dict(
                **msg,
                item=dict(type="agentMessage", id="answer", text="NO_ANSWER_CONTENT"),
            ),
        ),
        dict(
            method="turn/completed",
            params=dict(threadId=tid, turn=dict(id="turn", status="completed")),
        ),
    )
    x = sol.Exchange(pipe, e)
    x.thread = tid

    async def invoke():
        pending = {}
        with dispatch.attached(job.directory, pending):
            ack = await x.rpc("turn/start", {})
            assert list(pending.values())[0]["stage"] == "waiting"
            assert await x.finish(ack) == ("NO_ANSWER_CONTENT", {})
            assert not pending

    asyncio.run(invoke())
    [row] = dispatch.read(job.directory)
    assert row["stage"] == "terminal" and row["turn_status"] == "completed"
    assert row["request_id"] == "turn" and len(pipe.writes) == 1
    assert all(
        t not in json.dumps(row)
        for t in ("PRIVATE_PROMPT", "NO_ANSWER_CONTENT", "DONT-STORE-THIS")
    )
    assert e["generation_observed"]


def test_progress_must_come_from_this_turn_and_stream_content_is_never_stored(
    monkeypatch,
):
    clock = iter([12.0, 19.0])
    monkeypatch.setattr(sol, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    x = sol.Exchange(None, {})
    x.thread, x.turn = "t", "r"
    x.progress()
    event = dict(threadId="t", turnId="r", itemId="i", delta="SECRET_FRAGMENT")
    for values in [
        dict(threadId="other"),
        dict(turnId="other"),
        dict(delta=""),
        dict(itemId=None),
    ]:
        assert not x.observe("item/agentMessage/delta", {**event, **values})
        assert x.last_progress == 12.0
    assert not x.observe("account/rateLimits/updated", event)
    assert x.last_progress == 12.0
    assert not x.observe("item/agentMessage/delta", event)
    assert (
        x.last_progress == 19.0
        and x.answer is None
        and x.entry == {"generation_observed": True}
    )


@pytest.mark.parametrize("stage", dispatch.STAGES)
def test_recovery_never_infers_an_answer_or_resubmits(job, check, stage):
    e = record()
    with dispatch.attached(job.directory):
        dispatch.mark(e, "sending")
        if stage not in ("sending", "waiting"):
            e["request_id"] = "turn"
        if stage == "terminal":
            e["turn_status"] = "completed"
        if stage != "sending":
            dispatch.mark(e, stage)
    Fusion(None).recover()
    s = workflow.load(job.identifier, True)
    assert s["status"] == "interrupted" and s["decision"] == "inconclusive"
    audit = s["model_interruption"]
    assert audit["replayed"] is False
    assert audit["unknown"] == (
        [] if stage in ("terminal", "rejected") else [e["call_id"]]
    )
    assert check["review"](job.directory / "evidence.zip")["verified"] is False
    for i in range(5):
        altered = deepcopy(s)
        log = altered["model_interruption"]
        if i == 0:
            log["replayed"] = True
        if i == 1:
            log["records"][0]["job"] = "a" * 32
        if i == 2:
            log["records"].append(log["records"][0])
        if i == 3:
            log["records"][0]["answer"] = "tampered"
        if i == 4:
            log["unknown"].append("wrong")
        with pytest.raises(ValueError):
            check["verify_interrupted_dispatch"](altered)
    Fusion(None).recover()
    assert workflow.load(job.identifier, True) == s


def test_no_send_if_checkpoint_fails(job, monkeypatch):
    def fail(*args):
        raise OSError("disk")

    x = sol.Exchange(Script(), record())
    monkeypatch.setattr(store, "write_json", fail)
    with dispatch.attached(job.directory), pytest.raises(OSError):
        asyncio.run(x.rpc("turn/start", {}))
    assert not x.entry.get("request_sent") and not x.proc.writes


@pytest.mark.parametrize(
    "idle,overall,reason", [(0.02, 1, "no_progress"), (1, 0.02, "total")]
)
def test_timeout_never_redispatches_after_acceptance(
    job, monkeypatch, idle, overall, reason
):
    e = record()
    pipe = Script(dict(id=1, result=dict(turn=dict(id="turn"))))
    monkeypatch.setattr(sol, "REQUEST_SECONDS", overall)
    monkeypatch.setattr(sol, "IDLE_SECONDS", idle)

    async def stuck(env, entry, row, prompt, shape):
        x = sol.Exchange(pipe, entry)
        x.thread = e["thread_id"]
        await x.finish(await x.rpc("turn/start", {}))

    monkeypatch.setattr(sol, "exchange", stuck)
    with dispatch.attached(job.directory), pytest.raises(TimeoutError):
        asyncio.run(sol.generate("n", "t", {}, RecoveryChoice, e))
    assert (
        e["request_sent"]
        and e["timeout_reason"] == reason
        and e["outcome"] == "unknown"
    )
    assert len(pipe.writes) == 1 and len(e["connections"]) == 1
    assert dispatch.read(job.directory)[0]["stage"] == "unknown"


def test_isolated_parallel_jobs_never_share_checkpoints(job):
    other = workflow.Job(job.req, None)

    async def assign(j):
        e = record()
        with dispatch.attached(j.directory):
            dispatch.mark(e, "sending")
            await asyncio.sleep(0)
            dispatch.mark(e, "waiting")
        return e

    async def invoke():
        return await asyncio.gather(assign(job), assign(other))

    results = asyncio.run(invoke())
    for e, j in zip(results, (job, other), strict=True):
        [r] = dispatch.read(j.directory)
        assert r["call_id"] == e["call_id"] and r["job"] == j.identifier


def test_corrupt_checkpoint_is_not_a_result(job):
    folder = job.directory / "dispatch"
    folder.mkdir()
    (folder / ("a" * 32 + ".json")).write_text("[]")
    Fusion(None).recover()
    result = workflow.load(job.identifier, True)
    assert result["decision"] == "inconclusive" and "model_interruption" not in result
    assert any(g["source"] == "model" for g in result["gaps"])
