"""No unobserved outcome or stale prior approval may be silently replayed on restart."""

import asyncio
from copy import deepcopy
import errno
import json
from pathlib import Path
import runpy

import pytest

from yanzhen import store
from yanzhen.acceptanything import bridge, workflow, interruption
from yanzhen.acceptanything.api import Fusion
from yanzhen.verifyagent.schema import digest, now


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    j = workflow.Job(
        workflow.Submission(
            repository="https://github.com/organization/example", authorized=True
        ),
        None,
    )
    s = j.state
    plan = dict(input=s["input"], automation=s["automation"])
    s.update(
        plan=plan,
        digest=digest(plan),
        approval={"digest": digest(plan), "approved": True},
        workflow_state="RUNNING",
        stages=[{"name": "business", "status": "running"}],
        pilot={
            "steps": [
                {"status": "dispatched", "call": 3},
                {"status": "thinking", "call": 4},
            ]
        },
        transfer_results=[dict(events=[dict(method="POST", state="pending")])],
        host_slot=dict(state="active"),
        integrity=True,
    )
    workflow.save(s)
    return j


def reviewer():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


@pytest.mark.parametrize("by_restart", [True, False])
def test_interrupted_post_approval_is_reviewable_without_replay(job, by_restart):
    async def cancel():
        raise asyncio.CancelledError

    if by_restart:
        Fusion(None).recover()
    else:
        job.execute = cancel
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(job.work())
    s = workflow.load(job.identifier, True)
    assert (
        s["integrity"] is False
        and s["host_slot"]["state"] == s["status"] == "interrupted"
    )
    assert s["decision"] == s["project_decision"] == "inconclusive"
    assert s["stages"][-1]["status"] == "interrupted"
    assert s["interruption"]["pending"] == [
        "/pilot/steps/0",
        "/pilot/steps/1",
        "/transfer_results/0/events/0",
    ]
    path = job.directory / "evidence.zip"
    result = reviewer()["review"](path)
    assert result["pending"] == 3 and result["verified"] is False
    Fusion(None).recover()
    assert s == workflow.load(job.identifier, True)
    manifest = bridge.read_archive(path)
    for change in (
        lambda x: x["interruption"].update(pending=[]),
        lambda x: x["interruption"].update(replayed=True),
        lambda x: x.update(decision="allow"),
        lambda x: x.update(project_decision="reject"),
        lambda x: x["approval"].update(digest="b" * 64),
        lambda x: x["plan"].update(added="after"),
        lambda x: x["stages"][0].update(status="running"),
    ):
        forged = deepcopy(s)
        change(forged)
        with pytest.raises(ValueError):
            reviewer()["review_interruption"](manifest, forged)
    path.write_bytes(b"damaged")
    with pytest.raises(ValueError):
        workflow.load(job.identifier, True)


def test_commit_window_and_orphan_do_not_rebuild_evidence(job):
    original = deepcopy(job.state)
    s = job.state
    s.update(status="interrupted", finished=now())
    interruption.record(s)
    expected = bridge.seal(job.directory, s)
    Fusion(None).recover()
    assert workflow.load(job.identifier, True)["sha256"] == expected
    workflow.save(original)
    intent = job.directory / "seal-intent.json"
    intent.write_text("{}")
    archive = job.directory / "evidence.zip"
    saved = archive.read_bytes()
    Fusion(None).recover()
    recovered = workflow.load(job.identifier)
    assert (
        recovered["status"] == "interrupted" and recovered["decision"] == "inconclusive"
    )
    assert recovered["gaps"][-1]["source"] == "seal" and not recovered.get("sha256")
    assert archive.read_bytes() == saved


@pytest.mark.parametrize("failure", [errno.ENFILE, errno.EMFILE, errno.ENOSPC])
def test_atomic_state_file_recovers_only_from_transient_descriptor_pressure(
    monkeypatch, tmp_path, failure
):
    dest = tmp_path / "state.json"
    store.write_json(dest, {"counter": 0})
    old = Path.write_text
    attempts = []

    def pressured(self, *args, **kwargs):
        attempts.append(self.name)
        if len(attempts) == 1:
            raise OSError(failure, "file unavailable")
        return old(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", pressured)
    if failure == errno.ENOSPC:
        with pytest.raises(OSError):
            store.write_json(dest, {"counter": 1})
        assert json.loads(dest.read_text()) == {"counter": 0} and len(attempts) == 1
    else:
        store.write_json(dest, {"counter": 1})
        assert json.loads(dest.read_text()) == {"counter": 1} and len(attempts) == 2
