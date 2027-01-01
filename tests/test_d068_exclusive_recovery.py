"""One local writer owns all recovery and shutdown actions for a store."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from yanzhen import store
from yanzhen.acceptanything import workflow
from yanzhen.acceptanything.api import Fusion
from yanzhen.app import create_app
from yanzhen.jobs import RunManager
from yanzhen.verifyagent.service import VerifyService


def test_new_instance_does_not_interpret_a_live_job_as_interrupted(monkeypatch):
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    app = create_app()
    with TestClient(app) as owner:
        job = workflow.Job(
            workflow.Submission(
                repository="https://github.com/example/records", authorized=True
            ),
            None,
        )
        workflow.save(job.state)
        running = (job.directory / "state.json").read_bytes()
        assert (
            owner.get("/api/fusion/jobs/" + job.identifier).json()["status"]
            == "running"
        )
        with (
            pytest.raises(RuntimeError, match="YZ_ARTIFACTS_DIR"),
            TestClient(create_app()),
        ):
            pytest.fail("competing writer started")
        assert (job.directory / "state.json").read_bytes() == running
        assert not (job.directory / "evidence.zip").exists()
    with TestClient(create_app()) as recovered:
        row = recovered.get("/api/fusion/jobs/" + job.identifier).json()
        assert row["status"] == "interrupted" and row["decision"] == "inconclusive"


def test_lock_outlives_recovery_and_cleanup_even_on_startup_error(monkeypatch):
    actions = []

    def during(stage):
        with pytest.raises(RuntimeError, match="已有工作台"), store.service_owner():
            pytest.fail("lost ownership")
        actions.append(stage)

    def expire(_):
        during("recover")
        raise ValueError("corrupt history")

    async def cleanup(_):
        during("cleanup")
        raise RuntimeError("cleanup error")

    async def close(_):
        during("close")

    async def stop(_):
        during("stop")

    monkeypatch.setattr(RunManager, "recover", expire)
    monkeypatch.setattr(Fusion, "close", cleanup)
    monkeypatch.setattr(VerifyService, "close", close)
    monkeypatch.setattr(RunManager, "shutdown", stop)
    with pytest.raises(RuntimeError, match="cleanup error"), TestClient(create_app()):
        pytest.fail("started with failed recovery")
    assert actions == ["recover", "cleanup", "close", "stop"]
    with store.service_owner():
        pass


def test_crashed_writer_yields_kernel_lock(tmp_path):
    parent = Path(__file__).resolve().parents[1]
    program = (
        "from yanzhen import store\nimport sys\nwith store.service_owner():\n"
        " print('ready',flush=True)\n sys.stdin.read()\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", program],
        cwd=parent,
        env={**os.environ, "YZ_ARTIFACTS_DIR": str(tmp_path)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout.readline().strip() == "ready"
        with pytest.raises(RuntimeError, match="已有工作台"), store.service_owner():
            pytest.fail("writer lock bypassed")
    finally:
        child.kill()
        child.communicate(timeout=15)
    assert (tmp_path / ".workbench.lock").exists()
    with store.service_owner():
        pass


@pytest.mark.skipif(
    os.name == "nt", reason="Creating junctions may need different user rights"
)
def test_different_root_can_run_independently_but_symlink_is_not_a_new_store(
    tmp_path, monkeypatch
):
    first = tmp_path / "first"
    other = tmp_path / "other"
    monkeypatch.setattr(store, "ARTIFACTS", first)
    with store.service_owner():
        alias = tmp_path / "alias"
        alias.symlink_to(first, target_is_directory=True)
        monkeypatch.setattr(store, "ARTIFACTS", alias)
        with pytest.raises(RuntimeError, match="已有工作台"), store.service_owner():
            pytest.fail("alias bypassed ownership")
        monkeypatch.setattr(store, "ARTIFACTS", other)
        with store.service_owner():
            assert (other / ".workbench.lock").exists()
