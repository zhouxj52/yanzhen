"""Live events are per-run, advisory and excluded from frozen evidence."""

import asyncio
import json
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import api, native_activity, native_progress, workflow


def test_weak_counts_are_not_success_and_do_not_renew_stalls(monkeypatch):
    times = iter(("start", "one", "two", "three"))
    monkeypatch.setattr(native_activity, "now", lambda: next(times))
    job = NS()
    with native_activity.observing(job, "go-test", 1, 2) as v:
        native_activity.publish("go_events", compilation=3, finished=4)
        read = v.snapshot()
        read["finished"] = 42
        native_activity.publish("go_events", compilation=1, finished=4)
        assert v.snapshot()["advanced"] == "one" and v.snapshot()["sampled"] == "two"
        native_activity.publish("go_events", compilation=2, finished=6)
        assert v.snapshot() == {
            "runner": "go-test",
            "index": 1,
            "total": 2,
            "started": "start",
            "channel": "go_events",
            "sampled": "three",
            "advanced": "three",
            "compilation": 3,
            "finished": 6,
        }
    assert job.native_activity is None


@pytest.mark.parametrize("bad", [True, None, -1, 1.5, 2**53, "2", "Test Failed"])
def test_reports_only_safe_integer_counters(bad):
    v = native_activity.Activity("unittest", 1, 1)
    saved = v.snapshot()
    v.update("test_events", finished=bad)
    v.update("test_events", session=2)
    v.update("not_a_channel", finished=10)
    assert v.snapshot() == saved


def test_live_data_is_local_to_the_current_runner_and_does_not_revive_a_finished_job(
    monkeypatch,
):
    jobs = [NS(model_activity={}) for i in range(2)]
    active = api.Fusion(NS(active={}))
    endpoint = next(r.endpoint for r in active.router().routes if r.name == "detail")
    states = {
        str(i): {"id": str(i), "status": "running", "native": []} for i in range(2)
    }
    monkeypatch.setattr(api, "load", lambda key, *_: dict(states[key]))
    for i, job in enumerate(jobs):
        active.jobs[str(i)] = (job, None)

    async def worker(i):
        key = str(i)
        with native_activity.observing(jobs[i], "php", 1, 1):
            await asyncio.to_thread(
                native_activity.publish, "test_events", finished=i + 1
            )
            row = await endpoint(key)
            assert row["native_activity"]["finished"] == i + 1 and row["native"] == []
            assert "native_activity" not in states[key]
            states[key]["status"] = "blocked"
            assert "native_activity" not in await endpoint(key)
        assert jobs[i].native_activity is None

    async def run():
        await asyncio.gather(worker(0), worker(1))

    asyncio.run(run())


def test_timeout_cleans_activity_and_preserves_partial_count(monkeypatch):
    def wait(timeout):
        raise native_progress.subprocess.TimeoutExpired("docker", timeout)

    clock = iter([0, 15, 30, 45])
    monkeypatch.setattr(native_progress, "time", NS(monotonic=lambda: next(clock)))
    monkeypatch.setattr(native_progress, "completed", lambda _: 8)
    job = NS()
    with (
        pytest.raises(native_progress.subprocess.TimeoutExpired) as err,
        native_activity.observing(job, "phpunit", 1, 1) as v,
    ):
        native_progress.supervise(NS(wait=wait), "temporary", idle=30)
    assert v.snapshot()["finished"] == err.value.completed_tests == 8
    assert job.native_activity is None
    assert err.value.elapsed == 45


def test_native_runner_saves_only_results(monkeypatch, tmp_path):
    job = object.__new__(workflow.Job)
    job.auto = False
    job.directory = tmp_path
    job.project = {"runners": {"first": {}, "second": {}}}
    job.req = NS(external_keys=[])
    job.state = {"id": "1" * 32, "native": [], "gaps": []}
    views = []

    def run(_, runner, __):
        native_activity.publish("test_events", finished=45)
        views.append(job.native_activity.snapshot())
        if runner == "first":
            raise ValueError("test setup failed")
        return {"complete": True, "tests": []}

    monkeypatch.setattr(workflow.native, "execute", run)
    monkeypatch.setattr(workflow, "save", lambda _: None)
    asyncio.run(job.native())
    assert job.native_activity is None and "native_activity" not in job.state
    assert [(v["index"], v["total"], v["runner"]) for v in views] == [
        (1, 2, "first"),
        (2, 2, "second"),
    ]
    assert [item["state"] for item in job.state["native"]] == ["blocked", "completed"]
    assert json.loads((tmp_path / "native.json").read_bytes()) == {
        "tasks": job.state["native"]
    }


def test_go_ci_consumers_receive_current_assets_but_independent_suites_do_not(monkeypatch, tmp_path):
    job = object.__new__(workflow.Job)
    job.auto = False
    job.directory = tmp_path
    job.project = {
        "runners": {"go-test": "one", "integrated": "two", "standalone": "three", "node": "four"},
        "go_modules": {"integrated": {}, "standalone": {}},
        "local_suites": {"integrated": {"mode": "go-ci"}},
    }
    job.req = NS(external_keys=[])
    job.sandbox = NS(root=tmp_path, info={"static_builds": [{}], "embedded": {"directory": "web/dist"}})
    job.state = {"id": "1" * 32, "native": [], "gaps": []}
    supplied = {}

    def execute(project, runner, external, assets=None):
        supplied[runner] = assets
        return {"complete": True, "tests": []}

    monkeypatch.setattr(workflow.native, "execute", execute)
    monkeypatch.setattr(workflow, "save", lambda _: None)
    asyncio.run(job.native())
    assert not job.state["gaps"]
    assert supplied == {
        "go-test": (tmp_path, job.sandbox.info),
        "integrated": (tmp_path, job.sandbox.info),
        "standalone": None,
        "node": None,
    }
