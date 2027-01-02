"""Exercise the real workspace construction and offline reviewer. All I/O is synthetic."""
from pathlib import Path
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import native, native_progress, runtime_observation
from yanzhen.verifyagent import source_runner

REVIEW = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           "skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
PROJECT = {"id": "a" * 32, "source_sha256": "b" * 64,
           "runners": {"pytest": "sha256:" + "c" * 64}, "pytest_options": []}


@pytest.fixture
def worker(monkeypatch):
    log = []
    env = SimpleNamespace(total=str(10 << 30).encode(), code=0, log=log, events=[4, 4],
                          usage=f"{5632 << 20}\n{3500 << 20}\n".encode())

    def fake(*args, **kwargs):
        log.append(args)
        raw = b""
        if args[0] == "info":
            raw = env.total
        elif args[-1] == "/sys/fs/cgroup/memory.events":
            value = env.events.pop(0)
            if value is not None:
                raw = f"oom_kill {value}\nmax 42\n".encode()
        elif args[-1] == "/sys/fs/cgroup/memory.peak":
            raw = env.usage
        elif "cat /tmp/result.xml" in args[-1]:
            raw = b'<testsuite tests="1" name="pytest"><testcase name="ok"/></testsuite>'
        elif "tail" in args:
            raw = b"1 passed\n"
        return SimpleNamespace(stdout=raw, returncode=0)

    def run(container, *args, **kwargs):
        log.append(("pytest-exec", container))
        return SimpleNamespace(returncode=env.code)

    monkeypatch.setattr(native, "copy_snapshot", lambda *a: None)
    monkeypatch.setattr(native, "docker", fake)
    monkeypatch.setattr(source_runner, "docker", fake)
    monkeypatch.setattr(native_progress, "execute", run)
    monkeypatch.setattr(native_progress, "completed", lambda container: 34761)
    return env


def verify(task):
    REVIEW["verify_build_transfer"]([dict(id="native-pytest", **task)], {"project": PROJECT}, None)


@pytest.mark.parametrize("total,limit", [(10 << 30, 5632), (6 << 30, 3379), (4 << 30, 2750),
                                          (2 << 30, 1536), (32 << 30, 6656), (None, 2750)])
def test_workspace_budget_and_success(worker, total, limit):
    worker.total = str(total).encode()
    worker.usage = f"{limit << 20}\n65536\n".encode()
    report = native.execute(PROJECT, "pytest")
    assert report["complete"]
    rec = report["pytest_execution"]
    assert rec["budget"] == dict(engine_bytes=total, memory_mib=limit, tmpfs_mib=1800)
    assert rec["usage"] == {"limit_bytes": limit << 20, "peak_bytes": 65536}
    assert rec["resources"]["oom_kill_delta"] == 0
    [command] = [row for row in worker.log if row[0] == "run"]
    assert {"--network=none", "--read-only", f"--memory={limit}m", f"--pids-limit={max(256,limit//2)}",
            "/tmp:rw,exec,nosuid,nodev,size=1800m,mode=1777"} <= set(command)
    assert sum(arg.startswith("--memory=") for arg in command) == 1
    assert sum(row[0] == "pytest-exec" for row in worker.log) == 1
    verify(dict(state="completed", report=report))


@pytest.mark.parametrize("code,events,delta", [(137, [2, 3], 1), (-9, [4, 4], 0),
                                                (137, [None, 1], None), (137, [2, 1], None),
                                                (0, [1, 2], 1), (1, [0, 2], 2)])
def test_worker_interruption_is_not_a_defect(worker, code, events, delta):
    worker.code = code
    worker.events = events
    with pytest.raises(runtime_observation.SuiteInterrupted) as exc:
        native.execute(PROJECT, "pytest")
    stop = exc.value.evidence
    assert stop["resources"].get("oom_kill_delta") == delta
    assert ("内存耗尽" in str(exc.value)) == bool(delta)
    assert stop["observed_progress"] == 34761 and stop["exit_code"] == code
    assert not any("cat /tmp/result.xml" in row[-1] for row in worker.log)
    assert worker.log[-1][0] == "rm"
    task = dict(state="blocked", interruption="process_killed", termination=stop)
    verify(task)
    stop["resources"] = dict(source="cgroup-v2", state="unavailable")
    if delta is not None:
        with pytest.raises(ValueError):
            verify(task)


@pytest.mark.parametrize("field", ["memory_mib", "engine_bytes", "tmpfs_mib", "limit_bytes",
                                    "peak_bytes", "oom_kill_delta"])
def test_offline_reviewer_rejects_inconsistent_resource_facts(worker, field):
    report = native.execute(PROJECT, "pytest")
    rec = report["pytest_execution"]
    next(d for d in (rec["budget"], rec["usage"], rec["resources"]) if field in d)[field] = -1
    with pytest.raises(ValueError):
        verify(dict(state="completed", report=report))


@pytest.mark.parametrize("usage", [b"", b"max\n212\n", b"-1\n2048", b"1234\n", b"1\n2\n3\n"])
def test_unavailable_peak_never_fabricated(worker, usage):
    worker.usage = usage
    report = native.execute(PROJECT, "pytest")
    assert report["pytest_execution"]["usage"] is None
    verify(dict(state="completed", report=report))


def test_wrong_workspace_rejected_before_start(worker, tmp_path):
    for overrides in [dict(long_tests=False), dict(node_compile=True), dict(pytest_events=None),
                      dict(large_build=True), dict(pytest_budget={"memory_mib": 4800})]:
        options = dict(compile_tools=True, long_tests=True, pytest_budget={}, pytest_events=tmp_path)
        with pytest.raises(ValueError), source_runner.workspace(tmp_path, "image", **(options | overrides)):
            pytest.fail("worker must not be launched")
    assert not worker.log


def test_process_exhaustion_cannot_yield_findings(monkeypatch):
    monkeypatch.setattr(native_progress,'milestone',lambda c:dict(completed=703))
    monkeypatch.setattr(native_progress,'task_pressure',lambda c:19)
    proc=SimpleNamespace(wait=lambda **kw:0)
    with pytest.raises(native_progress.TaskPressure) as outcome:
        native_progress.supervise(proc,'guest',idle=90,track=True)
    task=dict(state='blocked',interruption='task_pressure',task_pressure=outcome.value.evidence)
    verify(task)
    assert task['task_pressure']['completed']==703
    for patch in [dict(state='completed'),dict(report={'complete':True}),dict(task_pressure=dict(task['task_pressure'],events=0))]:
        with pytest.raises(ValueError):
            verify(dict(task,**patch))


@pytest.mark.parametrize("stdout, expected",[(b"max 7\n",7),(b"max 0\n",0),(b"max 12\nmax 0\n",None),(b"total 9\n",None)])
def test_process_monitor_checked(monkeypatch,stdout,expected):
    monkeypatch.setattr(native_progress,'docker',lambda *args,**kwargs:SimpleNamespace(stdout=stdout,returncode=0))
    assert native_progress.task_pressure('box')==expected


def test_pytest_pressure_replay_is_bound_to_original_order(worker, monkeypatch):
    from copy import deepcopy
    import hashlib
    from yanzhen.acceptanything import pytest_recovery

    ids = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(5)]
    manifest = dict(total=len(ids), digest=hashlib.sha256("".join(ids).encode()).hexdigest())
    attempts = []
    def pressure():
        event = native_progress.TaskPressure(4, 17)
        event.evidence.update(source_sha256=PROJECT["source_sha256"], collection=manifest)
        return event

    base = native.execute(PROJECT, "pytest")
    def replay(*args, pytest_interval=None, **kw):
        attempts.append(pytest_interval)
        if pytest_interval is None or pytest_interval[:2] == (2, 4):
            raise pressure()
        start, stop, fingerprint = pytest_interval
        assert fingerprint == manifest["digest"]
        row = deepcopy(base)
        row["interval_ids"] = ids[start:stop]
        row["tests"] = [dict(row["tests"][0], id=ids[n]) for n in range(start,stop)]
        if start == 0:
            row["subtests"] = {"passed": 4}
            row["junit_total"] = len(row["tests"]) + 4
        if start == 3:
            row["tests"][0]["status"] = "failed"
            row["exit_code"] = 1
        return row
    monkeypatch.setattr(native, "_execute", replay)
    result = native.execute(PROJECT, "pytest")
    assert not result["complete"] and result["metrics"]["tests.failed"] == 1
    assert result["junit_total"] == 9
    REVIEW["verify_pytest_totals"](result)
    assert [v[:2] for v in attempts[1:]] == [(0,2),(2,4),(2,3),(3,4),(4,5)]
    verify(dict(state="completed", report=result))
    for modify in [
        lambda r: r.update(complete=True),
        lambda r: r["pytest_recovery"]["first"].update(events=0),
        lambda r: r["pytest_recovery"]["first"].update(source_sha256="0"*64),
        lambda r: r["pytest_recovery"]["steps"].pop(1),
        lambda r: r["pytest_recovery"]["steps"][0].update(ids=[ids[0],ids[0]]),
        lambda r: r["pytest_recovery"]["steps"][0].update(start=1),
        lambda r: r["tests"][3].update(status="passed"),
        lambda r: r.update(junit_sha256="7"*64),
        lambda r: r.update(exit_code=0),
    ]:
        altered = deepcopy(result)
        modify(altered)
        with pytest.raises(ValueError):
            verify(dict(state="completed", report=altered))
    def unchanged(interval):
        raise pressure()
    with pytest.raises(native_progress.TaskPressure):
        pytest_recovery.recover(pressure(), unchanged)

    def swapped(interval):
        row=replay(pytest_interval=interval)
        row["interval_ids"].reverse()
        return row
    with pytest.raises(ValueError,match='清单'):
        pytest_recovery.recover(pressure(), swapped)


def test_vitest_heartbeat_counts_new_terminals_only(tmp_path):
    import json
    import subprocess
    import shutil

    if not shutil.which("node"):
        pytest.skip("Node unavailable")
    script=Path(__file__).resolve().parents[1]/"scripts/fusion-runner/vitest-progress.mjs"
    (tmp_path/"progress.mjs").write_text(script.read_text().replace("/tmp/","./"))
    result=subprocess.run(["node","--input-type=module","-e","""
    import Reporter from './progress.mjs'
    import { readFileSync } from 'node:fs'
    const tick=()=>readFileSync('yz-progress','utf8')
    const r=new Reporter(), out=[]
    r.onTaskUpdate([['a',{state:'pass'}],['b',{state:'run'}]])
    out.push(tick())
    r.onTestCaseResult({id:'a'})
    out.push(tick())
    r.onTaskUpdate([['b',{state:'fail'}],['c',{state:'skip'}]])
    out.push(tick())
    console.log(JSON.stringify(out))
    """],cwd=tmp_path,capture_output=True,text=True,check=True)
    assert json.loads(result.stdout)==["1","1","3"]
