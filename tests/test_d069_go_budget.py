"""Go resource envelopes, no service, container or network access."""

import hashlib
import io
import json
import runpy
import subprocess
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import go_accounting, native, native_progress
from yanzhen.verifyagent import go_budget, source_runner

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
FRESH = ["go", "test", "-p=1", "-count=1", "-json", "-mod=readonly", "./..."]
OLD = [arg for arg in FRESH if arg != "-count=1"]
IMAGE = "sha256:" + "9" * 64
PROJECT = {"id": "a" * 32, "source_sha256": "0" * 64, "runners": {"go-test": IMAGE}}
PLAN = {
    "go_event_contract": "terminal-v2",
    "go_execution_protocol": "go-native/v1",
    "project": PROJECT,
}


def review(report, plan=PLAN, runner="go-test"):
    task = dict(
        id="native-" + runner,
        report_ref="native.json",
        state="completed",
        report=report,
    )
    return REVIEW["reviewed_go_counts"]([task], plan)


def output(ok):
    events = [("p", "start", None), ("p", "run", "TestFirst")]
    if ok:
        events += [("p", "pass", "TestFirst"), ("p", "pass", None)]
    else:
        events += [
            ("p", "fail", "TestFirst"),
            ("p", "fail", None),
            ("q", "start", None),
            ("q", "run", "TestLast"),
            ("q", "pass", "TestLast"),
        ]
    return b"".join(
        json.dumps({"Action": a, "Package": p, **({"Test": t} if t else {})}).encode()
        + b"\n"
        for p, a, t in events
    )


def emulate(monkeypatch, total, *, ok=True, timeout=False, broken_pipe=False):
    calls = []
    kills = iter([1, 1 if ok else 2])
    raw = output(ok)
    err = b"private-text" * 20000

    def operation(*args, **kwargs):
        calls.append(args)
        data = b""
        if args[0] == "info":
            if total is None:
                raise ValueError("unavailable")
            data = str(total).encode()
        elif args[0] == "exec" and args[-1] == "/sys/fs/cgroup/memory.events":
            data = f"oom_kill {next(kills)}\n".encode()
        elif args[0] == "exec" and "memory.peak" in args[-1]:
            data = b"1000\n2000\n30\n"
        elif args[0] == "inspect":
            data = f"{args[-1]} none true true".encode()
        return NS(returncode=0, stdout=data)

    class Process:
        returncode = None if timeout else 0 if ok else 137

        def __init__(self, argv, stdout, stderr, **kwargs):
            calls.append(argv)
            stdout.write(raw)
            stdout.flush()
            assert stderr == subprocess.PIPE
            self.stderr = io.BytesIO(err)
            if broken_pipe:
                self.stderr.close()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, timeout=None):
            if self.returncode is None:
                raise subprocess.TimeoutExpired("wait", timeout)
            return self.returncode

        def kill(self):
            self.returncode = -9

        def poll(self):
            return self.returncode

    monkeypatch.setattr(source_runner, "docker", operation)
    monkeypatch.setattr(native_progress, "docker", operation)
    monkeypatch.setattr(native, "docker", operation)
    monkeypatch.setattr(native, "copy_snapshot", lambda *_: None)
    monkeypatch.setattr(native_progress.subprocess, "Popen", Process)
    if timeout:
        times = iter([0, 5, 610, 615])
        monkeypatch.setattr(native_progress, "time", NS(monotonic=lambda: next(times)))
        monkeypatch.setattr(native_progress, "go_compile_units", lambda *_: 0)
    return calls, raw, err


@pytest.mark.parametrize(
    "total,expected",
    [
        (None, 5000),
        ("not a number", 5000),
        (16 << 30, 5000),
        (9349451776, 5000),
        (6 << 30, 4096),
        (4 << 30, 2048),
        (2049 << 20, 1025),
    ],
)
def test_execute_whole_suite_once_with_bounded_workspace(monkeypatch, total, expected):
    calls, raw, err = emulate(monkeypatch, total)
    report = native.execute(PROJECT, "go-test")
    (run,) = [c for c in calls if c[0] == "run"]
    (execute,) = [c for c in calls if c[0] == "docker"]
    tmpfs = expected * 76 // 100
    assert {
        "--read-only",
        "--network=none",
        "--pull=never",
        "--cap-drop=ALL",
        f"--memory={expected}m",
        "--cpus=2",
        "--tmpfs",
        f"/tmp:rw,exec,nosuid,nodev,size={tmpfs}m,mode=1777",
    } <= set(run)
    assert not any(s.startswith("type=volume") for s in run)
    assert len([s for s in run if s.startswith("--memory=")]) == 1
    assert execute[-len(FRESH) :] == FRESH
    assert f"GOMEMLIMIT={(expected - tmpfs) * 3 // 4}MiB" in execute
    assert f"GOMAXPROCS={2 if expected >= 4096 else 1}" in execute
    assert go_accounting.closed(report) and review(report)["test_terminals"] == 1
    proof = report["go_execution"]
    scopes = REVIEW["reviewed_go_scopes"]([{"id": "native-go-test", "report": report}])
    assert scopes["go_review"][0]["execution"] == proof
    assert report["output_sha256"] == hashlib.sha256(raw).hexdigest()
    assert proof["stdout_bytes"] == len(raw) and proof["stderr_bytes"] == len(err)
    assert proof["stderr_sha256"] == hashlib.sha256(err).hexdigest()
    assert "private-text" not in json.dumps(report)
    for key in ("memory_before", "memory_after"):
        assert proof[key] == dict(
            current_bytes=1000, peak_bytes=2000, tmp_used_bytes=30720
        )
    assert calls[-1][0:3] == ("rm", "-f", "-v")


@pytest.mark.parametrize("timeout", [False, True])
def test_no_retry_or_lost_failures_after_oom(monkeypatch, timeout):
    calls, raw, _ = emulate(monkeypatch, 8 << 30, ok=False, timeout=timeout)
    report = native.execute(PROJECT, "go-test")
    assert len([c for c in calls if c[0] == "docker"]) == 1
    assert report["exit_code"] == (None if timeout else 137)
    assert report["event_index"]["timed_out"] is timeout
    assert not report["complete"] and not go_accounting.closed(report)
    assert [t["status"] for t in report["tests"]] == ["failed", "passed"]
    assert report["metrics"]["tests.failed"] == 1
    assert report["go_execution"]["stdout_bytes"] == len(raw)
    counts = review(report)
    assert counts["observed_oom_kills"] == counts["missing_package_terminals"] == 1
    assert counts["missing_test_terminals"] == 0


def test_linked_service_keeps_its_allowance(monkeypatch, tmp_path):
    calls, _, _ = emulate(monkeypatch, 8 << 30)
    envelope = {}
    with source_runner.workspace(
        tmp_path,
        IMAGE,
        compile_tools=True,
        go_compile=True,
        long_tests=True,
        go_budget=envelope,
        loopback="a" * 64,
    ):
        pass
    assert envelope["linked"] is True
    assert envelope["memory_mib"] == 8192 - 3800 - 2048
    assert envelope["gomaxprocs"] == 1
    assert "--network=container:" + "a" * 64 in next(c for c in calls if c[0] == "run")
    with pytest.raises(ValueError):
        go_budget.plan(4 << 30, True)
    report = native.execute(PROJECT, "go-test")
    report["go_execution"]["budget"] = envelope
    report["accounting_sha256"] = go_accounting.commitment(report)
    with pytest.raises(ValueError):
        review(report)
    key = "go-module-" + "9" * 16
    project = dict(
        runners={key: IMAGE},
        go_modules={key: {}},
        local_suites={key: {"mode": "go-ci"}},
    )
    assert review(report, dict(PLAN, project=project), key)["suites"] == 1


@pytest.mark.parametrize(
    "override",
    [
        {"long_tests": False},
        {"node_compile": True},
        {"go_compile": False},
        {"compile_tools": False},
        {"large_build": True},
        {"watch_build": True},
        {"go_budget": {"memory_mib": 99999}},
        {"shared": ("cache",)},
        {"private_network": "net"},
        {"build_cache": "mounted"},
        {"pytest_events": "fake"},
        {"php_events": True},
        {"webpack_budget": {}},
    ],
)
def test_no_budget_injection(monkeypatch, tmp_path, override):
    monkeypatch.setattr(
        source_runner, "docker", lambda *a, **kw: pytest.fail("unexpected runner")
    )
    args = dict(go_budget={}, compile_tools=True, go_compile=True, long_tests=True)
    with (
        pytest.raises(ValueError),
        source_runner.workspace(tmp_path, IMAGE, **{**args, **override}),
    ):
        pytest.fail("unexpected workspace")


@pytest.mark.parametrize(
    "stdout", [b"", b"not a number", b"10\n10\n", b"1\n-20\n5", b"12\n3\n2\n0"]
)
def test_missing_telemetry_stays_unknown(monkeypatch, stdout):
    monkeypatch.setattr(
        native_progress, "docker", lambda *a, **kw: NS(stdout=stdout, returncode=0)
    )
    assert native_progress.go_memory_sample("suite") is None


def test_legacy_and_fresh_are_not_interchangeable(monkeypatch):
    emulate(monkeypatch, 8 << 30)
    fresh = native.execute(PROJECT, "go-test")
    legacy = native.go_report(output(True), 0, OLD, IMAGE)
    old_plan = {k: v for k, v in PLAN.items() if k != "go_execution_protocol"}
    assert review(legacy, old_plan)["suites"] == 1
    with pytest.raises(ValueError):
        review(fresh, old_plan)
    with pytest.raises(ValueError):
        review(legacy)
    for path, value in [
        (["command"], OLD),
        (["command"], FRESH[:-1] + ["-run=TestOne", "./..."]),
        (["go_execution", "protocol"], "unknown"),
        (["go_execution", "budget", "gomaxprocs"], True),
        (["go_execution", "budget", "memory_mib"], 65536),
        (["go_execution", "budget", "tmpfs_mib"], 3801),
        (["go_execution", "budget", "engine_bytes"], False),
        (["go_execution", "budget", "gomemlimit_mib"], 1400),
        (["go_execution", "memory_after", "peak_bytes"], True),
        (["go_execution", "memory_before", "tmp_used_bytes"], -1),
        (["go_execution", "stdout_bytes"], 0),
        (["go_execution", "stderr_bytes"], 0),
        (["go_execution", "stderr_sha256"], "wrong"),
    ]:
        altered = deepcopy(fresh)
        sub = altered
        for k in path[:-1]:
            sub = sub[k]
        sub[path[-1]] = value
        altered["accounting_sha256"] = go_accounting.commitment(altered)
        assert not go_accounting.closed(altered)
        with pytest.raises(ValueError):
            review(altered)
    fresh["go_execution"]["stderr_bytes"] += 1
    assert not go_accounting.closed(fresh)
    with pytest.raises(ValueError):
        review(fresh)


def test_diagnostic_read_failure_keeps_partial_results(monkeypatch):
    emulate(monkeypatch, 8 << 30, ok=False, broken_pipe=True)
    report = native.execute(PROJECT, "go-test")
    proof = report["go_execution"]
    assert proof["stderr_bytes"] is None and proof["stderr_sha256"] is None
    assert report["metrics"]["tests.failed"] == 1
    assert review(report)["missing_package_terminals"] == 1
    proof["stderr_bytes"] = 0
    report["accounting_sha256"] = go_accounting.commitment(report)
    with pytest.raises(ValueError):
        review(report)
