"""Offline Go accounting. Never start Docker, a listener, a model, or a target checkout."""

import asyncio
import hashlib
import json
import runpy
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import (
    bridge,
    gates,
    go_accounting,
    native,
    native_activity,
    native_progress,
    results,
    runtime_observation,
    workflow,
)

ROOT = Path(__file__).resolve().parents[1]
REVIEW = runpy.run_path(
    str(ROOT / "skills/yanzhen-acceptance-review/scripts/review_fusion.py")
)
COMMAND = ["go", "test", "-p=1", "-json", "-mod=readonly", "./..."]


def raw(*events):
    return b"".join(
        json.dumps(
            dict(
                Package=pkg,
                Action=action,
                **({"Test": name} if name else {}),
                **({"Output": output[0]} if output else {}),
            )
        ).encode()
        + b"\n"
        for pkg, action, name, *output in events
    )


def compare(before, after):
    return runtime_observation.compare(
        {"oom_kill": before, "max": 8}, {"oom_kill": after, "max": 10}
    )


def sample():
    return raw(
        ("mod/books", "start", None),
        ("mod/books", "run", "TestBook"),
        ("mod/books", "run", "TestBook/valid"),
        ("mod/books", "pass", "TestBook/valid"),
        ("mod/books", "run", "TestBook/optional"),
        ("mod/books", "skip", "TestBook/optional"),
        ("mod/books", "run", "TestBook/inflight"),
        ("mod/books", "output", "TestBook/inflight", "private-output"),
        ("mod/books", "output", None, "private-output"),
        ("mod/books", "fail", None),
        ("mod/other", "run", "TestOK"),
        ("mod/other", "pass", "TestOK"),
        ("mod/other", "pass", None),
    )


def task(report):
    return {
        "id": "native-go-test",
        "state": "completed",
        "report_ref": "native.json",
        "report": report,
    }


def run_report(stream=None, code=1, resources=None):
    return native.go_report(
        sample() if stream is None else stream,
        code,
        COMMAND,
        "pinned",
        resources=resources,
    )


def test_runner_preserves_child_interruption_without_retry(monkeypatch):
    calls = []
    counters = iter([2, 3])

    def measure(*args, **kwargs):
        assert args == ("exec", "suite", "cat", "/sys/fs/cgroup/memory.events")
        calls.append("cgroup")
        return NS(returncode=0, stdout=f"oom_kill {next(counters)}\n".encode())

    class Process:
        returncode = 1

        def __init__(self, argv, stdout, **kwargs):
            calls.append("start")
            assert argv == ["docker", "exec", "suite", *COMMAND]
            stdout.write(sample())
            stdout.flush()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, timeout):
            return self.returncode

        def poll(self):
            return self.returncode

    monkeypatch.setattr(native_progress, "docker", measure)
    monkeypatch.setattr(native_progress.subprocess, "Popen", Process)
    r = native_progress.go_execute("suite", ["exec", "suite"], COMMAND, "pinned")
    assert calls == ["cgroup", "start", "cgroup"]
    assert not r["complete"] and r["exit_code"] == 1 and not r["events_consistent"]
    assert r["output_sha256"] == hashlib.sha256(sample()).hexdigest()
    assert r["resources"] == runtime_observation.compare(
        {"oom_kill": 2}, {"oom_kill": 3}
    )
    assert r["accounting"] == {
        "test_starts": 5,
        "test_terminals": 3,
        "missing_test_terminals": 2,
        "package_errors": 1,
        "package_terminals": 2,
        "missing_package_terminals": 0,
        "oom_kill_delta": 1,
    }
    assert [t["status"] for t in r["tests"]] == ["passed", "skipped", "passed"]
    assert r["metrics"] == {"tests.failed": 0} and "private-output" not in str(r)
    missing = [
        (n, e["name"]) for n, e in r["event_index"]["started"] if isinstance(e, dict)
    ]
    assert missing == [(2, "TestBook"), (7, "TestBook/inflight")]
    assert REVIEW["verify_go_events"](r) == r["accounting"]


@pytest.mark.parametrize("code", [0, 1, 137, -9])
@pytest.mark.parametrize("delta", [0, 1, None])
def test_no_inference_from_name_output_or_exit_code(code, delta):
    stream = raw(
        ("oom-kill", "run", "TestOOM"),
        ("oom-kill", "output", "TestOOM", "killed: oom_kill 9"),
        ("oom-kill", "pass", "TestOOM"),
        ("oom-kill", "pass", None),
    )
    r = run_report(stream, code, compare(8, 8 + delta) if delta is not None else None)
    assert r["complete"] is (code == 0 and not delta)
    assert r["accounting"]["oom_kill_delta"] == delta
    assert not r["metrics"]["tests.failed"] and r["tests"][0]["status"] == "passed"
    assert any(k == "environment" for _, k, _ in go_accounting.gaps(r)) is bool(delta)
    assert REVIEW["verify_go_events"](r) == r["accounting"]


@pytest.mark.parametrize(
    "out",
    [
        b"oom 3",
        b"oom_kill 3\noom_kill 9",
        b"oom_kill -1",
        b"oom_kill x",
        b"oom_kill 1\nbad",
        b"\xff",
    ],
)
def test_invalid_counters_are_unavailable(out):
    assert (
        runtime_observation.memory_events(
            "offline", runner=lambda *a, **kw: NS(returncode=0, stdout=out)
        )
        is None
    )


def test_missing_package_terminal_does_not_override_real_failure():
    r = run_report(
        raw(
            ("a", "start", None),
            ("b", "run", "TestB"),
            ("b", "fail", "TestB"),
            ("b", "fail", None),
        )
    )
    assert not r["complete"] and r["metrics"]["tests.failed"] == 1
    assert not r["package_errors"] and r["accounting"]["missing_package_terminals"] == 1
    assert (
        r["accounting"]["missing_test_terminals"] == 0
        and r["accounting"]["oom_kill_delta"] is None
    )
    assert REVIEW["verify_go_events"](r) == r["accounting"]
    r = run_report(
        raw(("b", "run", "TestB"), ("b", "fail", "TestB"), ("b", "fail", None))
    )
    assert r["complete"] and go_accounting.closed(r)
    assert (
        gates.evaluate(
            bridge.rules_for({"runners": {"go-test": "pinned"}}, None), [task(r)]
        )[0]["status"]
        == "failed"
    )


def test_repeated_names_across_packages_and_parent_terminal_preserved(monkeypatch):
    monkeypatch.setenv("YZ_VERIFY_SECRET_SYNTHETIC", "fake-test-value")
    p = "long/" + "pkg" * 70
    r = run_report(
        raw(
            (p + "a", "run", "Test"),
            (p + "a", "pass", "Test"),
            (p + "a", "pass", None),
            (p + "b", "run", "Test"),
            (p + "b", "fail", None),
            ("fake-test-value", "run", "Test"),
            ("fake-test-value", "fail", None),
        )
    )
    assert r["accounting"]["missing_test_terminals"] == 2 and len(r["packages"]) == 3
    assert r["accounting"]["package_errors"] == 2
    assert "fake-test-value" not in json.dumps(r)
    assert REVIEW["verify_go_events"](r) == r["accounting"]


def test_timeout_keeps_partial_records_and_resource_boundary(monkeypatch):
    counters = iter([3, 4])
    clock = iter([0, 4, 28, 29])
    calls = []

    class Process:
        returncode = None

        def __init__(self, argv, stdout, **kw):
            calls.append("start")
            stdout.write(sample())
            stdout.flush()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, timeout=None):
            if self.returncode is None:
                raise subprocess.TimeoutExpired("offline", timeout)

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = -9
            calls.append("stop")

    def observe(*args, **kw):
        if "cat" in args:
            return NS(returncode=0, stdout=f"oom_kill {next(counters)}\n".encode())
        return None

    monkeypatch.setattr(native_progress, "docker", observe)
    monkeypatch.setattr(native_progress, "go_compile_units", lambda _: 0)
    monkeypatch.setattr(native_progress, "time", NS(monotonic=lambda: next(clock)))
    monkeypatch.setattr(native_progress.subprocess, "Popen", Process)
    job = NS()
    with (
        native_activity.observing(job, "go-test", 1, 1) as progress,
        pytest.raises(ValueError) as caught,
    ):
        native_progress.go_execute(
            "suite", ["exec", "suite"], COMMAND, "pinned", idle=20
        )
    r = caught.value.__cause__.go_report
    assert calls == ["start", "stop"]
    assert progress.snapshot()["finished"] == 3 and progress.snapshot()["packages"] == 2
    assert (
        r["exit_code"] is None and r["event_index"]["timed_out"] and not r["complete"]
    )
    assert r["resources"]["oom_kill_delta"] == 1
    assert REVIEW["verify_go_events"](r) == r["accounting"]


@pytest.mark.parametrize(
    "field",
    [
        "package_errors",
        "event_count",
        "before",
        "delta",
        "test_starts",
        "missing",
        "started",
        "stream",
        "time",
        "terminal",
        "complete",
        "output",
        "suite",
        "ref",
        "status",
        "counter_type",
    ],
)
def test_reject_mismatched_ledgers_even_after_resigning(field):
    r = run_report(resources=compare(2, 3))
    log = r["event_index"]
    if field == "package_errors":
        r["package_errors"].clear()
    elif field == "event_count":
        r["event_count"] += 1
    elif field == "before":
        r["resources"]["before"]["oom_kill"] = 4
    elif field == "delta":
        r["resources"]["oom_kill_delta"] = 0
    elif field == "test_starts":
        r["accounting"]["test_starts"] += 1
    elif field == "missing":
        log["started"].pop(0)
    elif field == "started":
        log["started"][1][0] = log["started"][0][0]
    elif field == "stream":
        r["events_consistent"] = True
    elif field == "time":
        log["timed_out"] = True
    elif field == "terminal":
        r["packages"].pop("mod/other")
    elif field == "complete":
        r["complete"] = True
    elif field == "output":
        r["output_sha256"] = "abc"
    elif field == "suite":
        log["started"][0][1]["suite"] = "unknown"
    elif field == "ref":
        log["started"][1][1] = "go-12345"
    elif field == "status":
        r["tests"][1]["status"] = "failed"
    elif field == "counter_type":
        r["accounting"]["package_errors"] = True
    r["accounting_sha256"] = go_accounting.commitment(r)
    with pytest.raises(ValueError):
        REVIEW["verify_go_events"](r)


def test_old_artifact_retains_its_decision_and_unknown_counts():
    r = run_report()
    r["event_contract"] = "terminal-v1"
    for k in ("accounting", "resources", "event_index", "accounting_sha256"):
        r.pop(k)
    original = deepcopy(r)
    REVIEW["verify_go_events"](r)
    summary = REVIEW["reviewed_go_scopes"]([task(r)])["go_review"][0]
    assert (
        summary["oom_kill_delta"] is None and summary["missing_test_terminals"] is None
    )
    assert summary["package_errors"] == 1 and r == original
    assert not go_accounting.aggregate([task(r)])
    assert not go_accounting.closed(r)
    with pytest.raises(ValueError):
        REVIEW["reviewed_go_counts"]([task(r)], {"go_event_contract": "terminal-v2"})


def test_mixed_native_workflow_projection_and_policy(monkeypatch, tmp_path):
    from yanzhen.verifyagent import go_budget

    report = run_report(resources=compare(3, 4))
    report["command"] = list(go_budget.COMMAND)
    report["go_execution"] = {
        "protocol": go_budget.PROTOCOL, "budget": go_budget.plan(None, False),
        "memory_before": None, "memory_after": None, "stdout_bytes": len(sample()),
        "stderr_bytes": 0, "stderr_sha256": hashlib.sha256(b"").hexdigest(),
    }
    report["accounting_sha256"] = go_accounting.commitment(report)
    job = object.__new__(workflow.Job)
    job.trusted_profile = None
    job.auto = False
    job.directory = tmp_path
    job.project = {"runners": {"go-test": "pinned"}, "source_sha256": "a" * 64}
    job.req = NS(external_keys=[], model_dump=lambda: {"repository": "fixture"})
    job.actions = []
    job.scenarios = []
    job.parent = job.bundle = job.target = None
    job.state = {
        "id": "a" * 32,
        "native": [],
        "gaps": [],
        "stages": [],
        "integrity": False,
    }
    monkeypatch.setattr(workflow, "save", lambda s: None)
    monkeypatch.setattr(workflow.native, "execute", lambda *_: report)
    job.prepare_review()
    s = job.state
    s["approval"] = {"digest": s["digest"], "approved": True}
    assert s["plan"]["go_event_contract"] == "terminal-v2"
    assert s["plan"]["go_execution_protocol"] == go_budget.PROTOCOL
    asyncio.run(job.step("native"))
    assert s["stages"][0]["status"] == "blocked"
    assert [g["kind"] for g in s["gaps"]] == [
        "environment",
        "execution",
        "execution",
        "coverage",
    ]
    assert (tmp_path / "native.json").is_file()
    recorded = {}
    monkeypatch.setattr(bridge.shutil, "which", lambda _: "offline")

    def policy(payload, *_):
        recorded.update(payload)
        assert not payload["contract_ready"]
        return "inconclusive"

    monkeypatch.setattr(bridge.gates, "opa_decide", policy)
    s["result"] = bridge.decide(s, tmp_path, None, None, {})
    files = {
        "record.json": json.loads((tmp_path / "record.json").read_bytes()),
        "gate-input.json": recorded,
    }
    view = s["result"]
    assert view["gate"]["decision"] == "inconclusive"
    assert view["execution"]["test_counts"] == {"passed": 2, "skipped": 1}
    counters = view["execution"]["go_counts"]
    assert (
        counters["package_errors"] == 1
        and counters["observed_oom_kills"] == 1
        and counters["missing_test_terminals"] == 2
    )
    assert view["findings"]["counts"] == {} and len(view["observations"]) == 3
    assert REVIEW["verify_projection"](s, files)["total"] == 0
    assert any(
        g["code"] == "environment_not_ready" and g["source"] == "go-test"
        for g in view["coverage"]["gaps"]
    )
    removed = s["gaps"].pop(1)
    assert removed["go_issue"] == "package_errors"
    with pytest.raises(ValueError):
        REVIEW["verify_projection"](s, files)
    s["gaps"].insert(1, removed)
    counters["package_errors"] = 0
    with pytest.raises(ValueError):
        REVIEW["verify_projection"](s, files)
    execution = report.pop("go_execution")
    with pytest.raises(ValueError):
        bridge.decide(s, tmp_path, None, None, {})
    report["go_execution"] = execution
    report["event_contract"] = "terminal-v1"
    with pytest.raises(ValueError):
        bridge.decide(s, tmp_path, None, None, {})


def test_corrupted_complete_bit_cannot_release():
    r = run_report(
        raw(("p", "run", "Test"), ("p", "pass", "Test"), ("p", "pass", None)),
        0,
        compare(2, 3),
    )
    r["complete"] = True
    r["accounting_sha256"] = go_accounting.commitment(r)
    rules = bridge.rules_for({"runners": {"go-test": "pinned"}}, None)
    tasks = [task(r)]
    assert gates.evaluate(rules, tasks)[0]["status"] == "unknown"
    assert any(
        x["code"] == "incomplete_report"
        for x in results.gate_blockers({"tasks": tasks, "rules": rules})
    )


def test_offline_web_shows_packages_separately_from_skips(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for the static renderer")
    script = (
        (ROOT / "yanzhen/web/fusion.js").read_text().split('$("start").onsubmit')[0]
    )
    r = run_report(resources=compare(5, 6))
    old = deepcopy(r)
    for key in ("event_index", "resources", "accounting", "accounting_sha256"):
        old.pop(key)
    old["event_contract"] = "terminal-v1"
    old["package_errors"][0]["detail"] = "<img src=x>..."
    script += """
        const fields = {content:{},panelTitle:{},panel:{open:true}};
        const document={getElementById:(n)=>fields[n]};
        const rows=JSON.parse(require("fs").readFileSync(0,"utf8"));
        process.stdout.write(JSON.stringify(rows.map(r=>{
          current={native:[{id:"native-go-test",report:r}]};
          detail("native:0");
          return {main:nativeReport(current),detail:fields.content.innerHTML,summary:gateBreakdown(current)};
        })));
    """
    renderer = tmp_path / "render.cjs"
    renderer.write_text(script, encoding="utf-8")
    out = subprocess.run(
        [node, str(renderer)],
        input=json.dumps([r, old]),
        text=True,
        capture_output=True,
        check=True,
    )
    new, prior = json.loads(out.stdout)
    for row in (new, prior):
        assert (
            "1 个包异常" in row["main"]
            and "1 跳过" in row["main"]
            and "未完成" in row["main"]
        )
        assert row["summary"]["packageErrors"] == 1 and row["summary"]["failures"] == 0
        assert "mod/books" in row["detail"]
    assert "2 条测试未结束" in new["main"] and "TestBook/inflight" in new["detail"]
    assert "5 → 6" in new["detail"] and new["summary"]["terminations"] == 1
    assert (
        "旧版未单独记录" in prior["detail"]
        and "未取得可比的容器计数" in prior["detail"]
    )
    assert "<img" not in prior["detail"] and "&lt;img" in prior["detail"]


@pytest.mark.parametrize(
    "mutation", ["duplicate", "invalid", "duplicate_row", "bad_position", "missing"]
)
def test_runtime_and_independent_review_reject_relinked_events(mutation):
    r = run_report(
        raw(
            ("p", "run", "alpha"),
            ("p", "pass", "alpha"),
            ("p", "run", "beta"),
            ("p", "pass", "beta"),
            ("p", "pass", None),
        ),
        0,
    )
    assert go_accounting.closed(r)
    starts = r["event_index"]["started"]
    if mutation == "duplicate":
        starts[1][1] = starts[0][1]
    elif mutation == "invalid":
        starts[1][1] = "go-10"
    elif mutation == "duplicate_row":
        r["tests"][1]["id"] = r["tests"][0]["id"]
    elif mutation == "bad_position":
        starts[0][0] = 0
    elif mutation == "missing":
        starts[0][1] = {"name": "open"}
    r["accounting_sha256"] = go_accounting.commitment(r)
    assert not go_accounting.closed(r)
    with pytest.raises(ValueError):
        REVIEW["verify_go_events"](r)


@pytest.mark.parametrize(
    "stream",
    [
        raw(("p", "pass", "x"), ("p", "skip", None)),
        raw(("p", "start", None), ("p", "pass", None), ("p", "pass", "x")),
        raw(
            ("p", "run", "x"),
            ("p", "pass", "x"),
            ("p", "pass", None),
            ("p", "fail", None),
        ),
        raw(("p", "run", "x"), ("p", "pass", "x"), ("p", "pass", None))
        + b'{"Package":"p","Action":"fail","Action":"pass"}\n',
    ],
)
def test_conflicting_package_signals_remain_incomplete(stream):
    r = run_report(stream, 0)
    assert not r["complete"] and r["metrics"]["tests.failed"] == 0
    assert not r["event_index"]["stream_valid"]
    assert REVIEW["verify_go_events"](r) == r["accounting"]


def test_repeated_go_suite_preserves_each_session_and_child():
    events = [("pkg","start",None)]
    for status in ["pass","skip","pass"]:
        events.extend([("pkg","run","TestA"),("pkg","run","TestA/B"),("pkg","pause","TestA/B"),
                       ("pkg","cont","TestA/B"),("pkg",status,"TestA/B"),("pkg","pass","TestA")])
    events.append(("pkg","pass",None))
    data=run_report(raw(*events),code=0)
    assert data["events_consistent"] and len(data["parents"])==3
    assert [x["status"] for x in data["tests"]] == ["passed","skipped","passed"]
    assert [x.get("occurrence",1) for x in data["tests"]] == [1,2,3]
    assert data["parents"][-1]["children"] == ["go-5"]
    assert REVIEW["verify_go_events"](data) == data["accounting"]
    data["tests"][-1]["previous_terminal"]="go-1"
    data["accounting_sha256"]=go_accounting.commitment(data)
    with pytest.raises(ValueError):
        REVIEW["verify_go_events"](data)


def test_repeat_without_a_new_go_run_or_without_end_is_a_conflict():
    for middle in ("run","pass"):
        data=run_report(raw(("pkg","run","Test"),("pkg",middle,"Test"),
                            ("pkg","pass","Test"),("pkg","pass",None)),code=0)
        assert not data["complete"] and not data["events_consistent"]
