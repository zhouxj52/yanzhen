"""Exercise isolated PHPUnit recovery using only static declarations and fake workers."""

import asyncio
import json
import shutil
import subprocess
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace as NS

import pytest
from test_d069_php_sqlite import IMAGE, MOUNT, XML, register, review, verify, write
from test_d069_php_sqlite import project as sqlite_project

from yanzhen.acceptanything import bridge, native, native_evidence, runtime_observation, workflow
from yanzhen.acceptanything import laravel_tests as lt
from yanzhen.verifyagent.schema import digest

project = sqlite_project
REPORT = b"""PHPUnit 13.5.7 by Sebastian Bergmann and contributors.

Runtime:       PHP 8.5.14
Configuration: /tmp/project/phpunit.xml

There was 1 PHPUnit test runner warning:

1) No code coverage driver available that supports line, branch, and path coverage

\x1b[30;43mNo tests executed!\x1b[0m
"""
FIRST = "@php vendor/bin/phpunit -c phpunit.xml --testsuite sample --no-coverage"
SECOND = "php ./vendor/bin/phpunit --no-coverage --testsuite=store --configuration=./phpunit.xml"
SUITES = (
    XML.replace("<phpunit ", '<phpunit executionOrder="depends,defects" cacheDirectory=".cache" ')
    .replace(
        "</testsuites>",
        '<testsuite name="store"><directory>tests/Store</directory></testsuite>'
        '<testsuite name="other"><directory>tests/Other</directory></testsuite></testsuites>',
    )
    .replace(
        "</phpunit>",
        '<coverage pathCoverage="true"><report><clover outputFile="code.xml"/></report></coverage></phpunit>',
    )
)


def fixture(root, monkeypatch, *, scripts=None, xml=SUITES):
    write(root, "phpunit.xml", xml)
    spec = json.loads((root / "composer.json").read_bytes())
    spec["scripts"] = (
        {"first": [FIRST], "next": SECOND, "all": "@php vendor/bin/phpunit -c phpunit.xml"}
        if scripts is None
        else scripts
    )
    write(root, "composer.json", json.dumps(spec))
    lock = json.loads((root / "composer.lock").read_bytes())
    lock["packages-dev"][0]["version"] = "13.5.7"
    write(root, "composer.lock", json.dumps(lock))
    return register(root, monkeypatch)


def workers(root, monkeypatch, *, output=REPORT, first="failed", full_result=None, missing_code=42):
    calls = []
    active = []

    @contextmanager
    def workspace(source, image, **options):
        assert image == IMAGE and source != root and not active
        assert options["private_network"] is None and not options.get("loopback")
        assert options["compile_tools"] and options["long_tests"]
        cid = "private-" + str(len(calls))
        active.append(cid)
        row = dict(id=cid, source=source, probe=False)
        calls.append(row)
        try:
            yield cid
        finally:
            active.pop()

    def runner(*args, **kwargs):
        row = calls[-1]
        assert active == [row["id"]] and row["id"] in args
        if args[0] == "inspect":
            return NS(returncode=0, stdout=MOUNT.encode())
        if "-ec" in args:
            assert args[-3:] == ("php", "-r", lt.SQLITE_PROBE)
            assert "DB_DATABASE=/tmp/yz-phpunit.sqlite" in args
            row["probe"] = True
            if first == "probe" and len(calls) == 2:
                return NS(returncode=12, stdout=b"FAIL")
            return NS(returncode=0, stdout=lt.SQLITE_READY)
        if "vendor/bin/phpunit" in args:
            assert row["probe"] and "DB_DATABASE=/tmp/yz-phpunit.sqlite" in args
            cmd = args[args.index("vendor/bin/phpunit") :]
            row["command"] = cmd
            if "--testsuite" not in cmd:
                assert "--no-coverage" not in cmd and kwargs["capture"] is True
                row["status"] = full_result
                return NS(returncode=0 if full_result else 1, stdout=output)
            name = cmd[cmd.index("--testsuite") + 1]
            assert name in ("sample", "store")
            status = first if name == "sample" else "passed"
            if status == "timeout":
                raise ValueError("timed out") from subprocess.TimeoutExpired("mock", 1)
            if status == "interrupted":
                raise runtime_observation.SuiteInterrupted(
                    137, dict(source="cgroup-v2", state="unavailable"), None
                )
            row["status"] = status
            return NS(returncode=int(status != "passed"))
        assert "cat /tmp/result.xml" in args[-1]
        if row["status"] is None:
            return NS(returncode=missing_code, stdout=b"")
        if row["status"] == "badxml":
            return NS(returncode=0, stdout=b"<bad")
        body = {
            "passed": "",
            "error": "<error>Service unavailable</error>",
            "failed": "<failure>Failed asserting that 2 is identical to 1.</failure>",
        }[row["status"]]
        xml = f'<testsuite name="class" tests="1"><testcase name="same">{body}</testcase></testsuite>'.encode()
        row["junit"] = sha256(xml).hexdigest()
        return NS(returncode=0, stdout=xml)

    monkeypatch.setattr(native, "workspace", workspace)
    monkeypatch.setattr(
        native, "copy_snapshot", lambda p, d: shutil.copytree(root, d, dirs_exist_ok=True)
    )
    monkeypatch.setattr(native, "docker", runner)
    monkeypatch.setattr(native_evidence, "snapshot", lambda _: ({}, None))
    monkeypatch.setattr(runtime_observation, "memory_events", lambda _: None)
    return calls


@pytest.mark.parametrize(
    "first", ["passed", "failed", "error", "badxml", "timeout", "probe", "interrupted"]
)
def test_isolated_scoped_recovery_keeps_full_gap(project, monkeypatch, first):
    p, key = fixture(project, monkeypatch)
    calls = workers(project, monkeypatch, first=first)
    report = native.execute(p, key)
    assert len(calls) == 3 and len({c["source"] for c in calls}) == 3
    assert all(c["probe"] and not c["source"].exists() for c in calls)
    assert report["complete"] is False and report["format"] == "phpunit-partial"
    assert report["metrics"]["tests.failed"] == int(first == "failed")
    assert "junit_sha256" not in report and "--no-coverage" not in report["command"]
    assert report["command"][1:3] == ["--cache-directory", "/tmp/private-phpunit-cache"]
    assert report["phpunit_partial"]["full"]["output_sha256"] == sha256(REPORT).hexdigest()
    assert report["phpunit_partial"]["full"]["junit"] is None
    a, b, c = report["phpunit_partial"]["suites"]
    assert c == dict(name="other", state="not_declared")
    assert b["report"]["complete"] and b["report"]["junit_sha256"] == calls[2]["junit"]
    assert a["state"] == {
        "badxml": "blocked",
        "timeout": "timeout",
        "probe": "blocked",
        "interrupted": "interrupted",
    }.get(first, "observed")
    if a["state"] == "observed":
        assert a["report"]["complete"] is (first == "passed")
        assert a["report"]["junit_sha256"] == calls[1]["junit"]
    assert (
        len({t["id"] for t in report["tests"]})
        == len(report["tests"])
        == 1 + int(a["state"] == "observed")
    )
    assert "APP_KEY" not in json.dumps(report)
    assert "other（未声明" in lt.coverage_gap(report)
    for source in (project, None):
        review(p, key, report, source)
        verify["verify_native_signals"](report, p, source)
        verify["verify_native_context"](
            [dict(id="native-" + key, report=report)], dict(project=p), source
        )


@pytest.mark.parametrize(
    "script",
    [
        FIRST + " --filter subset",
        FIRST + "; php bootstrap.php",
        FIRST.replace("phpunit.xml", "other.xml"),
        FIRST.replace("sample", "sample,other"),
        FIRST.replace(" --no-coverage", ""),
        FIRST + " --testsuite other",
        FIRST.replace("phpunit ", "tool "),
        FIRST.replace("--testsuite sample", ""),
        [FIRST, SECOND],
        "@first",
        FIRST + " --no-coverage",
        FIRST.replace("sample", "../sample"),
    ],
)
def test_missing_or_anomalous_script_never_authorizes_noncoverage(project, monkeypatch, script):
    p, key = fixture(project, monkeypatch, scripts={"partial": script})
    calls = workers(project, monkeypatch)
    report = native.execute(p, key)
    assert not p["phpunit_scope"]["optional"] and len(calls) == 1
    assert report["tests"] == [] and not report["complete"]
    review(p, key, report, project)


@pytest.mark.parametrize(
    "output",
    [
        REPORT.replace(b"13.5.7", b"12.9.0"),
        REPORT.replace(b"No tests executed!", b"1 test executed!"),
        REPORT.replace(b"1 PHPUnit", b"2 PHPUnit"),
        REPORT.replace(b"No code coverage", b"Bad code coverage"),
        REPORT + b"untrusted data",
        b"Cannot start",
        b"",
        REPORT.replace(b"phpunit.xml", b"config.xml"),
    ],
)
def test_unverified_warning_never_relaxes_coverage(project, monkeypatch, output):
    p, key = fixture(project, monkeypatch)
    calls = workers(project, monkeypatch, output=output)
    with pytest.raises(ValueError, match="JUnit"):
        native.execute(p, key)
    assert len(calls) == 1


def test_valid_full_report_precludes_partial_substitution(project, monkeypatch):
    p, key = fixture(project, monkeypatch)
    calls = workers(project, monkeypatch, full_result="passed")
    report = native.execute(p, key)
    assert len(calls) == 1 and "phpunit_partial" not in report
    assert report["complete"] is False and "phpunit_driver_warning" in report
    with pytest.raises(ValueError):
        review(p, key, {**report, "complete": True}, project)
    assert report["command"][1:3] == ["--cache-directory", "/tmp/private-phpunit-cache"]
    review(p, key, report, project)


def resign(r):
    row = r["phpunit_partial"]
    row["receipt"] = digest(
        [
            r["phpunit_worker"],
            r["image"],
            r["command"],
            r["exit_code"],
            r["preparation"],
            row["scope_digest"],
            row["full"],
            row["suites"],
        ]
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.update(complete=True),
        lambda r: r.update(exit_code=0),
        lambda r: r["phpunit_partial"]["suites"][0]["report"].update(
            phpunit_worker=r["phpunit_worker"]
        ),
        lambda r: r["tests"].pop(),
        lambda r: r["tests"][0].update(id="f" * 64),
        lambda r: r["command"].append("--no-coverage"),
        lambda r: r["metrics"].update({"tests.failed": 0}),
        lambda r: r.update(junit_sha256="f" * 64),
        lambda r: r["phpunit_partial"]["full"].update(tests=1),
        lambda r: r["phpunit_partial"]["full"].update(junit_read_exit=0),
        lambda r: r["phpunit_partial"]["full"].update(junit="a" * 64),
        lambda r: r["phpunit_partial"]["full"].update(transcript="unverified"),
        lambda r: r["phpunit_partial"]["suites"].pop(),
        lambda r: r["phpunit_partial"]["suites"][2].update(state="observed"),
        lambda r: r["phpunit_partial"]["suites"][1]["command"].append("--filter"),
        lambda r: r["phpunit_partial"]["suites"][0]["report"].update(complete=True),
        lambda r: r["phpunit_partial"]["suites"][0]["report"]["preparation"][0]["record"].update(
            network="shared"
        ),
        lambda r: r["phpunit_partial"]["suites"][0]["report"]["tests"][0].update(
            output_sha256="0" * 64
        ),
    ],
)
def test_even_rehashed_substitution_remains_unverified(project, monkeypatch, change):
    p, key = fixture(project, monkeypatch)
    workers(project, monkeypatch)
    report = native.execute(p, key)
    change(report)
    resign(report)
    with pytest.raises(ValueError):
        review(p, key, report, project)


def test_nonmatching_script_is_rejected_with_renewed_input_hashes(project, monkeypatch):
    p, key = fixture(project, monkeypatch)
    spec = json.loads((project / "composer.json").read_bytes())
    spec["scripts"]["first"] = [FIRST.replace("sample", "other")]
    write(project, "composer.json", json.dumps(spec))
    value = sha256((project / "composer.json").read_bytes()).hexdigest()
    p["php_profile"]["inputs"]["composer.json"] = p["phpunit_scope"]["inputs"]["composer.json"] = value
    with pytest.raises(ValueError):
        review(p, key, {}, project)
    calls = workers(project, monkeypatch)
    with pytest.raises(ValueError):
        native.execute(p, key)
    assert not calls


def test_incomplete_phpunit_reaches_workflow_and_policy(project, monkeypatch):
    p, key = fixture(project, monkeypatch)
    workers(project, monkeypatch, first="passed")
    report = native.execute(p, key)
    job = object.__new__(workflow.Job)
    job.trusted_profile = None
    job.auto = False
    job.directory = project / "results"
    job.directory.mkdir()
    job.project = p
    job.req = NS(external_keys=[], model_dump=lambda: {"repository": "fixture"})
    job.actions = []
    job.scenarios = []
    job.parent = job.bundle = job.target = None
    job.state = dict(id="a" * 32, native=[], gaps=[], stages=[], integrity=False)
    monkeypatch.setattr(workflow, "save", lambda _: None)
    monkeypatch.setattr(workflow.native, "execute", lambda *_: report)
    job.prepare_review()
    s = job.state
    s["approval"] = {"digest": s["digest"], "approved": True}
    asyncio.run(job.step("native"))
    assert s["stages"][0]["status"] == "blocked"
    assert len(s["gaps"]) == 1 and s["gaps"][0]["phpunit_issue"] == "coverage_driver_unavailable"
    recorded = {}
    monkeypatch.setattr(bridge.shutil, "which", lambda _: "offline")

    def policy(payload, *args):
        recorded.update(payload)
        assert not payload["contract_ready"]
        return "inconclusive"

    monkeypatch.setattr(bridge.gates, "opa_decide", policy)
    view = s["result"] = bridge.decide(s, job.directory, None, None, {})
    files = {
        "record.json": json.loads((job.directory / "record.json").read_bytes()),
        "gate-input.json": recorded,
    }
    assert view["gate"]["decision"] == "inconclusive" and view["execution"]["test_counts"] == {
        "passed": 2
    }
    assert not view["findings"]["counts"]
    verify["verify_projection"](s, files)
    tampered = deepcopy(s)
    tampered["gaps"].clear()
    with pytest.raises(ValueError):
        verify["verify_projection"](tampered, files)


def test_full_report_without_driver_warning_uses_approved_command(project, monkeypatch):
    p, key = fixture(project, monkeypatch)
    calls = workers(project, monkeypatch, full_result="passed", output=b"OK (1 test, 2 assertions)")
    report = native.execute(p, key)
    assert len(calls) == 1 and report["complete"] and "phpunit_partial" not in report
    review(p, key, report, project)


@pytest.mark.parametrize("code", [0, 1, 43])
def test_distinguish_empty_junit_and_unsafe_or_unreadable_paths(project, monkeypatch, code):
    p, key = fixture(project, monkeypatch)
    calls = workers(project, monkeypatch, missing_code=code)
    if code:
        with pytest.raises(ValueError, match="JUnit"):
            native.execute(p, key)
        assert len(calls) == 1
    else:
        report = native.execute(p, key)
        assert report["phpunit_partial"]["full"]["junit"] == {
            "bytes": 0,
            "sha256": sha256(b"").hexdigest(),
        }
        review(p, key, report, project)
        assert len(calls) == 3


def test_old_plan_does_not_gain_new_permissions(project, monkeypatch):
    p, key = fixture(project, monkeypatch)
    del p["phpunit_scope"]
    calls = workers(project, monkeypatch)
    # The old receipt only has the non-caching command. Preserve it.
    orig = native.docker

    def runner(*args, **kw):
        if "vendor/bin/phpunit" in args:
            assert "--do-not-cache-result" in args and "--no-coverage" not in args
            calls[-1]["status"] = None
            return NS(returncode=1, stdout=REPORT)
        return orig(*args, **kw)

    monkeypatch.setattr(native, "docker", runner)
    with pytest.raises(ValueError, match="JUnit"):
        native.execute(p, key)
    assert len(calls) == 1


@pytest.mark.parametrize("flag", ["--no-coverage", "--testsuite", "--filter"])
def test_full_command_can_never_be_a_selected_subset(project, monkeypatch, flag):
    p, key = fixture(project, monkeypatch)
    workers(project, monkeypatch, full_result="passed", output=b"OK")
    report = native.execute(p, key)
    report["command"].append(flag)
    with pytest.raises(ValueError):
        review(p, key, report, None)
