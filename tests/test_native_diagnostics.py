"""False positives, redaction, source matching and independent receipt checks."""

import hashlib
import json
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import formats, native
from yanzhen.acceptanything import native_evidence as ne
from yanzhen.verifyagent.schema import digest

CLI = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
verify = CLI["verify_native_signals"]
P = {"source_sha256": "f" * 64, "native_diagnostics": 1}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def distill(
    monkeypatch, tmp_path, raw, *, status="failed", name="test", cwd=".", extra=None
):
    manifest = {}
    for path in tmp_path.rglob("*"):
        if path.is_file():
            manifest[path.relative_to(tmp_path).as_posix()] = {
                "sha256": sha(path.read_bytes())
            }
    monkeypatch.setattr(ne, "snapshot", lambda _: (manifest, tmp_path))
    row = formats.test(name, status, detail=raw, suite="main")
    r = {
        "tests": [row, *(extra or [])],
        "workdir": cwd,
        "junit_sha256": "c" * 64,
        "format": "junit",
    }
    ne.distill(r, P, cwd, ("MAIL",))
    verify(r, P, tmp_path, manifest)
    return row, r


@pytest.mark.parametrize(
    ("s", "code"),
    [
        ("alphaErrorException: Trying to access array offset on null", "null_offset"),
        ("alphaFailed asserting that two strings are equal.\nsecret", "failed_equal"),
        (
            "alphaFailed asserting that 'secret' is identical to true.",
            "failed_identical",
        ),
        ("alphaFailed asserting that an array is empty.", "array_not_empty"),
        (
            "alphaSession has unexpected errors:\nsecret must be a valid external URL.",
            "url_validation",
        ),
        ("alphaResponse status message was not success", "response_status"),
        ("assert first == second\nModuleNotFoundError: secret", "assertion"),
        ("assert 403 == 200", "response_status"),
        ("AlphaSECRETError: secret", "exception"),
        ("x=secret", "unclassified"),
        ("Failed: DID NOT RAISE <secret>", "missing_exception"),
    ],
)
def test_signals(monkeypatch, tmp_path, s, code):
    row, r = distill(monkeypatch, tmp_path, s, name="alpha")
    assert (
        row["diagnostic"] == {"location": None, "code": code, "original": "failed"}
        and row["status"] == "failed"
    )
    assert (
        row["output_sha256"] == sha(s.encode())
        and "secret" not in json.dumps(r).lower()
    )


@pytest.mark.parametrize(
    "s",
    [
        "RuntimeError: can't start new thread",
        "OSError: [Errno 28] no space",
        "httpx.ConnectError: secret",
        "E   FileNotFoundError: secret",
    ],
)
def test_resource_and_connection(monkeypatch, tmp_path, s):
    monkeypatch.setenv("YZ_VERIFY_SECRET_TEST", "secret")
    extras = [
        formats.test("skip", "skipped", detail="MAIL not set", suite="test"),
        formats.test("ok", "passed", suite="test"),
    ]
    row, r = distill(monkeypatch, tmp_path, s, name="job secret", extra=extras)
    assert row["status"] == "error" and row["raw_status"] == "failed"
    assert "secret" not in json.dumps(r).lower() and row["output_sha256"] == sha(
        s.encode()
    )
    assert [x["name"] for x in r["excluded"]] == ["skip"] and len(r["tests"]) == 2
    assert "diagnostic" not in r["tests"][1]


@pytest.mark.parametrize(
    "entry",
    [
        "at tests/ActionsTest.php:2",
        '  File "tests/ActionsTest.php", line 2',
        "/tmp/project/service/tests/ActionsTest.php:2:",
    ],
)
def test_source_location_integrity(monkeypatch, tmp_path, entry):
    file = tmp_path / "service/tests/ActionsTest.php"
    file.parent.mkdir(parents=True)
    file.write_bytes(b"a\nb\n")
    row, r = distill(
        monkeypatch,
        tmp_path,
        "assert x\nat vendor/tests/bad.php:5\n" + entry,
        cwd="service",
    )
    assert row["diagnostic"]["location"] == {
        "path": "service/tests/ActionsTest.php",
        "line": 2,
        "sha256": sha(file.read_bytes()),
    }
    verify(r, P, None)
    with pytest.raises(ValueError):
        verify(r, P, None, {})
    for which in (
        "workdir",
        "junit_sha256",
        "diagnostic_version",
        "detail",
        "id",
        "diagnostic",
        "diagnostic_sha256",
        "output_sha256",
        "status",
    ):
        other = deepcopy(r)
        target = other if which in r else other["tests"][0]
        target[which] = "1" * 64
        with pytest.raises(ValueError):
            verify(other, P, tmp_path)
    for name, line in [
        ("service/tests/ActionsTest.php", 3),
        ("service/../tests/ActionsTest.php", 1),
        ("/tmp/xyz/tests/xx.php", 2),
        ("service/tests/ActionsTest.php", True),
    ]:
        other = deepcopy(r)
        t = other["tests"][0]
        t["diagnostic"]["location"].update(path=name, line=line)
        t["diagnostic_sha256"] = digest(
            [
                P["source_sha256"],
                other["workdir"],
                other["junit_sha256"],
                t["id"],
                t["status"],
                t["output_sha256"],
                t["diagnostic"],
            ]
        )
        with pytest.raises(ValueError):
            verify(other, P, tmp_path)
    file.write_bytes(b"c\nd\n")
    with pytest.raises(ValueError):
        verify(r, P, tmp_path)
    with pytest.raises(ValueError):
        verify({"format": "junit", "tests": []}, P, None)
    verify({"format": "junit", "tests": []}, {}, None)


def test_no_synthetic_path(monkeypatch, tmp_path):
    for name in [
        "vendor/tests/f.php",
        "tests/b.php",
        "service/tests/b.php",
        "app/value.php",
    ]:
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"1")
    text = "failure\nat tests/b.php:1\nat vendor/tests/f.php:1\napp/value.php:1\nat /tmp/project/service/tests/b.php:2"
    row, _ = distill(monkeypatch, tmp_path, text, cwd="service")
    assert row["diagnostic"]["location"] is None
    monkeypatch.undo()
    assert ne.snapshot({"id": "notfound"}) == ({}, None)
    assert ne.test_frame("tests/foo.py:1", ".", {}, None, {}, str) is None


def test_jest_failure_values_never_exported(monkeypatch, tmp_path):
    doc = {
        "numTotalTests": 1,
        "numPassedTests": 0,
        "numFailedTests": 1,
        "success": False,
        "testResults": [
            {
                "name": "spec.js",
                "status": "failed",
                "assertionResults": [
                    {
                        "status": "failed",
                        "fullName": "value",
                        "failureMessages": ["expect(secret)"],
                    }
                ],
            }
        ],
    }
    raw = json.dumps(doc)
    assert "secret" not in str(native.jest_report(raw))
    report = native.jest_report(raw, include_failures=True)
    report.update(junit_sha256=sha(raw.encode()), workdir=".")
    ne.distill(report, P, ".", ())
    verify(report, P, tmp_path)
    assert (
        "secret" not in str(report)
        and report["tests"][0]["diagnostic"]["code"] == "assertion"
    )


def test_node_execution_error_has_original_hash():
    from yanzhen.acceptanything.node_report import node_reports

    raw = b"""<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite tests="1"><testcase name="A"><failure type="testCodeFailure">ECONNREFUSED private</failure></testcase></testsuite>
<!-- tests 1 --><!-- suites 1 --><!-- pass 0 --><!-- fail 1 --><!-- cancelled 0 --><!-- skipped 0 --><!-- todo 0 --></testsuites>"""
    report = node_reports(raw, 1)
    report.update(junit_sha256=sha(raw), workdir=".")
    ne.distill(report, P, ".", ())
    verify(report, P, None)
    row = report["tests"][0]
    assert (
        row["diagnostic"]["code"] == "runner"
        and row["status"] == "error"
        and row["raw_status"] == "failed"
    )
    assert row["output_sha256"] != sha(
        b"ExecutionEnvironmentError:"
    ) and "private" not in str(report)


def test_quoted_failure_is_not_platform_error(monkeypatch, tmp_path):
    row, _ = distill(monkeypatch, tmp_path, "assert log == 'OSError: [Errno 28]'")
    assert row["status"] == "failed" and row["diagnostic"]["code"] == "assertion"
