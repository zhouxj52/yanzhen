"""Status code evidence must remain a native assertion, never a release verdict."""

import json
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import formats, native_evidence
from yanzhen.verifyagent.schema import digest

PROJECT = {"source_sha256": "3" * 64, "native_diagnostics": 1}
VERIFY = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
    "verify_native_signals"
]
HEAD = "Expected response status code [201] but received 409."
PAIR = "Failed asserting that 409 is identical to 201."
CONTENT = HEAD + "\n" + PAIR + "\nprivate-content"


def failure(monkeypatch, msg=CONTENT, *, status="failed", fmt="junit"):
    monkeypatch.setattr(native_evidence, "snapshot", lambda p: ({}, None))
    item = formats.test("testExample", status, detail=msg, suite="Tests.Contracts")
    data = {"format": fmt, "workdir": ".", "junit_sha256": "6" * 64, "tests": [item]}
    native_evidence.distill(data, PROJECT, ".", ())
    VERIFY(data, PROJECT, None)
    assert "private-content" not in json.dumps(data)
    return data, item


@pytest.mark.parametrize(
    "prefix",
    [
        "",
        "testExample\n",
        "Tests.Contracts::testExample\n",
        "Tests\\Contracts::testExample\r\n",
    ],
)
def test_only_two_public_http_numbers_are_recorded(monkeypatch, prefix):
    data, item = failure(monkeypatch, prefix + CONTENT)
    assert data["diagnostic_version"] == 2 and item["status"] == "failed"
    assert item["detail"] == "测试报告预期 HTTP 201，实际返回 409"
    assert item["diagnostic"]["http"] == {"expected": 201, "received": 409}
    assert "findings" not in data


@pytest.mark.parametrize(
    "msg",
    [
        HEAD,
        HEAD + "\n" + HEAD + "\n" + PAIR,
        "assert log == " + CONTENT,
        "unrelated\n" + CONTENT,
        "Tests.Other::testExample\n" + CONTENT,
        CONTENT.replace("409", "201"),
        CONTENT.replace("409", "601"),
        CONTENT.replace("201", "001"),
        CONTENT.replace("409", "4090"),
        CONTENT.replace("409", "500", 1),
        CONTENT + "\n" + PAIR,
        CONTENT + "\nFailed asserting that false is true.",
        "Exception:\n" + CONTENT,
        CONTENT.replace("[201]", "201"),
        CONTENT.replace("409.", "409.5"),
    ],
)
def test_not_an_unambiguous_framework_pair(monkeypatch, msg):
    data, item = failure(monkeypatch, msg)
    assert data["diagnostic_version"] == 1 and "http" not in item["diagnostic"]


def test_never_applies_to_runner_error_or_different_format(monkeypatch):
    assert failure(monkeypatch, status="error")[0]["diagnostic_version"] == 1
    assert failure(monkeypatch, fmt="jest")[0]["diagnostic_version"] == 1


@pytest.mark.parametrize(
    "change",
    [
        "message",
        "version",
        "type",
        "range",
        "same",
        "extra",
        "status",
        "format",
        "removed",
        "rehash",
    ],
)
def test_independent_replay_detects_modified_status(monkeypatch, change):
    original, _ = failure(monkeypatch)
    obj = deepcopy(original)
    t = obj["tests"][0]
    d = t["diagnostic"]
    if change == "message":
        t["detail"] = "passed"
    elif change == "version":
        obj["diagnostic_version"] = 1
    elif change == "format":
        obj["format"] = "jest"
    elif change == "extra":
        d["http"]["body"] = "other"
    elif change == "status":
        t["status"] = d["original"] = "error"
    elif change == "removed":
        d.pop("http")
        t["detail"] = native_evidence.LABELS["response_status"]
    else:
        value = {"type": True, "range": 600, "same": 201, "rehash": 503}[change]
        d["http"]["received"] = value
        if change != "rehash":
            t["detail"] = f"测试报告预期 HTTP 201，实际返回 {value}"
    t["diagnostic_sha256"] = digest(
        [
            PROJECT["source_sha256"],
            ".",
            obj["junit_sha256"],
            t["id"],
            t["status"],
            t["output_sha256"],
            d,
        ]
    )
    with pytest.raises(ValueError):
        VERIFY(obj, PROJECT, None)
