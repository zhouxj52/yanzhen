"""Normalize mature tool formats. These adapters do not perform vulnerability detection.

Unknown versions/statuses, malformed summaries and incomplete scans fail closed.
The complete flag describes the report, not the provenance of an imported file.
"""

from __future__ import annotations
import hashlib
import json
import math
from defusedxml import ElementTree as ET


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value, minimum=0):
    require(not isinstance(value, bool), "布尔值不能作为指标")
    result = float(value)
    require(math.isfinite(result) and result >= minimum, "指标无效")
    return result


def fingerprint(*values):
    return hashlib.sha256(
        json.dumps(values, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def base(kind):
    return dict(
        format=kind,
        complete=True,
        diagnostics=[],
        tests=[],
        findings=[],
        components=[],
        metrics={},
    )


def test(name, status, duration=None, detail="", **extra):
    require(
        isinstance(name, str)
        and name
        and status in {"passed", "failed", "error", "skipped", "unknown"},
        "无效测试结果",
    )
    return dict(
        id=fingerprint(name, extra.get("suite", ""), extra.get("parameters", [])),
        name=name,
        status=status,
        duration_ms=number(duration) if duration is not None else None,
        detail=str(detail),
        **extra,
    )


def xml_data(raw):
    root = ET.fromstring(raw)
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    return root


def junit(raw, *, passed_subtests=0):
    root = xml_data(raw)
    require(root.tag in {"testsuite", "testsuites"}, "不是 JUnit 报告")
    out = base("junit")
    suites = list(root.iter("testsuite"))
    if root.tag == "testsuites" and root.findall("testcase"):
        suites.insert(0, root)
    for suite in suites:
        cases = suite.findall("testcase")
        for row in cases:
            error = row.find("error")
            failure = row.find("failure")
            skip = row.find("skipped")
            require(
                sum(x is not None for x in (error, failure, skip)) <= 1,
                "JUnit 结果冲突",
            )
            state = (
                "error"
                if error is not None
                else "failed"
                if failure is not None
                else "skipped"
                if skip is not None
                else "passed"
            )
            detail = next(
                (
                    "\n".join([x.get("message", ""), x.text or ""]).strip()
                    for x in (error, failure, skip)
                    if x is not None
                ),
                "",
            )
            out["tests"].append(
                test(
                    row.get("name"),
                    state,
                    number(row.get("time")) * 1000 if "time" in row.attrib else None,
                    detail,
                    suite=row.get("classname", suite.get("name", "")),
                )
            )
            if skip is not None and skip.get("type") == "pytest.xfail":
                out["tests"][-1]["expected_failure"] = True
        # Counts on nested aggregate suites include descendants, not just direct cases.
        descendants = list(suite.iter("testcase"))
        for attr, count in {
            "tests": len(descendants) + passed_subtests,
            "failures": sum(x.find("failure") is not None for x in descendants),
            "errors": sum(x.find("error") is not None for x in descendants),
            "skipped": sum(x.find("skipped") is not None for x in descendants),
        }.items():
            if attr in suite.attrib:
                require(int(suite.get(attr)) == count, "JUnit 汇总不一致：" + attr)
    require(out["tests"], "JUnit 零用例")
    if root.tag == "testsuites" and "tests" in root.attrib:
        require(int(root.get("tests")) == len(out["tests"]), "JUnit 顶层数量不符")
    return out
