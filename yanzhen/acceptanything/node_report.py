"""Node's test runner may emit several JUnit documents in one script.

Its nested "tests" attribute counts immediate children. We validate the
reporter's independent final counters and leaf outcomes before aggregating.
"""

import hashlib
import re

from .formats import base, require, test, xml_data


def node_reports(raw, exit_code):
    parts = list(
        re.finditer(rb"<testsuites(?:\s[^>]*|)>.*?</testsuites>", raw, re.DOTALL)
    )
    require(
        parts
        and len(parts)
        == len(re.findall(rb"<testsuites(?=[\s>])", raw))
        == raw.count(b"</testsuites>")
        == raw.count(b"<?xml "),
        "Node JUnit 未闭合或有重复文档",
    )
    result = base("junit")
    result["node_phases"] = []
    errors = False
    for i, part in enumerate(parts, 1):
        data = part[0]
        root = xml_data(data)
        require(root.tag == "testsuites", "缺少 Node JUnit 根节点")
        totals = {}
        for key, v in re.findall(
            rb"<!-- (tests|pass|fail|cancelled|skipped|todo|suites) (\d+) -->", data
        ):
            key = key.decode()
            require(key not in totals, "Node JUnit 重复汇总")
            totals[key] = int(v)
        rows = []
        for case in root.iter("testcase"):
            labels = [c for c in case if c.tag in {"failure", "error", "skipped"}]
            require(
                len(labels) <= 1 and not case.findall(".//testcase"),
                "Node JUnit 结果冲突",
            )
            problem = labels[0] if labels else None
            state = (
                "passed"
                if problem is None
                else {"failure": "failed", "error": "error", "skipped": "skipped"}[
                    problem.tag
                ]
            )
            detail = (
                ""
                if problem is None
                else problem.get("message", "") + "\n" + (problem.text or "")
            )
            identity = case.get("classname") or "node"
            row = test(
                case.get("name"),
                state,
                float(case.get("time", "0")) * 1000,
                detail,
                suite=identity,
                phase=i,
                parameters=[i, case.get("file", "")],
            )
            # The path contributes to identity only, never disclose the raw attribute.
            row.pop("parameters")
            if state == "failed" and re.search(
                r"(?i)EAI_AGAIN|ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND|ECONNREFUSED|ENOTFOUND|ENOSPC|EMFILE|EACCES|testTimeoutFailure|cancelledByParent|hookFailed|could not find a working container runtime|timed out after \d+ms|test code did not finish|cannot find module",
                detail,
            ):
                row.update(
                    raw_status="failed",
                    status="error",
                    output_sha256=hashlib.sha256(detail.encode()).hexdigest(),
                    detail="ExecutionEnvironmentError:",
                )
            rows.append(row)
        require(
            set(totals)
            == {"tests", "suites", "pass", "fail", "cancelled", "skipped", "todo"}
            and len(rows) == totals["tests"]
            and totals["suites"] == len(list(root.iter("testsuite")))
            and sum(r["status"] == "passed" for r in rows) == totals["pass"]
            and sum(r["status"] == "skipped" for r in rows)
            == totals["skipped"] + totals["todo"]
            and sum(r["status"] in ("error", "failed") for r in rows)
            == totals["fail"] + totals["cancelled"],
            "Node JUnit 叶子结果与最终汇总不同",
        )
        record = dict(phase=i, totals=totals, sha256=hashlib.sha256(data).hexdigest())
        result["node_phases"].append(record)
        errors = errors or bool(totals["fail"] + totals["cancelled"])
        result["tests"].extend(rows)
    require(result["tests"], "Node 未执行测试")
    result["node_exit_consistent"] = exit_code == int(errors)
    # A project's wrapper can stop before the last phase. A closed document
    # alone is never proof of running all possible phases.
    return result
