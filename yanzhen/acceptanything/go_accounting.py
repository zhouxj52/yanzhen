"""Keep interrupted Go operations out of test and defect totals."""

from __future__ import annotations

from collections import Counter

from ..verifyagent.go_budget import COMMAND, valid_execution
from ..verifyagent.schema import digest
from .runtime_observation import compare

CONTRACT = "terminal-v2"


def receipt(report, *, started, observed, valid, resources, timeout):
    """Use references for completed runs, retain separate evidence for unfinished runs."""
    report["event_contract"] = CONTRACT
    report["resources"] = resources
    report["event_index"] = {
        "observed_packages": sorted(observed),
        "started": started,
        "stream_valid": valid,
        "timed_out": timeout is not None,
        "timeout": timeout,
    }
    report["accounting"] = counts(report)
    report["complete"] = bool(
        report["complete"] and not resources.get("oom_kill_delta") and timeout is None
    )
    report["accounting_sha256"] = commitment(report)
    return report


def commitment(report):
    """Bind counts, measurements and normalized event references to the raw stream hash."""
    return digest(
        {
            k: report[k]
            for k in (
                "output_sha256",
                "command",
                "image",
                "exit_code",
                "event_index",
                "event_contract",
                "events_consistent",
                "packages",
                "package_errors",
                "resources",
                "accounting",
                "event_count",
                "complete",
                "metrics",
                "tests",
                "parents",
                *(("go_execution",) if "go_execution" in report else ()),
            )
        }
    )


def closed_index(report):
    """Check that a claimed closed run ledger resolves to distinct terminal rows."""
    entries = report["tests"] + report["parents"]
    ids = {row["id"] for row in entries}
    if len(ids) != len(entries) or ids != {f"go-{i + 1}" for i in range(len(entries))}:
        return False
    last = 0
    linked = set()
    for position, ref in report["event_index"]["started"]:
        if type(position) is not int or position <= last or not isinstance(ref, str):
            return False
        if ref not in ids or ref in linked:
            return False
        linked.add(ref)
        last = position
    return True


def closed(report):
    """A stale complete bit must not override evidence of unfinished work."""
    if report.get("event_contract") != CONTRACT:
        return not (
            report.get("format") == "go-test-json"
            and (
                report.get("package_errors")
                or report.get("events_consistent") is False
                or any(
                    k in report
                    for k in (
                        "accounting",
                        "event_index",
                        "accounting_sha256",
                        "resources",
                        "go_execution",
                    )
                )
            )
        )
    try:
        if "go_execution" in report or report.get("command") == list(COMMAND):
            if not valid_execution(report):
                return False
        count = counts(report)
        resources = report["resources"]
        recomputed = compare(resources.get("before"), resources.get("after"))
        failed = {r["suite"] for r in report["tests"] if r["status"] == "failed"}
        return bool(
            report["complete"] is True
            and report["format"] == "go-test-json"
            and report["event_index"]["timeout"] is None
            and closed_index(report)
            and report["event_index"]["observed_packages"] == sorted(report["packages"])
            and set(report["packages"].values()) <= {"pass", "fail", "skip"}
            and all(
                report["packages"][t["suite"]] in {"pass", "fail"}
                for t in report["tests"]
            )
            and type(report["metrics"]["tests.failed"]) is int
            and report["metrics"]["tests.failed"]
            == sum(t["status"] == "failed" for t in report["tests"])
            and report["tests"]
            and all(r["status"] in ("passed", "failed") for r in report["tests"])
            and failed == {k for k, v in report["packages"].items() if v == "fail"}
            and type(report["exit_code"]) is int
            and report["exit_code"] == int(bool(failed))
            and digest(resources) == digest(recomputed)
            and report["event_count"] == len(report["tests"]) + len(report["parents"])
            and report.get("events_consistent") is True
            and report["event_index"]["stream_valid"] is True
            and report["event_index"]["timed_out"] is False
            and count["test_terminals"]
            and count["package_terminals"]
            and not any(
                count[k]
                for k in (
                    "package_errors",
                    "missing_package_terminals",
                    "missing_test_terminals",
                    "oom_kill_delta",
                )
            )
            and digest(count) == digest(report["accounting"])
            and report["accounting_sha256"] == commitment(report)
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def counts(report):
    """Count evidence units independently. An unavailable cgroup measurement is not a zero."""
    runs = report["event_index"]
    return {
        "test_terminals": report["event_count"],
        "test_starts": len(runs["started"]),
        "missing_test_terminals": sum(
            isinstance(ref, dict) for _, ref in runs["started"]
        ),
        "package_terminals": len(report["packages"]),
        "missing_package_terminals": len(
            set(runs["observed_packages"]) - report["packages"].keys()
        ),
        "package_errors": len(report["package_errors"]),
        "oom_kill_delta": report["resources"].get("oom_kill_delta"),
    }


def aggregate(tasks):
    """Summarize only measured v2 tasks. Unknown counts stay explicitly unavailable."""
    totals = Counter()
    for task in tasks:
        report = task.get("report") or {}
        if report.get("event_contract") != CONTRACT:
            continue
        totals["suites"] += 1
        try:
            current = counts(report)
        except (KeyError, TypeError, ValueError, AttributeError):
            totals["invalid_reports"] += 1
            continue
        delta = current.pop("oom_kill_delta")
        if (delta is not None and (type(delta) is not int or delta < 0)) or any(
            type(n) is not int or n < 0 for n in current.values()
        ):
            totals["invalid_reports"] += 1
            continue
        totals.update(current)
        if delta is None:
            totals["resources_unavailable"] += 1
        else:
            totals["observed_oom_kills"] += delta
    return dict(totals)


def gaps(report):
    """Do not let a skipped check hide missing execution evidence."""
    if report.get("format") != "go-test-json":
        return
    resources = report.get("resources") or {}
    errors = report.get("package_errors") or []
    index = report.get("event_index") or {}
    pending = [ref for _, ref in index.get("started", []) if isinstance(ref, dict)]
    packages = (
        set(index.get("observed_packages", [])) - report.get("packages", {}).keys()
    )
    if index.get("timed_out"):
        yield "timeout", "execution", "Go 自测长时间没有新增进展，只保留已收到的事件"
    if killed := resources.get("oom_kill_delta"):
        yield (
            "oom_kill_delta",
            "environment",
            f"容器在自测期间记录 {killed} 次内存耗尽终止，未定位到具体用例",
        )
    if errors:
        first = errors[0]
        yield (
            "package_errors",
            "execution",
            f"{len(errors)} 个包执行异常，首个为 {first['suite']}。{first['detail']}",
        )
    if pending:
        yield (
            "missing_test_terminals",
            "execution",
            f"{len(pending)} 条已启动测试缺少终态，未计入通过或失败",
        )
    if packages:
        yield "missing_package_terminals", "execution", f"{len(packages)} 个包缺少终态"
    if (
        index.get("stream_valid") is False
        or not index
        and report.get("events_consistent") is False
    ):
        yield "invalid_stream", "execution", "Go 事件不完整或存在冲突，无法核实全部终态"
    if report.get("exit_code") not in (
        None,
        int(
            any(t.get("raw_status", t["status"]) == "failed" for t in report["tests"])
            or bool(errors)
        ),
    ):
        yield (
            "exit_mismatch",
            "execution",
            f"Go 退出码 {report['exit_code']} 与已记录的测试和包结果不符",
        )
