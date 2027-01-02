"""Fresh worker recovery after an observed cgroup task failure, never a test failure."""

import hashlib
import json
import re
from ..verifyagent.schema import digest
from .native_progress import TaskPressure
from .formats import require


def collection(container, run):
    try:
        data = run(
            "exec",
            container,
            "head",
            "-c",
            "257",
            "/tmp/yz-collection.json",
            capture=True,
            check=False,
            timeout=6,
        )
        row = json.loads(data.stdout)
        if (
            not data.returncode
            and set(row) == {"total", "digest"}
            and type(row["total"]) is int
            and row["total"] > 0
            and re.fullmatch("[0-9a-f]{64}", row["digest"])
        ):
            return row
    except (ValueError, TypeError, AttributeError, KeyError, OSError):
        pass
    return None


def read_ids(container, run, start, stop):
    data = run(
        "exec",
        container,
        "sh",
        "-c",
        "test -f /tmp/yz-interval.json && test ! -L /tmp/yz-interval.json && exec head -c $1 /tmp/yz-interval.json",
        "read",
        str(69 * (stop - start) + 2),
        capture=True,
        check=False,
        timeout=30,
    )
    require(not data.returncode, "分批运行未得到完整的逐项执行回执")
    ids = json.loads(data.stdout)
    require(
        type(ids) is list
        and len(ids) == stop - start
        and all(type(x) is str and re.fullmatch("[a-f0-9]{64}", x) for x in ids),
        "分批记录和测试清单不符",
    )
    return ids


def recover(reason, run):
    manifest = reason.evidence.get("collection")
    if not manifest or manifest["total"] <= 1:
        raise reason
    total = manifest["total"]
    width = (
        min(total // 2, max(1, reason.evidence["completed"] // 2))
        if reason.evidence["completed"]
        else total // 2
    )
    start = 0
    steps = []
    ids = []
    batches = []
    rows = []
    excluded = []
    while start < total:
        stop = min(start + width, total)
        try:
            item = run((start, stop, manifest["digest"]))
        except TaskPressure as exc:
            if stop - start <= 1 or exc.evidence.get("collection") != manifest:
                raise
            steps.append(dict(start=start, stop=stop, pressure=exc.evidence))
            width = max(1, (stop - start) // 2)
            continue
        require(
            item["format"] == "junit"
            and item["exit_code"] in (0, 1)
            and not item.get("deselected"),
            "分批自测退出或发生选择漂移，不能合并",
        )
        tests = item["tests"]
        skips = item.get("excluded", [])
        selected = item.pop("interval_ids")
        require(
            len(tests) + len(skips) == len(selected) == stop - start,
            "JUnit 行数与分批执行记录不匹配",
        )
        require(
            not batches
            or all(item[k] == batches[0][k] for k in ("image", "command", "workdir", "preparation")),
            "分批命令或环境不同",
        )
        steps.append(
            dict(
                start=start,
                stop=stop,
                ids=selected,
                tests=len(tests),
                excluded=len(skips),
                outcomes=digest([tests, skips]),
                junit=item["junit_sha256"],
                complete=item["complete"],
                exit_code=item["exit_code"],
                worker=item.get("pytest_execution"),
            )
        )
        ids.extend(selected)
        rows.extend(tests)
        excluded.extend(skips)
        batches.append(item)
        start = stop
    require(
        hashlib.sha256("".join(ids).encode()).hexdigest() == manifest["digest"],
        "合并结果与最初收集的测试清单不一致",
    )
    out = dict(batches[0])
    for k in ["pytest_execution", "progress_events"]:
        out.pop(k, None)
    out.update(
        tests=rows,
        excluded=excluded,
        exit_code=max(b["exit_code"] for b in batches),
        complete=False,
        diagnostic_version=max(b["diagnostic_version"] for b in batches),
        unexpected_passes=sum((b.get("unexpected_passes", []) for b in batches), []),
        metrics={"tests.failed": sum(t["status"] == "failed" for t in rows)},
        pytest_recovery=dict(first=reason.evidence, steps=steps),
    )
    subtests = sum(b.get("subtests", {}).get("passed", 0) for b in batches)
    if subtests:
        out.pop("pytest_counters", None)
        out["subtests"] = {"passed": subtests}
        out["subtest_events_sha256"] = hashlib.sha256(
            json.dumps(out["subtests"]).encode()
        ).hexdigest()
        out["junit_total"] = len(ids) + subtests
    # Collecting every test in separate sessions need not reproduce suite-wide state.
    # Keep this a coverage gap even if every independent case passed.
    out["junit_sha256"] = digest([b["junit_sha256"] for b in batches])
    for r in [*rows, *excluded]:
        if r.get("diagnostic"):
            r["diagnostic_sha256"] = digest(
                [
                    reason.evidence["source_sha256"],
                    out["workdir"],
                    out["junit_sha256"],
                    r["id"],
                    r["status"],
                    r["output_sha256"],
                    r["diagnostic"],
                ]
            )
    offset = removed = 0
    for step in steps:
        if "ids" not in step:
            continue
        step["outcomes"] = digest(
            [
                rows[offset : offset + step["tests"]],
                excluded[removed : removed + step["excluded"]],
            ]
        )
        offset += step["tests"]
        removed += step["excluded"]
    return out
