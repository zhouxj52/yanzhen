"""Bound an isolated Go suite without pruning packages or changing the test selection."""

from __future__ import annotations

import hashlib
import re

from .schema import digest

PROTOCOL = "go-native/v1"
COMMAND = ("go", "test", "-p=1", "-count=1", "-json", "-mod=readonly", "./...")
EMPTY = hashlib.sha256(b"").hexdigest()


def plan(engine_bytes: int | None, linked: bool) -> dict:
    """Budget one worker. GOMEMLIMIT is per process and soft, Docker bounds the group."""
    if (
        type(linked) is not bool
        or engine_bytes is not None
        and (type(engine_bytes) is not int or not 0 < engine_bytes < 10**20)
    ):
        raise ValueError("Go 测试资源数据无效")
    # Never raise the old hard limit, even on a large daemon. A loopback
    # companion has a separate 3800 MiB allowance in go_ci.start. Leave
    # another 2 GiB (half on small hosts) outside this pair. MemTotal is
    # capacity, not a claim that RAM is idle or exclusively held by us.
    memory = 5000
    if engine_bytes is not None:
        available = (engine_bytes >> 20) - (3800 if linked else 0)
        memory = min(memory, available - min(2048, available // 2))
        if memory < 384:
            raise ValueError(
                "Go 自测环境内存不足，预留关联服务和系统用量后不足 384 MiB"
            )
    # tmpfs includes the source copy, build cache and temporary objects.
    # Keep 1/4 of the remaining envelope outside one large Go heap for the
    # parent, native allocations and concurrent activity. No swap/disk grant.
    tmpfs = memory * 76 // 100
    return {
        "engine_bytes": engine_bytes,
        "linked": linked,
        "memory_mib": memory,
        "tmpfs_mib": tmpfs,
        "gomemlimit_mib": (memory - tmpfs) * 3 // 4,
        "gomaxprocs": 2 if memory >= 4096 else 1,
    }


def valid_execution(report, *, linked=None):
    """Bind the executable command and the resource envelope to the event ledger."""
    try:
        row = report["go_execution"]
        budget = row["budget"]
        if (
            report["command"] != list(COMMAND)
            or row["protocol"] != PROTOCOL
            or set(row)
            != {
                "protocol",
                "budget",
                "memory_before",
                "memory_after",
                "stdout_bytes",
                "stderr_bytes",
                "stderr_sha256",
            }
            or linked is not None
            and budget["linked"] is not linked
            or digest(budget) != digest(plan(budget["engine_bytes"], budget["linked"]))
        ):
            return False
        for key in ("memory_before", "memory_after"):
            sample = row[key]
            if sample is None:
                continue
            if set(sample) != {
                "current_bytes",
                "peak_bytes",
                "tmp_used_bytes",
            } or not all(type(n) is int and 0 <= n < 2**64 for n in sample.values()):
                return False
        for name, key in (("stdout", "output_sha256"), ("stderr", "stderr_sha256")):
            size = row[name + "_bytes"]
            sha = report[key] if name == "stdout" else row[key]
            if name == "stderr" and size is None and sha is None:
                continue
            if (
                type(size) is not int
                or size < 0
                or not re.fullmatch("[0-9a-f]{64}", sha)
                or (size == 0) != (sha == EMPTY)
            ):
                return False
        return bool(
            row["stdout_bytes"] or not report["event_count"] and not report["packages"]
        )
    except (KeyError, TypeError, AttributeError, ValueError):
        return False
