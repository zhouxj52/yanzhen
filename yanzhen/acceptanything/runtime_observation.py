"""Keep the exit code and cgroup evidence separate. Never infer an OOM solely from 137."""

from __future__ import annotations

import subprocess

from ..verifyagent.source_runner import docker


class SuiteInterrupted(ValueError):
    """Retain process/resource evidence even if the suite never flushed JUnit."""

    def __init__(self, exit_code, resources, completed):
        self.evidence = dict(
            exit_code=exit_code, resources=resources, observed_progress=completed
        )
        reason = (
            "容器记录了内存耗尽终止事件"
            if resources.get("oom_kill_delta")
            else "缺少完整报告，原因未确认"
        )
        count = "" if completed is None else f"，中断前收到 {completed} 条完成事件"
        super().__init__(
            f"原生测试被中断（退出码 {exit_code}），{reason}{count}，不计入缺陷"
        )


def memory_events(container, *, runner=None):
    try:
        out = (runner or docker)(
            "exec",
            container,
            "cat",
            "/sys/fs/cgroup/memory.events",
            capture=True,
            check=False,
            timeout=10,
        )
        if out is None or out.returncode:
            return None
        data = {}
        for row in out.stdout.decode("ascii").splitlines():
            key, number = row.split()
            if key not in ("oom", "oom_kill", "max", "oom_group_kill"):
                continue
            if key in data or not number.isdigit():
                return None
            data[key] = int(number)
        if "oom_kill" in data:
            return data
    except (ValueError, subprocess.TimeoutExpired, UnicodeError, OSError):
        pass
    return None


def memory_usage(container, *, runner=None):
    """The peak covers the entire worker lifetime, including workspace setup."""
    try:
        out = (runner or docker)(
            "exec", container, "cat", "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory.peak", capture=True, check=False, timeout=10,
        )
        if out is None or out.returncode:
            return None
        values = out.stdout.splitlines()
        if len(values) != 2 or not all(
            v.isdigit() and 0 < len(v) <= 20 and int(v) > 0 for v in values
        ):
            return None
        return dict(limit_bytes=int(values[0]), peak_bytes=int(values[1]))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def compare(before, after):
    if not before or not after or "oom_kill" not in before or set(before) != set(after):
        return {"source": "cgroup-v2", "state": "unavailable"}
    if any(
        type(v) is not int or v < 0 for d in (before, after) for v in d.values()
    ) or any(after[k] < v for k, v in before.items()):
        return {"source": "cgroup-v2", "state": "unavailable"}
    return {
        "source": "cgroup-v2",
        "state": "observed",
        "before": before,
        "after": after,
        "oom_kill_delta": after["oom_kill"] - before["oom_kill"],
    }
