"""Keep the exit code and cgroup evidence separate. Never infer an OOM solely from 137."""

from __future__ import annotations

import subprocess
from ..verifyagent.source_runner import docker


def memory_events(container):
    try:
        out = docker(
            "exec",
            container,
            "cat",
            "/sys/fs/cgroup/memory.events",
            capture=True,
            check=False,
            timeout=10,
        )
        if out.returncode:
            return None
        data = {
            k: int(v)
            for k, v in (row.split() for row in out.stdout.decode("ascii").splitlines())
            if k in ("oom", "oom_kill", "max", "oom_group_kill") and v.isdigit()
        }
        if "oom_kill" in data:
            return data
    except (ValueError, subprocess.TimeoutExpired, UnicodeError, OSError):
        pass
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
