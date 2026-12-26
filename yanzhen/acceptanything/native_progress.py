"""Renew isolated Django suite execution on progress. Counts are not verdicts."""

from __future__ import annotations

import subprocess
import time

from ..verifyagent.source_runner import docker


def completed(container):
    # Read a bounded ordinary file. A missing heartbeat is not evidence of success.
    try:
        raw = docker(
            "exec",
            container,
            "sh",
            "-c",
            "p=/tmp/yz-progress; test -f $p && test ! -L $p && head -c 32 $p",
            capture=True,
            check=False,
            timeout=6,
        )
    except ValueError:
        return None
    if raw.returncode or len(raw.stdout) > 20 or not raw.stdout.isdigit():
        return None
    return int(raw.stdout)


def supervise(process, container, *, idle, interval=15):
    previous = start = time.monotonic()
    count = 0
    while True:
        try:
            process.wait(timeout=interval)
        except subprocess.TimeoutExpired:
            observed = completed(container)
            now = time.monotonic()
            if observed is not None and observed > count:
                count = observed
                previous = now
            if now - previous >= idle:
                error = subprocess.TimeoutExpired("isolated test suite", idle)
                error.completed_tests = count
                error.elapsed = round(now - start)
                raise error
            continue
        return process


def execute(container, *args, **kwargs):
    # Keep the same Docker invocation. Progress does not extend access to a different job.
    with subprocess.Popen(
        ["docker", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            return supervise(proc, container, idle=kwargs["timeout"])
        except subprocess.TimeoutExpired as exc:
            raise ValueError("自测长时间没有新增完成记录") from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
