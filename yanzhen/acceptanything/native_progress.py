"""Renew isolated suites on progress. Counts are not verdicts."""

from __future__ import annotations

import json
import re
import subprocess
import time

from ..verifyagent.source_runner import docker
from .native_activity import publish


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
    count = raw.stdout.removesuffix(b"\n")
    if raw.returncode or len(count) > 20 or not count.isdigit():
        return None
    return int(count)


def milestone(container):
    """Accept bounded counters and a hash only. Guest output never becomes a verdict."""
    try:
        r = docker(
            "exec",
            container,
            "sh",
            "-c",
            "p=/tmp/yz-milestones.json; test -f $p && test ! -L $p && head -c 1025 $p",
            capture=True,
            check=False,
            timeout=6,
        )
        if r.returncode or len(r.stdout) > 1024:
            return None
        row = json.loads(r.stdout)
        if (
            set(row) != {"completed", "events", "active", "phase", "migrations"}
            or not isinstance(row["events"], dict)
            or set(row["events"]) - {"passed", "skipped", "failed", "error", "unknown"}
            or any(
                type(x) is not int or x < 0 or x > 2**63 - 1
                for x in (row["completed"], row["migrations"], *row["events"].values())
            )
            or sum(row["events"].values()) != row["completed"]
            or row["phase"] not in (None, "setup", "call", "teardown")
            or (row["active"] is None) != (row["phase"] is None)
            or row["active"] is not None
            and not re.fullmatch("[a-f0-9]{64}", row["active"])
        ):
            return None
        return row
    except (ValueError, TypeError, KeyError, RecursionError):
        return None


def supervise(process, container, *, idle, interval=15, track=False):
    previous = start = time.monotonic()
    count = migrated = 0
    latest = None
    while True:
        try:
            process.wait(timeout=interval)
        except subprocess.TimeoutExpired:
            observed = completed(container)
            signal = milestone(container) if track else None
            now = time.monotonic()
            if (
                signal
                and signal["completed"] >= count
                and signal["migrations"] >= migrated
            ):
                latest = signal
                if signal["migrations"] > migrated:
                    migrated = signal["migrations"]
                    previous = now
            if observed is not None and observed > count:
                count = observed
                previous = now
            if observed is not None or signal is not None:
                publish("test_events", finished=count, migrations=migrated)
            if now - previous >= idle:
                error = subprocess.TimeoutExpired("isolated test suite", idle)
                if latest and latest["completed"] == count:
                    error.partial = latest
                error.completed_tests = count
                error.elapsed = round(now - start)
                raise error
            continue
        if track:
            signal = milestone(container)
            if signal:
                process.observations = signal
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
            return supervise(
                proc, container, idle=kwargs["timeout"], track="pytest" in args
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError("自测长时间没有新增完成记录") from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def go_milestones(stream, seen):
    """Read only complete Go events. Partial lines must be re-read on the next tick."""
    advanced = False
    while True:
        before = stream.tell()
        line = stream.readline()
        if not line.endswith(b"\n"):
            stream.seek(before)
            return advanced
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(row, dict) or row.get("Action") not in (
            "pass",
            "skip",
            "fail",
        ):
            continue
        pkg, name = row.get("Package"), row.get("Test")
        if (
            not isinstance(pkg, str)
            or not pkg
            or (name is not None and (not isinstance(name, str) or not name))
        ):
            continue
        if (pkg, name) not in seen:
            seen.add((pkg, name))
            advanced = True


def go_compile_units(container):
    """Read a high-water mark from Go's temporary object directories, not project files."""
    try:
        result = docker(
            "exec",
            container,
            "sh",
            "-c",
            'for d in /tmp/go-build*; do test -d "$d" && test ! -L "$d" || continue; '
            'find "$d" -type f -name "*.a" -print 2>/dev/null; done | wc -l',
            capture=True,
            check=False,
            timeout=8,
        )
        raw = result.stdout.strip()
        if result.returncode == 0 and re.fullmatch(rb"[0-9]{1,18}", raw):
            return int(raw)
    except (OSError, ValueError):
        pass
    return 0


def go_execute(container, common, command, image, *, idle=600, interval=15):
    """Renew on a new compilation high-water mark or terminal records only. Preserve stdout, exit status and all skipped cases."""
    import tempfile

    from .native import go_report
    from .runtime_observation import compare, memory_events

    # The Go command can outlive a killed test child and return 1 instead of 137.
    before = memory_events(container, runner=docker)

    def collect(stream, code, *, timeout=None):
        resources = compare(before, memory_events(container, runner=docker))
        stream.seek(0)
        return go_report(
            stream, code, command, image, resources=resources, timeout=timeout
        )

    with (
        tempfile.NamedTemporaryFile() as log,
        open(log.name, "rb") as stream,
        subprocess.Popen(
            ["docker", *common, *command],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.DEVNULL,
        ) as proc,
    ):
        previous = started = time.monotonic()
        seen = set()
        compiled = 0
        try:
            while True:
                try:
                    proc.wait(timeout=interval)
                except subprocess.TimeoutExpired:
                    units = go_compile_units(container)
                    advanced = go_milestones(stream, seen)
                    tests = sum(name is not None for _, name in seen)
                    publish(
                        "go_events",
                        finished=tests,
                        packages=len(seen) - tests,
                        compilation=units,
                    )
                    if advanced or units > compiled:
                        compiled = max(compiled, units)
                        previous = time.monotonic()
                        # This is only a liveness counter, never part of the verdict.
                        try:
                            docker(
                                "exec",
                                container,
                                "sh",
                                "-ec",
                                'test ! -L /tmp/yz-progress && printf %s "$1" > /tmp/yz-progress',
                                "progress",
                                str(compiled + len(seen)),
                                timeout=6,
                                check=False,
                            )
                        except (ValueError, OSError):
                            pass
                    elif time.monotonic() - previous >= idle:
                        error = subprocess.TimeoutExpired("isolated go test", idle)
                        error.completed_tests = sum(
                            name is not None for _, name in seen
                        )
                        error.elapsed = round(time.monotonic() - started)
                        error.partial = {
                            "terminal_events": len(seen),
                            "compile_units": compiled,
                        }
                        # Close only the local observer first. Preserve received records
                        # without claiming a return code for the guest or retrying it.
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
                        error.go_report = collect(
                            stream,
                            None,
                            timeout={
                                "idle_s": idle,
                                "elapsed_s": error.elapsed,
                                "completed_tests": error.completed_tests,
                                **error.partial,
                            },
                        )
                        raise ValueError(
                            "Go 自测长时间没有新增编译产物或完成记录"
                        ) from error
                    continue
                return collect(stream, proc.returncode)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
