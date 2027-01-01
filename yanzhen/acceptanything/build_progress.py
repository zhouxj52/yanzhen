"""Renew a build on observable work. A heartbeat can never constitute a test result."""

from __future__ import annotations

import hashlib
import re
import time
from .formats import require
from ..verifyagent.source_runner import docker

# Count ordinary files in common compiler output directories only. Never follow links.
MEASURE = """
for d in dist build out .nuxt .next public/build target; do
  test ! -L "$d" && test -d "$d" || continue
  test "$d" != public/build || test ! -L public || continue
  find "$d" -type f -print 2>/dev/null
done | wc -l
if test -r /sys/fs/cgroup/cpu.pressure; then
  awk '/^full /{sub(/^total=/, "", $NF);print $NF;exit}' /sys/fs/cgroup/cpu.pressure
fi
"""
PHASES = {
    "compile": rb"(?i)\b(?:compiling|bundling|building for production|building client|creating an optimized production build)\b",
    "compiled": rb"(?i)\b(?:compiled successfully|compiled in|client compiled|compiled client|client built)\b",
    "transform": rb"(?i)\b(?:transforming|modules transformed)\b",
    "check": rb"(?i)\b(?:checking validity of types|type checking|linting)\b",
    "render": rb"(?i)\b(?:rendering chunks|generating static|generating routes|collecting page data)\b",
    "finalize": rb"(?i)\b(?:finalizing|computing gzip size|generated route|writing output)\b",
}


class Watch:
    """High-water marks only. Ignore loops, file churn, arbitrary log text and CPU usage."""

    def __init__(self, container, workdir):
        require(
            re.fullmatch(r"/tmp/project(?:/[\w. @-]+)*", workdir)
            and ".." not in workdir.split("/"),
            "构建目录不在工作区",
        )
        self.container = container
        self.workdir = workdir
        self.files = 0
        self.started = time.monotonic()
        self.phases = set()
        self.renewals = 0
        self.offset = 0
        self.carry = b""
        self.last_pressure = None
        self.lost = 0.0
        self.pressure_observed = 0.0
        self.output_sha256 = None

    def record_pressure(self, timestamp, pressure):
        # Kernel PSI full counts intervals with every runnable task stalled.
        # Never renew a lease on CPU consumption, a counter reset or a missing sample.
        last = self.last_pressure
        self.last_pressure = (
            (timestamp, pressure) if type(pressure) is int and pressure >= 0 else None
        )
        if self.last_pressure and last and pressure >= last[1] and timestamp >= last[0]:
            self.lost += min((pressure - last[1]) / 1e6, timestamp - last[0])

    def idle_seconds(self, elapsed):
        # At most 240 seconds additional slack per real milestone. The guest
        # reaps itself after 900 idle seconds, even on a stalled scheduler.
        return elapsed - min(240.0, self.lost, 0.60 * elapsed)

    def read_output(self, stream):
        h = hashlib.sha256()
        head = stream.read(65536)
        h.update(head)
        while data := stream.read(1024 * 1024):
            h.update(data)
        self.output_sha256 = h.hexdigest()
        return head

    def measure(self):
        try:
            out = docker(
                "exec",
                "-w",
                self.workdir,
                self.container,
                "sh",
                "-c",
                MEASURE,
                timeout=12,
                capture=True,
                check=False,
            )
            raw = out.stdout.strip()
            if out.returncode == 0 and re.fullmatch(
                rb"[0-9]{1,18}(?:\s+[0-9]{1,18})?", raw
            ):
                fields = raw.split()
                self.record_pressure(
                    time.monotonic(), int(fields[1]) if len(fields) == 2 else None
                )
                return int(fields[0])
        except (OSError, ValueError):
            pass

    def observe(self, n, chunk):
        phases = {k for k, pattern in PHASES.items() if re.search(pattern, chunk)}
        more = type(n) is int and n > self.files
        if not more and phases <= self.phases:
            return False
        self.phases.update(phases)
        if more:
            self.files = n
        self.pressure_observed += self.lost
        self.lost = 0.0
        self.renewals += 1
        return True

    def __call__(self, stream):
        # pread doesn't alter the child process's write offset.
        import os

        size = os.fstat(stream.fileno()).st_size
        sample = self.carry
        while self.offset < size:
            data = os.pread(
                stream.fileno(), min(65536, size - self.offset), self.offset
            )
            if not data:
                break
            self.offset += len(data)
            sample += data
            if len(sample) > 131072:
                sample = sample[:65536] + sample[-65536:]
        self.carry = sample[-100:]
        if not self.observe(self.measure(), sample):
            return False
        try:
            docker(
                "exec",
                self.container,
                "sh",
                "-ec",
                'test ! -L /tmp/yz-progress && printf %s "$1" > /tmp/yz-progress',
                "heartbeat",
                str(self.renewals),
                timeout=6,
                check=False,
            )
        except (OSError, ValueError):
            pass
        return True

    def receipt(self):
        return dict(
            elapsed_ms=round((time.monotonic() - self.started) * 1000),
            pressure_full_ms=round(1000 * (self.pressure_observed + self.lost)),
            renewals=self.renewals,
            files_observed=self.files,
            phases=sorted(self.phases),
        )
