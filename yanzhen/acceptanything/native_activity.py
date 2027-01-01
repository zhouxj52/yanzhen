"""Transient native-runner telemetry. Excluded from stored results and release gates."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

from ..verifyagent.schema import now

_observer: ContextVar[Activity | None] = ContextVar("native-observer", default=None)


class Activity:
    """One runner in one job. Workers publish counters; the API reads an isolated copy."""

    def __init__(self, runner, index, total):
        self._lock = Lock()
        self._row = {
            "runner": runner,
            "index": index,
            "total": total,
            "started": now(),
        }

    def snapshot(self):
        with self._lock:
            return dict(self._row)

    def update(self, channel, **units):
        with self._lock:
            if (
                channel not in {"test_events", "go_events"}
                or self._row.get("channel", channel) != channel
            ):
                return
            if any(
                key not in {"finished", "migrations", "compilation", "packages"}
                or (key == "packages" and channel != "go_events")
                or type(value) is not int
                or not 0 <= value <= 9007199254740991
                for key, value in units.items()
            ):
                return
            sampled = now()
            self._row.update(sampled=sampled, channel=channel)
            for key, value in units.items():
                if value > self._row.get(key, 0):
                    self._row.update(advanced=sampled)
                    self._row[key] = value


@contextmanager
def observing(job, runner, index, total):
    listener = Activity(runner, index, total)
    previous = getattr(job, "native_activity", None)
    job.native_activity = listener
    token = _observer.set(listener)
    try:
        yield listener
    finally:
        _observer.reset(token)
        job.native_activity = previous


def publish(channel, **units):
    observer = _observer.get()
    if observer is not None:
        observer.update(channel, **units)
