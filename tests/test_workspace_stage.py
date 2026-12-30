"""Only copy retries are allowed before starting a native workload."""

import subprocess
import time
from types import SimpleNamespace

import pytest

from yanzhen.verifyagent import source_runner as runner

NAME = "yz-accept-" + "a" * 32
BUSY = b"cp: cannot stat /source/payload: Too many open files in system\n"
COPY = ("exec", NAME, "cp", "-R", "/source", "/tmp/project")
CLEAR = ("exec", NAME, "rm", "-rf", "/tmp/project")


def run(monkeypatch, outcomes):
    calls = []

    def invoke(*args, **kw):
        calls.append(args)
        assert kw["timeout"] > 0
        action = next(outcomes)
        if isinstance(action, Exception):
            raise action
        return SimpleNamespace(returncode=int(bool(action)), stderr=action)

    monkeypatch.setattr(runner, "docker", invoke)
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    return calls


@pytest.mark.parametrize("message", [BUSY, BUSY * 3, BUSY.replace(b" in system", b"")])
def test_restage_only_before_test(monkeypatch, message):
    calls = run(monkeypatch, iter((message, None, None)))
    runner.stage_project(NAME, timeout=10)
    assert calls == [COPY, CLEAR, COPY]


@pytest.mark.parametrize(
    "error",
    [
        b"cp: cannot read /source/password: Permission denied",
        BUSY + b"bad\n",
        b"abc",
        b"timeout",
        b"cp: error: No space left on device",
        ValueError("timeout"),
    ],
)
def test_preserve_nonresource_failure(monkeypatch, error):
    calls = run(monkeypatch, iter([error]))
    with pytest.raises(ValueError) as caught:
        runner.stage_project(NAME, timeout=10)
    assert "password" not in str(caught.value) and calls == [COPY]


def test_stop_if_cleanup_fails(monkeypatch):
    calls = run(monkeypatch, iter([BUSY, ValueError("cleanup")]))
    with pytest.raises(ValueError, match="cleanup"):
        runner.stage_project(NAME, timeout=10)
    assert calls == [COPY, CLEAR]


def test_preserve_timeout(monkeypatch):
    calls = run(monkeypatch, iter([BUSY]))
    with pytest.raises(ValueError, match="句柄"):
        runner.stage_project(NAME, timeout=0.05)
    assert calls == [COPY]


def test_bound_retry(monkeypatch):
    calls = run(monkeypatch, iter([BUSY, None] * 4))
    with pytest.raises(ValueError, match="句柄"):
        runner.stage_project(NAME, timeout=10)
    assert calls == [COPY, CLEAR] * 3 + [COPY]


def test_never_operate_on_arbitrary_name(monkeypatch):
    calls = run(monkeypatch, iter([]))
    with pytest.raises(ValueError):
        runner.stage_project("other-container", 10)
    assert not calls


def test_no_unintended_capture(monkeypatch):
    captured = []

    def process(cmd, **kwargs):
        captured.append(kwargs["stderr"])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", process)
    runner.docker(*COPY)
    runner.docker("exec", NAME, "test")
    runner.docker(*CLEAR)
    assert captured == [subprocess.PIPE, subprocess.DEVNULL, subprocess.DEVNULL]
