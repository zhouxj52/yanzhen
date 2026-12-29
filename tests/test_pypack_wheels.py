"""Integration contract with mocked build/inspection. No registry or daemon."""

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import python_package, python_wheels, sandbox


def package(root):
    (root / "pyproject.toml").write_text(
        '[project]\nrequires-python=">=3.12.2,<3.13"\ndependencies=["foo==1.0"]\n'
        '[project.optional-dependencies]\ntests=["pytest-mock==3.0.0"]'
    )


@pytest.mark.parametrize("runtime", [True, False])
def test_isolated_recovery_gets_same_context_and_profile(
    tmp_path, monkeypatch, runtime
):
    package(tmp_path)
    expected = python_package.resolve(tmp_path, runtime=runtime)
    results = iter([None, "sha256:" + "a" * 64])
    monkeypatch.setattr(sandbox, "local", lambda _tag: next(results))
    observed = {}

    def build(cmd, **kw):
        observed["cmd"] = cmd
        return SimpleNamespace(
            returncode=1, stderr=b"No matching distribution found for foo==1.0"
        )

    monkeypatch.setattr(sandbox.subprocess, "run", build)

    def recover(**kw):
        assert kw["profile"] == expected.profile
        assert kw["command"] == observed["cmd"]
        assert kw["reason"] == "foo==1.0"
        tmp = Path(kw["command"][-1])
        assert (tmp / "Dockerfile").read_text() == kw["recipe"]
        assert (
            (tmp / "requirements.txt").read_bytes()
            == kw["files"]["requirements.txt"]
            == expected.manifest
        )
        assert "PY_RUNTIME_MISMATCH" in python_wheels._header(kw["recipe"])
        assert (
            python_wheels._manifest(kw["files"], kw["profile"])[0] == expected.manifest
        )
        observed["profile"] = kw["profile"]
        return True

    monkeypatch.setattr(python_wheels, "recover", recover)
    record = []
    assert (
        sandbox.deps(tmp_path, "py", record, python_runtime=runtime)
        == "sha256:" + "a" * 64
    )
    assert observed["profile"] == expected.profile
    assert record[0]["manifest_sha256"] == hashlib.sha256(expected.manifest).hexdigest()
    assert record[1]["source"] == "blocked" and record[2]["source"] == "built"


@pytest.mark.parametrize("verified", [True, False])
def test_cached_image_checked_before_reuse(tmp_path, monkeypatch, verified):
    package(tmp_path)
    old = "sha256:" + "1" * 64
    new = "sha256:" + "2" * 64
    ids = iter([old, new])
    monkeypatch.setattr(sandbox, "local", lambda _: next(ids))
    checks = []

    def verify(**kw):
        checks.append((kw["image"], kw["profile"]))
        return verified

    monkeypatch.setattr(python_wheels, "verify_cached", verify)
    monkeypatch.setattr(
        sandbox.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0)
    )
    record = []
    assert sandbox.deps(tmp_path, "py", record) == (old if verified else new)
    assert checks == [(old, "full")]
    assert record[-1]["source"] == ("cached" if verified else "built")


def test_wrong_patch_emits_requirement_and_never_fakes_image(tmp_path, monkeypatch):
    package(tmp_path)
    monkeypatch.setattr(sandbox, "local", lambda _: None)
    monkeypatch.setattr(
        sandbox.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1, stderr=b"PY_RUNTIME_MISMATCH 3.12.1"
        ),
    )
    record = []
    with pytest.raises(ValueError, match=r"3.12.1 .*>=3.12.2"):
        sandbox.deps(tmp_path, "py", record)
    assert record[-1]["source"] == "blocked" and "3.12.1" in record[-1]["reason"]
