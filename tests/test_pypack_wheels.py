"""Integration contract with mocked build/inspection. No registry or daemon."""

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import python_package, python_wheels, sandbox


@pytest.fixture(autouse=True)
def isolate_registry(monkeypatch):
    monkeypatch.setattr(
        sandbox, "obtain", lambda tag, aliases: ("sha256:" + "d" * 64, tag)
    )
    monkeypatch.setattr(sandbox, "call", lambda *a, **kw: "arm64")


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


@pytest.mark.parametrize(
    "meta",
    [
        'requires-python=">=3.12.1,<3.13"',
        'dynamic=["version"]',
    ],
)
def test_declared_runtime_uses_official_base_and_digest_cache(
    tmp_path, monkeypatch, meta
):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\n" + meta + '\ndependencies=["flask"]'
    )
    keys = []
    monkeypatch.setattr(
        sandbox, "local", lambda tag: keys.append(tag) or "sha256:" + "b" * 64
    )
    monkeypatch.setattr(python_wheels, "verify_cached", lambda **kw: True)
    for digest in ["1" * 64, "2" * 64]:

        def obtain(tag, aliases, digest=digest):
            assert tag == "python:3.12-slim" and aliases == [
                "mirror.gcr.io/library/" + tag
            ]
            return "sha256:" + digest, "yz-runtime:" + digest

        monkeypatch.setattr(sandbox, "obtain", obtain)
        record = []
        sandbox.deps(tmp_path, "py", record)
        assert record[0]["base_image"] == "sha256:" + digest
        assert record[0]["selected"] == "yz-runtime:" + digest
    assert keys[0] != keys[1]
    monkeypatch.setattr(
        sandbox, "obtain", lambda *a: ("sha256:" + "1" * 64, "yz-runtime:" + "2" * 64)
    )
    record = []
    sandbox.deps(tmp_path, "py", record)
    assert record[0]["base_image"] == "sha256:" + "1" * 64
    assert record[0]["selected"] == "yz-runtime:" + "2" * 64
    monkeypatch.setattr(
        sandbox, "obtain", lambda *a: ("sha256:" + "1" * 64, "yz-runtime:unknown")
    )
    with pytest.raises(ValueError, match="摘要"):
        sandbox.deps(tmp_path, "py", [])


def test_plain_legacy_requirements_preserve_existing_base_choice(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask")
    monkeypatch.setattr(
        sandbox, "obtain", lambda *a: pytest.fail("unexpected base acquisition")
    )
    monkeypatch.setattr(sandbox, "local", lambda _tag: "sha256:" + "a" * 64)
    monkeypatch.setattr(python_wheels, "verify_cached", lambda **kw: True)
    record = []
    sandbox.deps(tmp_path, "py", record)
    assert "base_image" not in record[0]


@pytest.mark.parametrize(
    "dockerfile, expected",
    [
        ("FROM python:3.12-slim", True),
        ("FROM --platform=$BUILDPLATFORM docker.io/library/python:3.12 AS build", True),
        ("FROM python:3.12 AS a\nFROM python:3.12-slim AS b", True),
        ("FROM python:3.11 AS a\nFROM python:3.12 AS b", False),
        ("FROM python:$PYTHON_VERSION", False),
        ("FROM example.com/vendor/python:3.12", False),
        ("# FROM python:3.12", False),
        ("FROM node:22", False),
    ],
)
def test_explicit_docker_python_and_unrelated_builds_use_distinct_paths(
    tmp_path, monkeypatch, dockerfile, expected
):
    (tmp_path / "Dockerfile").write_text(dockerfile)
    (tmp_path / "requirements.txt").write_text("flask")
    calls = []

    def obtain(tag, aliases):
        calls.append(tag)
        return "sha256:" + "1" * 64, "yz-runtime:" + "2" * 64

    monkeypatch.setattr(sandbox, "obtain", obtain)
    monkeypatch.setattr(sandbox, "local", lambda _tag: "sha256:" + "a" * 64)
    monkeypatch.setattr(python_wheels, "verify_cached", lambda **kw: True)
    record = []
    sandbox.deps(tmp_path, "py", record)
    assert calls == (["python:3.12-slim"] if expected else [])
    assert ("base_image" in record[0]) is expected


def test_unsupported_explicit_docker_python_is_not_silently_replaced(
    tmp_path, monkeypatch
):
    (tmp_path / "Dockerfile").write_text("FROM python:3.8.13 AS runtime")
    (tmp_path / "requirements.txt").write_text("flask")
    monkeypatch.setattr(
        sandbox, "obtain", lambda *a: pytest.fail("no silent substitution")
    )
    with pytest.raises(ValueError, match="3.8.13"):
        sandbox.deps(tmp_path, "py", [])
