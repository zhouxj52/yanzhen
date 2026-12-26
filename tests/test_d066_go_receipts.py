"""An observed process or a top-level build exit is insufficient on its own."""

import runpy
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import bun, native, runtime_observation


@pytest.mark.parametrize(
    "pre,exit_code,expected",
    [
        (0, 0, "passed"),
        (0, 2, "failed"),
        (1, 0, "error"),
        (127, 2, "error"),
        (None, 0, "error"),
        (False, 0, "error"),
    ],
)
def test_nested_build_without_success_cannot_pass(
    monkeypatch, pre, exit_code, expected
):
    monkeypatch.setattr(native, "copy_snapshot", lambda *_: None)
    monkeypatch.setattr(native, "workspace", lambda *_a, **_kw: nullcontext("isolated"))
    monkeypatch.setattr(runtime_observation, "memory_events", lambda _: None)
    monkeypatch.setattr(bun, "is_bun", lambda _: True)
    monkeypatch.setattr(
        bun,
        "prepare_native",
        lambda *_: (["bun", "run", "build"], [{"exit_code": pre}]),
    )

    def run(*args, **kwargs):
        if "head" in args:
            return SimpleNamespace(
                stdout=b"lib.ts(1,2): error TS2322: Test\n" if exit_code else b""
            )
        assert args[-3:] == ("bun", "run", "build") and kwargs["check"] is False
        return SimpleNamespace(returncode=exit_code)

    monkeypatch.setattr(native, "docker", run)
    report = native.execute(
        {
            "id": "synthetic",
            "runners": {"npm-build": "pinned"},
            "source_sha256": "a" * 64,
        },
        "npm-build",
    )
    assert report["tests"][0]["status"] == expected
    assert report["complete"] is (expected != "error")
    assert report["metrics"]["tests.failed"] == int(expected == "failed")
    assert report["exit_code"] == exit_code
    assert report["preparation"] == [{"exit_code": pre}]
    if expected == "error":
        assert "前置" in report["diagnostic"]


@pytest.fixture(scope="module")
def review():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
        "verify_go_deployment"
    ]


@pytest.fixture
def receipts():
    go = "sha256:" + "a" * 64
    bundle = "sha256:" + "b" * 64
    manifest = "c" * 64
    command = ["bun", "run", "--no-install", "build"]
    plan = {
        "provider": "store",
        "manifest": manifest,
        "entry": "cmd/server",
        "port": 7443,
        "database": "postgres:16",
        "bindings": {"DB_HOST": "host"},
        "compose": "compose.yml",
        "identity": {"ADMIN_USERNAME": "account", "ADMIN_PASSWORD": "password"},
        "phases": [{"action": "migrate"}, {"action": "serve"}],
        "bun_assets": ["frontend"],
    }
    env = {
        "services": [
            {
                "name": "store",
                "container": "f" * 64,
                "image": "sha256:" + "1" * 64,
                "requested": "postgres:16",
                "provider": "mirror.gcr.io/library/postgres:16",
            },
            {
                "name": "application",
                "container": "e" * 64,
                "image": go,
                "manifest": manifest,
                "entry": "go build ./cmd/server",
                "port": 7443,
                "phases": ["migrate", "serve"],
                "source_readonly": True,
            },
            {"name": "yz-edge", "container": "d" * 64, "image": "sha256:" + "2" * 64},
        ],
        "database_binding": {
            "provider": "store",
            "kind": "postgres",
            "origin": "compose.yml",
            "keys": ["DB_HOST"],
            "manifest": manifest,
        },
        "identity_seed": {
            "initializer": "isolated_environment",
            "bindings": dict(plan["identity"]),
            "manifest": manifest,
        },
        "dependencies": [
            {
                "stack": "go",
                "files": ["go.mod", "go.sum"],
                "image": go,
                "source": "cached",
            },
            {
                "stack": "bun",
                "manifest": "2" * 64,
                "image": bundle,
                "workdir": "frontend",
                "source": "built",
                "members": ["frontend/editor", "frontend"],
            },
        ],
        "static_builds": [
            {
                "workdir": "frontend",
                "image": bundle,
                "state": "ready",
                "scope": "dist-only",
                "output": "frontend/dist",
                "output_sha256": "e" * 64,
                "command": command,
                "exit_code": 0,
                "preparation": [
                    {"workdir": "frontend/editor", "command": command, "exit_code": 0}
                ],
                "files": [
                    {"path": "assets/styles.css.gz", "sha256": "1" * 64, "size": 982}
                ],
            }
        ],
        "ready": {
            "probe": "/",
            "status": 200,
            "application": "application",
            "ui": None,
        },
        "readiness_history": [{"200": 1}, {"200": 1, "502": 4}],
    }
    return env, plan


def test_verified_deployment_needs_each_receipt(review, receipts):
    env, plan = receipts
    review(env, plan)
    env["ready"].update(status=302)
    env["readiness_history"][-1].update({"302": 1, "redirect_200": 1})
    review(env, plan)
    env["ready"].update(probe="/api/", partial=True, status=200)
    with pytest.raises(ValueError):
        review(env, plan)
    env["fallback_probes"] = [{"path": "/api/", "status": 200, "usable": True}]
    review(env, plan)


@pytest.mark.parametrize(
    "alter",
    [
        lambda e: e.update(services=[]),
        lambda e: e["services"][0].update(provider="postgres:15"),
        lambda e: e["services"][1].update(port=7000),
        lambda e: e["services"][1].update(phases=["serve"]),
        lambda e: e["services"][1].update(source_readonly=False),
        lambda e: e["services"][1].update(manifest="f" * 64),
        lambda e: e["database_binding"].update(provider="external"),
        lambda e: e["identity_seed"].update(bindings={}),
        lambda e: e["readiness_history"][-1].pop("200"),
        lambda e: e["ready"].update(status=502),
        lambda e: e.update(static_builds=[]),
        lambda e: e["static_builds"][0].update(exit_code=1),
        lambda e: e["static_builds"][0].update(files=[]),
        lambda e: e["static_builds"][0].update(preparation=[]),
        lambda e: e["static_builds"][0]["preparation"][0].update(exit_code=1),
        lambda e: e["static_builds"][0]["files"][0].update(sha256="invalid"),
        lambda e: e["static_builds"][0]["files"][0].update(size=0),
        lambda e: e["static_builds"][0]["files"][0].update(path="../placeholder.js"),
        lambda e: e["static_builds"][0]["files"][0].update(path="data.txt"),
        lambda e: e["dependencies"][1].update(source="blocked"),
    ],
)
def test_incomplete_receipt_refused(review, receipts, alter):
    env, plan = receipts
    alter(env)
    with pytest.raises(ValueError):
        review(env, plan)
