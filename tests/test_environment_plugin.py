"""Offline checks of the exported openJiuwen plugin, without running a container."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest
import yaml

from yanzhen.acceptanything import sandbox
from yanzhen.verifyagent.projects import folder, save_project

PACKAGE = Path(__file__).resolve().parents[1] / "integrations" / "environment-plugin"


def test_envelope():
    envelope = yaml.safe_load((PACKAGE / "plugin.yaml").read_text(encoding="utf-8"))
    root = PACKAGE / envelope["name"]
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert envelope["runtime"]["type"] == "agent-plugin"
    assert manifest["package_type"] == "plugin"
    assert manifest["id"] == envelope["name"] == PACKAGE.name
    assert manifest["version"] == envelope["version"]
    assert all((root / item["file"]).is_file() for item in manifest["tools"])


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    pytest.importorskip("openjiuwen")
    from openjiuwen.harness.resources import (
        find_plugin_manifest,
        load_plugin_package,
        resolve_plugin_parts,
    )
    from openjiuwen.harness.schema.build_context import BuildContext

    cloned = shutil.copytree(PACKAGE, tmp_path_factory.mktemp("export") / PACKAGE.name)
    spec = load_plugin_package(find_plugin_manifest(cloned / PACKAGE.name))
    parts = resolve_plugin_parts(spec, BuildContext(language="zh"))
    assert len(parts.tools) == 1
    instance = parts.tools[0]
    assert instance.card.name == "yz_environment" and not instance.is_parallel_safe()
    return instance


@pytest.fixture
def snapshot(monkeypatch, isolated_store):
    saved = save_project(
        {
            "ui/package.json": b"{}",
            "api/package.json": b"{}",
            "internal.txt": b"secret-text",
        },
        "directory",
        {},
    )
    monkeypatch.setenv("YZ_ARTIFACTS_DIR", str(isolated_store.resolve()))
    monkeypatch.setenv("YZ_ENV_PROJECT_ID", saved["id"])
    monkeypatch.delenv("YZ_ENV_APPROVED_SHA256", raising=False)
    return saved


def invoke(tool, action="prepare"):
    result = asyncio.run(tool.invoke({"action": action}))
    assert result.data["acceptance_verdict"] is None
    assert json.loads(tool.render_for_llm(result)) == result.data
    return result


def test_inspect_does_not_prepare(tool, snapshot, monkeypatch):
    monkeypatch.setattr(
        sandbox, "Sandbox", lambda *_: pytest.fail("unexpected preparation")
    )
    result = invoke(tool, "inspect")
    assert result.success and result.data["status"] == "inspected"
    assert result.data["source_sha256"] == snapshot["source_sha256"]
    assert result.data["declarations"] == {"package.json": 2}
    assert "secret-text" not in str(result.data)
    assert invoke(tool).data["status"] == "authorization_required"
    monkeypatch.setenv("YZ_ENV_APPROVED_SHA256", "0" * 64)
    assert invoke(tool).data["status"] == "authorization_required"
    monkeypatch.delenv("YZ_ENV_PROJECT_ID")
    assert invoke(tool).data["status"] == "unbound"


@pytest.mark.parametrize(
    "bad",
    [
        {"action": "prepare", "command": "echo hi"},
        {"action": "start"},
        {"action": "prepare", "project_id": "abc"},
        None,
        [],
    ],
)
def test_invalid_input(tool, bad):
    result = asyncio.run(tool.invoke(bad))
    assert result.data["status"] == "invalid_input" and not result.success


def test_manifest_mismatch(tool, snapshot):
    (folder(snapshot["id"]) / "manifest.json").write_text("{}", encoding="utf-8")
    assert invoke(tool, "inspect").data["status"] == "invalid_snapshot"


def test_snapshot_change_caught_by_real_copy(tool, snapshot, monkeypatch):
    # Reading a valid manifest alone says nothing about payload integrity.
    (folder(snapshot["id"]) / "source" / "internal.txt").write_bytes(b"changed")
    monkeypatch.setenv("YZ_ENV_APPROVED_SHA256", snapshot["source_sha256"])
    monkeypatch.setattr(
        sandbox, "call", lambda *_a, **_kw: pytest.fail("Docker was called")
    )
    result = invoke(tool)
    assert not result.success and result.data["status"] == "preparation_error"
    assert result.data["reason"] == "source_changed"
    assert result.data["cleanup"] == "released" and result.data["service_count"] == 0


@pytest.mark.parametrize(
    ("mode", "expected", "cleanup"),
    [
        ("ok", "probe_ok", "released"),
        ("fallback", "partial", "released"),
        ("not_found", "partial", "released"),
        ("dead", "partial", "released"),
        ("no_probe", "no_managed_probe", "released"),
        ("exception", "preparation_error", "released"),
        ("cleanup_failure", "probe_ok", "failed"),
        ("cleanup_exception", "probe_ok", "unknown"),
    ],
)
def test_probe_and_cleanup(tool, snapshot, monkeypatch, mode, expected, cleanup):
    monkeypatch.setenv("YZ_ENV_APPROVED_SHA256", snapshot["source_sha256"])
    closed = []
    original = sandbox.Sandbox.close

    def prepare(sb):
        if mode == "exception":
            raise RuntimeError("secret-text")
        if mode != "no_probe":
            sb.origin = "http://127.0.0.1:0"
            sandbox.MANAGED_ORIGINS.add(sb.origin)
            sb.info["ready"] = {
                "status": 404 if mode == "not_found" else 200,
                "partial": mode == "fallback",
            }

    def close(sb):
        original(sb)
        closed.append(sb.prefix)
        if mode == "cleanup_exception":
            raise ValueError("secret-text")
        return ["service"] if mode == "cleanup_failure" else []

    monkeypatch.setattr(sandbox.Sandbox, "prepare", prepare)
    monkeypatch.setattr(
        sandbox.Sandbox, "liveness", lambda _sb: [{"running": mode != "dead"}]
    )
    monkeypatch.setattr(sandbox.Sandbox, "close", close)
    result = invoke(tool)
    assert result.success == (mode == "ok")
    assert closed == ["yz-job-" + result.data["attempt"]]
    assert (result.data["status"], result.data["cleanup"]) == (expected, cleanup)
    assert "secret-text" not in str(result.data)
