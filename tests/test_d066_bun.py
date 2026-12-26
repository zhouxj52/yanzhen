"""Bun build protocol: static inputs, installation boundaries and independent output."""

import hashlib
import io
import json
import tarfile
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import assets, bun


def setup_package(path, *, version="1.2.5"):
    path.mkdir(parents=True, exist_ok=True)
    pkg = {"name": "workbench", "dependencies": {"@example/component": "^2.1.0"}}
    lock = {
        "lockfileVersion": 1,
        "configVersion": 1,
        "workspaces": {"": pkg},
        "packages": {
            "@example/component": [
                "@example/component@2.1.2",
                "",
                {},
                "sha512-" + "A" * 86 + "==",
            ]
        },
    }
    (path / "bun.lock").write_text(json.dumps(lock)[:-1] + ",\n}")
    package = {**pkg, "scripts": {"postinstall": "exit 77", "build": "vite build"}}
    if version:
        package["packageManager"] = "bun@" + version
    (path / "package.json").write_text(json.dumps(package))
    return lock


def test_bun_recognizes_nested_clients_without_exposing_install_hooks(tmp_path):
    setup_package(tmp_path / "web")
    setup_package(tmp_path / "web/widgets/carousel")
    setup_package(tmp_path / "web/widgets/carousel/tools")
    (tmp_path / "web/credentials.txt").write_text("private")
    assert bun.targets(tmp_path) == ["web"]
    dirs, files, version, sig = bun._plan(tmp_path, "web")
    assert dirs == ["web/widgets/carousel/tools", "web/widgets/carousel", "web"]
    assert version == "1.2.5" and len(sig) == 64
    for row in files:
        assert set(row) == {"package.json", "bun.lock"}
        assert "scripts" not in json.loads(row["package.json"])
    dockerfile = bun._recipe("node:22-alpine", "arm64", version, len(dirs), sig)
    assert dockerfile.count("--ignore-scripts") == 4
    assert dockerfile.count("--frozen-lockfile") == 3
    assert "bun run" not in dockerfile
    assert "bun-linux-aarch64-musl@1.2.5" in dockerfile


def test_bun_declaration_required_no_fallback(tmp_path):
    setup_package(tmp_path, version=None)
    assert bun.is_bun(tmp_path)
    with pytest.raises(ValueError, match="精确版本"):
        bun._plan(tmp_path, ".")
    (tmp_path / ".bun-version").write_text("1.0.28")
    assert bun._plan(tmp_path, ".")[2] == "1.0.28"
    (tmp_path / "bun.lock").rename(tmp_path / "bun.lockb")
    assert bun.is_bun(tmp_path)
    with pytest.raises(ValueError, match="文本"):
        bun._plan(tmp_path, ".")


@pytest.mark.parametrize(
    "query",
    [
        "private-url",
        "git",
        "link",
        "hash",
        "bin",
        "script",
        "workspace",
        "missing",
        "other",
    ],
)
def test_bun_rejects_unresolvable_sources(tmp_path, query):
    lock = setup_package(tmp_path)
    spec = lock["packages"]["@example/component"]
    if query == "private-url":
        spec[1] = "https://invalid.example/pkg"
    if query == "git":
        spec[0] = "@example/component@git+ssh://invalid.example"
    if query == "link":
        spec[2]["dependencies"] = {"a": "file:../x"}
    if query == "hash":
        spec[3] = ""
    if query == "bin":
        spec[2]["bin"] = {"x": "../../bad"}
    if query == "script":
        spec[2]["scripts"] = {"install": "exit 1"}
    if query == "workspace":
        lock["workspaces"]["app"] = {}
    if query == "missing":
        del lock["workspaces"][""]["dependencies"]
    if query == "other":
        (tmp_path / "pnpm-lock.yaml").touch()
    (tmp_path / "bun.lock").write_text(json.dumps(lock))
    with pytest.raises(ValueError):
        bun._plan(tmp_path, ".")


def test_bun_failure_never_runs_npm_or_overwrites_other_runners(tmp_path):
    setup_package(tmp_path, version="latest")
    sb = SimpleNamespace(
        root=tmp_path,
        project={"runners": {"go": "previous", "npm-build": "fallback"}},
        info={"dependencies": []},
        issues=[],
    )
    bun.prepare(sb, "npm-build", ".")
    assert sb.project["runners"] == {"go": "previous", "npm-build": None}
    assert sb.issues and sb.info["dependencies"][-1]["source"] == "blocked"


def test_bun_worker_requires_immutable_dependencies_and_no_network(
    tmp_path, monkeypatch
):
    setup_package(tmp_path / "front")
    setup_package(tmp_path / "front/sub")
    seen = []
    monkeypatch.setattr(
        bun,
        "docker",
        lambda *args, **kw: (seen.append(args), SimpleNamespace(returncode=0))[1],
    )
    label = bun._plan(tmp_path, "front")[3]
    monkeypatch.setattr(bun, "call", lambda *args: "changed")
    with pytest.raises(ValueError, match="清单"):
        bun.prepare_native(tmp_path, "front", "worker", "image")
    monkeypatch.setattr(
        bun, "call", lambda *args: label if args[0] == "image" else "bridge"
    )
    with pytest.raises(ValueError, match="离线"):
        bun.prepare_native(tmp_path, "front", "worker", "image")
    assert seen == []
    monkeypatch.setattr(
        bun, "call", lambda *args: label if args[0] == "image" else "none"
    )
    cmd, pre = bun.prepare_native(tmp_path, "front", "worker", "image")
    assert cmd == ["bun", "run", "--no-install", "build"]
    assert pre == [{"workdir": "front/sub", "command": cmd, "exit_code": 0}]
    assert tuple(cmd) == seen[-1][-4:]


def test_dist_only_staging_preserves_html_requirement_for_spa(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(mode="w", fileobj=buf) as tar:
        payload = b"body{margin:0}"
        entry = tarfile.TarInfo("ui.css")
        entry.size = len(payload)
        tar.addfile(entry, io.BytesIO(payload))
    dest = tmp_path / "dist"
    with pytest.raises(ValueError, match="页面入口"):
        assets.unpack(buf.getvalue(), dest)
    expected = assets.unpack(buf.getvalue(), dest, require_index=False)
    assert expected == [
        {
            "path": "ui.css",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
    ]
    assert bun._cached({"files": expected}, dest) == dest
    (dest / "ui.css").write_bytes(b"changed")
    with pytest.raises(ValueError, match="变化"):
        bun._cached({"files": expected}, dest)
    with pytest.raises(ValueError, match="未覆盖"):
        assets.unpack(buf.getvalue(), dest, require_index=False)
    assert (dest / "ui.css").read_bytes() == b"changed"


def test_bun_optional_peers_must_reference_declared_dependencies(tmp_path):
    lock = setup_package(tmp_path)
    metadata = lock["packages"]["@example/component"][2]
    metadata.update(
        peerDependencies={"additional": "^3 || ^4"}, optionalPeers=["additional"]
    )
    (tmp_path / "bun.lock").write_text(json.dumps(lock))
    assert bun._files(tmp_path)["bun.lock"]
    metadata["optionalPeers"] = ["unknown"]
    (tmp_path / "bun.lock").write_text(json.dumps(lock))
    with pytest.raises(ValueError, match="可选依赖"):
        bun._files(tmp_path)
