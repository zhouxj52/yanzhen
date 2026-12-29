"""Root-only npm rules. All manifests are synthetic, no packages are fetched."""

import base64
import hashlib
import json
import shutil
import subprocess

import pytest
from yanzhen.acceptanything import npm_workspace, npm_time, sandbox

IMAGE = "sha256:" + "d" * 64
MEMBER = "apps/dashboard"
LINK = "node_modules/dashboard"
PACKAGE = "apps/dashboard/node_modules/draw"


def write(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(data))


def sample(root):
    top = {"workspaces": [MEMBER]}
    dependencies = {"draw": "2.3.0"}
    member = {
        "name": "dashboard",
        "dependencies": dependencies,
        "overrides": {"draw": "1.0.1"},
        "scripts": {"postinstall": "false"},
    }
    rows = {
        "": top.copy(),
        MEMBER: {"dependencies": dependencies.copy(), "hasInstallScript": True},
        LINK: {"link": True, "resolved": MEMBER},
        PACKAGE: {
            "version": "2.3.0",
            "resolved": "https://registry.npmjs.org/draw/-/draw-2.3.0.tgz",
            "integrity": "sha512-"
            + base64.b64encode(hashlib.sha512(b"lib").digest()).decode(),
        },
    }
    write(root / "package.json", top)
    write(root / MEMBER / "package.json", member)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": rows})
    return member, rows


def test_member_implicit_name_and_inactive_override(tmp_path):
    member, _ = sample(tmp_path)
    key, files = sandbox.dependency_files(tmp_path, "js")
    assert files[MEMBER + "/package.json"] == json.dumps(member).encode()
    assert npm_workspace.binding(files) == [
        dict(
            path=MEMBER,
            name="dashboard",
            inferred_name=True,
            inactive_member_overrides=1,
        )
    ]
    member["overrides"]["draw"] = "1.0.2"
    write(tmp_path / MEMBER / "package.json", member)
    assert key != sandbox.dependency_files(tmp_path, "js")[0]


@pytest.mark.parametrize(
    "fault",
    [
        "root",
        "alias",
        "integrity",
        "name",
        "link",
        "null",
        "absent",
        "unknown",
        "nested",
        "local",
        "url",
        "unlocked",
        "drift",
        "registry",
        "standalone",
    ],
)
def test_member_requires_bound_root_and_fixed_registry_deps(tmp_path, fault):
    child, table = sample(tmp_path)
    overrides = child["overrides"]
    if fault == "root":
        write(tmp_path / "package.json", {**table[""], "overrides": overrides})
    if fault == "alias":
        child["name"] = "unrelated"
    if fault == "name":
        table[MEMBER]["name"] = "renamed"
    if fault == "null":
        table[MEMBER]["name"] = None
    if fault == "link":
        table[LINK]["resolved"] = "."
    if fault == "absent":
        del table[LINK]
    if fault == "unknown":
        overrides["unknown"] = "1.2.3"
    if fault == "nested":
        overrides["draw"] = {"nested": "1.2.3"}
    if fault == "local":
        overrides["draw"] = "file:../lib"
    if fault == "url":
        overrides["draw"] = "https://example.invalid/pkg"
    if fault == "unlocked":
        del table[PACKAGE]
    if fault == "drift":
        table[MEMBER]["dependencies"]["draw"] = "1.0.1"
    if fault == "integrity":
        table[PACKAGE]["integrity"] = "sha512-abc"
    if fault == "registry":
        table[PACKAGE]["resolved"] = "https://other.invalid/draw.tgz"
    if fault == "standalone":
        write(tmp_path / MEMBER / "package-lock.json", {})
    write(tmp_path / MEMBER / "package.json", child)
    write(tmp_path / "package-lock.json", {"lockfileVersion": 3, "packages": table})
    with pytest.raises(ValueError):
        sandbox.dependency_files(tmp_path, "js")


def layout(root):
    _, table = sample(root)
    del table[""]
    write(root / PACKAGE / "package.json", {"name": "draw", "version": "2.3.0"})
    write(
        root / "node_modules/.package-lock.json",
        {"lockfileVersion": 3, "packages": table},
    )
    (root / LINK).symlink_to("../" + MEMBER, target_is_directory=True)
    return table


def offline_run(root):
    if not shutil.which("node"):
        pytest.skip("Node unavailable")

    def run(*args, **opts):
        assert {
            "--network=none",
            "--read-only",
            "--user=65534:65534",
            "--entrypoint=node",
            IMAGE,
        } <= set(args)
        assert args[-1] == npm_time.VERIFIER.read_text()
        job = subprocess.run(
            ["node", "-e", args[-1]], cwd=root, timeout=5, capture_output=True
        )
        if job.returncode:
            raise ValueError("validator failed")
        return job.stdout

    return run


def test_cached_root_must_match_member_bytes(tmp_path, monkeypatch):
    layout(tmp_path)
    monkeypatch.setattr(sandbox, "local", lambda *_: IMAGE)
    monkeypatch.setattr(sandbox, "call", offline_run(tmp_path))
    record = []
    assert sandbox.deps(tmp_path, "js", record) == IMAGE
    verified = next(i for i in record if i["source"] == "npm-verified-root")
    assert verified["origin"] == "cached" and verified["ci_scripts"] == "disabled"
    assert verified["required"] == verified["installed"] == 3
    _, files = sandbox.dependency_files(tmp_path, "js")
    files[MEMBER + "/package.json"] += b" "
    with pytest.raises(ValueError):
        npm_time.verify(IMAGE, files, offline_run(tmp_path))


@pytest.mark.parametrize(
    "fault", ["package", "link", "absolute", "drift", "removed", "extra", "missing"]
)
def test_cached_root_rejects_drift(tmp_path, monkeypatch, fault):
    table = layout(tmp_path)
    monkeypatch.setattr(sandbox, "local", lambda *_: IMAGE)
    monkeypatch.setattr(sandbox, "call", offline_run(tmp_path))
    if fault == "package":
        write(tmp_path / PACKAGE / "package.json", {"version": "1.0.1"})
    if fault == "link":
        table[LINK]["resolved"] = "different"
    if fault == "absolute":
        (tmp_path / LINK).unlink()
        (tmp_path / LINK).symlink_to(tmp_path / MEMBER)
    if fault == "drift":
        table[PACKAGE]["resolved"] = "file:other"
    if fault == "removed":
        del table[PACKAGE]
    if fault == "extra":
        table["node_modules/other"] = dict(table[PACKAGE])
    if fault == "missing":
        (tmp_path / PACKAGE / "package.json").unlink()
    write(tmp_path / "node_modules/.package-lock.json", {"packages": table})
    record = []
    with pytest.raises(ValueError):
        sandbox.deps(tmp_path, "js", record)
    assert record[-1]["source"] == "blocked"
