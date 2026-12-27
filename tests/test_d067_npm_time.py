"""Restore only the original graph. A changed tree must not run product tests."""

import json
import shutil
import subprocess

import pytest
from yanzhen.acceptanything import npm_time as recovery

PROVENANCE = {"anonymous": True, "commit": "1" * 40, "committed_at": 1577836800}
WHEN = "2020-01-01T00:00:00Z"
IMAGE = "sha256:" + "d" * 64
CONFLICT = "npm error code EUSAGE\nnpm error Invalid: lock file's lib@1.0.0 does not satisfy lib@1.1.0"


def graph():
    pkg = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/lib/-/lib-1.0.0.tgz",
        "integrity": "sha512-placeholder",
    }
    nodes = {
        "": {"name": "app"},
        "node_modules/lib": pkg,
        "node_modules/darwin": {**pkg, "optional": True},
    }
    return {
        "package.json": b'{"name":"app"}',
        "package-lock.json": json.dumps(
            {"lockfileVersion": 3, "packages": nodes}
        ).encode(),
    }


def test_only_specific_conflict_is_recoverable():
    assert recovery.drift(CONFLICT)
    for s in (
        "",
        CONFLICT.replace("EUSAGE", "EAI_AGAIN"),
        "npm error code EUSAGE",
        CONFLICT + "\nnpm error Missing: lib@1.1.0",
        CONFLICT + "\nnpm error code EINTEGRITY",
    ):
        assert not recovery.drift(s)
    assert recovery.window(graph(), PROVENANCE, []) == WHEN
    for k, v in (
        ("commit", "a" * 12),
        ("commit", "a" * 40 + "x"),
        ("anonymous", "yes"),
        ("anonymous", False),
        ("committed_at", -2),
        ("committed_at", True),
        ("committed_at", 1 << 56),
    ):
        assert recovery.window(graph(), {**PROVENANCE, k: v}, []) is None
    assert recovery.window(graph(), PROVENANCE, ["--strict-peer-deps=true"]) is None
    assert (
        recovery.window({**graph(), "apps/ui/package.json": b"{}"}, PROVENANCE, [])
        is None
    )
    assert recovery.candidate(b"1", WHEN, graph()) != recovery.candidate(
        b"2", WHEN, graph()
    )
    assert recovery.candidate(b"1", WHEN, graph()) != recovery.candidate(
        b"1", WHEN.replace("2020", "2021"), graph()
    )
    lock = graph()["package-lock.json"]
    for field, value in (
        (b"registry.npmjs.org", b"private.example"),
        (b'"lockfileVersion": 3', b'"lockfileVersion": 2'),
    ):
        assert (
            recovery.window(
                {**graph(), "package-lock.json": lock.replace(field, value)},
                PROVENANCE,
                [],
            )
            is None
        )


def sandbox(tmp_path):
    files = graph()
    for k, v in files.items():
        (tmp_path / k).write_bytes(v)
    pkg = tmp_path / "node_modules/lib"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"name":"lib","version":"1.0.0"}')
    material = {
        "packages": {
            "node_modules/lib": json.loads(files["package-lock.json"])["packages"][
                "node_modules/lib"
            ]
        }
    }
    return files, material


def node_verify(tmp_path, tree):
    if not shutil.which("node"):
        pytest.skip("node unavailable")
    (tmp_path / "node_modules/.package-lock.json").write_text(json.dumps(tree))
    return subprocess.run(
        ["node", str(recovery.VERIFIER.resolve())],
        cwd=tmp_path,
        capture_output=True,
        timeout=5,
        check=False,
    )


def test_offline_verification_binds_inputs_and_installed_counts(tmp_path):
    files, tree = sandbox(tmp_path)
    valid = node_verify(tmp_path, tree)
    assert valid.returncode == 0, valid.stderr

    def run(*args, **kwargs):
        assert args[0] == "run" and "--network=none" in args and "--read-only" in args
        assert IMAGE in args and "--entrypoint=node" in args
        return valid.stdout

    receipt = recovery.verify(IMAGE, files, run)
    assert (
        receipt["required"] == receipt["installed"] == receipt["omitted_optional"] == 1
    )
    common = dict(
        record=[],
        when=WHEN,
        files=files,
        key=b"a",
        provenance=PROVENANCE,
        run=run,
        lookup=lambda _: IMAGE,
    )
    assert recovery.restore(**common) == IMAGE
    assert common["record"][-1]["origin"] == "cached"
    for key, value in (
        ("required", True),
        ("installed", 0),
        ("omitted_optional", 0),
        ("package_sha256", "0" * 64),
        ("lock_sha256", "0" * 64),
        ("tree_sha256", ""),
        ("extra", 2),
    ):
        with pytest.raises(ValueError):
            recovery.verify(
                IMAGE, files, lambda *a, **kw: json.dumps({**receipt, key: value})
            )


@pytest.mark.parametrize(
    "drift",
    [
        "integrity",
        "version",
        "missing",
        "resolved",
        "extra",
        "actual",
        "link",
        "absent",
        "symlink",
    ],
)
def test_real_verifier_rejects_drift(tmp_path, drift):
    _, tree = sandbox(tmp_path)
    key = "node_modules/lib"
    obj = tree["packages"][key]
    if drift == "missing":
        tree["packages"].clear()
    elif drift == "extra":
        tree["packages"]["node_modules/extra"] = obj
    elif drift == "actual":
        (tmp_path / key / "package.json").write_text('{"version":"2.0.0"}')
    elif drift == "absent":
        (tmp_path / key / "package.json").unlink()
    elif drift == "symlink":
        (tmp_path / key).rename(tmp_path / "other")
        (tmp_path / key).symlink_to(tmp_path / "other", target_is_directory=True)
    else:
        obj[drift] = "invalid"
    assert node_verify(tmp_path, tree).returncode != 0
