"""Synthetic Git dependency inputs; offline npm only, no remote IO or containers."""

from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile

import pytest

from yanzhen.acceptanything import npm_git, npm_time, sandbox

COMMIT = "a" * 40
GIT = "git+https://example@github.com/example/compact.git#" + COMMIT
PROVENANCE = {"anonymous": True, "commit": "4" * 40}
IMAGE = "sha256:" + "2" * 64
KEY = "node_modules/compact"
SPEC = {"name": "compact", "version": "1.0.2"}
PROJECT = {"name": "consumer", "version": "0.0.1"}
NPM_OPTIONS = {"oid": "3" * 40, "options": {"legacy-peer-deps": True}}


def sri(blob):
    return "sha512-" + base64.b64encode(hashlib.sha512(blob).digest()).decode()


def source(*, commit=COMMIT, spec=SPEC, fault=None):
    stream = io.BytesIO()
    with tarfile.open(
        fileobj=stream, mode="w:gz", pax_headers={"comment": commit}
    ) as archive:
        for name, data in {
            "package.json": json.dumps(spec),
            "index.js": "throw Error('not loaded')",
        }.items():
            entry = tarfile.TarInfo(f"core-{commit}/" + name)
            entry.size = len(data.encode())
            archive.addfile(entry, io.BytesIO(data.encode()))
        if fault:
            item = tarfile.TarInfo(f"core-{commit}/" + fault)
            if fault == "link":
                item.type = tarfile.SYMTYPE
                item.linkname = "/"
            archive.addfile(item)
    return stream.getvalue()


def run_node(root, code, *args, stdin=b""):
    node = shutil.which("node")
    if (
        not node
        or not (
            Path(node).resolve().parents[1] / "lib/node_modules/npm/package.json"
        ).is_file()
    ):
        pytest.skip("Test needs the npm modules distributed with node")
    return subprocess.run(
        [node, "-e", code, *args],
        input=stdin,
        env={
            "PATH": str(Path(node).parent),
            "HOME": str(root),
            "TMPDIR": str(root),
        },
        cwd=root,
        capture_output=True,
        timeout=10,
    )


def run_pack(root, blob):
    return run_node(
        root, npm_git.PACK.read_text(), COMMIT, json.dumps(SPEC), stdin=blob
    )


def fixture(root, *, ref=GIT, package=b"payload", broken=None):
    deps = {"compact": ref}
    pkg = {**PROJECT, "dependencies": deps, "scripts": {"postinstall": "false"}}
    row = {"resolved": ref, "integrity": sri(package), "version": SPEC["version"]}
    lock = {
        "lockfileVersion": 3,
        "packages": {"": {**PROJECT, "dependencies": deps}, KEY: row},
    }
    if broken:
        broken(pkg, lock, row)
    (root / "package.json").write_text(json.dumps(pkg))
    (root / "package-lock.json").write_text(json.dumps(lock))


def test_documents_stay_unmodified_and_raw_git_is_never_given_to_npm(tmp_path):
    fixture(tmp_path)
    _, originals, pins, stage = npm_git.candidate(tmp_path, PROVENANCE)
    assert set(pins) == {KEY}
    pin = pins[KEY]
    assert pin["url"] == f"https://codeload.github.com/example/compact/tar.gz/{COMMIT}"
    for filename, raw in originals.items():
        assert (tmp_path / filename).read_bytes() == raw
        assert b"git+https" not in stage[filename]
        assert b"file:locked/" in stage[filename]
    assert json.loads(stage["package-lock.json"])["packages"][KEY]["integrity"] == sri(
        b"payload"
    )
    with pytest.raises(ValueError):
        sandbox.dependency_files(tmp_path, "js")  # no use by an unprepared consumer


@pytest.mark.parametrize(
    "ref",
    [
        GIT.replace("example@", "token-value@"),
        GIT.replace("example@", "example:p4ss@"),
        GIT.replace("github.com", "localhost"),
        GIT.replace("github.com", "github.com:443"),
        GIT.replace("compact.git", "compact.git?access=token-value"),
        GIT.replace("compact.git", "../compact.git"),
        GIT.replace(COMMIT, "HEAD"),
        GIT.replace(COMMIT, "c" * 39),
        GIT.replace(COMMIT, "f" * 41),
        GIT.replace("https", "ssh"),
        GIT.replace("https", "http"),
    ],
)
def test_private_or_mutable_refs_blocked_without_echo(tmp_path, ref):
    fixture(tmp_path, ref=ref)
    record = []
    with pytest.raises(npm_git.Blocked) as error:
        sandbox.deps(tmp_path, "js", record, provenance=PROVENANCE)
    logged = str(error.value) + json.dumps(record)
    for private in ("token-value", "p4ss", "@github.com", ref):
        assert private not in logged
    assert record[-1]["source"] == "blocked"


@pytest.mark.parametrize(
    "fault",
    [
        lambda s, l, r: l.update(lockfileVersion=2),
        lambda s, l, r: l.update(dependencies={"unknown": {}}),
        lambda s, l, r: r.update(integrity="sha512-x"),
        lambda s, l, r: r.update(resolved=GIT.replace(COMMIT, "0" * 40)),
        lambda s, l, r: r.update(hasInstallScript=True),
        lambda s, l, r: r.update(link=True),
        lambda s, l, r: r.update(dependencies={"unknown": "file:x"}),
        lambda s, l, r: r.update(dependencies={"unknown": "https://example.invalid/x"}),
        lambda s, l, r: r.update(name="other"),
        lambda s, l, r: l["packages"].update({"node_modules/sub": {**r}}),
        lambda s, l, r: s.update(overrides={"compact": {"sub": "file:tmp"}}),
        lambda s, l, r: s.update(packageManager="pnpm@11.0.0"),
        lambda s, l, r: s.update(workspaces=["nested"]),
        lambda s, l, r: s.update(version="1.0.0"),
    ],
)
def test_git_graph_fail_closed(tmp_path, fault):
    fixture(tmp_path, broken=fault)
    with pytest.raises(npm_git.Blocked):
        npm_git.candidate(tmp_path, PROVENANCE)


def test_anonymous_source_only(tmp_path):
    fixture(tmp_path)
    for prov in (
        None,
        {},
        {**PROVENANCE, "anonymous": 1},
        {**PROVENANCE, "commit": "main"},
    ):
        with pytest.raises(npm_git.Blocked):
            npm_git.candidate(tmp_path, prov)


@pytest.mark.parametrize(
    "fault", ["link", "../other", "node_modules/foo", ".npmrc", "package.json", "@meta"]
)
def test_pack_rejects_unsafe_entries(tmp_path, fault):
    assert run_pack(tmp_path, source(fault=fault)).returncode
    assert not list(tmp_path.iterdir())


def test_pack_requires_exact_source_metadata(tmp_path):
    for mutated in (
        source(commit="0" * 40),
        source(spec={**SPEC, "name": "other"}),
        source(spec={**SPEC, "scripts": {"prepare": "false"}}),
        source(spec={**SPEC, "dependencies": {"extra": "1.0.0"}}),
        source(spec={**SPEC, "workspaces": ["work"]}),
    ):
        assert run_pack(tmp_path, mutated).returncode


def test_candidate_sri_must_bind_package_not_git_source(tmp_path):
    import zlib

    raw = source()
    archive = run_pack(tmp_path, raw)
    assert archive.returncode == 0
    npm = archive.stdout
    raw_tar = zlib.decompress(npm, 31)
    alternate = npm[:10] + zlib.compress(raw_tar, 1, wbits=31)[10:]
    locked = npm[:10] + zlib.compress(raw_tar, 9, wbits=31)[10:]
    assert npm_git.checked_bytes(npm, sri(npm)) == (npm, "npm")
    assert npm_git.checked_bytes(alternate, sri(locked)) == (locked, "npm-zlib9")
    for value in (npm, alternate, npm + b"x", npm[:-3], b"garbage"):
        with pytest.raises(npm_git.Blocked):
            npm_git.checked_bytes(value, sri(raw))


def test_fetch_anonymous_https_no_redirect(monkeypatch):
    seen = []

    class Client:
        def __init__(self, **options):
            assert options["follow_redirects"] is options["trust_env"] is False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            seen.append(url)
            return type("Redirect", (), {"status_code": 302})()

    monkeypatch.setattr(npm_git.httpx, "Client", Client)
    with pytest.raises(npm_git.Blocked):
        npm_git.fetch("https://codeload.github.com/owner/name/tar.gz/" + COMMIT)
    assert len(seen) == 1


def test_pack_command_uses_stdin_and_no_mounts(monkeypatch, tmp_path):
    fixture(tmp_path)
    _, _, pins, _ = npm_git.candidate(tmp_path, PROVENANCE)

    def run(cmd, **kwargs):
        assert {
            "--network=none",
            "--read-only",
            "--user=65534:65534",
            "--cap-drop=ALL",
            "--pull=never",
            IMAGE,
            "-i",
        } <= set(cmd)
        assert not any("--mount" in i or i == "-v" for i in cmd)
        assert GIT not in str(cmd) and kwargs["input"] == b"source"
        return subprocess.CompletedProcess(cmd, 0, stdout=b"bytes")

    monkeypatch.setattr(npm_git.subprocess, "run", run)
    assert npm_git.pack(IMAGE, pins[KEY], b"source") == b"bytes"


def test_real_offline_npm_and_verifier(tmp_path):
    raw = source()
    packed = run_pack(tmp_path, raw).stdout
    fixture(tmp_path, package=packed)
    _, files, pins, staged = npm_git.candidate(tmp_path, PROVENANCE)
    pin = pins[KEY]
    install = tmp_path / "work"
    (install / "locked").mkdir(parents=True)
    (install / pin["archive"]).write_bytes(packed)
    for k, v in staged.items():
        (install / k).write_bytes(v)
    node = Path(shutil.which("node"))
    result = subprocess.run(
        [
            node.parent / "npm",
            "ci",
            "--offline",
            "--no-fund",
            "--no-audit",
            "--ignore-scripts",
            "--legacy-peer-deps=true",
        ],
        cwd=install,
        env={"PATH": str(node.parent), "HOME": str(tmp_path)},
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    proof = install / "install-proof"
    proof.mkdir()
    for name in files:
        shutil.copyfile(install / name, proof / name)
        (install / name).write_bytes(files[name])

    def verify(*args, **kwargs):
        assert args[-1] == "npm-git-proof"
        res = run_node(install, args[-2], args[-1])
        if res.returncode:
            raise ValueError("offline verifier rejected")
        return res.stdout

    row = npm_time.verify(IMAGE, files, verify, staged=staged)
    assert row["installed"] == row["required"] == 1
    assert row["lock_sha256"] == npm_git.sha(files["package-lock.json"])
    for name in (
        "package.json",
        "install-proof/package-lock.json",
        pin["archive"],
        KEY + "/package.json",
        KEY + "/index.js",
    ):
        path = install / name
        saved = path.read_bytes()
        path.write_bytes(b"{}")
        with pytest.raises(ValueError):
            npm_time.verify(IMAGE, files, verify, staged=staged)
        path.write_bytes(saved)
    (install / KEY / "unbound.js").write_bytes(b"extra")
    with pytest.raises(ValueError):
        npm_time.verify(IMAGE, files, verify, staged=staged)


def test_deps_stages_only_verified_bytes_in_private_copy(tmp_path, monkeypatch):
    fixture(tmp_path)
    image = "sha256:" + "a" * 64
    originals = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    builds = []
    record = []

    def build(command, **options):
        assert command[:2] == ["docker", "build"]
        work = Path(command[-1])
        recipe = (work / "Dockerfile").read_text()
        assert "COPY staged/ ./" in recipe
        assert "npm ci --legacy-peer-deps=true --ignore-scripts" in recipe
        assert "npm rebuild" not in recipe and "RUN --network=none" in recipe
        for name, blob in originals.items():
            assert (work / name).read_bytes() == blob
            assert b"file:locked/" in (work / "staged" / name).read_bytes()
        assert next((work / "staged/locked").glob("*.tgz")).read_bytes() == b"payload"
        builds.append(command)
        return subprocess.CompletedProcess(command, 0)

    def attest(*args, **kwargs):
        assert args[0] == image and args[1] == originals
        assert "staged" in kwargs
        record.append(dict(source="verified", origin=args[4]))

    monkeypatch.setattr(sandbox, "obtain", lambda *a: (IMAGE, "node:22-alpine"))
    monkeypatch.setattr(sandbox, "local", lambda *a: image if builds else None)
    monkeypatch.setattr(sandbox, "call", lambda *a, **kw: "amd64")
    monkeypatch.setattr(sandbox.subprocess, "run", build)
    monkeypatch.setattr(npm_time, "attest", attest)
    monkeypatch.setattr(npm_git, "pack", lambda *a: b"payload")
    monkeypatch.setattr(npm_git, "fetch", lambda *a: b"raw")
    for expected in ("built", "cached"):
        assert (
            sandbox.deps(tmp_path, "js", record, npm=NPM_OPTIONS, provenance=PROVENANCE)
            == image
        )
        assert record[-2] == dict(source="verified", origin=expected)
    assert len(builds) == 1 and GIT not in str(record)
    assert originals == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("case", ["good", "digest", "unknown", "install"])
def test_both_runners_bound_to_one_verified_image(tmp_path, case, monkeypatch):
    """Drive normal preparation without running anything from a target or network."""
    from yanzhen.acceptanything import restoration

    project = dict(
        id="test",
        source_sha256="0" * 64,
        files=2,
        runners={"npm-build": None, "jest": None, "pytest": "other"},
        workdirs={"npm-build": ".", "jest": "."},
        provenance={**PROVENANCE, "inputs": {"npm": {".": NPM_OPTIONS}}},
    )
    sb = sandbox.Sandbox("sample", project)
    try:
        monkeypatch.setattr(sb, "network", lambda *_: "network-mock")
        monkeypatch.setattr(sb, "launch_apps", lambda *_: None)
        monkeypatch.setattr(sandbox, "copy_snapshot", lambda *args: None)
        monkeypatch.setattr(
            sandbox, "docker", lambda *a, **k: pytest.fail("unexpected container")
        )
        monkeypatch.setattr(restoration, "compile_catalogs", lambda *args, **kw: None)
        monkeypatch.setattr(restoration, "inferred_apps", lambda *_: [])
        monkeypatch.setattr(sandbox, "declaration", lambda *_: {})
        fixture(
            sb.root,
            ref=GIT if case != "unknown" else GIT.replace("example@", "credential@"),
        )
        builds = []

        def run(cmd, *args, **kwargs):
            assert cmd[:2] == ["docker", "build"]
            builds.append(cmd)
            if case == "install":
                return subprocess.CompletedProcess(
                    cmd, 1, stderr=b"npm error code EUSAGE\n" + GIT.encode()
                )
            return subprocess.CompletedProcess(cmd, 0)

        monkeypatch.setattr(sandbox, "obtain", lambda *args: (IMAGE, "node:22-alpine"))
        monkeypatch.setattr(sandbox, "local", lambda *args: IMAGE if builds else None)
        monkeypatch.setattr(sandbox, "call", lambda *args, **kwargs: "amd64")
        monkeypatch.setattr(npm_git, "fetch", lambda *args: b"raw")
        monkeypatch.setattr(
            npm_git,
            "pack",
            lambda *args: b"corrupt" if case == "digest" else b"payload",
        )
        monkeypatch.setattr(npm_time, "attest", lambda *a, **k: None)
        monkeypatch.setattr(sandbox.subprocess, "run", run)
        sb.prepare()
        assert len(builds) == int(case in ("good", "install"))
        assert sb.project["runners"]["pytest"] == "other"
        assert (
            sb.project["runners"]["npm-build"]
            == sb.project["runners"]["jest"]
            == (IMAGE if case == "good" else None)
        )
        assert len(sb.issues) == int(case != "good")
        logs = json.dumps([sb.issues, sb.info], ensure_ascii=False)
        assert "credential@" not in logs and GIT not in logs
        if case == "unknown":
            assert "公开 GitHub" in logs
        if case == "digest":
            assert "打包格式不匹配" in logs
        if case == "install":
            assert "EUSAGE" in logs
    finally:
        sb.temp.cleanup()
