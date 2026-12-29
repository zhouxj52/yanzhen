"""Locked remote replacements, using only synthetic files and a file:// Go proxy."""

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from yanzhen.acceptanything import go_material as gm
from yanzhen.acceptanything import sandbox

SOURCE = "example.org/Lib"
DEST = "example.org/Fork"
OLD = "v1.4.0"
NEW = "v1.3.2"
DECLARATION = f"module example.org/test\n\ngo 1.20\n\nrequire {SOURCE} {OLD}\n\n"
RULE = f"{SOURCE} {OLD} => {DEST} {NEW}"
IMAGE = "sha256:" + "c" * 64


def h1(contents):
    rows = "".join(
        f"{hashlib.sha256(blob).hexdigest()}  {name}\n"
        for name, blob in sorted(contents.items())
    )
    return "h1:" + base64.b64encode(hashlib.sha256(rows.encode()).digest()).decode()


def module(name=DEST, version=NEW, declared=SOURCE):
    manifest = f"module {declared}\n\ngo 1.20\n".encode()
    code = b"package lib\nconst Value = 42\n"
    contents = {
        f"{name}@{version}/go.mod": manifest,
        f"{name}@{version}/value.go": code,
    }
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for path, content in contents.items():
            archive.writestr(path, content)
    info = json.dumps({"Version": version, "Time": "2024-01-01T00:00:00Z"}).encode()
    zip_sum = h1(contents)
    mod_sum = h1({"go.mod": manifest})
    lock = f"{name} {version} {zip_sum}\n{name} {version}/go.mod {mod_sum}\n".encode()
    return (
        lock,
        {"mod": manifest, "zip": data.getvalue(), "info": info},
        (version, zip_sum, mod_sum),
    )


def fixture(rule="replace " + RULE, *, name=DEST, version=NEW):
    return {
        "go.mod": (DECLARATION + rule + "\n").encode(),
        "go.sum": module(name, version)[0],
    }


def write(root, files):
    for key, data in files.items():
        (root / key).write_bytes(data)


@pytest.mark.parametrize(
    "rule",
    [
        "replace " + RULE,
        "replace (\n\t" + RULE + " // same ABI\n)",
        "replace(\n" + RULE + "\n)",
        f"replace {SOURCE} => {DEST} {NEW}",
    ],
)
def test_uses_only_selected_destination(tmp_path, rule):
    files = fixture(rule)
    write(tmp_path, files)
    assert sandbox.dependency_files(tmp_path, "go")[1] == files
    assert gm.locked(files) == {DEST: module()[2]}
    assert not list(gm.graph_entries(files, gm.locked(files)))


def test_multi_rule_and_stale_version_specific_pins():
    other = "demo.example/other"
    rule = f"replace (\n{RULE}\n{other} v1.0.0 => {other} v1.0.1\n)"
    files = fixture(rule)
    files["go.mod"] += f"require {other} v1.0.2 // indirect\n".encode()
    lock, _, row = module(other, "v1.0.2", other)
    files["go.sum"] += lock
    assert gm.locked(files) == {DEST: module()[2], other: row}
    files["go.sum"] = files["go.sum"].replace(b"v1.0.2", b"v1.0.1")
    assert gm.locked(files) is None


@pytest.mark.parametrize(
    "rule",
    [
        f"replace {SOURCE} => ../local",
        f"replace (\n{SOURCE} => /srv/local\n)",
        f"replace(\n{SOURCE} => ./local\n)",
        f"replace {SOURCE} => C:\\local {NEW}",
        f"replace {SOURCE} => file:///tmp/local {NEW}",
        f"replace {SOURCE} => example.org/../local {NEW}",
        f"replace {SOURCE} => https://example.org/path {NEW}",
        f'replace {SOURCE} => "{DEST}" {NEW}',
        f"replace {SOURCE} => {DEST}",
        f"replace {SOURCE} => {DEST} latest",
        f"replace {SOURCE} => {DEST} v1.02.3",
        f"replace {SOURCE} => {DEST} v1.0.0-01",
        f"replace {SOURCE} => {DEST} v1.0.0-..",
        f"replace {SOURCE} => {DEST}/v2 {NEW}",
        f"replace {SOURCE} => golang.org/toolchain {NEW}",
        f"replace {SOURCE} => {DEST} v1.3.1",
        f"replace {RULE}\nreplace {RULE}",
        f"replace {RULE}\nreplace {SOURCE} => {DEST} {NEW}",
        f"replace {RULE}\nreplace {DEST} => {SOURCE} {OLD}",
        f"replace {RULE}\nrequire {DEST} {NEW}",
        f"replace {RULE}\nrequire {SOURCE} {NEW}",
        f"replace {RULE}\nrequire foo.example/thing {OLD}\nreplace foo.example/thing => {DEST} {NEW}",
        f"replace {RULE}\nreplace other.example/item => ../missing",
        f"replace {RULE}\nexclude {SOURCE} {OLD}",
        f"replace {RULE}\ntoolchain go1.99.0",
        f"replace {RULE}\ntoolchain(\n go1.99.0\n)",
        f"replace {RULE}\nrun sh build.sh",
        f"replace (\n{RULE}",
        f"replace {RULE}\n)",
        f"replace {RULE}\nreplace (\n{SOURCE} => ../sibling\n)",
        f"replace {SOURCE} v1.3.0 => {DEST} {NEW}",
        f"replace {RULE}\nreplace {DEST} => {DEST} {NEW}",
    ],
)
def test_reject_before_runtime_or_registry(tmp_path, monkeypatch, rule):
    files = fixture(rule)
    files["go.sum"] += module(SOURCE, OLD)[0]
    write(tmp_path, files)
    assert gm.locked(files) is None
    monkeypatch.setattr(sandbox, "obtain", lambda *_: pytest.fail("no registry"))
    with pytest.raises(ValueError):
        sandbox.deps(tmp_path, "go", [], public=True)


@pytest.mark.parametrize(
    "fault",
    [
        "manifest_only",
        "zip_only",
        "old",
        "wrong_version",
        "missing",
        "duplicate",
        "symlink",
        "nonpublic",
    ],
)
def test_no_proxy_fallback(tmp_path, monkeypatch, fault):
    files = fixture()
    lock = files["go.sum"]
    files["go.sum"] = {
        "manifest_only": lock.splitlines()[1],
        "zip_only": lock.splitlines()[0],
        "old": module(SOURCE, OLD)[0],
        "wrong_version": module(DEST, OLD)[0],
        "missing": b"",
        "duplicate": lock + lock,
    }.get(fault, lock)
    write(tmp_path, files)
    if fault == "symlink":
        link = tmp_path / "go.sum"
        link.rename(tmp_path / "other")
        link.symlink_to("other")
    monkeypatch.setattr(sandbox, "obtain", lambda *_: pytest.fail("no registry"))
    with pytest.raises(ValueError):
        sandbox.deps(tmp_path, "go", [], public=fault != "nonpublic")


def listing(files, name=DEST, version=NEW):
    _, zh, mh = module()[2]
    row = {"Path": name, "Version": version, "Sum": zh, "GoModSum": mh}
    header = [gm.fingerprint(files[k]) + "  " + k for k in ("go.mod", "go.sum")]
    return "\n".join([*header, json.dumps(row), "all modules verified"]).encode()


@pytest.mark.parametrize("name,version", [(SOURCE, OLD), (SOURCE, NEW), (DEST, OLD)])
def test_listing_compared_to_actual_manifest_even_with_wrong_caller(name, version):
    files = fixture()
    assert gm.check_listing(listing(files), files, gm.locked(files))
    modules = {name: (version, *module()[2][1:])}
    with pytest.raises(ValueError):
        gm.check_listing(listing(files, name, version), files, modules)


def cache_stream(fault=None):
    zip_path, mod_path, dir_path = gm.cache_paths(DEST, NEW)
    blobs = module()[1]
    rows = {
        zip_path: blobs["zip"],
        mod_path: blobs["mod"],
        dir_path + "/value.go": b"package lib\nconst Value = 42\n",
        dir_path + "/go.mod": blobs["mod"],
    }
    if fault == "missing":
        del rows[mod_path]
    if fault == "extra":
        rows[dir_path + "/extra.txt"] = b"unexpected"
    if fault == "name":
        rows[zip_path.replace("!fork", "fork")] = rows.pop(zip_path)
    if fault in ("zip", "mod", "tree"):
        key = {"zip": zip_path, "mod": mod_path, "tree": dir_path + "/value.go"}[fault]
        rows[key] = b"tampered"
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for path, blob in rows.items():
            m = tarfile.TarInfo(path)
            m.size = len(blob)
            tar.addfile(m, io.BytesIO(blob))
        if fault == "link":
            m = tarfile.TarInfo(dir_path + "/link")
            m.type = tarfile.SYMTYPE
            m.linkname = "value.go"
            tar.addfile(m)
    data.seek(0)
    return data


@pytest.mark.parametrize(
    "fault", ["missing", "extra", "name", "zip", "mod", "tree", "link"]
)
def test_wrong_image_bytes_never_pass(fault):
    gm.check_cache(cache_stream(), DEST, module()[2])
    with pytest.raises(ValueError):
        gm.check_cache(cache_stream(fault), DEST, module()[2])


def test_dependency_image_hit_still_reads_immutable_bytes(tmp_path, monkeypatch):
    files = fixture()
    write(tmp_path, files)
    tags = []
    monkeypatch.setattr(sandbox, "obtain", lambda tag, _: (IMAGE, tag))

    def locate(tag):
        tags.append(tag)
        return IMAGE

    monkeypatch.setattr(sandbox, "local", locate)

    def run(command, **kwargs):
        assert "--read-only" in command and "--network=none" in command
        assert "GOTOOLCHAIN=local" in " ".join(command) and IMAGE in command
        if "stdout" in kwargs:
            assert tuple(command[-3:]) == gm.cache_paths(DEST, NEW)
            kwargs["stdout"].write(cache_stream().read())
        return subprocess.CompletedProcess(command, 0, listing(files))

    monkeypatch.setattr(subprocess, "run", run)
    records = []
    assert sandbox.deps(tmp_path, "go", records, public=True) == IMAGE
    assert records[-1]["source"] == "cached"
    assert records[-2]["replacement_check"]["verified"] == [[DEST, *module()[2]]]
    assert len(tags) == 1
    assert records[-1]["manifest"][:12] == tags[-1].split("-")[-1]


@pytest.mark.skipif(
    not shutil.which("go") or not shutil.which("tar"),
    reason="requires local Go and tar",
)
@pytest.mark.parametrize("kind", ["stale", "same", "fork", "fork-original"])
def test_file_proxy_real_go(tmp_path, kind):
    """Exercise Go and cache verification without a service, network, or container."""
    dest = SOURCE if kind in ("stale", "same") else DEST
    version = OLD if kind == "stale" else NEW
    selected = "v1.0.1" if kind == "stale" else OLD
    rule = f"replace {SOURCE} {selected} => {dest} {NEW}"
    files = fixture(rule, name=dest, version=version)
    lock, blobs, _ = module(dest, version, SOURCE if kind == "fork-original" else dest)
    files["go.sum"] = lock
    src = tmp_path / "app"
    src.mkdir()
    write(src, files)
    proxy = tmp_path / "proxy"
    folder = proxy / gm.escaped(dest) / "@v"
    folder.mkdir(parents=True)
    for ext, blob in blobs.items():
        (folder / f"{version}.{ext}").write_bytes(blob)
    env = {
        "PATH": os.environ["PATH"],
        "GOTOOLCHAIN": "local",
        "GOPATH": str(tmp_path / "cache"),
        "GOENV": "off",
        "GOWORK": "off",
        "GOTELEMETRY": "off",
        "GOVCS": "*:off",
        "GONOPROXY": "none",
        "HOME": str(tmp_path),
        "GOPROXY": proxy.as_uri(),
        "GOSUMDB": "off",
    }

    def run(*args):
        return subprocess.run(
            ["go", *args], env=env, cwd=src, check=True, capture_output=True, timeout=30
        ).stdout

    try:
        run("mod", "download")
        env["GOPROXY"] = "off"
        mirrors = run("mod", "download", "-json")
        verified = run("mod", "verify")
        header = "".join(
            gm.fingerprint(files[k]) + "  " + k + "\n" for k in ("go.mod", "go.sum")
        )
        modules = gm.locked(files)
        assert gm.check_listing(header.encode() + mirrors + verified, files, modules)
        assert {k: (src / k).read_bytes() for k in files} == files
        command = ["env", "-i", *[f"{k}={v}" for k, v in env.items()], "/bin/sh", "-ec"]
        check = gm.verify_replaced(command, files, modules)["replacement_check"]
        assert len(check["verified"]) == int(kind != "stale")
        if kind != "stale":
            actual = Path(json.loads(mirrors)["Dir"]) / "value.go"
            actual.chmod(0o600)
            actual.write_text("changed")
            with pytest.raises(ValueError, match="解压目录"):
                gm.verify_replaced(command, files, modules)
    finally:
        for path in (tmp_path / "cache").rglob("*"):
            if path.is_dir():
                path.chmod(0o700)


@pytest.mark.parametrize("fault", ["duplicate_field", "nested_replacement"])
def test_ambiguous_listing(tmp_path, fault):
    files = fixture()
    value = listing(files)
    bad = (
        '"Path":"wrong.dev/dup",'
        if fault == "duplicate_field"
        else '"Replace":{"Version":"v1.9.0"},'
    )
    with pytest.raises(ValueError):
        gm.check_listing(
            value.replace(b"{", b"{" + bad.encode(), 1), files, gm.locked(files)
        )


def test_install_uses_only_offline_go_and_frozen_locks():
    recipe = gm.recipe(Path("scripts/fusion-runner/Dockerfile.go").read_text())
    assert recipe.count("RUN ") == 1
    for term in (
        "RUN --network=none",
        "GOTOOLCHAIN=local",
        "GOWORK=off",
        "GOVCS='*:off'",
        "GOPROXY=file:///opt/yz-proxy go mod download",
        "GOPROXY=off go mod verify",
        "cmp go.mod",
        "cmp go.sum",
    ):
        assert term in recipe


def test_offline_mirror_uses_existing_cache_key(tmp_path, monkeypatch):
    files = fixture()
    modules = gm.locked(files)
    monkeypatch.setattr(gm, "ROOT", tmp_path)
    monkeypatch.setattr(
        gm, "fetch", lambda *a: pytest.fail("cache must not contact network")
    )
    cache = tmp_path / ".cache" / "runner-packages" / "go-v1"
    cache.mkdir(parents=True)
    _, blobs, (_, zh, mh) = module()
    for kind, expected in (("info", NEW), ("zip", zh), ("mod", mh)):
        relative = f"example.org/!fork/@v/{NEW}.{kind}"
        (cache / gm.fingerprint((relative + "\0" + expected).encode())).write_bytes(
            blobs[kind]
        )
    row = gm.prepare(tmp_path, files, modules, [])
    assert row["artifacts"] == row["cached"] == 3 and row["verified"] is False
    assert sorted(p.name for p in (tmp_path / "proxy").rglob("*") if p.is_file()) == [
        NEW + "." + kind for kind in ("info", "mod", "zip")
    ]


@pytest.fixture(scope="module")
def check_receipt():
    import runpy

    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
        "verify_materials"
    ]


def evidence(files, verification, modules):
    from yanzhen.verifyagent.schema import digest

    row = {
        "source": "go-integrity",
        "stack": "go",
        "state": "verified",
        "protocol": 1,
        "duration_ms": 1,
        "mod_sha256": gm.fingerprint(files["go.mod"]),
        "lock": gm.fingerprint(files["go.sum"]),
        "listing": digest(modules),
        "modules": len(modules),
        "image": IMAGE,
        "network": "none",
        "log_sha256": "a" * 64,
        "exit_code": 0,
        "replacement_check": verification,
    }
    dep = {
        "source": "cached",
        "image": IMAGE,
        "stack": "go",
        "files": ["go.mod", "go.sum"],
    }
    return {"dependencies": [row, dep]}


@pytest.mark.parametrize(
    "fault",
    [
        "swap_zip",
        "missing_verified",
        "duplicate",
        "bool",
        "path",
        "version",
        "toolchain",
        "private",
        "overlap",
        "old",
        "drop",
        "source_rule",
        "source_lock",
        "source_local",
        "reordered",
    ],
)
def test_independent_replacement_review(tmp_path, check_receipt, fault):
    files = fixture("replace(\n" + RULE + "\n)")
    write(tmp_path, files)
    receipt = {
        "protocol": 1,
        "rules": [[SOURCE, OLD, OLD, DEST, NEW]],
        "verified": [[DEST, *module()[2]]],
        "unchanged": [],
    }
    project = {"provenance": {"anonymous": True}}
    env = evidence(files, receipt, gm.locked(files))
    row = env["dependencies"][0]
    check_receipt(env, project)
    check_receipt(env, project, tmp_path)
    if fault == "swap_zip":
        receipt["verified"][0][2] = receipt["verified"][0][3]
    if fault == "missing_verified":
        receipt["unchanged"] = receipt.pop("verified")
        receipt["verified"] = []
    if fault == "duplicate":
        receipt["rules"] *= 2
    if fault == "bool":
        receipt["protocol"] = True
    if fault == "path":
        receipt["rules"][0][0] = "../local"
    if fault == "version":
        receipt["rules"][0][4] = OLD
    if fault == "toolchain":
        receipt["rules"][0][0] = "golang.org/toolchain"
    if fault == "private":
        project["provenance"]["anonymous"] = False
    if fault == "overlap":
        receipt["unchanged"] = [[SOURCE, *module(SOURCE, OLD)[2]]]
    if fault == "old":
        receipt["rules"][0][2] = "v1.2.0"
    if fault == "drop":
        row.pop("replacement_check")
    if fault == "source_rule":
        files["go.mod"] = files["go.mod"].replace(
            RULE.encode(), f"{SOURCE} => {DEST} {NEW}".encode()
        )
    if fault == "source_lock":
        files["go.sum"] = files["go.sum"].splitlines()[0]
    if fault == "source_local":
        files["go.mod"] += f"replace {DEST} => ../local\n".encode()
    if fault == "reordered":
        env["dependencies"].reverse()
    if fault.startswith("source_"):
        write(tmp_path, files)
        row.update(
            mod_sha256=gm.fingerprint(files["go.mod"]),
            lock=gm.fingerprint(files["go.sum"]),
        )
    with pytest.raises(ValueError):
        check_receipt(env, project, tmp_path)
    if fault != "drop" and not fault.startswith("source_"):
        with pytest.raises(ValueError):
            check_receipt(env, project)


def test_nonmatching_selector_is_not_a_download(tmp_path, check_receipt):
    previous = "v1.0.0"
    files = fixture(
        f"replace {SOURCE} {previous} => {SOURCE} {NEW}", name=SOURCE, version=OLD
    )
    write(tmp_path, files)
    modules = gm.locked(files)
    proof = gm.verify_replaced([], files, modules)["replacement_check"]
    assert proof["verified"] == [] and proof["unchanged"] == [
        [SOURCE, *modules[SOURCE]]
    ]
    env = evidence(files, proof, modules)
    project = {"provenance": {"anonymous": True}}
    check_receipt(env, project, tmp_path)
    proof["rules"][0][2] = OLD
    with pytest.raises(ValueError):
        check_receipt(env, project, tmp_path)
