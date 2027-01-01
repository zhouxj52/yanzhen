"""Offline material receipts and corruption cases, no public network or daemon."""

import base64
import hashlib
import io
import json
import runpy
import shutil
import tarfile
import zipfile

import httpx
import pytest

from yanzhen.acceptanything import go_material as gm, registry


@pytest.fixture(scope="module")
def reviewer():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


NAME = "example.org/Widget"
VER = "v1.2.0"
MOD = b"module example.org/Widget\ngo 1.19\n"
ZIP_NAME = f"{NAME}@{VER}/widget.go"


def h1(name, data):
    listing = (hashlib.sha256(data).hexdigest() + "  " + name + "\n").encode()
    return "h1:" + base64.b64encode(hashlib.sha256(listing).digest()).decode()


def fixture():
    zip_hash, mod_hash = h1(ZIP_NAME, b"package widget"), h1("go.mod", MOD)
    return {
        "go.mod": f"module example.org/app\ngo 1.23\nrequire (\n {NAME} {VER} // indirect\n)\n".encode(),
        "go.sum": f"{NAME} {VER} {zip_hash}\n{NAME} {VER}/go.mod {mod_hash}\n".encode(),
    }


@pytest.mark.parametrize(
    "fault",
    [
        "replace",
        "partial",
        "mixed",
        "v1.16",
        "untrusted",
        "traverse",
        "missing",
        "quoted",
    ],
)
def test_offline_candidate_needs_both_lock_records(fault):
    files = fixture()
    if fault == "replace":
        files["go.mod"] += b"replace example.org/Widget => ../other\n"
    if fault == "partial":
        files["go.sum"] = files["go.sum"].splitlines()[0]
    if fault == "mixed":
        files["go.sum"] += files["go.sum"]
    if fault == "v1.16":
        files["go.mod"] = files["go.mod"].replace(b"1.23", b"1.16")
    if fault in ("untrusted", "traverse", "quoted"):
        value = {
            "untrusted": b"localhost:8080/Widget",
            "traverse": b"example.org/../Widget",
            "quoted": b'"example.org/Widget"',
        }[fault]
        files = {k: v.replace(NAME.encode(), value) for k, v in files.items()}
    if fault == "missing":
        files.pop("go.mod")
    assert gm.locked(files) is None


def test_zip_hash_names_and_version(tmp_path):
    path = tmp_path / "pkg"
    version, zh, mh = gm.locked(fixture())[NAME]
    assert gm.escaped(NAME) == "example.org/!widget"
    path.write_bytes(MOD)
    assert gm.validated(path, "mod", NAME, version, mh)
    path.write_bytes(MOD + b" ")
    assert not gm.validated(path, "mod", NAME, version, mh)
    for name, blob in [
        (ZIP_NAME, b"package widget"),
        (ZIP_NAME, b"package changed"),
        ("../a", b"package widget"),
    ]:
        with zipfile.ZipFile(path, "w") as arc:
            arc.writestr(name, blob)
        assert gm.validated(path, "zip", NAME, version, zh) == (
            name == ZIP_NAME and blob == b"package widget"
        )
        if name != ZIP_NAME:
            assert not gm.validated(path, "zip", NAME, version, h1(name, blob))
    path.write_text('{"Version":"v1.1.9"}')
    assert not gm.validated(path, "info", NAME, version, version)


def test_cache_is_rechecked_before_reuse(tmp_path):
    calls = []

    def reply(req):
        calls.append(req.url.path)
        return httpx.Response(200, content=MOD)

    row = gm.locked(fixture())[NAME]
    cache = tmp_path / "cache"
    cache.mkdir()
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        for n in range(3):
            if n == 2:
                next(cache.iterdir()).write_bytes(b"mutated")
            folder = tmp_path / str(n)
            assert gm.material(client, cache, folder, NAME, row, "mod") is (n == 1)
            assert (folder / "example.org/!widget/@v/v1.2.0.mod").read_bytes() == MOD
    assert len(calls) == 2


def test_public_proxy_wont_follow_an_unlisted_storage_redirect(tmp_path):
    seen = []

    def reply(req):
        seen.append(req.url.host)
        return httpx.Response(
            302, headers={"location": "https://files.example.org/object"}
        )

    with (
        httpx.Client(transport=httpx.MockTransport(reply)) as client,
        pytest.raises(ValueError),
    ):
        gm.fetch(client, gm.PROXY + "/example.org/file", "zip", tmp_path / "out")
    assert seen == ["proxy.golang.org"] and not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "mutation",
    ["version", "claim", "error", "extra", "missing", "wrong_lock", "unconfirmed"],
)
def test_go_command_must_return_exact_manifest_and_listing(mutation):
    files = fixture()
    modules = gm.locked(files)
    version, zh, mh = modules[NAME]
    row = dict(Path=NAME, Version=version, Sum=zh, GoModSum=mh)

    def log():
        body = [gm.fingerprint(v) + "  " + k for k, v in files.items()]
        return "\n".join([*body, json.dumps(row), "all modules verified"]).encode()

    assert gm.check_listing(log(), files, modules)
    if mutation == "version":
        row.update(Version="v2.0.0")
    if mutation == "claim":
        row.update(Sum=mh)
    if mutation == "error":
        row.update(Error="not found")
    raw = log()
    if mutation == "extra":
        raw = raw.replace(b"\n{", b"\n" + json.dumps(row).encode() + b"\n{")
    if mutation == "missing":
        raw = raw.replace(json.dumps(row).encode(), b"")
    if mutation == "wrong_lock":
        files["go.sum"] += b"\n"
    if mutation == "unconfirmed":
        raw = raw[:-5]
    with pytest.raises(ValueError):
        gm.check_listing(raw, files, modules)


def test_cache_listing_must_have_matching_source_and_consumer(reviewer, tmp_path):
    files = fixture()
    for k, v in files.items():
        (tmp_path / k).write_bytes(v)
    image = "sha256:" + "1" * 64
    row = dict(
        source="go-integrity",
        protocol=1,
        modules=1,
        stack="go",
        network="none",
        state="verified",
        image=image,
        duration_ms=12,
        exit_code=0,
        log_sha256="0" * 64,
        listing=reviewer["digest"](gm.locked(files)),
        lock=gm.fingerprint(files["go.sum"]),
        mod_sha256=gm.fingerprint(files["go.mod"]),
    )
    consumer = dict(stack="go", source="cached", files=list(files), image=image)
    check = reviewer["verify_materials"]
    check(dict(dependencies=[row, consumer]), {}, tmp_path)
    for pair in [
        [row],
        [dict(row, listing="5" * 64), consumer],
        [dict(row, modules=True), consumer],
        [row, dict(consumer, image="sha256:" + "0" * 64)],
        [consumer, row],
    ]:
        with pytest.raises(ValueError):
            check(dict(dependencies=pair), {}, tmp_path)
    (tmp_path / "go.sum").write_text("changed")
    with pytest.raises(ValueError):
        check(dict(dependencies=[row, consumer]), {}, tmp_path)


def fat_tar(path, content):
    with tarfile.open(path, "w") as arc:
        for name, b in content.items():
            item = tarfile.TarInfo(name)
            item.size = len(b)
            arc.addfile(item, io.BytesIO(b))


@pytest.mark.parametrize(
    "mutation",
    [
        "wrong_layer",
        "wrong_platform",
        "wrong_config",
        "other_target",
        "url",
        "digest",
        "extra_file",
        "duplicate",
        "",
    ],
)
def test_registry_pins_only_manifested_image_bytes(tmp_path, mutation):
    layer = b"example payload"
    config = json.dumps(
        dict(
            os="linux",
            architecture="amd64",
            rootfs=dict(diff_ids=[registry.sha(layer)]),
        )
    ).encode()

    def part(b):
        return dict(size=len(b), digest=registry.sha(b))

    doc = dict(schemaVersion=2, config=part(config), layers=[part(layer)])
    item = dict(Config="config", RepoTags=["unrelated:latest"], Layers=["layer"])
    content = {"config": config, "layer": layer}
    archive, output = tmp_path / "in.tar", tmp_path / "out.tar"
    if mutation == "url":
        doc["layers"][0].update(urls=["https://mirror.example.org/"])
    if mutation == "extra_file":
        content["another-file"] = b"foo"
    if mutation == "wrong_layer":
        content["layer"] = b"?" * len(layer)
    if mutation == "wrong_config":
        content["config"] = b"0" * len(config)
    raw = json.dumps(doc).encode()
    if mutation == "duplicate":
        raw = b'{"schemaVersion":2,' + raw[1:]
    digest = registry.sha(raw if mutation != "digest" else b"different")

    def build():
        doc = registry.descriptor(raw, digest)
        content["manifest.json"] = json.dumps(
            [item] * (2 if mutation == "other_target" else 1)
        ).encode()
        fat_tar(archive, content)
        return registry.repack(
            archive, output, doc, "arm64" if mutation == "wrong_platform" else "amd64"
        )

    if mutation:
        with pytest.raises(ValueError):
            build()
        return
    expected, tag = build()
    assert expected == registry.sha(config) and tag == "yz-runtime:" + expected[7:]
    with tarfile.open(output) as tar:
        assert json.load(tar.extractfile("manifest.json"))[0]["RepoTags"] == [tag]

    def call(*args, **kwargs):
        if "save" in args:
            shutil.copyfile(output, args[3])
        else:
            return registry.sha(b"containerd") + " linux/amd64"

    assert registry.verify_daemon(
        call, tag, expected, "linux/amd64", tmp_path
    ) == registry.sha(b"containerd")
    with pytest.raises(ValueError):
        registry.verify_daemon(
            call, tag, registry.sha(b"tampered"), "linux/amd64", tmp_path
        )
