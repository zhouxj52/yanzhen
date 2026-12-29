"""Offline regressions. No Docker daemon, application code, or network needed."""

import base64
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import pytest

from yanzhen.acceptanything import python_wheels as wheels

IMAGE = "sha256:" + "a" * 64
TAG = "yz-deps:py-" + "b" * 12
RAW = b"opaque verified archive"
URL = "https://files.pythonhosted.org/packages/aa/12/" + "e" * 60 + "/"


def metadata(name="driver", version="1.2", binary=None):
    filename = f"{name}-{version}.tar.gz"
    items = [
        {
            "url": URL + filename,
            "filename": filename,
            "digests": {"sha256": wheels._digest(RAW)},
            "size": len(RAW),
            "packagetype": "sdist",
            "yanked": False,
        }
    ]
    if binary:
        items.append(
            {"packagetype": "bdist_wheel", "filename": f"{name}-{version}-{binary}.whl"}
        )
    return {"info": {"name": name, "version": version}, "urls": items}


def proof(manifest=b"driver==1.2\n", profile="full"):
    row = metadata()["urls"][0]
    return {
        "manifest_sha256": wheels._digest(manifest),
        "profile": profile,
        "archives": [
            {
                "pin": "driver==1.2",
                "url": row["url"],
                "size": len(RAW),
                "filename": row["filename"],
                "sha256": wheels._digest(RAW),
                "metadata_sha256": "a" * 64,
            }
        ],
    }


def context(tmp_path, manifest=b"driver==1.2\n"):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "setup.py").write_text('raise ValueError("never run")')
    tmp = tmp_path / "original"
    tmp.mkdir()
    recipe = (wheels.ROOT / "scripts/fusion-runner/Dockerfile.python").read_text()
    (tmp / "Dockerfile").write_text(recipe)
    (tmp / "requirements.txt").write_bytes(manifest)
    return {
        "root": root,
        "reason": "driver==1.2",
        "files": {"requirements.txt": manifest},
        "recipe": recipe,
        "record": [],
        "profile": "full",
        "command": [
            "docker",
            "build",
            "--platform=linux/arm64",
            "--pull=false",
            "-t",
            TAG,
            str(tmp),
        ],
    }


def index(monkeypatch, overrides=None, payload=RAW):
    def request(req):
        if req.url.host == "files.pythonhosted.org":
            return httpx.Response(200, content=payload)
        assert req.url.host == "pypi.org"
        _, _, name, version, _ = req.url.path.split("/")
        return httpx.Response(
            200, json=(overrides or {}).get(name, metadata(name, version))
        )

    transport = httpx.MockTransport(request)
    monkeypatch.setattr(wheels.httpx, "HTTPTransport", lambda **_: transport)


@pytest.mark.parametrize(
    "tag",
    ["py3-none-any", "cp312-cp312-manylinux2014_x86_64", "cp311-cp311-linux_aarch64"],
)
def test_linux_wheel_stays_binary(tag):
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, json=metadata(binary=tag))
        )
    ) as client:
        assert wheels._candidate(client, "driver==1.2") is None


@pytest.mark.parametrize(
    "fault",
    [
        "yanked",
        "name",
        "version",
        "url",
        "multiple",
        "length",
        "digest",
        "source",
        "filename",
    ],
)
def test_invalid_release_never_builds(tmp_path, monkeypatch, fault):
    data = metadata()
    row = data["urls"][0]
    if fault == "yanked":
        row["yanked"] = True
    if fault == "name":
        data["info"]["name"] = "other"
    if fault == "version":
        data["info"]["version"] = "2.0"
    if fault == "url":
        row["url"] = row["url"].replace(
            "files.pythonhosted.org", "files.pythonhosted.org.invalid"
        )
    if fault == "multiple":
        data["urls"].append(row.copy())
    if fault == "length":
        row["size"] += 1
    if fault == "digest":
        row["digests"]["sha256"] = "0" * 64
    if fault == "filename":
        row.update(filename="other-1.2.tar.gz", url=URL + "other-1.2.tar.gz")
    index(monkeypatch, {"driver": data}, b"x" * len(RAW) if fault == "source" else RAW)
    monkeypatch.setattr(wheels, "_build", lambda *_: pytest.fail("unverified"))
    args = context(tmp_path)
    assert not wheels.recover(**args)
    assert args["record"][-1]["state"] == "blocked"


@pytest.mark.parametrize(
    "bad",
    [
        b"driver==1.2 --hash=sha256:1234\n",
        b"driver>=1.2\n",
        b"driver==1.2; sys_platform=='darwin'\n",
        b"other==1.2\n",
        b"driver==1.2\ndriver==1.3\n",
        b"driver==1.2\n-e .\n",
        b"driver==1.2\npkg @ https://www.example.invalid/abc\n",
        b"driver==1.2\n--index-url https://www.example.invalid\n",
        b"driver==1.2\nfile @ file:///tmp/a\n",
        b"driver==1.2\n-r more.txt\n",
    ],
)
def test_unbound_inputs_fail_without_acquisition(tmp_path, monkeypatch, bad):
    monkeypatch.setattr(
        wheels, "_collect", lambda *_: pytest.fail("unexpected acquisition")
    )
    assert not wheels.recover(**context(tmp_path, bad))


@pytest.mark.parametrize(
    "change", ["lock", "manifest", "command", "runtime", "recipe", "profile", "trigger"]
)
def test_unsafe_inputs_refused(tmp_path, monkeypatch, change):
    args = context(tmp_path)
    if change == "lock":
        (args["root"] / "uv.lock").touch()
    if change == "manifest":
        args["files"]["requirements.txt"] += b"requests\n"
    if change == "command":
        args["command"].insert(2, "--network=host")
    if change == "runtime":
        args["recipe"] = "FROM untrusted\n" + args["recipe"]
    if change == "recipe":
        args["recipe"] += "RUN false\n"
    if change == "profile":
        args["profile"] = "override"
    if change == "trigger":
        args["reason"] = "driver==1.2 && true"
    (Path(args["command"][-1]) / "Dockerfile").write_text(args["recipe"])
    monkeypatch.setattr(
        wheels, "_collect", lambda *_: pytest.fail("unexpected acquisition")
    )
    assert not wheels.recover(**args)


def test_batch_isolation_and_inspect_before_publish(tmp_path, monkeypatch):
    args = context(tmp_path, b"driver==1.2\npsycopg2==2.9.12\nsimple==1.0\n")
    index(
        monkeypatch,
        {
            "psycopg2": metadata("psycopg2", "2.9.12", "cp312-cp312-win_amd64"),
            "simple": metadata("simple", "1.0", "py3-none-any"),
        },
    )
    calls = []
    config = {}

    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "build":
            assert cmd[:4] == args["command"][:4]
            assert TAG not in cmd
            ctx = Path(cmd[-1])
            assert ctx != Path(args["command"][-1])
            assert {p.name for p in ctx.iterdir()} == {
                "driver-1.2.tar.gz",
                "psycopg2-2.9.12.tar.gz",
                "Dockerfile",
                "requirements.txt",
                "binary.txt",
                "pins.json",
                "verify.py",
            }
            assert (ctx / "binary.txt").read_text() == "simple==1.0\n"
            assert (ctx / "requirements.txt").read_bytes() == args["files"][
                "requirements.txt"
            ]
            doc = (ctx / "Dockerfile").read_text()
            assert doc.count("FROM compiler AS wheel") == 2
            assert doc.count("RUN --network=none python -I -m pip wheel") == 2
            assert "build-essential libpq-dev" in doc
            assert "libpq5" in doc and doc.count("USER 65534:65534") == 2
            assert "libpq-dev" not in doc.split("FROM runtime_base\n")[-1]
            assert "RUN --network=none python -I -m pip install" in doc
            assert "--find-links=/verified/0 --find-links=/verified/1" in doc
            assert "RUN --network=none python -I -m pip check" in doc
            assert "COPY . " not in doc
            Path(cmd[cmd.index("--iidfile") + 1]).write_text(IMAGE)
            label = doc.splitlines()[-1].split("=", 1)[1]
            config.update(Labels={wheels.LABEL: json.loads(label)}, User="65534:65534")
        if cmd[-1] == IMAGE:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(config).encode(), b"")
        return subprocess.CompletedProcess(cmd, 0, IMAGE.encode(), b"")

    monkeypatch.setattr(wheels.subprocess, "run", run)
    assert wheels.recover(**args)
    assert calls[1][-1] == IMAGE
    assert calls[2] == ["docker", "image", "tag", IMAGE, TAG]
    step = args["record"][-1]
    assert step["state"] == "verified" and step["image"] == IMAGE
    assert {a["pin"] for a in step["archives"]} == {"driver==1.2", "psycopg2==2.9.12"}
    assert (Path(args["command"][-1]) / "Dockerfile").read_text() == args["recipe"]


@pytest.mark.parametrize(
    "change",
    ["plain", "good", "other", "profile", "digest", "user", "badjson", "duplicate"],
)
def test_cached_labels(monkeypatch, change):
    p = proof()
    if change == "profile":
        p["profile"] = "runtime"
    if change == "other":
        p["manifest_sha256"] = "f" * 64
    if change == "duplicate":
        p["archives"] *= 2
    if change == "digest":
        p["archives"][0]["sha256"] = "bad"
    label = base64.b64encode(json.dumps(p).encode()).decode()
    config = {"Labels": {wheels.LABEL: label}, "User": "65534:65534"}
    if change == "plain":
        config["Labels"] = None
    if change == "badjson":
        config["Labels"][wheels.LABEL] = "!"
    if change == "user":
        config["User"] = "root"
    monkeypatch.setattr(
        wheels.subprocess,
        "run",
        lambda cmd, **_: subprocess.CompletedProcess(
            cmd, 0, json.dumps(config).encode(), b""
        ),
    )
    assert wheels.verify_cached(
        image=IMAGE,
        record=[],
        files={"requirements.txt": b"driver==1.2\n"},
        profile="full",
    ) == (change in {"good", "plain"})


@pytest.mark.parametrize(
    "change", ["good", "name", "version", "filename", "report", "duplicate", "symlink"]
)
def test_independent_wheel_identity(tmp_path, change):
    (tmp_path / "pins.json").write_text('["driver==1.2"]')
    check = tmp_path / "verify.py"
    check.write_text(wheels.VERIFY)
    folder = tmp_path / "0"
    folder.mkdir()
    wheel = folder / (
        "other-1.2-py3-none-any.whl"
        if change == "filename"
        else "driver-1.2-py3-none-any.whl"
    )
    name = "other" if change == "name" else "driver"
    ver = "1.9" if change == "version" else "1.2"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("driver-1.2.dist-info/METADATA", f"Name: {name}\nVersion: {ver}\n")
    if change == "duplicate":
        (folder / "another.whl").write_bytes(wheel.read_bytes())
    if change == "symlink":
        wheel.rename(tmp_path / "link")
        wheel.symlink_to(tmp_path / "link")
    cmd = [sys.executable, "-I", "-B", "-S", str(check)]
    result = subprocess.run(cmd, capture_output=True, check=False)
    if change not in {"good", "report"}:
        assert result.returncode != 0
        return
    assert result.returncode == 0
    sha = wheels._digest(wheel.read_bytes())
    assert (
        tmp_path / "forced.txt"
    ).read_text() == f"driver @ {wheel.as_uri()}#sha256={sha}\n"
    row = {
        "metadata": {"name": name, "version": ver},
        "download_info": {
            "url": wheel.as_uri(),
            "archive_info": {
                "hashes": {"sha256": sha if change == "good" else "f" * 64}
            },
        },
    }
    (tmp_path / "report.json").write_text(json.dumps({"install": [row]}))
    result = subprocess.run([*cmd, "installed"], capture_output=True, check=False)
    assert (result.returncode == 0) == (change == "good")


def test_bridge_requires_approved_python_receipt():
    tag = "yz-runtime:" + "b" * 64
    record = [
        {
            "stack": "py",
            "source": "resolution",
            "requested": "python:3.12-slim",
            "selected": tag,
            "base_image": IMAGE,
        }
    ]
    rest = (
        (wheels.ROOT / "scripts/fusion-runner/Dockerfile.python")
        .read_text()
        .partition("\n")[2]
    )
    bridged = f"FROM {tag}\n" + rest
    assert wheels._header(bridged, record).startswith(f"FROM {tag} AS runtime_base\n")
    assert wheels._header("FROM python:3.12-slim\n" + rest).startswith(
        "FROM python:3.12-slim AS "
    )
    with pytest.raises(ValueError):
        wheels._header(bridged, [])
    for field, value in [
        ("base_image", "tag"),
        ("selected", "yz-runtime:" + "c" * 64),
        ("requested", "other:1"),
    ]:
        with pytest.raises(ValueError):
            wheels._header(bridged, [{**record[0], field: value}])


def test_offline_runtime_shared_libraries(tmp_path):
    manifest = b"driver==1.2\nweasyprint==70.0\npsycopg==3.0\n"
    _, lines, _ = wheels._manifest({"requirements.txt": manifest}, "full")
    wheels._prepare(
        tmp_path,
        "FROM python:3.12-slim AS runtime_base\n",
        manifest,
        lines,
        proof(manifest),
    )
    doc = (tmp_path / "Dockerfile").read_text()
    for package, soname in wheels._libraries(lines).items():
        assert package in doc and f'ctypes.CDLL("{soname}")' in doc
    assert "libpangoft2-1.0-0" in doc and "libharfbuzz-subset0" in doc
    assert "RUN --network=none python -I -S -c 'import ctypes;" in doc
    assert not wheels._libraries(
        [("weasyprint", "WeasyPrint; sys_platform == 'darwin'")]
    )


@pytest.mark.parametrize("mode", ["failed_build", "mismatched_proof", "publish_race"])
def test_unverified_build_not_accepted(tmp_path, monkeypatch, mode):
    args = context(tmp_path)
    index(monkeypatch)
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if mode == "failed_build":
            return subprocess.CompletedProcess(cmd, 1, b"", b"Connection reset;PRIVATE")
        if cmd[1] == "build":
            Path(cmd[cmd.index("--iidfile") + 1]).write_text(IMAGE)
        if cmd[-1] == TAG and cmd[2] == "inspect":
            return subprocess.CompletedProcess(cmd, 0, b"sha256:" + b"c" * 64, b"")
        return subprocess.CompletedProcess(cmd, 0, IMAGE.encode(), b"")

    monkeypatch.setattr(wheels.subprocess, "run", run)
    monkeypatch.setattr(
        wheels,
        "_inspect",
        lambda _: None if mode == "mismatched_proof" else proof_actual[0],
    )
    proof_actual = []
    prepare = wheels._prepare

    def save(*values):
        proof_actual.append(values[-1])
        return prepare(*values)

    monkeypatch.setattr(wheels, "_prepare", save)
    assert not wheels.recover(**args)
    step = args["record"][-1]
    assert step["state"] == "blocked" and "PRIVATE" not in str(step)
    if mode != "publish_race":
        assert all(TAG not in call for call in calls)
    assert (
        step["phase"]
        == {
            "failed_build": "compile",
            "mismatched_proof": "readback",
            "publish_race": "publish",
        }[mode]
    )


@pytest.mark.parametrize(
    "name",
    [
        "uv.lock",
        "requirements.dev.lock",
        "poetry.lock",
        "unknown.lock",
        "pylock.runtime.toml",
        "pylock.toml",
    ],
)
def test_polyglot_lock_authority(tmp_path, name):
    for foreign in (
        "composer.lock",
        "yarn.lock",
        "Cargo.lock",
        "Gemfile.lock",
        "bun.lock",
        "mix.lock",
    ):
        (tmp_path / foreign).touch()
    assert not wheels._has_lock(tmp_path)
    (tmp_path / name).touch()
    assert wheels._has_lock(tmp_path)


@pytest.mark.parametrize(
    "data",
    [
        {"Labels": 0},
        {"Labels": False},
        {"Labels": []},
        {"Labels": {"io.yanzhen.python-wheels.v0": "!"}},
        {"Labels": {wheels.LABEL: base64.b64encode(b"null").decode()}},
        {
            "Labels": {
                wheels.LABEL: base64.b64encode(
                    b'{"profile":"full","profile":"runtime"}'
                ).decode()
            }
        },
        {"Labels": {wheels.LABEL: base64.b64encode(b'{"unexpected":true}').decode()}},
    ],
)
def test_malformed_receipt_never_treated_as_ordinary_cache(monkeypatch, data):
    config = {"User": "65534:65534", **(data or {})}
    monkeypatch.setattr(
        wheels.subprocess,
        "run",
        lambda cmd, **_: subprocess.CompletedProcess(
            cmd, 0, json.dumps(config).encode(), b""
        ),
    )
    assert not wheels.verify_cached(
        image=IMAGE,
        record=[],
        files={"requirements.txt": b"driver==1.2\n"},
        profile="full",
    )


@pytest.mark.parametrize("field", ["requirements.txt", "Dockerfile"])
def test_symlinked_context_declined(tmp_path, monkeypatch, field):
    args = context(tmp_path)
    path = Path(args["command"][-1]) / field
    path.rename(tmp_path / field)
    path.symlink_to(tmp_path / field)
    monkeypatch.setattr(
        wheels, "_collect", lambda *_: pytest.fail("unexpected acquisition")
    )
    assert not wheels.recover(**args)


def test_library_cache_must_match_declared_system_dependencies(monkeypatch):
    manifest = b"driver==1.2\nweasyprint==70.0\n"
    data = proof(manifest)
    monkeypatch.setattr(wheels, "_inspect", lambda _: data)
    args = {
        "image": IMAGE,
        "record": [],
        "files": {"requirements.txt": manifest},
        "profile": "full",
    }
    assert not wheels.verify_cached(**args)
    data["libraries"] = wheels._libraries(wheels._manifest(args["files"], "full")[1])
    assert wheels.verify_cached(**args)
    data["archives"][0]["unexpected"] = "hidden-field"
    assert not wheels.verify_cached(**args)
    assert "hidden-field" not in str(args["record"][-1])


def test_real_offline_pip_direct_and_pinned_requirements(tmp_path):
    """Exercise pip's actual resolver using only a synthetic wheel and --dry-run."""
    ensurepip = pytest.importorskip("ensurepip")
    archives = list(Path(ensurepip.__path__[0]).glob("_bundled/pip*.whl"))
    if not archives:
        pytest.skip("interpreter does not ship pip")
    root = tmp_path.resolve()
    folder = root / "0"
    folder.mkdir()
    (root / "downloads").mkdir()
    (root / "pins.json").write_text('["driver==1.2"]')
    (root / "requirements.txt").write_text("driver==1.2\n")
    (root / "verify.py").write_text(wheels.VERIFY)
    file = folder / "driver-1.2-py3-none-any.whl"
    with zipfile.ZipFile(file, "w") as z:
        z.writestr(
            "driver-1.2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: driver\nVersion: 1.2\n",
        )
        z.writestr(
            "driver-1.2.dist-info/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        z.writestr("driver-1.2.dist-info/RECORD", "")
    py = [sys.executable, "-I", "-B", "-S"]
    cmd = [*py, str(root / "verify.py")]
    subprocess.run(cmd, check=True)
    code = (
        "import runpy,sys; sys.path.insert(0, "
        + repr(str(archives[0]))
        + "); runpy.run_module('pip',run_name='__main__')"
    )
    subprocess.run(
        [
            *py,
            "-c",
            code,
            "--isolated",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "--no-index",
            "--only-binary=:all:",
            "--find-links=downloads",
            "--find-links=0",
            "--report",
            "report.json",
            "-r",
            "requirements.txt",
            "-r",
            "forced.txt",
        ],
        check=True,
        cwd=root,
        env={"PIP_CONFIG_FILE": "/dev/null", "HOME": str(root)},
        capture_output=True,
    )
    subprocess.run([*cmd, "installed"], check=True)


@pytest.mark.parametrize(
    "arch,tag,needs_source",
    [
        ("amd64", "cp312-cp312-manylinux_2_28_aarch64", True),
        ("arm64", "cp312-cp312-manylinux_2_28_x86_64", True),
        ("arm64", "cp312-cp312-linux_x86_64", True),
        ("amd64", "cp312-cp312-manylinux2014_x86_64", False),
        ("arm64", "cp39-abi3-manylinux_2_17_aarch64", False),
        ("arm64", "cp39-abi3-manylinux_2_28_x86_64.manylinux2014_aarch64", False),
        ("arm64", "cp311-cp311-manylinux_2_28_aarch64", False),
        ("arm64", "py3-none-any", False),
        ("amd64", "py2.py3-none-any", False),
        ("arm64", "cp312-cp312-linux_unknown", False),
        (None, "cp312-cp312-linux_x86_64", False),
    ],
)
def test_only_explicit_platform_can_exclude_an_unrelated_wheel(arch, tag, needs_source):
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, json=metadata(binary=tag))
        )
    ) as client:
        assert bool(wheels._candidate(client, "driver==1.2", arch)) == needs_source


def test_no_host_architecture_fallback(tmp_path, monkeypatch):
    args = context(tmp_path)
    args["command"].remove("--platform=linux/arm64")
    index(monkeypatch, {"driver": metadata(binary="cp312-cp312-manylinux_2_17_x86_64")})
    monkeypatch.setattr(
        wheels, "_build", lambda *_: pytest.fail("architecture must not be guessed")
    )
    assert not wheels.recover(**args)
    assert args["record"][-1]["target_architecture"] is None
