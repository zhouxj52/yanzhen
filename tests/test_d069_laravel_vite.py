"""Offline hand-off tests. No host PHP/npm, network, model or container is run."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import assets, composer, environments, php_runtime
from yanzhen.acceptanything import laravel_vite as vite
from yanzhen.verifyagent.schema import digest

IMAGE = "sha256:" + "0" * 64
PHP = "sha256:" + "1" * 64
ID = "e" * 64
WORK = "ui/portal"


def put(file, content):
    file.parent.mkdir(exist_ok=True, parents=True)
    file.write_text(content)
    return file


def sri(data):
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()


def app(tmp_path, rel=WORK):
    root = tmp_path / "input"
    child = {
        "name": "portal",
        "scripts": {"build": "vite build"},
        "devDependencies": {"laravel-vite-plugin": "^3", "vite": "^8"},
    }
    config = """import {defineConfig} from "vite";
import client from "laravel-vite-plugin";
export default defineConfig(({ command }) => {
  const unused = command==="serve" ? require("fs").readFileSync("/never-run") : null;
  return {
    plugins: [client({ input: [
        'src/home.js', // page
        'styles/site.scss'
     ], buildDirectory: "../../../public/build", refresh: true })]
  }
})
"""
    lock = {"lockfileVersion": 3, "packages": {}}
    files = ["package.json", "package-lock.json"]
    if rel == ".":
        config = """import app from "laravel-vite-plugin";
export default {plugins:[app(['src/home.js','styles/site.scss'])]};"""
        lock["packages"][""] = child
        runner = "npm-build"
    else:
        package = {"name": "application", "workspaces": ["ui/*"]}
        put(root / "package.json", json.dumps(package))
        lock["packages"][""] = package
        lock["packages"][rel] = child
        lock["packages"]["node_modules/portal"] = {"link": True, "resolved": rel}
        files.append(rel + "/package.json")
        runner = (
            "npm-build-"
            + hashlib.sha256((rel + "/package.json").encode()).hexdigest()[:12]
        )
    for name in ("vite", "laravel-vite-plugin"):
        lock["packages"]["node_modules/" + name] = {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/" + name + "/-/pkg-1.0.0.tgz",
            "integrity": "sha512-"
            + base64.b64encode(hashlib.sha512(name.encode()).digest()).decode(),
        }
    put(root / rel / "package.json", json.dumps(child))
    put(root / "package-lock.json", json.dumps(lock))
    put(root / rel / "vite.config.js", config)
    put(root / rel / "src/home.js", "export const a = 1;")
    put(root / rel / "styles/site.scss", "body{color:blue;}")
    put(root / "public/index.php", "<?php")
    put(root / "composer.json", '{"require":{"laravel/framework":"^11"}}')
    put(root / "composer.lock", '{"packages":[]}')
    return NS(
        root=root,
        project={"workdirs": {runner: rel}, "runners": {runner: IMAGE}},
        node_images={},
        services={},
        secret="z" * 36,
        pending_overlay=None,
        issues=[],
        info={
            "dependencies": [
                {"stack": "js", "source": "cached", "files": files, "image": IMAGE}
            ],
            "services": [],
        },
    )


def data():
    files = {
        "build/assets/home-a.js": b'console.log("ok");',
        "build/assets/site-b.css": b"body{color:blue}",
        "build/assets/common-c.js": b"class Common{}",
        "build/assets/logo.png": b"image",
    }
    return {
        "src/home.js": {
            "file": "assets/home-a.js",
            "src": "src/home.js",
            "isEntry": True,
            "css": ["assets/site-b.css"],
            "imports": ["_shared"],
            "assets": ["assets/logo.png"],
            "integrity": sri(files["build/assets/home-a.js"]),
        },
        "_shared": {"file": "assets/common-c.js"},
        "styles/site.scss": {
            "file": "assets/site-b.css",
            "src": "styles/site.scss",
            "isEntry": True,
        },
    }, files


def archive(meta, files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        if meta is not None:
            files = {**files, "build/manifest.json": json.dumps(meta).encode()}
        for name, content in files.items():
            item = tarfile.TarInfo(name)
            if content is None:
                item.type = tarfile.SYMTYPE
                item.linkname = "./home.js"
                tar.addfile(item)
            else:
                item.size = len(content)
                tar.addfile(item, io.BytesIO(content))
    return raw.getvalue()


def isolate(sb, monkeypatch, raw=None, code=0, readback=None):
    calls = []

    def run(*args, **kw):
        calls.append(args)
        if "php" in args:
            assert args[2:6] == ("/tmp/project", ID, "php", "-n")
            row = sb.info["static_builds"][-1]
            observed = deepcopy(row["files"])
            if readback:
                observed = readback(observed)
            return NS(stdout=json.dumps(observed).encode(), returncode=0)
        if "builder" in args:
            return NS(stdout=b"attempt", returncode=code)
        if "tar -cf" in args[-1]:
            return NS(stdout=raw or archive(*data()), returncode=0)
        if "node_modules" in args[-1]:
            return NS(stdout=b"", returncode=0)
        pytest.fail(str(args))

    monkeypatch.setattr(vite, "workspace", lambda *a, **kw: nullcontext("builder-id"))
    monkeypatch.setattr(vite, "docker", run)
    import yanzhen.verifyagent.source_runner as runner

    monkeypatch.setattr(runner, "docker", run)
    monkeypatch.setattr(assets, "docker", run)
    return calls


def launch(sb, monkeypatch, gateway_error=False):
    profile = {
        "kind": "artisan_migrate",
        "framework": "laravel",
        "database": "sqlite",
        "entry": "public/index.php",
    }
    monkeypatch.setattr(php_runtime, "options", lambda root: [profile])
    monkeypatch.setattr(composer, "replay", lambda *a, **k: (PHP, "vendor"))
    monkeypatch.setattr(environments, "php_entry", lambda _: "public")
    monkeypatch.setattr(environments, "php_suites", lambda _: {})

    def start(name, image, args, **kw):
        sb.launch = (name, image, args, kw)
        sb.services[name] = ID
        sb.info["services"].append(
            {
                "name": name,
                "image": image,
                "source_readonly": kw["source"],
                "container": ID,
            }
        )

    def gateway():
        if gateway_error:
            raise ValueError("other failure")
        sb.info["services"].append({"name": "gateway"})

    sb.start = start
    sb.gateway = gateway
    environments.serve_php(sb, profile=profile)


@pytest.mark.parametrize("rel", [WORK, "."])
def test_build_and_readback_of_the_actual_workdir(tmp_path, monkeypatch, rel):
    sb = app(tmp_path, rel)
    calls = isolate(sb, monkeypatch)
    before = {p: p.read_bytes() for p in sb.root.rglob("*") if p.is_file()}
    launch(sb, monkeypatch)
    (row,) = sb.info["static_builds"]
    assert row["state"] == "ready" and row["phase"] == "delivered"
    assert row["workdir"] == rel and row["image"] == IMAGE
    assert row["command"] == vite.COMMAND and row["exit_code"] == 0
    assert len(row["files"]) == 5 and len(row["entries"]) == 2
    assert sb.node_images == {} and not sb.issues
    cmd = next(cmd for cmd in calls if "builder" in cmd)
    assert cmd[cmd.index("-w") + 1] == str(Path("/tmp/project") / rel)
    assert cmd[-5:] == tuple(vite.COMMAND)
    _, _, args, kw = sb.launch
    assert kw["source"] and kw["extras"][-1].endswith("target=/run/yz-assets,readonly")
    mounted = Path(kw["extras"][-1].split("source=", 1)[1].split(",target=")[0])
    assert not mounted.is_relative_to(sb.root)
    assert (mounted / "build/manifest.json").is_file()
    assert not (sb.root / "public/build").exists()
    assert all(p.read_bytes() == original for p, original in before.items())
    assert args[1].index("cp -R /run/yz-assets/build") < args[1].index(
        "php artisan migrate"
    )
    binding = sb.info["services"][0]["laravel_vite"]
    assert binding["build"] == digest(row)
    assert binding["readback_sha256"] == digest(row["files"])
    assert binding["count"] == len(row["files"])
    assert "laravel_vite" not in sb.info["services"][1]
    assert sb.info["php_initialization"]["state"] == "service_responded"


@pytest.mark.parametrize(
    "issue",
    [
        "missing",
        "empty",
        "import",
        "dynamic",
        "css",
        "asset",
        "script",
        "input",
        "duplicate-key",
        "sri",
        "symlink",
        "escape",
        "absent",
        "code",
        "bad-data",
    ],
)
def test_invalid_transfer_never_claims_delivery_or_overwrites_checkout(
    tmp_path, monkeypatch, issue
):
    sb = app(tmp_path)
    meta, files = data()
    entry = meta["src/home.js"]
    if issue == "missing":
        meta = None
    elif issue == "empty":
        files["build/assets/logo.png"] = b""
    elif issue == "import":
        meta.pop("_shared")
    elif issue == "dynamic":
        entry["dynamicImports"] = ["absent"]
    elif issue == "css":
        entry["css"] = ["assets/no.css"]
    elif issue == "asset":
        entry["assets"] = ["assets/not-found.png"]
    elif issue == "script":
        entry["file"] = "assets/unsafe.php"
        files["build/assets/unsafe.php"] = b"<?php"
    elif issue == "input":
        meta.pop("styles/site.scss")
    elif issue == "duplicate-key":
        meta = None
        files["build/manifest.json"] = b'{"src/home.js":1,"src/home.js":2}'
    elif issue == "sri":
        entry["integrity"] = sri(b"other")
    elif issue == "symlink":
        files["build/assets/bad.js"] = None
    elif issue == "escape":
        files["build/../override.js"] = b"unsafe"
    elif issue == "absent":
        files.pop("build/assets/home-a.js")
    elif issue == "bad-data":
        entry["imports"] = None
    isolate(sb, monkeypatch, archive(meta, files), 1 if issue == "code" else 0)
    launch(sb, monkeypatch)
    (row,) = sb.info["static_builds"]
    assert row["state"] == "blocked" and row.get("error")
    assert "files" not in row and "entries" not in row
    assert "laravel_vite" not in sb.info["services"][0]
    assert "/run/yz-assets" not in str(sb.launch)
    assert sb.info["php_initialization"]["state"] == "service_responded" and sb.issues
    assert (
        not (sb.root / "public/build").exists()
        and not (sb.root / "public/override.js").exists()
    )


@pytest.mark.parametrize("change", ["digest", "name", "size", "extra", "gateway"])
def test_no_receipt_when_launched_application_does_not_have_the_same_bytes(
    tmp_path, monkeypatch, change
):
    sb = app(tmp_path)

    def wrong(rows):
        if change == "digest":
            rows[0]["sha256"] = "0" * 64
        if change == "name":
            rows[0]["path"] = "another.js"
        if change == "size":
            rows[0]["size"] = False
        if change == "extra":
            rows.append(rows[0])
        return rows

    isolate(sb, monkeypatch, readback=wrong)
    if change == "gateway":
        with pytest.raises(ValueError, match="other failure"):
            launch(sb, monkeypatch, True)
    else:
        launch(sb, monkeypatch)
        assert sb.issues
    assert sb.info["static_builds"][0]["state"] == "staged"
    assert "laravel_vite" not in sb.info["services"][0]


@pytest.mark.parametrize(
    "change",
    [
        "ambiguous",
        "recipe",
        "missing",
        "changed",
        "other",
        "escape",
        "root",
        "lock",
        "missing-img",
        "deps",
        "symlink",
        "config",
        "unknown",
        "asset-dir",
        "preexisting",
        "output-link",
    ],
)
def test_do_not_guess_between_plans_or_use_stale_material(
    tmp_path, monkeypatch, change
):
    sb = app(tmp_path)
    work = sb.root / WORK
    cfg = work / "vite.config.js"
    runner = next(iter(sb.project["workdirs"]))
    if change == "ambiguous":
        put(work / "vite.config.ts", cfg.read_text())
    elif change == "recipe":
        cfg.write_text(cfg.read_text().replace("client({", "other({"))
    elif change == "missing":
        (work / "src/home.js").unlink()
    elif change == "changed":
        spec = json.loads((work / "package.json").read_text())
        spec["name"] = "wrong"
        put(work / "package.json", json.dumps(spec))
    elif change == "other":
        sb.project["workdirs"] = {"npm-build": WORK}
    elif change == "escape":
        cfg.write_text(
            cfg.read_text().replace(
                "../../../public/build", "../../../../outside/build"
            )
        )
    elif change == "root":
        cfg.write_text(cfg.read_text().replace("../../../public/build", "build"))
    elif change == "lock":
        (sb.root / "package-lock.json").unlink()
    elif change == "missing-img":
        sb.project["runners"][runner] = None
        sb.node_images[WORK] = IMAGE
    elif change == "deps":
        sb.info["dependencies"].clear()
    elif change == "symlink":
        (work / "src/home.js").unlink()
        (work / "src/home.js").symlink_to("../styles/site.scss")
    elif change == "config":
        cfg.write_text(
            cfg.read_text()
            .replace("input: [", "input: dynamic /* [")
            .replace("], build", " */ , build")
        )
    elif change == "unknown":
        cfg.write_text(cfg.read_text().replace("plugins:", "root:'..',plugins:"))
    elif change == "asset-dir":
        cfg.write_text(
            cfg.read_text().replace("plugins:", "build:{outDir:'other'},plugins:")
        )
    elif change == "preexisting":
        put(sb.root / "public/build/manifest.json", "old")
    else:
        (sb.root / "public/build").symlink_to("unknown")
    calls = isolate(sb, monkeypatch)
    extras = []
    assert php_runtime.bundle(sb, extras) == ""
    assert not extras and not calls and sb.issues
    if change == "preexisting":
        assert (sb.root / "public/build/manifest.json").read_text() == "old"


@pytest.mark.parametrize(
    "error", ["", "unverified", "other-member", "script-enabled", "stale-lock"]
)
def test_implicit_workspace_name_needs_installed_member_receipt(
    tmp_path, monkeypatch, error
):
    sb = app(tmp_path)
    lock = sb.root / "package-lock.json"
    table = json.loads(lock.read_bytes())
    del table["packages"][WORK]["name"]
    put(lock, json.dumps(table))
    receipt = {
        "stack": "js",
        "image": IMAGE,
        "source": "npm-verified-root",
        "ci_scripts": "disabled",
        "package_sha256": hashlib.sha256(
            (sb.root / "package.json").read_bytes()
        ).hexdigest(),
        "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
        "member_sha256": {
            WORK + "/package.json": hashlib.sha256(
                (sb.root / WORK / "package.json").read_bytes()
            ).hexdigest()
        },
    }
    if error == "other-member":
        receipt["member_sha256"] = {"another/package.json": "a" * 64}
    if error == "script-enabled":
        receipt["ci_scripts"] = "enabled"
    if error == "stale-lock":
        receipt["lock_sha256"] = "e" * 64
    if error != "unverified":
        sb.info["dependencies"].append(receipt)
    calls = isolate(sb, monkeypatch)
    launch(sb, monkeypatch)
    if error:
        assert sb.issues and not calls and "laravel_vite" not in sb.info["services"][0]
    else:
        assert not sb.issues and sb.info["services"][0]["laravel_vite"]["count"] == 5


def test_dev_origin_cannot_be_misreported_as_production_assets(tmp_path, monkeypatch):
    sb = app(tmp_path)
    put(sb.root / "public/hot", "http://localhost:1234")
    calls = isolate(sb, monkeypatch)
    launch(sb, monkeypatch)
    assert not calls and sb.info["static_builds"][0]["state"] == "blocked"
    assert "laravel_vite" not in sb.info["services"][0]


def test_unrelated_php_build_preserves_previous_fallback(tmp_path):
    sb = app(tmp_path)
    sb.project["workdirs"] = {}
    assert vite.stage(sb, []) is None
    assert not sb.issues and "static_builds" not in sb.info
