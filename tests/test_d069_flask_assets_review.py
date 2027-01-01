"""Offline, synthetic cross-check of Webpack output and Flask deployment receipts."""

import json
import tarfile
from copy import deepcopy
from io import BytesIO

import pytest

from tests.test_d069_flask_assets import JS, PY
from tests.test_d069_flask_review import digest, reseal, review, sha, verify
from tests.test_d069_flask_review import setup as _service_fixture
from yanzhen.acceptanything import flask_assets

service_setup = _service_fixture

APP = """from flask import Flask
def create_app():
    app = Flask('siteapp')
    app.config['WEBPACKEXT_MANIFEST_PATH'] = 'dist/web.json'
    return app
"""
EXPORT = """import os
from siteapp.server import create_app
if not os.environ.get('APP_NO_GIT'):
    subprocess.check_call(['git','status'])
def export():
    return create_app().url_map
"""
ROOT = "siteapp/static/dist"
NODE = "sha256:" + "8" * 64
NOTICE = "vendor/ui/NOTICE"
META = "vendor/ui/package.json"
MAIN = "vendor/ui/main.js"
UNAVAILABLE = {"source": "cgroup-v2", "state": "unavailable"}


def archive(*, with_notice=True):
    document = {"main": "/compiled/app.js", "alias": "/compiled/app.js"}
    items = {"app.js": b"demo", "unused.map": b"{}", "empty.txt": b""}
    if with_notice:
        document.update({key: "/compiled/" + key for key in (NOTICE, META, MAIN)})
        items.update(
            {
                NOTICE: b"Test license notice",
                META: b'{"name":"@sample/site","version":"1.0.0","main":"./main.js"}',
                MAIN: b"component",
            }
        )
    items["web.json"] = json.dumps(document).encode()
    body = BytesIO()
    with tarfile.open(fileobj=body, mode="w:") as tar:
        for path, data in items.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, BytesIO(data))
    return body.getvalue()


def seal(env, row, opt, *, index=True):
    asset = env["flask_assets"]
    if index and "delivery" in asset:
        asset["delivery"]["index_sha256"] = digest(
            [
                asset[k]
                for k in (
                    "declaration",
                    "files",
                    "manifest_links",
                    "notice_packages",
                    "unserved_documents",
                    "prefix",
                )
            ]
        )
    reseal(env, row, opt)
    row["trial"]["flask_assets_sha256"] = digest(asset)


@pytest.fixture()
def material(service_setup, tmp_path):
    plan, env, row, opt = service_setup
    (tmp_path / "siteapp/static").mkdir()
    (tmp_path / "tools").mkdir()
    paths = {
        "tools/export.py": EXPORT,
        "tools/build.py": PY,
        "webpack.config.mjs": JS,
        "siteapp/server.py": APP,
        "package.json": "{}",
        "package-lock.json": json.dumps(
            {
                "packages": {
                    "node_modules/" + k: {"version": "1.0.0"}
                    for k in (
                        "@sample/site",
                        "webpack",
                        "webpack-cli",
                        "webpack-manifest-plugin",
                    )
                }
            }
        ),
    }
    for name, body in paths.items():
        (tmp_path / name).write_text(body)
    opt["sources"]["siteapp/server.py"] = sha(APP.encode())
    schema = flask_assets.declared(tmp_path)
    env["dependencies"].append(
        {
            "stack": "js",
            "source": "cached",
            "image": NODE,
            "manifest": "5" * 64,
            "files": ["package.json", "package-lock.json"],
        }
    )
    row["trial"].update(dep_start=3, dep_end=3)
    asset = env["flask_assets"] = {
        "declaration": schema,
        "node": NODE,
        "python": opt["runtime"],
        "prefix": "/compiled/",
        "inputs": {"project-inputs.json": "3" * 64, "routes.json": "2" * 64},
        "rule_groups": 12,
        "memory_budget": {"engine_bytes": None, "memory_mib": 5000},
        "worker_budget": {
            "protocol": "node-build-workers/v1",
            "scope": "build-only",
            "cpu_quota": 2,
            "preload_sha256": "444af61c7a384f646800021c33bb33cb1a43767944d70275c8b642ee1bcd5d96",
        },
        "steps": [
            {
                "phase": phase,
                "exit_code": 0,
                "resources": dict(UNAVAILABLE),
                "output_sha256": sha(b""),
            }
            for phase in ("config", "routes", "webpack")
        ],
    }
    asset["steps"][-1]["build_progress"] = {
        "elapsed_ms": 56,
        "pressure_full_ms": 2,
        "renewals": 1,
        "files_observed": 3,
        "phases": ["compile"],
    }
    raw = archive()
    mount = flask_assets.mount(tmp_path, tmp_path / "rendered", schema, asset, raw)
    assert mount[1].endswith("target=/run/yz-static,readonly")
    assert asset["delivery"]["archive_sha256"] == sha(raw)
    assert not (tmp_path / "rendered" / ROOT / NOTICE).exists()
    env["flask_initialization"]["assets_mounted"] = True
    seal(env, row, opt, index=False)
    return plan, env, row, opt, asset


def test_cross_check_immutable_receipt(material, tmp_path):
    plan, env, row, opt, asset = material
    assert asset["references"] == 3 and asset["manifest_entries"] == 5
    assert asset["notice_packages"]["vendor/ui"]["main"] == "main.js"
    assert asset["manifest_links"][sha(NOTICE.encode())] == NOTICE
    before = deepcopy(plan)
    verify(plan, tmp_path)
    verify(plan)
    assert plan == before
    # A digest replacement in either the build inputs or the archive must
    # invalidate a frozen report, even when counts still look plausible.
    for place, key in (
        (asset["delivery"], "archive_sha256"),
        (asset["inputs"], "routes.json"),
        (asset["delivery"], "index_sha256"),
    ):
        original = place[key]
        place[key] = "d" * 64
        with pytest.raises(ValueError):
            verify(plan, tmp_path)
        place[key] = original
    asset["unserved_documents"][0]["sha256"] = "e" * 64
    seal(env, row, opt, index=False)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_package_docs_are_optional(material, tmp_path):
    plan, env, row, opt, asset = material
    flask_assets.mount(
        tmp_path,
        tmp_path / "second",
        asset["declaration"],
        asset,
        archive(with_notice=False),
    )
    assert not asset["notice_packages"] and not asset["unserved_documents"]
    seal(env, row, opt, index=False)
    verify(plan, tmp_path)


@pytest.mark.parametrize(
    "key,value",
    [
        ("delivery.target", "/source"),
        ("delivery.readonly", False),
        ("delivery.manifest_sha256", "1" * 64),
        ("delivery.archive_bytes", 1),
        ("delivery.archive_sha256", "non-hash"),
        ("references", 4),
        ("manifest_entries", 4),
        ("references", True),
        ("prefix", "https://remote.invalid/"),
        ("rule_groups", 0),
        ("inputs.routes.json", "wrong"),
        ("files.0.path", ROOT + "/../test.js"),
        ("files.0.size", 0),
        ("files.0.sha256", sha(b"")),
        ("files.0.path", ROOT + "/app.py"),
        ("files.0.path", "different/app.js"),
        ("unserved_documents.0.served", True),
        ("unserved_documents.0.path", MAIN),
        ("unserved_documents.0.size", 0),
        ("notice_packages.vendor/ui.name", "@other/pkg"),
        ("notice_packages.vendor/ui.metadata_sha256", "0" * 64),
        ("notice_packages.vendor/ui.main", "absent.js"),
        ("notice_packages.vendor/ui.version", "0.1.0"),
        ("notice_packages.vendor/ui.main", "../app.js"),
        ("python", "sha256:" + "2" * 64),
        ("node", "sha256:" + "7" * 64),
        ("steps.1.exit_code", 1),
        ("steps.2.exit_code", None),
        ("steps.0.output_sha256", "broken"),
        ("steps.1.phase", "webpack"),
        ("steps.2.build_progress.pressure_full_ms", 500),
        ("steps.2.build_progress.renewals", 11),
        ("worker_budget.cpu_quota", 7),
        ("worker_budget.scope", "all"),
        ("memory_budget.memory_mib", 6656),
        ("memory_budget.engine_bytes", True),
        ("declaration.flags", ["--mode", "production", "--watch"]),
        ("declaration.config", "different.json"),
        ("declaration.manifest", "index.json"),
        ("declaration.map_field", ["other"]),
        ("declaration.output", ["locations", "other"]),
        ("declaration.prefix", ["locations", "other"]),
        ("declaration.switches", ["X_NO_GIT"]),
        ("declaration.destination", "siteapp/templates"),
        ("declaration.factory", "unknown"),
        ("declaration.generator", "tools/export.py"),
        ("declaration.emitter", "tools/build.py"),
        ("declaration.sources.package.json", "4" * 64),
    ],
)
def test_resealed_inconsistent_receipt(material, tmp_path, key, value):
    plan, env, row, opt, asset = material
    cursor = asset
    parts = key.replace(".json", "+json").split(".")
    for item in parts[:-1]:
        cursor = cursor[int(item)] if isinstance(cursor, list) else cursor[item]
    cursor[parts[-1].replace("+json", ".json")] = value
    seal(env, row, opt)
    with pytest.raises((ValueError, KeyError)):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "event",
    [
        "alias",
        "metadata",
        "main",
        "duplicate",
        "orphan",
        "absent",
        "missing_mount",
        "extra_step",
        "oom",
        "inputs",
        "orphan_trial",
        "symlink",
        "unclaimed",
        "recheck",
    ],
)
def test_missing_or_fabricated_transfer(material, tmp_path, event):
    plan, env, row, opt, asset = material
    links = asset["manifest_links"]
    if event in ("alias", "metadata", "main"):
        dest = {"alias": NOTICE, "metadata": META, "main": MAIN}[event]
        links[sha(b"wrong alias")] = links.pop(sha(dest.encode()))
    if event == "duplicate":
        asset["files"].append(asset["files"][0])
    if event == "orphan":
        links[sha(b"main")] = "missing.js"
    if event == "absent":
        asset["unserved_documents"].clear()
    if event == "missing_mount":
        env["flask_initialization"]["assets_mounted"] = False
    if event == "extra_step":
        asset["steps"].append(deepcopy(asset["steps"][1]))
    if event == "oom":
        asset["steps"][1]["resources"] = {
            "source": "cgroup-v2",
            "state": "observed",
            "before": {"oom_kill": 0},
            "after": {"oom_kill": 1},
            "oom_kill_delta": 1,
        }
    if event == "inputs":
        (tmp_path / "routes.json").write_text("[]")
    if event == "symlink":
        (tmp_path / "siteapp/static/dist").symlink_to(
            tmp_path / "rendered" / ROOT, target_is_directory=True
        )
    if event == "recheck":
        asset["rechecks"] = False
    seal(env, row, opt)
    if event == "unclaimed":
        row["trial"].pop("flask_assets_sha256")
    if event == "orphan_trial":
        env.pop("flask_assets")
    with pytest.raises((ValueError, KeyError)):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "name,old,new",
    [
        ("tools/export.py", ".url_map", ".other"),
        ("tools/export.py", "APP_NO_GIT", "DIFF_NO_GIT"),
        ("tools/export.py", "create_app()", "other()"),
        ("tools/build.py", "'--mode'", "'--watch'"),
        ("tools/build.py", "--output", "--input"),
        ("tools/build.py", "open(filename,", "open('unknown.json',"),
        ("tools/build.py", "'links'", "'other'"),
        (
            "webpack.config.mjs",
            "publicPath:cfg.locations.url",
            "publicPath:cfg.locations.other",
        ),
        ("webpack.config.mjs", "readFileSync(", "otherFileRead("),
        ("webpack.config.mjs", "'web.json'", "'unknown.json'"),
        ("siteapp/server.py", "dist/web.json", "other/web.json"),
        ("siteapp/server.py", "'siteapp'", "'other'"),
        ("package-lock.json", "webpack-cli", "other"),
    ],
)
def test_rehash_does_not_override_semantics(material, tmp_path, name, old, new):
    plan, env, row, opt, asset = material
    path = tmp_path / name
    raw = path.read_text()
    assert old in raw
    path.write_text(raw.replace(old, new))
    fingerprint = sha(path.read_bytes())
    asset["declaration"]["sources"][name] = fingerprint
    if name in opt["sources"]:
        opt["sources"][name] = fingerprint
    seal(env, row, opt)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "phase",
    [
        "bindings",
        "config",
        "routes",
        "dependencies",
        "webpack",
        "manifest",
        "export",
        "recheck",
        "timeout",
        "oom",
        "memory_unavailable",
        "legacy_failure",
        "before_http",
    ],
)
def test_partial_asset_failure_never_masquerades_as_success_or_rejects_other_checks(
    material, tmp_path, phase
):
    plan, env, row, opt, asset = material
    previous = deepcopy(asset)
    if phase == "before_http":
        # Deploy can fail after producing an asset bundle and before the
        # application has been given a mount.
        receipt = env["flask_initialization"]
        for k in (
            "before",
            "assets_mounted",
            "container",
            "database",
            "cache",
            "extensions",
            "after",
            "response",
        ):
            receipt.pop(k)
        receipt["state"] = "preparing"
        env["services"] = []
        for k in ("ready", "flask_origin", "recovered"):
            env.pop(k)
        row.pop("response")
        row.update(state="blocked", error="ValueError")
        seal(env, row, opt)
        verify(plan, tmp_path)
        return
    for k in (
        "delivery",
        "manifest_links",
        "notice_packages",
        "files",
        "references",
        "manifest_entries",
        "unserved_documents",
    ):
        asset.pop(k)
    actual = (
        phase
        if phase not in ("timeout", "oom", "memory_unavailable", "legacy_failure")
        else "webpack"
    )
    asset.update(status="blocked", phase=actual, reason="ValueError")
    keep = {
        "bindings": 0,
        "config": 1,
        "routes": 2,
        "dependencies": 2,
        "recheck": 0,
    }.get(phase, 3)
    del asset["steps"][keep:]
    if keep < 3:
        asset.pop("worker_budget")
    if keep < 3 and phase != "dependencies":
        for k in ("prefix", "rule_groups", "inputs", "memory_budget"):
            asset.pop(k)
    if phase == "bindings":
        asset.pop("node")
        asset.pop("python")
    if phase == "recheck":
        env["flask_assets_history"] = [previous]
    if actual == "webpack" or phase in ("config", "routes"):
        step = asset["steps"][-1]
        if phase == "timeout":
            step["exit_code"] = None
            step.pop("output_sha256")
        elif phase == "oom":
            step["resources"] = {
                "source": "cgroup-v2",
                "state": "observed",
                "before": {"oom_kill": 2},
                "after": {"oom_kill": 4},
                "oom_kill_delta": 2,
            }
            asset["reason"] = step["reason"] = "构建期间容器发生内存不足终止事件"
        else:
            step.update(
                exit_code=137, reason="构建中断，退出码与进程被终止一致，未确认内存不足"
            )
            asset["reason"] = step["reason"]
        if phase == "legacy_failure":
            for item in asset["steps"]:
                item.pop("resources")
            asset.pop("memory_budget")
    env["flask_initialization"]["assets_mounted"] = False
    seal(env, row, opt)
    before = deepcopy(plan)
    verify(plan, tmp_path)
    assert plan == before
    env["flask_initialization"]["assets_mounted"] = True
    seal(env, row, opt)
    with pytest.raises((ValueError, KeyError)):
        verify(plan, tmp_path)


def test_unrelated_framework_without_assets_is_untouched():
    review["verify_flask_assets"]({}, None, None, None)


@pytest.mark.parametrize("source", ["npm-at-commit", "npm-verified-root"])
def test_restore_and_workspace_attestations_bind_same_root(material, tmp_path, source):
    plan, env, row, opt, asset = material
    sources = asset["declaration"]["sources"]
    record = {
        "stack": "js",
        "source": source,
        "image": NODE,
        "origin": "cached",
        "package_sha256": sources["package.json"],
        "lock_sha256": sources["package-lock.json"],
        "tree_sha256": "a" * 64,
        "installed": 4,
        "required": 4,
        "omitted_optional": 0,
    }
    lock = tmp_path / "package-lock.json"
    table = json.loads(lock.read_bytes())
    table["packages"][""] = {"name": "app"}
    lock.write_text(json.dumps(table))
    record["lock_sha256"] = sources["package-lock.json"] = sha(lock.read_bytes())
    if source == "npm-at-commit":
        record.update(
            lifecycle="disabled",
            manifest="a" * 64,
            files=["package.json", "package-lock.json"],
        )
        env["dependencies"][-1] = record
    else:
        record.update(ci_scripts="disabled")
        env["dependencies"].insert(-1, record)
        row["trial"].update(dep_start=4, dep_end=4)
    seal(env, row, opt)
    verify(plan, tmp_path)
    record["required"] = 3
    with pytest.raises(ValueError):
        verify(plan, tmp_path)
    record["required"] = 4
    record["lock_sha256"] = "8" * 64
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_standalone_archive_links_delivery_to_snapshot_even_without_source(
    material, tmp_path
):
    _plan, env, row, opt, asset = material
    manifest = {
        k: {"sha256": v}
        for k, v in (opt["sources"] | asset["declaration"]["sources"]).items()
    }
    review["verify_flask_assets"](
        env, row["trial"], opt, env["flask_initialization"], manifest=manifest
    )
    manifest["package.json"]["sha256"] = "9" * 64
    with pytest.raises(ValueError):
        review["verify_flask_assets"](
            env, row["trial"], opt, env["flask_initialization"], manifest=manifest
        )
