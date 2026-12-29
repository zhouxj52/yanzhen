"""Synthetic offline receipts. Never import or execute the application's Python files."""

import hashlib
import json
import runpy
import zipfile
from copy import deepcopy
from io import BytesIO
from pathlib import Path

import pytest

script = (
    Path(__file__).resolve().parents[1]
    / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
)
review = runpy.run_path(str(script))
verify = review["verify_flask_services"]
digest = review["digest"]


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def reseal(env, row, option):
    row["binding"] = digest([row["observed"], row["options"]])
    row["input_digest"] = digest(
        {
            "instruction": row["instruction"],
            "observed": row["observed"],
            "options": {str(i): x for i, x in enumerate(row["options"], 1)},
        }
    )
    if not row.get("trial"):
        return
    init = env.get("flask_initialization")
    origin = env.get("flask_origin")
    for obj in (init, origin):
        if obj is not None:
            obj["plan"] = digest(option)
    rows = deepcopy(env["services"])
    row["trial"].update(
        services=digest(rows),
        flask_service_rows=rows,
        flask_proof=digest([option, init, origin, rows]),
    )


@pytest.fixture()
def setup(tmp_path):
    files = {
        "README.md": "Prepare\n" + chr(96) + "manage db init" + chr(96) + "\n",
        "pyproject.toml": '[project.scripts]\nmanage="siteapp.cli:cli"\n',
        "siteapp/cli.py": """from flask.cli import FlaskGroup
from .server import create_app
cli = FlaskGroup(create_app=create_app)
@cli.group()
def db():pass
@db.command()
def init():pass
""",
        "siteapp/server.py": """from flask import Flask
def create_app():
    return Flask(__name__)
""",
        "siteapp/config.py": """import os
path=os.environ["SITE_CONFIG"]
REQUIRED_KEYS={"DATABASE_URL","SECRET_KEY","REDIS_URL","DEFAULT_LOCALE"}
DEFAULTS={"DEFAULT_LOCALE":"en_GB"}
""",
        ".github/workflows/test.yml": """jobs:
  test:
    services:
      db:
        image: postgres:14
      cache:
        image: redis:7
    steps:
      - run: |
          psql test -c 'CREATE EXTENSION unaccent;'
          pytest
""",
    }
    for path, data in files.items():
        item = tmp_path / path
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_text(data)
    sources = {path: sha(data.encode()) for path, data in files.items()}
    snapshot = digest(sources)
    runtime = "sha256:" + "1" * 64
    url = "http://127.0.0.1:31882/"
    option = {
        "kind": "flask_services",
        "version": 1,
        "snapshot": snapshot,
        "runtime": runtime,
        "parity": "unverified",
        "entry": "siteapp.server:create_app()",
        "cli": "siteapp.cli:cli",
        "command": ["manage", "db", "init"],
        "document": "README.md",
        "line": 2,
        "declaration": "siteapp/cli.py",
        "settings": "siteapp/config.py",
        "config": {
            "variable": "SITE_CONFIG",
            "fields": sorted(
                ["DATABASE_URL", "SECRET_KEY", "REDIS_URL", "DEFAULT_LOCALE"]
            ),
            "defaults": {"DEFAULT_LOCALE": "en_GB"},
        },
        "postgres": "14",
        "redis": "7",
        "extensions": ["unaccent"],
        "sources": sources,
    }
    ready = {"probe": "/", "status": 200, "application": "application", "ui": None}
    row = {
        "observed": {"snapshot": snapshot},
        "call": 1,
        "options": [option],
        "instruction": "选择试验",
        "selection": {"choice": 1, "purpose": "按独立文档初始化临时数据库"},
        "state": "ready",
        "response": deepcopy(ready),
        "before": [],
        "trial": {
            "dep_start": 2,
            "dep_end": 2,
            "started": "2026-12-29T20:00:00+00:00",
            "ended": "2026-12-29T20:00:01+00:00",
            "duration_ms": 999,
        },
    }
    db, cache, app, _edge = services = [
        {
            "name": name,
            "image": "sha256:" + str(i) * 64,
            "container": str(i) * 64,
            "source_readonly": name == "application",
        }
        for i, name in enumerate(("database", "cache", "application", "yz-edge"), 2)
    ]
    for service, provider, method in [
        (db, "postgres:14", "database-query"),
        (cache, "redis:7", "ping"),
    ]:
        service.update(
            provider=provider,
            requested=provider,
            probe={
                "method": method,
                "state": "ready",
                "attempts": 2,
                "timeouts": 0,
                "duration_ms": 12,
            },
        )
    app.update(
        image=runtime,
        entry=["python", "-m", "flask", "--app", option["entry"], "run"],
        migration=deepcopy(option["command"]),
        port=8000,
        stages=["migrate", "serve"],
    )
    env = {
        "environment": "isolated",
        "snapshot": snapshot,
        "dependencies": [
            {
                "stack": "py",
                "source": "resolution",
                "directory": ".",
                "profile": "full",
                "manifest_sha256": "2" * 64,
                "sources": {"pyproject.toml": sources["pyproject.toml"]},
            },
            {
                "stack": "py",
                "source": "built",
                "image": runtime,
                "manifest": "3" * 64,
                "files": ["requirements.txt"],
            },
        ],
        "services": services,
        "readiness_history": [{"200": 1}],
        "ready": ready,
        "recovered": {"kind": "flask_services", "parity": "unverified"},
        "flask_initialization": {
            "version": 1,
            "state": "ready",
            "network": "internal",
            "application": "application",
            "isolation": "fresh",
            "parity": "unverified",
            "runtime": runtime,
            "database": db["container"],
            "cache": cache["container"],
            "extensions": {
                "version": 1,
                "requested": ["unaccent"],
                "observed": ["unaccent"],
                "probe": "pg_extension",
            },
            "before": 0,
            "assets_mounted": False,
            "container": app["container"],
            "after": 12,
            "response": deepcopy(ready),
        },
        "flask_origin": {
            "kind": "flask_services",
            "state": "issued",
            "listener": 8000,
            "lease_sha256": sha(url.encode()),
        },
        "recovery": [row],
    }
    plan = {
        "project": {"id": "p", "source_sha256": snapshot},
        "automation": {"environment": env},
        "input": {"url": url},
        "target": {
            "base_url": url,
            "environment": "test",
            "project_id": "p",
            "authorized": True,
        },
    }
    reseal(env, row, option)
    return plan, env, row, option


def bundle(option):
    archive = BytesIO()
    manifest = {k: {"sha256": v} for k, v in option["sources"].items()}
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("source-manifest.json", json.dumps(manifest))
    return {"web.zip": archive.getvalue()}


def test_live_deployment_is_bound_to_its_frozen_trial(setup, tmp_path):
    plan, env, row, option = setup
    files = bundle(option)
    before = deepcopy(plan)
    verify(plan, tmp_path, files)
    verify(plan, None, files)
    assert before == plan
    env["services"][2]["post_probe"] = {"state": "closed"}
    review["verify_recovery_trial"](env, row, option)
    verify(plan, tmp_path)
    env["services"][2]["port"] = 8080
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_snapshot_and_count_binding(setup, tmp_path):
    plan, env, row, option = setup
    env["flask_initialization"]["after"] = 16
    with pytest.raises(ValueError):
        verify(plan, tmp_path)
    env["flask_initialization"]["after"] = 12
    files = bundle(option)
    option["sources"]["README.md"] = "0" * 64
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, None, files)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("flask_initialization.network", "shared"),
        ("flask_initialization.isolation", "reused"),
        ("flask_initialization.version", True),
        ("flask_initialization.after", False),
        ("flask_initialization.before", 1),
        ("flask_initialization.after", 0),
        ("flask_initialization.container", "d" * 64),
        ("flask_initialization.extensions.observed", []),
        ("flask_initialization.cache", "2" * 64),
        ("flask_initialization.assets_mounted", "yes"),
        ("flask_initialization.response.status", 500),
        ("flask_origin.lease_sha256", "a" * 64),
        ("flask_origin.listener", 80),
        ("flask_origin.kind", "gateway_origin"),
        ("recovered.parity", "verified"),
        ("services.0.probe.state", "timeout"),
        ("services.0.provider", "postgres:15"),
        ("services.0.requested", "postgres:15"),
        ("services.1.probe.method", "socket"),
        ("services.1.container", "2" * 64),
        ("services.2.port", 9000),
        ("services.2.entry", ["python", "not-declared.py"]),
        ("services.2.stages", ["serve"]),
        ("services.2.source_readonly", False),
        ("services.2.image", "sha256:" + "9" * 64),
        ("services.2.migration", ["manage", "db", "drop"]),
        ("dependencies.1.image", "sha256:" + "2" * 64),
        ("dependencies.0.sources.pyproject.toml", "5" * 64),
        ("recovery.0.options.0.entry", "siteapp.server:other()"),
        ("recovery.0.options.0.command", ["manage", "db", "create"]),
        ("recovery.0.options.0.config.variable", "OTHER_CONFIG"),
        ("recovery.0.options.0.config.defaults.DEFAULT_LOCALE", "fr_FR"),
        ("recovery.0.options.0.line", 1),
        ("recovery.0.options.0.postgres", "17"),
        ("recovery.0.options.0.version", True),
        ("recovery.0.options.0.parity", "verified"),
        (
            "recovery.0.options.0.config.fields",
            ["DATABASE_URL", "DEFAULT_LOCALE", "REDIS_URL", "SECRET_KEY", "X"],
        ),
        ("recovery.0.trial.dep_start", 1),
        ("readiness_history.0.200", 0),
    ],
)
def test_resealed_false_claims_fail(setup, tmp_path, field, value):
    plan, env, row, option = setup
    path = field.replace("pyproject.toml", "pyproject+toml").split(".")
    cursor = env
    for key in path[:-1]:
        cursor = cursor[int(key) if isinstance(cursor, list) else key]
    cursor[path[-1].replace("+", ".")] = value
    reseal(env, row, option)
    with pytest.raises((ValueError, KeyError)):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "file,before,after",
    [
        ("README.md", "manage db init", "manage db reset"),
        ("pyproject.toml", "siteapp.cli:cli", "siteapp.cli:worker"),
        ("siteapp/cli.py", "def init():", "def init(extra):"),
        ("siteapp/cli.py", "@cli.group()", "@other.group()"),
        ("siteapp/cli.py", "@db.command()", "@db.command('unrelated')"),
        ("siteapp/server.py", "Flask(__name__)", "object()"),
        ("siteapp/config.py", "os.environ", "unrelated"),
        ("siteapp/config.py", "SECRET_KEY", "TEST_TOKEN"),
        (".github/workflows/test.yml", "postgres:14", "postgres:16"),
        (".github/workflows/test.yml", "    steps:", "  other:\n    steps:"),
        (".github/workflows/test.yml", "EXTENSION unaccent", "EXTENSION pgcrypto"),
    ],
)
def test_changed_source_even_when_file_hash_is_replaced(
    setup, tmp_path, file, before, after
):
    plan, env, row, option = setup
    path = tmp_path / file
    original = path.read_text()
    assert before in original
    path.write_text(original.replace(before, after))
    option["sources"][file] = sha(path.read_bytes())
    if file == "pyproject.toml":
        env["dependencies"][0]["sources"][file] = option["sources"][file]
    reseal(env, row, option)
    with pytest.raises((ValueError, KeyError)):
        verify(plan, tmp_path)


@pytest.mark.parametrize(
    "phase", ["none", "preparing", "provider", "initializing", "blocked", "retired"]
)
def test_failed_deployments_retained_without_grant(setup, tmp_path, phase):
    plan, env, row, option = setup
    env.pop("ready")
    env.pop("recovered")
    row.pop("response")
    row.update(state="blocked", error="ValueError")
    init = env["flask_initialization"]
    init.pop("response")
    init.pop("after")
    init.pop("container")
    if phase in ("none", "preparing", "provider"):
        env.pop("flask_origin")
        for key in ("database", "cache", "extensions", "before", "assets_mounted"):
            init.pop(key)
        init["state"] = "preparing"
        if phase == "none":
            env.pop("flask_initialization")
        if phase == "provider":
            env["services"] = env["services"][:1]
            env["services"][0]["probe"]["state"] = "timeout"
            row["error"] = "ServiceUnavailable"
        else:
            env["services"] = []
    elif phase == "initializing":
        env["services"] = env["services"][:2]
        init.update(state="initializing", before=1)
        origin = env["flask_origin"]
        origin.update(state="waiting")
        origin.pop("listener")
        origin.pop("lease_sha256")
    else:
        init.update(
            state="blocked",
            error="ValueError",
            container=env["services"][2]["container"],
        )
    reseal(env, row, option)
    if phase == "retired":
        env["retired_deployments"] = [
            {k: env.pop(k) for k in ("flask_initialization", "flask_origin")}
        ]
        env["services"] = []
    before = deepcopy(plan)
    verify(plan, tmp_path)
    assert before == plan
    env["recovered"] = {"kind": "flask_services", "parity": "unverified"}
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


@pytest.mark.parametrize("state", ["declined", "unavailable"])
def test_model_did_not_launch(setup, tmp_path, state):
    plan, env, row, _option = setup
    row["state"] = state
    if state == "unavailable":
        row.pop("selection")
        row["error"] = "TimeoutError"
    else:
        row["selection"]["choice"] = 0
    for k in ("trial", "before", "response"):
        row.pop(k)
    for k in ("ready", "flask_origin", "flask_initialization", "recovered"):
        env.pop(k)
    env["services"] = []
    verify(plan, tmp_path)
    row["state"] = "ready"
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_does_not_allow_reused_instances(setup, tmp_path):
    plan, env, row, _option = setup
    row["before"] = [deepcopy(env["services"][0])]
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_missing_receipt(setup, tmp_path):
    plan, env, row, option = setup
    env.pop("flask_origin")
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_non_flask_results_unaffected(setup):
    verify(
        {
            "automation": {
                "environment": {"recovery": [{"options": [{"kind": "inspect"}]}]}
            }
        }
    )
    plan, _env, row, _option = setup
    row["options"] = []
    with pytest.raises(ValueError):
        verify(plan)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:31882",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "https://127.0.0.1:31882/",
    ],
)
def test_reject_other_leases(setup, tmp_path, url):
    plan, env, row, option = setup
    plan["target"]["base_url"] = plan["input"]["url"] = url
    env["flask_origin"]["lease_sha256"] = sha(url.encode())
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_redirect_requires_active_landing(setup, tmp_path):
    plan, env, row, option = setup
    for dest in (
        env["ready"],
        row["response"],
        env["flask_initialization"]["response"],
    ):
        dest["status"] = 302
    env["readiness_history"] = [
        {
            "502": 2,
            "302": 1,
            "redirect_200": 1,
            "landing": {"status": 200, "path": "/start", "hops": 1},
        }
    ]
    reseal(env, row, option)
    verify(plan, tmp_path)
    env["readiness_history"][0]["landing"]["status"] = 500
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_bridge_must_match_material_and_provider(setup, tmp_path):
    plan, env, row, option = setup
    db = env["services"][0]
    db["provider"] = "yz-runtime:" + "3" * 64
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)
    env["dependencies"].append(
        {
            "source": "oci-bridge",
            "stack": "runtime",
            "requested": "postgres:14",
            "tag": db["provider"],
            "image": db["image"],
            "state": "confirmed",
        }
    )
    row["trial"]["dep_end"] += 1
    verify(plan, tmp_path)
    env["dependencies"][-1]["state"] = "blocked"
    with pytest.raises(ValueError):
        verify(plan, tmp_path)


def test_simple_toml_on_pre_311():
    parse = review["_flask_simple_scripts"]
    assert parse(
        "[project.scripts]\nmanage = 'demo.cli:main'\n[project.urls]\nhome='demo'"
    ) == {"manage": "demo.cli:main"}
    with pytest.raises(ValueError):
        parse("[project.scripts]\nmanage='demo.cli:main'\nmanage='other.cli:main'")


def test_reject_stale_snapshot_or_injected_service_properties(setup, tmp_path):
    plan, env, row, option = setup
    env["services"][2]["unsafe_extra"] = True
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)
    env["services"][2].pop("unsafe_extra")
    row["observed"]["snapshot"] = "1" * 64
    reseal(env, row, option)
    with pytest.raises(ValueError):
        verify(plan, tmp_path)
