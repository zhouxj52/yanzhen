"""Declaration, state initialization, lifecycle and standalone verification."""

import json
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import sandbox, web_entry, web_state
from yanzhen.verifyagent.schema import digest, now

offline = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
IMAGE = "sha256:" + "f" * 64


def project(root, *, migration="node migrate.mjs", cache=True, driver="pg", node=False):
    source = root / ("app.mjs" if node else "app.ts")
    scripts = {"start": "node app.mjs" if node else "tsx app.ts"}
    if migration:
        scripts["db:migrate"] = migration
    deps = {driver: "1.0", "tsx": "4.20"}
    if cache:
        deps["redis"] = "5.0"
    pkg = {"name": "app", "scripts": scripts, "dependencies": deps}
    (root / "package.json").write_text(json.dumps(pkg))
    (root / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": pkg}})
    )
    (root / "migrate.mjs").write_text("use(process.env.DATABASE_URL)")
    source.write_text("""/* illustration only
        process.env.POSTGRES_URL
        */
        const dbUrl=process.env['DATABASE_URL'];
        const cache = process.env.REDIS_URL;
        server.listen(process.env.PORT)
        // process.env.POSTGRES_URL;
        const example="process.env.POSTGRES_URL";
        """)
    return source


@pytest.mark.parametrize("node", [True, False])
@pytest.mark.parametrize("cache", [True, False])
@pytest.mark.parametrize("migrate", ["node migrate.mjs", None, "tsx migrate.mjs"])
def test_option(tmp_path, node, cache, migrate):
    project(tmp_path, migration=migrate, cache=cache, node=node)
    (act,) = web_state.options(tmp_path)
    assert act["kind"] == "web_state"
    assert act == offline["web_state_option"](tmp_path, ".", "start")
    assert web_state.state_grammar(act) and offline["state_grammar"](act)
    assert [r["service"] for r in act["providers"]] == (
        ["database", "cache"] if cache else ["database"]
    )
    assert act["providers"][0]["source"][0]["line"] == 4
    assert bool(act["migration"]) == bool(migrate)
    assert act["runtime"] == ("node-service" if node else "ts-service")
    if node:
        assert not web_entry.options(tmp_path)


@pytest.mark.parametrize(
    "migration",
    [
        "node migrate.mjs ; echo ok",
        "prisma db push",
        "./migrate.mjs",
        "tsx ./missing.ts",
        "node migrate.mjs --force",
        "npm run db:migrate",
        "node /data/migrate.mjs",
        "node ../migrate.mjs",
        "node -p eval",
        "node src/./unknown.js",
    ],
)
def test_reject_unverifiable_migration(tmp_path, migration):
    project(tmp_path, migration=migration)
    assert not web_state.options(tmp_path)


@pytest.mark.parametrize(
    "reason",
    [
        "no_usage",
        "unused",
        "unresolved",
        "other_package",
        "comment",
        "doc",
        "hidden",
        "ambiguous",
        "hook",
    ],
)
def test_no_inferred_runtime(tmp_path, reason):
    file = project(
        tmp_path,
        migration=None,
        cache=False,
        driver="other" if reason == "unused" else "pg",
    )
    if reason in {"no_usage", "other_package", "comment", "doc", "hidden"}:
        file.write_text("server.listen(process.env.PORT)")
    if reason == "comment":
        file.write_text("""server.listen(process.env.PORT)
            /* process.env.DATABASE_URL */
            // const c=process.env.DATABASE_URL
            const sample = 'process.env.DATABASE_URL'
        """)
    if reason == "other_package":
        sub = tmp_path / "other"
        sub.mkdir()
        (sub / "package.json").write_text("{}")
        (sub / "run.js").write_text("process.env.DATABASE_URL")
    if reason in {"doc", "hidden"}:
        folder = tmp_path / ("docs" if reason == "doc" else ".artifacts")
        folder.mkdir()
        (folder / "run.js").write_text("process.env.DATABASE_URL")
    if reason == "ambiguous":
        file.write_text(file.read_text() + "\nuse(process.env.POSTGRES_URL)")
    if reason == "unresolved":
        (tmp_path / "package-lock.json").unlink()
    if reason == "hook":
        path = tmp_path / "package.json"
        pkg = json.loads(path.read_text())
        pkg["scripts"].update(
            {"db:migrate": "node migrate.mjs", "predb:migrate": "node setup.js"}
        )
        path.write_text(json.dumps(pkg))
    assert not web_state.options(tmp_path)


def execute(root, monkeypatch, *, fail="", cache=True, migrate="node migrate.mjs"):
    source = project(root, cache=cache, migration=migrate)
    (item,) = web_state.options(root)
    row = {"state": "selected", "options": [item], "selection": {"choice": 1}}
    info = {"recovery": [row], "dependencies": [], "services": [], "warnings": []}
    services = {}
    deployed = []

    def bind(name, origin):
        ident = str(1 + len(deployed)) * 64
        services[name] = ident
        s = {
            "name": name,
            "container": ident,
            "image": IMAGE,
            "source_readonly": origin,
        }
        info["services"].append(s)
        deployed.append(name)
        return s

    def deploy(name, image, args, env, source, entry):
        assert env["DATABASE_URL"] == "postgresql://runner:ephemeral@database:5432/test"
        if cache:
            assert env["REDIS_URL"] == "redis://cache:6379/0"
        assert source and entry == "/bin/sh" and "npm run" not in args[1]
        cmd = item["migration"] if name == "migration" else item
        assert args[-len(cmd["argv"]) :] == cmd["argv"]
        return bind(name, True)["container"]

    def provider(name, dep):
        part = bind(name, False)
        part.update(
            provider=":".join(dep),
            requested=":".join(dep),
            probe={
                "method": "ping" if name == "cache" else "database-query",
                "state": "timeout" if fail == "cold" else "ready",
                "attempts": 2,
                "timeouts": 0,
                "duration_ms": 450,
            },
        )

    def install(path, kind, record, **kw):
        record.append(
            {
                "stack": kind,
                "manifest": "m",
                "image": IMAGE,
                "files": ["package.json", "package-lock.json"],
            }
        )
        if fail == "drift":
            source.write_text(source.read_text() + "\nport = 3000")
        return IMAGE

    def gateway():
        bind("yz-edge", False)
        info["readiness_history"] = [{"200": 1}]
        info["ready"] = {"status": 200, "application": "application", "probe": "/"}

    def live():
        return [
            {"service": name, "running": True, "oom": False, "exit_code": 0}
            for name in services
        ]

    counts = iter(
        [
            1 if fail == "occupied" else 0,
            0 if fail == "no_state" else 2,
            0 if fail == "lost" else 2,
        ]
    )

    def call(*cmd, **kw):
        if cmd[0] == "exec":
            assert cmd[1] == services["database"] and "pg_catalog.pg_tables" in cmd[-1]
            return str(next(counts))
        assert cmd[-1] == services["migration"]
        if cmd[0] == "wait":
            if fail == "unknown":
                raise ValueError("状态未知")
            return "1" if fail == "error" else "0"
        return "" if fail == "not_removed" else cmd[-1]

    monkeypatch.setattr(sandbox, "call", call)
    monkeypatch.setattr(sandbox, "deps", install)
    job = SimpleNamespace(
        info=info,
        services=services,
        prefix="yz-trial",
        net="yz-trial-internal",
        networks=["isolated"],
        project={},
        root=root,
        secret="ephemeral",
        start=deploy,
        infrastructure=provider,
        gateway=gateway,
        liveness=live,
    )
    start = now()
    if fail:
        with pytest.raises(ValueError):
            web_entry.run(job, item)
        assert deployed.count("migration") <= 1
        assert ("application" in deployed) == (fail == "lost")
        assert "ephemeral" not in str(info)
        return
    web_entry.run(job, item)
    assert "ephemeral" not in str(info)
    assert "migration" not in services
    row.update(
        state="ready",
        response=info["ready"],
        trial={
            "started": start,
            "ended": now(),
            "dep_start": 0,
            "dep_end": 1,
            "services": digest(info["services"]),
            "duration_ms": 2,
        },
    )
    offline["verify_recovery_trial"](info, row, item)
    offline["check_web_entry"](info, row, item, root)
    return info


@pytest.mark.parametrize(
    "error",
    [
        "cold",
        "no_state",
        "occupied",
        "lost",
        "error",
        "unknown",
        "not_removed",
        "drift",
    ],
)
def test_guard(tmp_path, monkeypatch, error):
    execute(tmp_path, monkeypatch, fail=error)


@pytest.mark.parametrize("cache", [True, False])
@pytest.mark.parametrize("migration", ["node migrate.mjs", None])
def test_success(tmp_path, monkeypatch, cache, migration):
    execute(tmp_path, monkeypatch, cache=cache, migrate=migration)


@pytest.mark.parametrize(
    "problem",
    [
        "provider",
        "field",
        "image",
        "method",
        "service",
        "source",
        "fresh",
        "migration",
        "started",
        "missing",
        "layout",
        "status",
        "release",
        "timing",
        "drop",
        "root",
        "same",
    ],
)
def test_reject_false_preparation(tmp_path, monkeypatch, problem):
    info = deepcopy(execute(tmp_path, monkeypatch))
    row = info["recovery"][0]
    item = row["options"][0]
    state = row["data_services"]
    migration = state["migration"]
    pg = info["services"][0]
    if problem == "provider":
        pg["requested"] = "postgres:19"
    elif problem == "service":
        info["services"].pop()
    elif problem == "field":
        item["providers"][1]["field"] = "DB_PASSWORD"
    elif problem == "image":
        migration["image"] = "other"
    elif problem == "method":
        pg["probe"]["method"] = "ping"
    elif problem == "source":
        (tmp_path / "migrate.mjs").write_text("not the migration")
    elif problem == "fresh":
        state["before"] = 1
    elif problem == "migration":
        migration["tables"] = 0
    elif problem == "started":
        migration["started"] = "0"
    elif problem == "missing":
        row["data_services"]["providers"].pop()
    elif problem == "layout":
        row["processes"].pop()
    elif problem == "status":
        migration["exit_code"] = False
    elif problem == "release":
        migration["cleanup"] = "unavailable"
    elif problem == "timing":
        migration["ended"] = "9"
    elif problem == "drop":
        state["after"] = 1
    elif problem == "root":
        item["providers"][1]["source"][0]["file"] = "../redis.ts"
    else:
        migration["container"] = pg["container"]
    with pytest.raises(ValueError):
        offline["check_web_entry"](info, row, item, tmp_path)


@pytest.mark.parametrize(
    "syntax",
    [
        "import {db} from './db.js'",
        "import './db'",
        "require('./db')",
        "import('./db.ts')",
    ],
)
def test_prove_import_chain_and_exclude_unrelated_sibling(tmp_path, syntax):
    app = project(tmp_path, cache=False, migration=None)
    app.write_text(syntax + "\napp.listen(process.env.PORT)")
    (tmp_path / "db.ts").write_text("import './app'\nconst x=process.env.DATABASE_URL;")
    (tmp_path / "standalone.ts").write_text("const x=process.env.POSTGRES_URL;")
    (entry,) = web_state.options(tmp_path)
    assert entry["providers"][0]["source"][0]["file"] == "db.ts"
    assert entry == offline["web_state_option"](tmp_path, ".", "start")
    (tmp_path / "db.ts").write_text("import './app'; use(process.env.POSTGRES_URL);")
    assert entry != offline["web_state_option"](tmp_path, ".", "start")


@pytest.mark.parametrize(
    "syntax",
    [
        "import './db'",
        "// require('./secret.js')",
        "const help=\"import './secret.js'\"",
        "import './child/db.js'",
        "import './db.test.js'",
        "import '../db'",
    ],
)
def test_no_ambiguous_modules(tmp_path, syntax):
    app = project(tmp_path, cache=False, migration=None)
    app.write_text(syntax + "\napp.listen(process.env.PORT)")
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "package.json").write_text("{}")
    for name in ("db.ts", "db.js", "child/db.js", "secret.js", "db.test.js"):
        (tmp_path / name).write_text("const x=process.env.DATABASE_URL")
    assert not web_state.options(tmp_path)


def test_verifier_and_runner_derive_same_binding():
    from pathlib import Path

    def section(path):
        return (
            Path(path)
            .read_text()
            .split("# BEGIN WEB STATE GRAMMAR", 1)[1]
            .split("# END WEB STATE GRAMMAR", 1)[0]
        )

    assert section(web_state.__file__) == section(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
