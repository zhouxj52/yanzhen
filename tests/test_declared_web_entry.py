"""Test source selection, bounded execution and rejection of forged service receipts."""

import json
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import sandbox
from yanzhen.acceptanything import web_entry as entry
from yanzhen.verifyagent.schema import digest

CLI = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def fixture(folder, kind="ts", *, script=None):
    directory = folder / ("src" if kind == "ts" else "pages")
    directory.mkdir(parents=True)
    pkg = {
        "name": "app",
        "scripts": {
            "start": "npm run boot",
            "boot": script
            or (
                "tsx watch ./src/main.ts"
                if kind == "ts"
                else "next dev --webpack --port 9123"
            ),
        },
    }
    if kind == "ts":
        (directory / "main.ts").write_text(
            'server.listen(Number(process.env.PORT), "0.0.0.0")'
        )
        pkg["devDependencies"] = {"tsx": "4.20.0"}
    else:
        (directory / "index.tsx").write_text(
            "export default function Index(){return null}"
        )
        pkg["dependencies"] = {
            "next": "16.0.0",
            "react": "19.0.0",
            "react-dom": "19.0.0",
        }
    (folder / "package.json").write_text(json.dumps(pkg))
    (folder / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": pkg}})
    )
    return pkg


@pytest.mark.parametrize(
    "cmd",
    [
        "tsx ./src/main.ts",
        "node --import=tsx src/main.ts",
        "node --import tsx ./src/main.ts",
        "tsx watch src/main.ts",
    ],
)
def test_type_entry_from_declared_script_and_package(tmp_path, cmd):
    fixture(tmp_path, "ts", script=cmd)
    (opt,) = entry.options(tmp_path)
    assert opt["argv"] == ["node", "--import=tsx", "./src/main.ts"] and opt[
        "chain"
    ] == ["start", "boot"]
    assert CLI["web_entry_option"](tmp_path, ".", "start") == opt


def test_nested_multiple_candidates_and_ambiguity(tmp_path):
    for directory in (
        "bad",
        "test",
        "tests",
        "apps/second",
        ".tmp",
        "docs",
        "src/api",
        "lib-invalid",
    ):
        fixture(tmp_path / directory, "ts" if directory != "apps/second" else "next")
    (tmp_path / "bad/package.json").write_text("[]")
    (tmp_path / "lib-invalid/pnpm-lock.yaml").write_text("ambiguous")
    x, y = entry.options(tmp_path)
    assert (
        x["runtime"] == "next-dev"
        and x["directory"] == x["installation"] == "apps/second"
    )
    assert y["runtime"] == "ts-service" and y["directory"] == "src/api"
    assert x["argv"] == [
        "next",
        "dev",
        "--webpack",
        "--hostname",
        "0.0.0.0",
        "--port",
        "9123",
    ]
    assert x == CLI["web_entry_option"](tmp_path, "apps/second", "start")
    assert not {"bad", "test", "tests", ".tmp", "docs", "lib-invalid"} & {
        x["directory"],
        y["directory"],
    }


@pytest.mark.parametrize(
    "bad",
    [
        "tsx src/main.ts && anything",
        "tsx --env-file=external src/main.ts",
        "tsx /root.ts",
        "tsx src/../src/main.ts",
        "tsx test/main.ts",
        "tsx -- src/main.ts",
        "node src/main.ts",
        "pnpm dlx tsx src/main.ts",
        "npx next dev",
        "npm run start",
        "next dev --hostname other.host",
        "next dev -p 99999",
        "next dev -p 1000",
    ],
)
def test_reject_guesses_extra_expressions_and_private_paths(tmp_path, bad):
    fixture(tmp_path, "next" if "next" in bad else "ts", script=bad)
    assert not entry.options(tmp_path)


@pytest.mark.parametrize(
    "bad",
    [
        "prestart",
        "postboot",
        "db:init",
        "dependencies",
        "absent",
        "listener",
        "lock",
        "link",
        "duplicate",
        "ambiguous",
    ],
)
def test_reject_hook_absent_launcher_listener_and_misleading_manifests(tmp_path, bad):
    pkg = fixture(tmp_path)
    f = tmp_path / "package.json"
    if bad == "duplicate":
        f.write_text('{"scripts":{},' + f.read_text()[1:])
    elif bad == "link":
        src = tmp_path / "src/main.ts"
        src.rename(tmp_path / "other.ts")
        src.symlink_to(tmp_path / "other.ts")
    elif bad == "ambiguous":
        (tmp_path / "yarn.lock").write_text("")
    elif bad == "lock":
        (tmp_path / "package-lock.json").unlink()
    elif bad == "listener":
        (tmp_path / "src/main.ts").write_text("export const data=0")
    elif bad == "absent":
        (tmp_path / "src/main.ts").unlink()
    else:
        if bad == "dependencies":
            del pkg["devDependencies"]
        else:
            pkg["scripts"][bad] = "echo ignored"
        f.write_text(json.dumps(pkg))
    assert not entry.options(tmp_path)


def restore(tmp_path, monkeypatch, kind, *, down=False, drift=False):
    fixture(tmp_path, kind)
    (opt,) = entry.options(tmp_path)
    started = []
    row = {"state": "selected", "options": [opt], "selection": {"choice": 1}}
    info = {"recovery": [row], "dependencies": [], "services": [], "warnings": []}

    def deploy(name, image, args, env, source, entry):
        started.append((name, image, args, env, source, entry))
        info["services"].append(
            {"name": name, "image": image, "source_readonly": source}
        )

    def install(path, kind, record, **kwargs):
        record.append(
            {
                "stack": kind,
                "manifest": "mock",
                "image": "local",
                "files": ["package.json", "package-lock.json"],
            }
        )
        if drift:
            (tmp_path / "package-lock.json").write_text("{}")
        return "local"

    def gateway():
        info["services"].append({"name": "yz-edge"})
        info["readiness_history"] = [{"200": 1}]
        info["ready"] = {"status": 200, "application": "application", "probe": "/"}

    def processes():
        return [
            {"service": name, "running": not down, "oom": False, "exit_code": 0}
            for name in ("yz-edge", "application")
        ]

    sb = SimpleNamespace(
        root=tmp_path,
        project={},
        start=deploy,
        info=info,
        gateway=gateway,
        liveness=processes,
    )
    monkeypatch.setattr(sandbox, "deps", install)
    if down or drift:
        with pytest.raises(ValueError):
            entry.run(sb, opt)
        assert len(started) == int(not drift)
        return
    entry.run(sb, opt)
    assert len(started) == 1
    name, image, args, env, source, launcher = started[0]
    assert name == "application"
    assert source and image == "local" and args[-len(opt["argv"]) :] == opt["argv"]
    assert (
        launcher == "/bin/sh"
        and "npm run" not in args[1]
        and "tsx watch" not in args[1]
    )
    assert env["npm_config_offline"] == "true" and env["NEXT_TELEMETRY_DISABLED"] == "1"
    row.update(
        state="ready",
        response=info["ready"],
        trial={
            "started": "12:01",
            "ended": "12:04",
            "duration_ms": 180000,
            "dep_start": 0,
            "dep_end": 1,
            "services": digest(info["services"]),
        },
    )
    CLI["verify_recovery_trial"](info, row, opt)
    CLI["check_web_entry"](info, row, opt, tmp_path)
    return info


@pytest.mark.parametrize("kind", ["ts", "next"])
@pytest.mark.parametrize(
    "reason",
    [
        "service",
        "mode",
        "root",
        "hash",
        "image",
        "lost",
        "interval",
        "port",
        "args",
        "launcher",
        "response",
    ],
)
def test_receipt_binding(tmp_path, kind, monkeypatch, reason):
    env = restore(tmp_path, monkeypatch, kind)
    row = env["recovery"][0]
    action = row["options"][0]
    svc = env["services"][0]
    if reason == "lost":
        row["processes"][1]["running"] = False
    elif reason == "root":
        (tmp_path / "package.json").write_text("{}")
    elif reason == "service":
        svc["source_readonly"] = False
    elif reason == "response":
        row["response"] = dict(env["ready"], status=502)
    elif reason == "mode":
        svc["parity"] = "release"
    elif reason == "port":
        svc["port"] = 9000
    elif reason == "launcher":
        action["launcher"] = "postinstall"
    elif reason == "args":
        action["argv"].append("--shell")
    elif reason == "hash":
        action["files"]["package.json"] = "b" * 64
    elif reason == "image":
        env["dependencies"][0]["image"] = "foreign"
    elif reason == "interval":
        row.pop("trial")
    row.get("trial", {})["services"] = digest(env["services"])
    with pytest.raises((ValueError, KeyError, TypeError)):
        CLI["verify_recovery_trial"](env, row, action)
        CLI["check_web_entry"](env, row, action, tmp_path)


def test_refuse_snapshot_drift_on_install(tmp_path, monkeypatch):
    restore(tmp_path, monkeypatch, "ts", drift=True)


def test_http_alone_not_enough(tmp_path, monkeypatch):
    restore(tmp_path, monkeypatch, "next", down=True)


def test_npm_workspace_material_and_receipt(tmp_path):
    pkg = runpy.run_path("tests/test_npm_members.py")["fixture"](tmp_path)
    member = tmp_path / "app/service"
    package = pkg["packages"]["app/service"]
    package["scripts"]["start"] = "tsx start.ts"
    package["devDependencies"] = {"tsx": "4.23.16"}
    (member / "start.ts").write_text("app.listen(process.env.PORT)")
    (member / "package.json").write_text(json.dumps(package))
    (tmp_path / "package-lock.json").write_text(json.dumps(pkg))
    (result,) = entry.options(tmp_path)
    assert result["directory"] == "app/service" and result["installation"] == "."
    assert result == CLI["web_entry_option"](tmp_path, "app/service", "start")
    (member / "package-lock.json").write_text(json.dumps(pkg))
    assert not entry.options(tmp_path)


@pytest.mark.parametrize("error", ["redirect", "wrong", "absent", "probe"])
def test_status_requires_observed_readiness(tmp_path, monkeypatch, error):
    env = restore(tmp_path, monkeypatch, "ts")
    row = env["recovery"][0]
    status = env["ready"]
    if error == "wrong":
        status["status"] = 502
        env["readiness_history"] = [{"502": 1}]
    elif error == "absent":
        env["readiness_history"] = [{}]
    elif error == "probe":
        status.update(partial=True, probe="/api/v1/")
        env["fallback_probes"] = [{"path": "/api/", "status": 200, "usable": True}]
    else:
        status.update(status=302)
        env["readiness_history"] = [{"302": 2, "redirect_200": 1}]
    with pytest.raises(ValueError):
        CLI["verify_recovery_trial"](env, row, row["options"][0])


def test_isolate_a_broken_neighbor(tmp_path):
    fixture(tmp_path / "api")
    fixture(tmp_path / "other")
    (tmp_path / "other/package-lock.json").unlink()
    (tmp_path / "other/pnpm-lock.yaml").write_text("invalid: [oops")
    (ok,) = entry.options(tmp_path)
    assert ok["directory"] == "api"
