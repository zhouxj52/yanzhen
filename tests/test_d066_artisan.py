"""Synthetic-only account provisioning exercised through a disposable PHP site."""

import asyncio
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import artisan_identity as identity, bootstrap, sandbox
from yanzhen.verifyagent.projects import MANAGED_ORIGINS


def example(command="user:create", *, admin=False):
    def flag(key):
        takes = key in {"name", "email", "password", "external-auth-id", "env"}
        return dict(
            name="--" + key,
            accept_value=takes,
            is_value_required=False,
            is_multiple=False,
            default=None if takes else False,
        )

    return dict(
        name=command,
        description="Add a new admin user to the system"
        if admin
        else "Create a new user",
        hidden=False,
        definition=dict(
            arguments=[],
            options={
                k: flag(k)
                for k in (
                    "name",
                    "email",
                    "password",
                    "external-auth-id",
                    "initial",
                    "generate-password",
                    "env",
                    "no-interaction",
                    "no-ansi",
                )
            },
        ),
    )


def catalogue(*rows):
    return json.dumps(dict(commands=rows)).encode()


def test_safe_declarations_prefer_unique_member():
    admin = example("manual:create-admin", admin=True)
    ordinary = example()
    assert identity.select(catalogue(admin, ordinary))["actor"] == "member"
    privileged = identity.select(catalogue(admin))
    assert privileged["actor"] == "seed_admin"
    assert privileged["flags"] == ["--name", "--email", "--password"]
    assert not identity.select(catalogue(admin, admin))
    assert not identity.select(catalogue(admin, ordinary, example("create-user")))
    ordinary["definition"]["arguments"] = {"name": {"is_required": True}}
    assert not identity.select(catalogue(admin, ordinary))


@pytest.mark.parametrize(
    "patch",
    [
        {"name": "user:create;echo"},
        {"name": "admin:update"},
        {"description": "Create or update an admin account"},
        {"description": "Invite a new user"},
        {"name": "create-admin"},
        {"hidden": True},
    ],
)
def test_ambiguous_commands_rejected(patch):
    assert not identity.select(catalogue({**example(), **patch}))


@pytest.mark.parametrize(
    "key,changed",
    [
        ("initial", {"default": True}),
        ("password", {"default": "ignored"}),
        ("name", {"name": "--different"}),
        ("email", {"accept_value": False}),
        ("email", {"is_multiple": True}),
        ("email", {"is_multiple": 0}),
        ("external-auth-id", {"default": "remote"}),
        ("unknown-switch", {"default": False}),
    ],
)
def test_unsafe_options_rejected(key, changed):
    row = example()
    row["definition"]["options"].setdefault(key, {}).update(changed)
    assert not identity.select(catalogue(row))


def test_timeout_locks_creation_and_never_keeps_secrets(monkeypatch):
    sb = SimpleNamespace(info={})
    monkeypatch.setattr(identity, "_owned", lambda sb: "b" * 64)
    calls = []

    def run(*args, **kw):
        calls.append((args, kw))
        if len(calls) == 1:
            return SimpleNamespace(returncode=0, stdout=catalogue(example()))
        raise subprocess.TimeoutExpired(args[0], 25)

    monkeypatch.setattr(identity.subprocess, "run", run)
    assert identity.provision(sb) is None
    assert sb.info["identity_artisan"]["state"] == "unknown"
    assert identity.provision(sb) is None and len(calls) == 2
    args, kw = calls[-1]
    assert kw["stdout"] == kw["stderr"] == subprocess.DEVNULL
    for secret in kw["input"].decode().splitlines():
        assert secret and secret not in str(args) + str(sb.info)


def test_wrong_network_does_not_run_discovery(monkeypatch):
    sb = SimpleNamespace(
        prefix="yz-job-synthetic",
        origin="http://127.0.0.1:30099",
        primary=("application", 8080),
        services={"application": "a" * 64},
        net="yz-job-synthetic-internal",
        networks=["b" * 64],
        sessions={},
        library=[],
        fixture=None,
        info=dict(
            environment="isolated",
            ready={"status": 302},
            services=[
                dict(
                    name="application",
                    entry="public/index.php",
                    source_readonly=True,
                    container="a" * 64,
                )
            ],
            php_initialization=dict(
                state="service_responded",
                profile={"kind": "artisan_migrate", "mode": "isolated_new_database"},
            ),
        ),
    )
    monkeypatch.setattr(identity, "call", lambda *args, **kw: "not-internal")
    MANAGED_ORIGINS.add(sb.origin)
    try:
        assert not identity.provision(sb)
        assert "identity_artisan" not in sb.info
    finally:
        MANAGED_ORIGINS.discard(sb.origin)


@pytest.mark.skipif(
    not os.getenv("YZ_PHP_TEST_IMAGE"), reason="needs local Docker runtime"
)
@pytest.mark.parametrize("mode", ["member", "admin", "landing", "reject", "challenge", "external"])
def test_real_login_with_fresh_context(mode):
    sb = sandbox.Sandbox(
        secrets.token_hex(5), dict(files=2, source_sha256="a" * 64, runners={})
    )
    try:
        sb.net = sb.network(True)
        admin = mode == "admin"
        row = example("sample:create-admin", admin=True) if admin else example()
        root = sb.root
        (root / "public").mkdir()
        (root / "commands.json").write_bytes(catalogue(row))
        (root / "artisan").write_text("""<?php
        if ($argv[1] === 'list') { echo file_get_contents('commands.json'); exit(0); }
        $row = json_decode(file_get_contents('commands.json'),true)['commands'][0];
        if ($argv[1]!==$row['name'] || count($argv)!==7 || file_exists('/tmp/user')) exit(1);
        $name=substr($argv[4],strlen('--name='));
        $email=substr($argv[5],strlen('--email='));
        $password=substr($argv[6],strlen('--password='));
        if ($email !== ($name.'@example.test')) exit(1);
        file_put_contents('/tmp/user',json_encode([$name,$email,password_hash($password,PASSWORD_DEFAULT)]));
        """)
        (root / "public/index.php").write_text("""<?php
        session_start();
        if (getenv('LANDING')) {
            if ($_SERVER['REQUEST_URI']==='/') { echo '<a href="/login">Sign In</a>'; exit; }
            if ($_SERVER['REQUEST_URI']==='/dashboard' && !isset($_SESSION['member'])) { header('Location: /login'); exit; }
        }
        if (isset($_SESSION['member'])) { echo '<span>'.$_SESSION['member'].'</span><a href="/logout">Logout</a>'; exit; }
        if ($_SERVER['REQUEST_URI']==='/') { header("Location: /login");exit; }
        if ($_SERVER['REQUEST_METHOD']==='POST') {
            $user = json_decode(file_get_contents('/tmp/user'), true);
            if (!getenv('REJECT') && $user[1]===$_POST['email'] && password_verify($_POST['password'],$user[2])) {
                $_SESSION['member']=$user[0]; header(getenv('LANDING')?"Location: /dashboard":"Location: /");exit;
            }
            http_response_code(401);
        }
        echo getenv('CHALLENGE')?'Captcha':'';
        $action=getenv('EXTERNAL')?'https://example.invalid/login':'/login';
        echo '<form method="POST" action="'.$action.'"><input type="text" name="email"><input name="password" type="password"><button>Log In</button></form>';
        """)
        sb.start(
            "application",
            os.environ["YZ_PHP_TEST_IMAGE"],
            [
                "-ec",
                "cp -R /source /tmp/project;cd /tmp/project; exec php -d session.save_path=/tmp -S 0.0.0.0:8080 -t public",
            ],
            entry="/bin/sh",
            source=True,
            env={mode.upper(): "1"},
        )
        sb.primary = ("application", 8080)
        sb.info["services"][-1].update(entry="public/index.php", port=8080)
        sb.gateway()
        sb.info["php_initialization"] = dict(
            state="service_responded",
            profile={"kind": "artisan_migrate", "mode": "isolated_new_database"},
        )
        asyncio.run(bootstrap.prepare(sb))
        evidence = sb.info["onboarding"]
        if mode in {"external", "challenge"}:
            assert "identity_artisan" not in sb.info and not sb.sessions
            return
        receipt = sb.info.get("identity_artisan")
        assert receipt and receipt["state"] == "created", (receipt, evidence)
        assert "@example.test" not in json.dumps(sb.info)
        if mode == "reject":
            assert not sb.sessions and evidence["state"] != "verified"
            return
        expected = "seed_admin" if admin else "member"
        assert evidence["state"] == "verified", evidence
        assert evidence["actor"] == expected and set(sb.sessions) == {expected}
        assert evidence["method"] == "declared_artisan"
        assert (
            evidence["comparison"][0]["signals"]
            and evidence["comparison"][1]["sign_in"]
        )
        assert [i["operation"] for i in evidence["steps"]].count("login") == 1
        review = runpy.run_path(
            str(
                Path(__file__).resolve().parents[1]
                / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
            )
        )
        plan = dict(
            automation=dict(environment=sb.info),
            target=dict(identities=list(sb.sessions)),
        )
        review["verify_onboarding"](plan)
        if mode == "landing":
            assert evidence["comparison_path"] == "/dashboard"
            evidence["comparison_path"] = "/unused"
            with pytest.raises(ValueError):
                review["verify_onboarding"](plan)
            evidence["comparison_path"] = "/dashboard"
        receipt["actor"] = "member" if admin else "seed_admin"
        with pytest.raises(ValueError):
            review["verify_onboarding"](plan)
    finally:
        assert sb.close() == []
