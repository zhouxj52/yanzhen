"""Independent initial account controls. No real credentials or project inputs."""

import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import setup_form
from yanzhen.acceptanything.exploration import path_ok
from yanzhen.verifyagent.schema import digest


def raw():
    fields = [
        ("csrf_token", "hidden"),
        ("username", "text"),
        ("email", "email"),
        ("password", "password"),
        ("confirm_password", "password"),
        ("enable_tracking", "checkbox"),
        ("contact_name", "text"),
        ("", "submit"),
    ]
    return {
        "plain": True,
        "method": "post",
        "enc": "application/x-www-form-urlencoded",
        "controls": [
            {
                "type": t,
                "name": k,
                "shown": t != "hidden",
                "disabled": k == "contact_name",
                "required": False,
                "checked": False,
                "value": "one" if t == "hidden" else "",
            }
            for k, t in fields
        ],
    }


def test_empty_form():
    schema, indexes, expected = setup_form.fields(raw())
    assert schema["bindings"] == {
        "csrf": "csrf_token",
        "account": "username",
        "email": "email",
        "password": "password",
        "repeat": "confirm_password",
    }
    assert schema["omitted"] == {
        "enable_tracking": "unchecked",
        "contact_name": "disabled",
    }
    assert schema["submit"] == 7 and indexes[4] == "repeat"
    assert expected["csrf_token"] == "one" and "enable_tracking" not in expected
    inputs = raw()
    values = {role: "temporary" for role in indexes.values()}
    for i, role in indexes.items():
        inputs["controls"][i]["value"] = values[role]
    assert setup_form.fields(inputs, values)[0] == schema


@pytest.mark.parametrize(
    "index,updates",
    [
        (None, {"method": "get"}),
        (None, {"plain": False}),
        (None, {"enc": "text/plain"}),
        (0, {"value": ""}),
        (0, {"name": "next"}),
        (0, {"shown": True}),
        (1, {"value": "prior"}),
        (2, {"type": "text"}),
        (3, {"type": "text"}),
        (4, {"name": "password"}),
        (5, {"checked": True}),
        (5, {"required": True}),
        (6, {"disabled": False}),
        (6, {"value": "address"}),
        (6, {"name": "policy"}),
        (7, {"name": "extra"}),
        (7, {"disabled": True}),
    ],
)
def test_refuse_mixed_form(index, updates):
    source = raw()
    (source if index is None else source["controls"][index]).update(updates)
    with pytest.raises(ValueError):
        setup_form.fields(source)


@pytest.mark.parametrize("index", range(8))
def test_required_context(index):
    data = raw()
    data["controls"].pop(index)
    if index == 6:
        assert setup_form.fields(data)[0]["omitted"] == {"enable_tracking": "unchecked"}
    else:
        with pytest.raises(ValueError):
            setup_form.fields(data)


def test_isolated_same_origin_exception():
    box = SimpleNamespace(
        origin="http://127.0.0.1:12345",
        pending_overlay=(1,),
        primary=("application", 8080),
        info={
            "environment": "isolated",
            "php_initialization": {
                "state": "pending",
                "profile": {"kind": "artisan_migrate", "mode": "isolated_new_database"},
            },
        },
    )
    assert not path_ok("/install")
    for route in ("/install", "/en/installation/"):
        for url in (route, box.origin + route):
            assert setup_form.local_landing(box, route, url)
        for url in (
            "//elsewhere/install",
            box.origin + route + "?r=a",
            "https://elsewhere/install",
            route + "#test",
        ):
            assert not setup_form.local_landing(box, route, url)
    assert not setup_form.local_landing(box, "/install/step", "/install/step")
    for key, v in (
        ("pending_overlay", None),
        ("origin", "http://app"),
        ("info", None),
        ("primary", ("side", 1)),
    ):
        assert not setup_form.local_landing(
            SimpleNamespace(**{**vars(box), key: v}), "/install", "/install"
        )
    box.info["php_initialization"]["state"] = "complete"
    assert not setup_form.local_landing(box, "/install", "/install")


@pytest.fixture(scope="module")
def verify():
    script = (
        Path(__file__).parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    return runpy.run_path(str(script))["verify_initial_account"]


def receipt():
    path = "/setup"
    schema = setup_form.fields(raw())[0] | {
        "heading": "Administrator Account",
        "caption": "Finish",
    }
    action = {
        "kind": "initial_account",
        "protocol": 1,
        "method": "POST",
        "identity": "seed_admin",
        "path": path,
        "attempts": 1,
        "external": False,
        "schema": schema,
    }
    before = digest("before")
    seen = {
        "snapshot": "snapshot",
        "view_sha256": before,
        "application": "app",
        "plan": "plan",
        "database": "fresh",
        "status": 200,
    }
    submission = {"path": path, "method": "POST", "count": 1, "status": 302}
    comparison = {"proof": "reviewed separately"}
    state = {
        "version": 1,
        "state": "verified",
        "path": path,
        "before": before,
        "action": digest(action),
        "owned": True,
        "submission": submission,
        "comparison": digest(comparison),
    }
    row = {
        "options": [action],
        "observed": seen,
        "binding": digest([seen, [action]]),
        "selection": {"choice": 1},
        "state": "selected",
        "result": digest(state),
    }
    return {
        "snapshot": "snapshot",
        "environment": "isolated",
        "ready": True,
        "recovery": [row],
        "readiness_history": [{"landing": {"path": path, "status": 200}}],
        "flask_initialization": {
            "response": True,
            "state": "ready",
            "isolation": "fresh",
            "network": "internal",
            "before": 0,
            "after": 1,
            "container": "app",
            "plan": "plan",
        },
        "initial_account": state,
        "onboarding": {
            "actor": "seed_admin",
            "api_session": "cookies",
            "method": "initial_account",
            "state": "verified",
            "comparison": comparison,
            "comparison_path": "/",
            "requests": {"GET /setup 200": 1, "POST /setup 302": 1},
            "steps": [
                {
                    "operation": "account",
                    "path": path,
                    "before": before,
                    "completed": True,
                    "submission": submission,
                }
            ],
        },
    }


def test_record(verify):
    verify({})
    verify(receipt())


@pytest.mark.parametrize(
    "key,val",
    [
        ("onboarding.requests.POST /setup 302", 2),
        ("onboarding.requests.POST /setup 302", True),
        ("onboarding.comparison_path", "/setup"),
        ("environment", "shared"),
        ("flask_initialization.before", 1),
        ("flask_initialization.network", "default"),
        ("flask_initialization.after", 0),
        ("snapshot", "other"),
        ("onboarding.actor", "reader"),
        ("initial_account.submission.count", True),
        ("initial_account.owned", False),
        ("initial_account.submission.status", 500),
        ("onboarding.api_session", "bearer"),
        ("onboarding.steps", []),
    ],
)
def test_receipt_tampering(verify, key, val):
    env = receipt()
    scope = env
    *parts, leaf = key.split(".")
    for name in parts:
        scope = scope[name]
    scope[leaf] = val
    env["recovery"][0]["result"] = digest(env["initial_account"])
    with pytest.raises(ValueError):
        verify(env)
