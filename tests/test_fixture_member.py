"""The source, deployment, test-only identity and original control must agree."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import django_identity as flow
from yanzhen.acceptanything.prerequisites import identities
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
TEXT = """class Ordinary(factory.django.DjangoModelFactory):
    class Meta:
        model = User
    email_verified = True
"""


def layout(path, text=TEXT):
    box = path / "tests" / "factories"
    box.mkdir(parents=True, exist_ok=True)
    (box / "people.py").write_text(text)
    (path / "manage.py").write_text(
        "from django.core.management import execute_from_command_line\nos.environ.setdefault('DJANGO_SETTINGS_MODULE','app.settings')\n"
    )
    return flow.candidates(path, path)


@pytest.mark.parametrize(
    "a,b",
    [
        ("email_verified", "is_staff"),
        ("True", "approve()"),
        ("True", "False"),
        ("email_verified", "email_changed"),
        ("True", "get_state().VERIFIED"),
        ("= User", "= PersonPermissions"),
        ("True", "True\n    email_verified = False"),
        ("DjangoModelFactory", "PlainFactory"),
        ("class Ordinary", "@dec\nclass Ordinary"),
        ("= User", "= User\n        model = Account"),
    ],
)
def test_unproven_or_ambiguous_state_skipped(tmp_path, a, b):
    assert not layout(tmp_path, TEXT.replace(a, b))


@pytest.mark.parametrize(
    "line",
    [
        "email_verified = True",
        "is_email_confirmed = True",
        "email_confirmation_status = State.CONFIRMED",
        "email_verification_state = 'verified'",
    ],
)
def test_source_and_position(tmp_path, line):
    (opt,) = layout(tmp_path, TEXT.replace("email_verified = True", line))
    checker = REVIEW["fixture_source"]
    checker(tmp_path, opt)
    for change in [
        {"source": "../factories/user.py"},
        {"field": "role"},
        {"value": "operator"},
        {"source_sha256": digest(1)},
        {"line": 3},
        {"model": "Member"},
        {"factory": "stale"},
    ]:
        with pytest.raises(ValueError):
            checker(tmp_path, {**opt, **change})
    layout(tmp_path, "# moved\n" + TEXT)
    with pytest.raises(ValueError):
        checker(tmp_path, opt)


class Decision:
    def __init__(self, choice):
        self.calls = []
        self.max_calls = 0
        self.choice = choice

    async def complete(self, task, data, schema):
        assert task == "restore_environment" and len(data["options"]) == 1
        assert "secret-cookie" not in str(data)
        self.calls.append(task)
        return schema(
            choice=self.choice, purpose="准备符合测试声明的普通用户并保留原始对照"
        )


async def trial(tmp_path, monkeypatch, mode):
    (opt,) = layout(tmp_path)
    reads = []

    async def home(request):
        original = request.cookies.get("test") == "secret-cookie-original"
        reads.append(original)
        if mode == "no_redirect":
            return web.Response(text="No verification")
        if mode == "outside":
            raise web.HTTPFound("https://example.invalid/")
        if mode == "login":
            raise web.HTTPFound("/login")
        if mode == "query":
            raise web.HTTPFound("/account/verify?email=private")
        if original or mode == "still_blocked":
            raise web.HTTPFound("/account/verify")
        return web.Response(text="<h1>Account</h1>", content_type="text/html")

    async def gate(request):
        text = (
            "<title>Verification</title>"
            if mode == "not_mail"
            else "<h2>Please confirm your email</h2>"
        )
        return web.Response(text=text, content_type="text/html")

    app = web.Application()
    app.router.add_get("/", home)
    app.router.add_get("/account/verify", gate)
    app.router.add_get("/login", gate)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    url = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(url)
    cid = digest("container")

    def subject(n):
        return {"identifier": str(n), "staff": False, "superuser": False}

    sb = SimpleNamespace(
        root=tmp_path,
        origin=url,
        sessions={"user": ["test", "secret-cookie-original"]},
        headers={},
        principals={"user": subject(123)},
        issues=[],
        info={
            "recovery": [],
            "snapshot": digest("repo"),
            "environment": "isolated",
            "services": [
                {
                    "name": "application",
                    "container": cid,
                    "source_readonly": True,
                    "entry": "./manage.py runserver",
                }
            ],
        },
    )
    state = sb.info["state"] = {
        "framework": "django",
        "principals": identities(sb),
        "roles": ["user"],
        "account_creation": {"user": "create_user"},
    }

    def provision(sb, selection, actor):
        assert actor == "user" and selection == opt
        if mode == "exception":
            raise ValueError("private data")
        role = 123 if mode == "same" else 456
        return (
            {
                "internal": True,
                "ordinary": True,
                "subject": digest([sb.info["snapshot"], str(role)]),
                "network": digest("network"),
                "container": cid,
                "model": "User",
                "field": "email_verified",
                "state": "boolean",
                "rechecked": True,
            },
            subject(role),
            {"test": "secret-cookie-new"},
            {},
        )

    monkeypatch.setattr(flow, "provision", provision)
    try:
        model = Decision(0 if mode == "decline" else 1)
        await flow.prepare(sb, model, asyncio.to_thread, lambda: None)
        assert "secret-cookie" not in str(sb.info) and "private data" not in str(
            sb.info
        )
        p = {"target": {"identities": {k: {} for k in sb.sessions}}}
        history = sb.info["recovery"]
        REVIEW["verify_fixture_binding"](p, sb.info, history)
        if history and history[0]["selection"]["choice"] and mode != "same":
            REVIEW["verify_recovery_trial"](sb.info, history[0], opt)
        if mode == "ready":
            assert (
                reads == [True, True, False, False, True]
                and state["fixture_control"]["mail_delivery"] is False
            )
            assert (
                sb.sessions["user"][1] == "secret-cookie-original"
                and history[0]["state"] == "fixture_ready"
            )
        else:
            assert (
                list(sb.sessions) == list(sb.principals) == ["user"]
                and "fixture_control" not in state
            )
        return p, sb.info, model.calls
    finally:
        MANAGED_ORIGINS.discard(url)
        await runner.cleanup()


@pytest.mark.parametrize(
    "mode",
    [
        "no_redirect",
        "login",
        "not_mail",
        "query",
        "outside",
        "same",
        "exception",
        "still_blocked",
        "decline",
    ],
)
def test_control_unchanged_and_no_credit_on_uncertain_outcome(
    tmp_path, monkeypatch, mode
):
    _, env, calls = asyncio.run(trial(tmp_path, monkeypatch, mode))
    assert bool(calls) == (mode in {"same", "exception", "still_blocked", "decline"})
    if mode == "still_blocked":
        assert env["recovery"][0]["state"] == "unconfirmed"


def test_identity_provenance_and_aba_checks(tmp_path, monkeypatch):
    plan, env, calls = asyncio.run(trial(tmp_path, monkeypatch, "ready"))
    assert len(calls) == 1
    for where in ("roles", "principals", "identities"):
        p = {
            "target": {
                "identities": {"fixture_member": {}} if where == "identities" else {}
            }
        }
        with pytest.raises(ValueError):
            REVIEW["verify_fixture_binding"](
                p, {"state": {where: ["fixture_member"]}}, []
            )
    for change in (
        "extra",
        "role",
        "privileged",
        "removed",
        "collapsed",
        "order",
        "gate",
        "mail",
        "elevated",
        "image",
        "reused",
        "omitted",
    ):
        e = deepcopy(env)
        row = e["recovery"][0]
        if change == "extra":
            row["fixture"]["secret"] = "not allowed"
        if change == "role":
            e["state"]["roles"].pop()
        if change == "privileged":
            row["fixture"]["ordinary"] = False
        if change == "removed":
            row["landings"].pop()
        if change == "collapsed":
            row["landings"][1]["actor"] = "user"
        if change == "order":
            row["landings"].reverse()
            row["landings"][0:2] = row["landings"][1::-1]
        if change == "gate":
            row["landings"][0]["gate"] = False
        if change == "mail":
            e["state"]["fixture_control"]["mail_delivery"] = True
        if change == "elevated":
            e["state"]["principals"]["fixture_member"]["staff"] = True
        if change == "image":
            row["fixture"]["container"] = digest("other")
        if change == "reused":
            row["fixture"]["subject"] = row["observed"]["subject"]
        if change == "omitted":
            e["recovery"] = []
        with pytest.raises(ValueError):
            REVIEW["verify_fixture_binding"](plan, e, e["recovery"])
            REVIEW["verify_recovery_trial"](e, row, row["options"][0])
