"""Test the read-only stage before selecting a disposable permission pair."""

import asyncio
import json
import runpy
import threading
from contextlib import contextmanager
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from playwright.async_api import async_playwright

from yanzhen.acceptanything import role_preflight as pre
from yanzhen.acceptanything import recovery
from yanzhen.verifyagent.schema import digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
RIGHT = "permissions[notes.view]"
ACTION = dict(permission=RIGHT, kind="local_member", form="matrix")
OTHER = dict(ACTION, permission="permissions[books.read]")


def option():
    shape = dict(
        destination="/notes",
        path="/notes/new",
        field="title",
        via="link",
        label="New",
        button=digest(["link", "/notes", "/notes/new", "New"]),
    )
    return dict(permission=RIGHT, collection="/notes", form=shape)


def ready():
    return dict(
        shape=digest(option()["form"]),
        path="/notes",
        entry="/notes/new",
        state="observed",
        status=200,
        empty=True,
        denied=0,
        field="title",
    )


def sample():
    survey = dict(
        version=1,
        snapshot="a" * 64,
        home=200,
        denied=0,
        options=[
            dict(choice=1, permission=RIGHT, probes=[ready()]),
            dict(
                choice=2,
                permission=OTHER["permission"],
                probes=[
                    dict(
                        path="/books",
                        state="unavailable",
                        status=200,
                        denied=0,
                        reason="没有空表",
                    )
                ],
            ),
        ],
    )
    return dict(
        observed=dict(
            snapshot="a" * 64,
            surfaces=survey,
            group={"permissions": [RIGHT, OTHER["permission"]]},
        ),
        options=[ACTION, OTHER],
        selection={"choice": 1},
    )


def verify(row):
    REVIEW["verify_role_surfaces"](
        row, {"preflight": digest(row["observed"]["surfaces"])}
    )
    REVIEW["verify_prepared_surface"](row, option())


def test_routes_require_same_approved_collection():
    root = "http://127.0.0.1:3000"
    data = [
        root + k
        for k in (
            "/notes",
            "/notes",
            "/en/notes/",
            "/notes?all",
            "/notes#new",
            "/admin/notes",
            "/edit/notes",
            "/auth/notes",
            "/delete/notes",
            "//notes",
            "/../notes",
            "/other",
            "/new/notes?action",
        )
    ]
    data += [
        "javascript:void(0)",
        "https://else.invalid/notes",
        root + "extra/notes",
        None,
    ]
    assert pre.routes(root, data, RIGHT) == ["/en/notes/", "/notes"]
    for key in (
        "permissions[notes.create]",
        "permissions[accounts.view]",
        "roles",
        "permissions[notes.all]",
    ):
        assert not pre.routes(root, data, key)


@pytest.mark.parametrize(
    "change",
    [
        {"shape": "b" * 64},
        {"entry": "/notes/edit"},
        {"field": "description"},
        {"denied": True},
        {"empty": False},
        {"status": 401},
        {"path": "/books"},
        {"state": "unavailable"},
        {"value": "extra"},
    ],
)
def test_tampering_before_identity_creation_rejected(change):
    row = sample()
    verify(row)
    survey = row["observed"]["surfaces"]
    assert pre.retained(ACTION, survey, option()["form"])
    survey["options"][0]["probes"][0].update(change)
    with pytest.raises(ValueError):
        verify(row)


@pytest.mark.parametrize(
    "change",
    ["missing", "swapped", "cross_source", "changed_link", "duplicate", "corrupt"],
)
def test_independent_comparison(change):
    row = sample()
    s = row["observed"]["surfaces"]
    if change == "missing":
        s["options"].pop()
    elif change == "swapped":
        s["options"].reverse()
    elif change == "cross_source":
        s["snapshot"] = "b" * 64
    elif change == "changed_link":
        row["selection"]["choice"] = 2
    elif change == "duplicate":
        s["options"][0]["probes"].append(ready())
    else:
        s["unavailable"] = "network"
    with pytest.raises(ValueError):
        verify(row)


def test_historical_and_failed_observation_does_not_imply_permission():
    row = sample()
    s = row["observed"]["surfaces"]
    assert pre.retained(
        OTHER, s, option()["form"]
    )  # recheck through the normal fresh discovery path
    assert not pre.retained(ACTION, s, dict(option()["form"], field="label"))
    assert pre.retained(ACTION, None, option()["form"])
    del row["observed"]["surfaces"]
    REVIEW["verify_role_surfaces"](row, {})
    with pytest.raises(ValueError):
        REVIEW["verify_role_surfaces"](row, {"preflight": "b" * 64})
    tamper = option()
    tamper["form"]["button"] = "a" * 64
    with pytest.raises(ValueError):
        REVIEW["verify_prepared_surface"](row, tamper)


@contextmanager
def app():
    visits = []
    table = "<table><thead><tr><th>title</th></tr></thead><tbody></tbody></table>"
    pages = {
        "/": '<a href="/books">Books</a><a href="/notes">Notes</a>',
        "/books": "<strong>Loading</strong>",
        "/notes": table
        + '<a href="/notes/new">New</a><a href="/notes/new?redirect=1">Add</a>'
        '<script>fetch("/save",{method:"POST",body:"attempt"}).catch(()=>{})</script>',
        "/notes/new": '<form method="post" action="/notes" enctype="multipart/form-data">'
        '<input type="hidden" name="_token" value="random_form_secret">'
        '<input type="text" name="title" required><button type="submit">Save</button></form>',
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            visits.append((self.command, self.path))
            resp = pages.get(self.path, "Not found").encode()
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Type", "text/html;charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        do_POST = do_GET

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        pre.MANAGED_ORIGINS.add(origin)
        try:
            yield origin, visits
        finally:
            pre.MANAGED_ORIGINS.discard(origin)
            server.shutdown()
            t.join()


def test_actual_browser_blocks_background_write_observes_other_resources_and_binds_request():
    async def execute(origin):
        sb = SimpleNamespace(
            origin=origin,
            info=dict(snapshot="f" * 64, environment="isolated", ready=True),
            sessions={"seed_admin": SimpleNamespace(records=[])},
        )
        actions = [OTHER, ACTION]
        async with async_playwright() as driver:
            browser = await driver.chromium.launch()
            try:
                views = await pre.observe(browser, sb, actions, lambda: None)
            finally:
                await browser.close()
        assert views["options"][0]["probes"][0]["state"] == "unavailable"
        candidate = views["options"][1]["probes"][0]
        assert candidate["state"] == "observed", views
        assert candidate["denied"] >= 1
        assert candidate["entry"] == "/notes/new"
        assert "random_form_secret" not in json.dumps(views)

        class Model:
            max_calls = 0
            calls = []

            async def complete(self, task, payload, cls):
                assert task == "restore_environment"
                assert "只读实测" in payload["instruction"]
                assert payload["observed"]["surfaces"] == views
                assert payload["options"]["2"] == ACTION
                return cls(choice=2, purpose="列表和空白表单均可用，准备新测试身份")

        journal = []
        facts = dict(
            surfaces=views,
            snapshot=sb.info["snapshot"],
            group={"permissions": [RIGHT, OTHER["permission"]]},
        )
        assert (
            await recovery.choose(Model(), journal, facts, actions, lambda: None)
            == ACTION
        )
        REVIEW["verify_role_surfaces"](journal[0], dict(preflight=digest(views)))
        actions_copy = deepcopy(actions)
        actions_copy[1]["permission"] = OTHER["permission"]
        with pytest.raises(ValueError):
            REVIEW["verify_role_surfaces"](
                dict(journal[0], options=actions_copy), dict(preflight=digest(views))
            )

    with app() as (origin, visits):
        asyncio.run(execute(origin))
        assert not any(method != "GET" for method, _ in visits)
        assert ("GET", "/notes/new") in visits


def test_cancel_does_not_turn_into_a_negative_observation(monkeypatch):
    async def stopped(browser, surface):
        raise asyncio.CancelledError

    monkeypatch.setattr(pre, "home", stopped)
    sb = SimpleNamespace(origin="http://127.0.0.1:7001", info={"snapshot": "1" * 64})
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(pre.observe(None, sb, [ACTION], lambda: None))
