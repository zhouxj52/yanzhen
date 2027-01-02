"""The isolated app is a synthetic fixture. No external credentials or model calls."""

import asyncio
import json
import runpy
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from playwright.async_api import async_playwright

from yanzhen.acceptanything import (
    bootstrap,
    first_run,
    pilot,
    preferences,
    role_fixture,
)
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target

ORIGIN = "http://127.0.0.1:31333"
SAMPLE = "sample-one.temporary.key"
MEDIA = "application/x-www-form-urlencoded"


def test_bind_only_one_current_observed_token_of_actor():
    def bind(origin=ORIGIN, entries=None, tokens=None):
        source = NS(
            storage_state=AsyncMock(
                return_value={
                    "origins": [
                        dict(
                            origin=origin,
                            localStorage=[
                                dict(name=k, value=v)
                                for k, v in (entries or {"token": SAMPLE}).items()
                            ],
                        )
                    ]
                }
            )
        )
        return asyncio.run(
            bootstrap.browser_binding(
                source, ORIGIN, {"Bearer " + SAMPLE} if tokens is None else tokens
            )
        )

    assert bind() is None
    MANAGED_ORIGINS.add(ORIGIN)
    try:
        assert not bind(origin="http://127.0.0.1:31112")
        assert not bind(tokens=set())
        assert not bind(tokens={"Bearer " + SAMPLE, "Bearer second"})
        assert not bind(entries={"token": "other"})
        assert not bind(entries={"refreshToken": SAMPLE})
        assert not bind(entries={"token": SAMPLE, "access-token": SAMPLE})
        row = bind(entries={"access_token": SAMPLE, "language": "private-setting"})
        assert SAMPLE not in repr(row)
        assert row.browser_state(ORIGIN) == dict(
            cookies=[],
            origins=[
                dict(
                    origin=ORIGIN,
                    localStorage=[{"name": "access_token", "value": SAMPLE}],
                )
            ],
        )
        with pytest.raises(ValueError):
            row.browser_state("http://127.0.0.1:31334")
        with pytest.raises(ValueError):
            sessions.BrowserSession.capture(
                [], "Bearer " + SAMPLE, storage_binding=(ORIGIN, "refreshToken")
            )
    finally:
        MANAGED_ORIGINS.discard(ORIGIN)


def test_first_run_form_requires_schema_only_and_local_post():
    def candidate(**kw):
        fields = dict(
            path="/setup",
            dest="/setup/migrate",
            title="Create database tables",
            raw=dict(
                plain=True,
                method="post",
                enc=MEDIA,
                controls=[
                    dict(
                        name="_csrf",
                        type="hidden",
                        value="unique",
                        disabled=False,
                        shown=False,
                    ),
                    dict(name="", type="submit", disabled=False, shown=True),
                ],
            ),
        )
        return first_run.candidate(**(fields | kw))

    action, fields = candidate()
    assert fields == {"_csrf": "unique"} and action["actor"] == "seed_admin"
    assert not candidate(path="/example")
    assert not candidate(dest="/other/database")
    assert not candidate(dest="https://example.org/setup/database")
    assert not candidate(title="Delete database tables")
    for extra in (
        dict(name="mail", type="hidden", value="yes", disabled=False, shown=False),
        dict(name="", type="submit", disabled=False, shown=True),
        dict(name="_csrf", type="hidden", value="x", disabled=False, shown=False),
    ):
        raw = dict(
            plain=True,
            method="post",
            enc=MEDIA,
            controls=[
                dict(
                    name="_csrf",
                    type="hidden",
                    value="unique",
                    disabled=False,
                    shown=False,
                ),
                dict(name="", type="submit", disabled=False, shown=True),
                extra,
            ],
        )
        assert not candidate(raw=raw)
    permit = dict(fields=fields, url=ORIGIN + action["destination"], frame=object())
    req = NS(
        method="POST",
        is_navigation_request=lambda: True,
        headers={"content-type": MEDIA},
        url=permit["url"],
        resource_type="document",
        frame=permit["frame"],
        post_data="_csrf=unique&extra=1",
    )
    assert not preferences.authorizes(permit, req)
    req.post_data = "_csrf=unique"
    assert preferences.authorizes(permit, req)
    assert not preferences.authorizes(permit, req)


async def identity():
    name = "qa1234567890ab"
    visits = []

    async def app_handler(req):
        if req.path == "/":
            return web.Response(
                text="""<p id="identity">Opening user profile...</p>
                <script>
                const key = localStorage.getItem('access_token')
                if (!key) { location.replace('/login') }
                else { fetch('/api/profile',{headers:{Authorization:'Bearer '+key}})
                .then(x=>x.text()).then(name=>document.querySelector('p').innerText=name) }
                </script>""",
                content_type="text/html",
            )
        if req.path == "/api/profile":
            ok = req.headers.get("Authorization") == "Bearer " + SAMPLE
            visits.append(("member" if ok else "anonymous", req.method))
            return web.Response(
                status=200 if ok else 401, text=name if ok else "no session"
            )
        if req.path == "/login":
            return web.Response(
                text="""
                <h1>Login to the current installation</h1>
                <form><input name="username"><input name="password" type="password">
                <button type="button">Login</button>
                <a href="/register">Create account</a></form>""",
                content_type="text/html",
            )
        if req.path == "/register" and req.method == "POST":
            visits.append(("registration", req.method))
            return web.Response(text=SAMPLE, status=201)
        if req.path == "/register":
            return web.Response(
                text="""
                <h1>Create account</h1><form><input name="username">
                <input name="password" type="password">
                <button type="button" onclick="make()">Create account</button></form>
                <script>
                    async function make() {
                      let response=await fetch('/register',{method:'POST'})
                      localStorage.setItem('access_token',await response.text())
                      localStorage.setItem('other','not-copied')
                      location.replace('/')
                    }
                </script>""",
                content_type="text/html",
            )
        if req.path == "/setup/account":
            return web.Response(
                text=f"""
                <form id="user" method="post">
                  <input type="hidden" name="_token" value="one"/>
                  <input name="username" value="{name}"/>
                  <input type="email" name="email" value="temporary@example.invalid"/>
                  <input type="password" name="password" value="generated"/>
                </form>
                <button form="user" type="submit">Create administrator</button>""",
                content_type="text/html",
            )
        return web.Response(status=404)

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", app_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(origin)
    target = Target(
        name="临时隔离部署",
        base_url=origin + "/",
        environment="test",
        authorized=True,
        identities={"member": {}},
    )
    evidence = dict(steps=[], requests={}, denied=0, version=1)
    try:
        async with async_playwright() as driver:
            browser = await driver.chromium.launch(args=["--no-proxy-server"])
            context = await browser.new_context(
                service_workers="block", accept_downloads=False
            )
            net = {"phase": "inspect"}
            page = await bootstrap.connect(context, origin, evidence, net)
            values = dict(
                account=name, email="temporary@example.invalid", password="generated"
            )
            status = await bootstrap.drive(page, origin, values, evidence, net)
            assert status == "candidate"
            assert visits.count(("registration", "POST")) == 1
            row = await bootstrap.verify(
                browser,
                context,
                origin,
                values,
                evidence,
                observed=net.get("bearers", ()),
            )
            assert row and row.browser_state(origin)
            assert row.bearer == "Bearer " + SAMPLE and not row.records
            assert evidence["comparison"][0]["signals"] == ["account"]
            assert evidence["comparison"][1]["sign_in"]
            assert SAMPLE not in json.dumps(evidence)
            evidence.update(state="verified", actor="member")
            review = runpy.run_path(
                "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
            )
            plan = dict(
                automation=dict(
                    environment=dict(onboarding=evidence, state=dict(roles=["member"]))
                ),
                target=dict(identities={"member": {}}),
            )
            review["verify_onboarding"](plan)
            evidence["comparison"][0]["signals"] = []
            with pytest.raises(ValueError):
                review["verify_onboarding"](plan)
            evidence["comparison"][0]["signals"] = ["account"]

            await page.goto(origin + "/setup/account")
            form = page.locator("form")
            assert not (await form.evaluate(role_fixture.SHAPE))["plain"]

            async def permit():
                return await first_run.account(
                    page,
                    form,
                    origin,
                    {"first_run": "/setup/account"},
                    values,
                    [({"n": i}, k) for i, k in enumerate(values, 1)],
                )

            assert (await permit())["fields"]["_token"] == "one"
            await page.locator("button").evaluate(
                "e=>e.setAttribute('formaction','/other')"
            )
            assert not await permit()
            await page.locator("button").evaluate("e=>e.removeAttribute('formaction')")
            await form.evaluate(
                "f=>f.insertAdjacentHTML('beforeend','<input type=hidden name=invite value=yes>')"
            )
            assert not await permit()
            await browser.close()

        sessions.bind(target, {"member": row})
        assert sessions.browser_state(target, "anonymous") is None
        explorer = pilot.Explorer(
            target,
            {"obligations": []},
            pilot.mandate({"obligations": []}, target, detailed=True),
            None,
            lambda: None,
            lambda: None,
        )
        try:
            page = await explorer.tool.page("member")
            await page.goto(origin)
            await page.get_by_text(name).wait_for(timeout=3000)
            assert not await page.evaluate("() => !!localStorage.getItem('other')")
            guest = await explorer.tool.page("anonymous")
            await guest.goto(origin)
            await guest.wait_for_url(origin + "/login")
            assert not await guest.evaluate(
                "() => !!localStorage.getItem('access_token')"
            )
        finally:
            await explorer.tool.close()
        sessions.expire(target.id)
        with pytest.raises(ValueError):
            sessions.browser_state(target, "member")
    finally:
        sessions.expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_real_browser_temporary_identity_survives_fresh_context_but_not_another_actor():
    asyncio.run(identity())


def test_unavailable_identity_keeps_only_entry_shape():
    async def run():
        from playwright.async_api import async_playwright
        from pathlib import Path
        review = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                    "skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
        async with async_playwright() as driver:
            browser = await driver.chromium.launch(args=["--no-proxy-server"])
            page = await browser.new_page()
            async def serve(route):
                await route.fulfill(content_type="text/html",body=(
                    '<form><input type=password value="private"><button>Continue</button></form>'
                    '<a href="/private">Policy</a>'))
            await page.route("**/*", serve)
            await page.goto(ORIGIN + "/?action=private")
            view = await bootstrap.entry_observation(page, ORIGIN, await bootstrap.read_page(page))
            assert "private" not in json.dumps(view)
            assert view["kind"] == "password_form"
            assert view["counts"] == dict(forms=1,passwords=1,actions=1,links=1)
            plan = dict(automation=dict(environment=dict(onboarding=dict(
                state="unavailable",entry_observation=view))))
            review["verify_onboarding"](plan)
            view["counts"]["passwords"]=0
            with pytest.raises(ValueError):
                review["verify_onboarding"](plan)
            await browser.close()
    asyncio.run(run())
