"""Replay a session that invalidates the previous HttpOnly cookie on every renewal."""

import asyncio

from aiohttp import web

from yanzhen.acceptanything import pilot
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.executor import BrowserTraffic
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target


def test_new_client_uses_last_verified_cookie_only():
    asyncio.run(_rotating())


async def _rotating():
    route = "/suite.v1.Member/RefreshToken"
    requests = []

    async def renew(req):
        old = "generation" + str(len(requests))
        if req.cookies.get("session") != old:
            return web.Response(status=401)
        requests.append(old)
        res = web.Response(text="renewed")
        res.set_cookie("session", "generation" + str(len(requests)), httponly=True)
        res.set_cookie("unexpected", "new", httponly=True)
        return res

    async def page(_):
        return web.Response(text="<main>test</main>", content_type="text/html")

    app = web.Application()
    app.router.add_route("POST", route, renew)
    app.router.add_route("GET", "/", page)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(origin)
    target = Target(
        name="临时隔离部署",
        base_url=origin + "/",
        identities={"member": {}},
        environment="test",
        authorized=True,
    )
    jar = sessions.BrowserSession.capture(
        [
            {
                "domain": "127.0.0.1",
                "path": "/",
                "name": "session",
                "value": "generation0",
                "httpOnly": True,
                "sameSite": "Lax",
                "secure": False,
            }
        ]
    )
    owner_sessions = {"member": jar}
    sessions.bind(target, owner_sessions)
    d = {"obligations": [], "draft_version": 2, "blueprints": [{"id": "test"}]}
    ex = pilot.Explorer(
        target,
        d,
        pilot.mandate(d, target, detailed=True, pathways=True),
        None,
        lambda: None,
        lambda: None,
    )
    ex.tool.ui_reads = ({"read": {}}, [])
    ex.tool.browser_traffic = BrowserTraffic()
    starts = []
    ex.tool.session_start = (
        {"path": route, "format": "proto", "actor": "member"},
        starts,
    )
    ex.tool.session_epoch = 0
    trace = {"steps": []}
    try:
        for i in range(3):
            if i:
                await ex.renew_client(trace, "batch_boundary", new_batch=True)
            tab = await ex.tool.page("member")
            await tab.goto(origin)
            status = await tab.evaluate(
                """async route=>(await fetch(route,{method:'POST',
            headers:{'Content-Type':'application/proto','Connect-Protocol-Version':'1'},body:''})).status""",
                route,
            )
            assert status == 200
            from types import SimpleNamespace

            from yanzhen.acceptanything.visibility import writer_session

            lease = SimpleNamespace(
                target=target,
                check_lease=lambda: None,
                sandbox=SimpleNamespace(
                    sessions=owner_sessions,
                    info={
                        "environment": "isolated",
                        "onboarding": {"state": "verified", "actor": "member"},
                    },
                ),
            )
            assert writer_session(lease, "member") == "member"
            assert owner_sessions["member"].records[0]["value"] == "generation" + str(i)
            assert all(
                c["name"] == "session"
                for c in sessions.browser_cookies(target, "member")
            )
        assert len(requests) == 3
        assert not any(k in str(starts) for k in ("generation", "unexpected"))
        assert sessions.browser_cookies(target, "anonymous") == []
        # Denial storms must stop between model turns. A single denied
        # request or the authorized HTTP client must not be cancelled.
        from yanzhen.verifyagent.executor import RepeatedBrowserDenial

        await tab.evaluate("""() => { setInterval(()=>fetch('/no-permit',{
            method:'POST',body:'not-authorized'}).catch(()=>{}),120); }""")
        for _ in range(60):
            if tab.is_closed():
                break
            await asyncio.sleep(0.1)
        assert tab.is_closed()
        try:
            await ex.tool.page("member")
        except RepeatedBrowserDenial:
            pass
        else:
            raise AssertionError("denial loop has no diagnostic")
        assert len(requests) == 3
    finally:
        await ex.tool.close()
        sessions.expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_cross_context_requires_two_matching_prior_observations():
    from types import SimpleNamespace

    from yanzhen.acceptanything import rpc_observation as rpc

    origin = "http://127.0.0.1:9091"
    path = "/example.v1.Config/GetDisplay"
    payload = b"view"
    sig = rpc.transport_signature("application/proto", payload)
    req = SimpleNamespace(
        method="POST",
        resource_type="xhr",
        redirected_from=None,
        url=origin + path,
        headers={"content-type": "application/proto", "connect-protocol-version": "1"},
        post_data_buffer=payload,
    )
    policy = {path: {"samples": [sig]}}
    public = {path: [sig]}
    assert rpc.public_permit(req, origin, policy, public) == {
        "actor": "anonymous",
        "path": path,
        "sample": sig,
    }
    assert not rpc.public_permit(req, origin, policy, {})
    assert not rpc.public_permit(req, origin, {}, public)
    req.post_data_buffer = b"different"
    assert not rpc.public_permit(req, origin, policy, public)
    req.post_data_buffer = payload
    req.headers["authorization"] = "test"
    assert not rpc.public_permit(req, origin, policy, public)


def test_personal_views_require_a_verified_current_user_and_declared_reads(tmp_path):
    import copy
    import runpy
    from pathlib import Path
    from types import SimpleNamespace as NS

    from yanzhen.acceptanything import rpc_observation as rpc
    from yanzhen.verifyagent.schema import digest

    cli = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )
    link = "/directory.v1.Profile/ListFolders"
    proto = tmp_path / "folder.proto"
    proto.write_text("""package directory.v1;
    service Profile {rpc ListFolders(Args) returns (Items) {
      option (google.api.http)={get:"/api/{parent=accounts/*}/folders"};}}""")
    signature = rpc.transport_signature("application/proto", b"account")

    async def exercise():
        hits = []
        moved = False

        async def page(req):
            hits.append((req.method, req.path))
            assert req.headers["Authorization"] == "Bearer member"
            if req.path == "/api/me":
                return web.json_response(
                    {
                        "name": "accounts/12"
                        if moved and len(hits) > 1
                        else "accounts/11"
                    }
                )
            return web.json_response({"folders": []})

        app = web.Application()
        app.router.add_get("/api/me", page)
        app.router.add_get("/api/accounts/11/folders", page)
        server = web.AppRunner(app)
        await server.setup()
        await web.TCPSite(server, "127.0.0.1", 0).start()
        origin = "http://127.0.0.1:" + str(server.addresses[0][1])
        MANAGED_ORIGINS.add(origin)
        target = Target(
            name="临时隔离部署",
            base_url=origin + "/",
            identities={"member": {}},
            environment="test",
            authorized=True,
        )
        jars = {"member": sessions.BrowserSession((), bearer="Bearer member")}
        sessions.bind(target, jars)
        route = "/directory.v1.Auth/RefreshToken"
        setup = {
            "actor": "member",
            "state": "verified",
            "synthetic_subject": digest("member"),
            "api_session": "temporary",
            "session_start": {"path": route, "format": "proto"},
            "requests": {"POST " + route + " 200": 1},
            "blocked": {"POST " + link: "confirm"},
            "read_samples": {link: {signature: "deferred"}},
        }
        env = {
            "onboarding": setup,
            "snapshot": digest("test"),
            "environment": "isolated",
        }
        data = {
            "environment": env,
            "discovery": {
                "operations": [
                    {"method": "GET", "path": x}
                    for x in ("/api/accounts/{account}/folders", "/api/me")
                ]
            },
        }
        job = NS(
            project={"source_sha256": env["snapshot"]},
            sandbox=NS(info=env, sessions=jars, origin=origin),
            target=target,
            check_lease=lambda: None,
            scope=NS(root=tmp_path),
        )
        try:
            assert not rpc.derive(tmp_path, data)
            await rpc.confirm_personal_reads(job, data)
            assert hits == [
                ("GET", "/api/me"),
                ("GET", "/api/accounts/11/folders"),
                ("GET", "/api/me"),
            ]
            rules = rpc.derive(tmp_path, data)
            assert rules[link]["samples"] == [signature]
            assert cli["rederive_ui_reads"](tmp_path, data) == rules
            assert "accounts/11" not in str(data)
            for prop, val in [
                ("subject", "none"),
                ("after", digest("other")),
                ("body", None),
                ("identity", "/api/users"),
            ]:
                invalid = copy.deepcopy(data)
                invalid["personal_reads"][link][prop] = val
                assert not rpc.derive(tmp_path, invalid)
                assert not cli["rederive_ui_reads"](tmp_path, invalid)
            hits.clear()
            moved = True
            data.pop("personal_reads")
            await rpc.confirm_personal_reads(job, data)
            assert not rpc.derive(tmp_path, data)
            hits.clear()
            data["discovery"]["operations"].pop(0)
            await rpc.confirm_personal_reads(job, data)
            assert not hits
        finally:
            sessions.expire(target.id)
            MANAGED_ORIGINS.remove(origin)
            await server.cleanup()

    asyncio.run(exercise())


def test_completed_subscriptions_do_not_hide_ordinary_reads():
    asyncio.run(_stream_check())


async def _stream_check():
    from types import SimpleNamespace

    import pytest

    release = asyncio.Event()

    async def live(request):
        res = web.StreamResponse(
            headers={"Content-Type": request.match_info["kind"] + "; charset=utf-8"}
        )
        await res.prepare(request)
        await res.write(b": connected\n\n")
        await release.wait()
        return res

    async def document(_):
        return web.Response(text="<h1>ready</h1>", content_type="text/html")

    app = web.Application()
    app.router.add_get("/", document)
    app.router.add_get("/{kind:.+}", live)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(origin)
    target = Target(
        name="临时隔离部署",
        base_url=origin + "/",
        identities={},
        environment="test",
        authorized=True,
    )
    d = {"draft_version": 2, "blueprints": [{"id": "test"}]}
    ex = pilot.Explorer(
        target,
        d,
        pilot.mandate(d, target, detailed=True, pathways=True),
        None,
        lambda: None,
        lambda: None,
    )
    ex.tool.browser_traffic = BrowserTraffic()
    try:
        tab = await ex.tool.page("anonymous")

        async def subscribe(mime, accept):
            await tab.evaluate(
                """async ([mime, accept]) => {
                const r = await fetch('/'+mime, {headers: {Accept:accept}});
                (window.streams ||= []).push(r.body.getReader());
                await window.streams.at(-1).read();
            }""",
                [mime, accept],
            )

        probe = SimpleNamespace(id="pilot", timeout_ms=650)
        await subscribe("text/event-stream", "text/event-stream")
        await ex.tool.settle(tab, probe)
        assert await tab.locator("h1").inner_text() == "ready"
        assert len(ex.tool.inflight) == 1
        with pytest.raises(TimeoutError):
            await ex.tool.settle(tab, SimpleNamespace(id="formal", timeout_ms=150))
        await subscribe("application/json", "text/event-stream")
        with pytest.raises(TimeoutError):
            await ex.tool.settle(tab, probe)
        assert len(ex.tool.page_activity[tab]["requests"]) == 1
        await subscribe("text/event-stream", "application/json")
        assert len(ex.tool.page_activity[tab]["requests"]) == 2
    finally:
        release.set()
        await ex.tool.close()
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()
