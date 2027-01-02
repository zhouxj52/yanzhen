"""A fresh browser can restore only its own job-local API login."""

import asyncio
import pytest
from aiohttp import web
from yanzhen.acceptanything import pilot, rpc_observation, followup
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target
from yanzhen.verifyagent.executor import BrowserTraffic


def test_goal_focused_readers_and_persistent_observations():
    a = dict(kind="create_api", resource=1, path="/api/items", field="text", slot="R1")
    discovery = {
        "collections": {
            "candidates": [{"path": "/api/items", "options": {"text": {}}}],
            "probes": [
                dict(
                    actor=who,
                    resource=1,
                    observed_collection=who != "anonymous",
                    access="read_only",
                    status=200 if who != "anonymous" else 401,
                )
                for who in ("editor", "guest", "anonymous")
            ],
        }
    }
    steps = [
        dict(
            status="executed", actor="editor", goal="g2", action=a, after={"counts": {}}
        ),
        dict(
            status="executed",
            actor="editor",
            goal="g2",
            action=dict(kind="reload"),
            after={
                "actor": "editor",
                "counts": {"R1": 1},
                "rendered": {"R1": {"element": "h2"}},
            },
        ),
    ]
    for _ in range(12):
        steps.append(dict(status="blocked", actor="anonymous", goal="g2"))

    def hints(actors, active=(2,)):
        return pilot.pending_checks(
            steps,
            ["editor", "guest", "anonymous"],
            goals=[{"id": "g1"}, {"id": "g2"}],
            discovery=discovery,
            active=active,
            advice={"pathways": [dict(goal=2, actors=actors)]},
        )

    assert hints(["editor"], [1]) == {}
    item = hints(["editor", "anonymous"])["R1"]
    assert item["available_readers"] == [] and item["observed_by"] == ["editor"]
    assert item["goal"] == 2 and item["browser"]["editor"]["step"] == 2
    assert hints(["guest"])["R1"]["available_readers"] == ["guest"]
    assert "anonymous" not in item["api_readers"]


@pytest.mark.parametrize("subject", ["author", "stranger", None])
def test_member_session_continuity(subject):
    asyncio.run(_exercise(subject))


async def _exercise(subject):
    renew = "/suite.v1.Member/RefreshToken"
    read = "/suite.v1.Member/GetProfile"
    calls = []

    async def respond(req):
        calls.append((req.method, req.path))
        if req.path == "/":
            return web.Response(text="<main>ok</main>", content_type="text/html")
        if req.path == renew:
            res = web.Response(text="ok")
            res.set_cookie("session", "renewed", httponly=True)
            return res
        if req.path == read:
            return web.Response(text="view")
        assert req.headers.get("Authorization") == "Bearer next_member"
        assert "cookie" not in req.headers
        if subject is None:
            return web.Response(status=401)
        return web.json_response({"id": subject})

    app = web.Application()
    for method, path in [
        ("POST", renew),
        ("POST", read),
        ("GET", "/"),
        ("GET", "/api/self"),
    ]:
        app.router.add_route(method, path, respond)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(origin)
    t = Target(
        name="临时隔离部署",
        base_url=origin + "/",
        identities={"member": {}},
        environment="test",
        authorized=True,
    )
    member = sessions.BrowserSession.capture(
        [
            dict(
                domain="127.0.0.1",
                path="/",
                name="session",
                value="first",
                httpOnly=True,
                sameSite="Lax",
                secure=False,
            )
        ],
        "Bearer first_member",
    )
    jars = {"member": member}
    sessions.bind(t, jars)
    d = {"obligations": [], "draft_version": 2, "blueprints": [{"id": "test"}]}
    ex = pilot.Explorer(
        t,
        d,
        pilot.mandate(d, t, detailed=True, pathways=True),
        None,
        lambda: None,
        lambda: None,
    )
    log = []
    tool = ex.tool
    tool.ui_reads = (
        {
            read: {
                "actor": "member",
                "samples": [
                    rpc_observation.transport_signature("application/proto", b"")
                ],
            }
        },
        log,
    )
    tool.browser_traffic = BrowserTraffic()
    tool.session_epoch = 0
    tool.session_start = (dict(path=renew, format="proto", actor="member"), [])
    tool.identity_guard = (
        "/api/self",
        followup.identity({"id": "author"}),
        lambda: None,
    )
    try:
        page = await tool.page("member")
        await page.goto(origin)
        for path in (renew, read):
            status = await page.evaluate(
                """async ([url,read])=>(await fetch(url,{method:"POST",
            headers:{"Content-Type":"application/proto","Connect-Protocol-Version":"1",
            ...(url===read?{Authorization:"Bearer next_member"}:{})},body:""})).status""",
                [path, read],
            )
            assert status == 200
        await tool.sync_identity()
        await tool.close()
        assert calls.count(("GET", "/api/self")) == 1
        assert jars["member"].bearer == (
            "Bearer next_member" if subject == "author" else "Bearer first_member"
        )
        assert sessions.bound_member(t) is jars["member"]
        assert jars["member"].records[0]["value"] == "renewed"
        assert not sessions.advance_member(t, member, "Bearer obsolete")
        assert "next_member" not in str(log)
    finally:
        sessions.expire(t.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.mark.parametrize("failure", ["before", "after"])
def test_submission_boundary_is_observed(monkeypatch, failure):
    from test_pilot import Decisions, site
    from yanzhen.verifyagent.executor import ToolExecutor

    original = ToolExecutor.request
    tried = []

    async def intercept(self, actor, method, path, *args, **kwargs):
        if path == "/records" and method == "GET" and failure == "before" and not tried:
            tried.append(method)
            return {"status": 401, "body": {}}
        if method == "POST":
            tried.append(method)
            result = await original(self, actor, method, path, *args, **kwargs)
            if failure == "after":
                raise TimeoutError()
            return result
        return await original(self, actor, method, path, *args, **kwargs)

    monkeypatch.setattr(ToolExecutor, "request", intercept)
    model = Decisions([("create_api", ""), ("read_api", ""), ("create_api", "")])
    log, writes = asyncio.run(site(model, api=True))
    first = log["steps"][0]
    assert first["status"] == "blocked"
    assert not any(a["kind"] == "create_api" for a in log["steps"][1]["choices"])
    if failure == "before":
        assert first["precheck_http"] == 401 and first["precheck_only"]
        assert "authorization" not in first and "write_unconfirmed" not in first
        assert log["steps"][2]["status"] == "executed"
    else:
        assert first["write_unconfirmed"] and "precheck_only" not in first
        assert not any(a["kind"] == "create_api" for a in log["steps"][2]["choices"])
    assert len(writes) == tried.count("POST") == 1
