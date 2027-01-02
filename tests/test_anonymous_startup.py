"""An ordinary self-service form where a sign-out response lets the form render."""

import asyncio
from types import SimpleNamespace
from copy import deepcopy
import pytest
from yanzhen.acceptanything import followup_proof
from aiohttp import web

from yanzhen.acceptanything import peer
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest
from yanzhen.verifyagent.sessions import BrowserSession

START = "/example.v1.AuthService/RefreshToken"
ENTRY = "/register"
PAGE = """<main></main><script>
async function start() {
  const view=document.querySelector("main");
  let answer;
  try {answer=await fetch("/example.v1.AuthService/RefreshToken",{method:"POST",
    headers:{"connect-protocol-version":"1","content-type":"application/proto"},body:""});}
  catch {view.innerHTML="<button>Retry connection</button>";return;}
  if(!answer.ok && location.pathname==="/register") {
    view.innerHTML='<form method="post" action="/register">Register'+
        '<input name="username" type="text" required><input name="password" type="password" required>'+
        '<button type="submit">Register</button></form>';return;}
  if(!answer.ok){view.innerHTML='<a href="/register">Register your account</a>'; return;}
  const result=await fetch('/api/me',{headers:{authorization:'Bearer '+await answer.text()}});
  view.innerText="Current account "+await result.text();
}
start();
</script>"""


@pytest.mark.parametrize(
    "scenario",
    [
        "eligible",
        "no_prior_refusal",
        "old_protocol",
        "verified_api",
        "wrong_member",
        "wrong_account",
        "no_declaration",
    ],
)
def test_same_origin_signup_after_signed_out_response(scenario):
    asyncio.run(_signup(scenario))


async def _signup(scenario):
    via_api = scenario in {
        "verified_api",
        "wrong_member",
        "wrong_account",
        "no_declaration",
    }
    records = {}
    rpc = "/demo.v1.Account/GetCurrentUser"
    posts = []

    async def serve(req):
        name = req.cookies.get("login")
        if req.method == "POST":
            posts.append(req.path)
            if req.path == START:
                if not name:
                    return web.Response(status=401)
                return web.Response(text="session-" + name)
            if req.path == rpc and via_api:
                return web.Response(text="Dashboard")
            data = await req.post()
            value = data["username"]
            records[value] = 1
            resp = web.HTTPSeeOther("/")
            resp.set_cookie("login", value, httponly=True)
            raise resp
        if req.path == "/api/me" and via_api:
            who = next(iter(records))
            bearer = req.headers.get("authorization", "")
            if bearer == "Bearer first":
                return web.json_response(
                    {"user": {"id": "person_one", "username": "first"}}
                )
            if bearer == "Bearer session-" + who:
                user = "person_one" if scenario == "wrong_member" else "person_two"
                return web.json_response(
                    {
                        "user": {
                            "id": user,
                            "username": "somebody"
                            if scenario == "wrong_account"
                            else who,
                        }
                    }
                )
            return web.Response(status=401)
        if req.path == "/api/me":
            if req.headers.get("authorization") != "Bearer session-" + str(name):
                return web.Response(status=401)
            return web.Response(text=name)
        if via_api:
            page = PAGE.replace(
                "'/api/me',{headers:{authorization:",
                "'"
                + rpc
                + "',{method:'POST',body:'',headers:{'connect-protocol-version':'1','content-type':'application/proto',authorization:",
            )
            page = page.replace(
                'view.innerText="Current account "',
                'view.innerText="My workspace home "',
            )
            page = page.replace(
                "if(!answer.ok){view.innerHTML=",
                "if(!answer.ok){history.replaceState({},'', '/login');view.innerHTML=",
            )
            return web.Response(text=page, content_type="text/html")
        return web.Response(text=PAGE, content_type="text/html")

    app = web.Application()
    for path in (START, ENTRY, "/", "/api/me"):
        app.router.add_route("*", path, serve)
    app.router.add_route("POST", rpc, serve)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(origin)
    try:
        first = "first"
        initial = dict(
            state="verified",
            actor="member",
            method="form",
            api_session="temporary",
            comparison_path="/",
            synthetic_subject=digest(first),
            comparison=[
                {"signals": ["account"], "view_sha256": digest(first)},
                {"signals": []},
            ],
            steps=[
                dict(
                    operation="account",
                    path=ENTRY,
                    definition=ENTRY,
                    fields=["account", "password"],
                    completed=True,
                )
            ],
            requests={
                "POST " + START + " 401": 2,
                "POST " + START + " 200": 1,
                "POST " + ENTRY + " 303": 1,
            },
            session_start=dict(path=START, format="proto"),
        )
        info = dict(environment="isolated", snapshot=digest("tree"), onboarding=initial)
        plan = dict(
            ui_context_version=1,
            ui_session_start=dict(actor="member", **initial["session_start"]),
            ui_read_transport={},
            followup={"proof": True},
            automation={"environment": info},
        )
        job = SimpleNamespace(
            sandbox=SimpleNamespace(
                origin=origin,
                info=info,
                registration_subject=digest(first),
                sessions={"member": BrowserSession((), bearer="Bearer first")},
            ),
            state={
                "plan": plan,
                "approval": {"approved": True, "digest": digest(plan)},
            },
            check_lease=lambda: None,
        )
        proof = dict(state="pending", version=1, requests={}, steps=[], denied=0)
        if scenario != "old_protocol":
            plan["public_start_version"] = 1
        if scenario == "no_prior_refusal":
            del initial["requests"]["POST " + START + " 401"]
        if via_api:
            plan["followup"] = {
                "identity": ["/api/me"] if scenario != "no_declaration" else []
            }
            plan["peer_identity_version"] = 1
            plan["ui_read_transport"] = {
                rpc: dict(
                    read="/api/me", actor="member", empty=True, transport="declared_get"
                )
            }
        job.state["approval"]["digest"] = digest(plan)
        if scenario in {"wrong_member", "wrong_account", "no_declaration"}:
            with pytest.raises(ValueError):
                await peer.replicate(job, proof, transport=True)
            assert len(records) == 1 and posts.count(ENTRY) == 1
            assert not proof.get("account_readback")
            return
        if scenario != "eligible" and not via_api:
            with pytest.raises(ValueError):
                await peer.replicate(job, proof, transport=True)
            assert not records and not posts and not proof.get("public_starts")
            return
        jar = await peer.replicate(job, proof, transport=True)
        assert [e["phase"] for e in proof["public_starts"]] == ["inspect", "confirm"]
        followup_proof.check_public_starts(plan, proof)
        for field, value in [
            ("path", "/other"),
            ("format", "json"),
            ("anonymous", False),
            ("phase", "confirm"),
        ]:
            bad = deepcopy(proof)
            bad["public_starts"][0][field] = value
            with pytest.raises(ValueError):
                followup_proof.check_public_starts(plan, bad)
        if via_api:
            check = proof["account_readback"]
            assert (
                check["owner"] != check["peer"]
                and check["account"] == proof["synthetic_subject"]
            )
            followup_proof.check_member_binding(plan, proof)
            for prop, other in (
                ("owner", check["peer"]),
                ("account", check["owner"]),
                ("identity", "/api/other"),
                ("status", 401),
            ):
                bad = deepcopy(proof)
                bad["account_readback"][prop] = other
                with pytest.raises(ValueError):
                    followup_proof.check_member_binding(plan, bad)
        assert proof["state"] == "verified" and proof["entry"] == ENTRY
        assert len(records) == posts.count(ENTRY) == 1
        assert jar.bearer == "Bearer session-" + next(iter(records))
        assert "Bearer " not in str(proof) and next(iter(records)) not in str(proof)
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.mark.parametrize(
    "tags,expected",
    [(["li"], True), (["role:listitem"], True), ([], False), (["strong"], False)],
)
def test_list_display_requires_structural_evidence(tags, expected):
    assert followup_proof.displayed("list_item", True, tags) is expected
