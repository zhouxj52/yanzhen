"""Real HTTP with two disjoint identities. No repository assumptions or live credentials."""

import asyncio
import hashlib
import json
import runpy
from copy import deepcopy
from pathlib import Path

import pytest
from aiohttp import web

from yanzhen.acceptanything import child_contract, observations, peer
from yanzhen.acceptanything import collaboration as flow
from yanzhen.acceptanything import collaboration_contract as protocol
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

lib = runpy.run_path("tests/test_child_flow.py")
review = lib["review"]
OWNER = "qa" + "a" * 12
READER = "qa" + "b" * 12


def spec(old=False):
    doc = lib["spec"](old)
    doc["security"] = [{"account": []}]
    schemas = doc["definitions"] if old else doc["components"]["schemas"]
    path = doc["paths"]["/notes/{id}"]["get"]["parameters"]

    def ref(key):
        return {"$ref": ("#/definitions/" if old else "#/components/schemas/") + key}

    integer = {"type": "integer"}
    string = {"type": "string"}
    role = (
        {
            "type": "integer",
            "enum": [0, 1, 2],
            "x-enum-varnames": ["PermissionRead", "Edit", "Manage"],
        }
        if old
        else {"type": "string", "enum": ["reader", "editor"]}
    )
    for key, props in {
        "Item": {"id": integer, "name": string, "owner": ref("User")},
        "User": {"id": integer, "username": string},
        "Membership": {"id": integer, "username": string, "role": role},
    }.items():
        schemas[key] = {"type": "object", "properties": props}

    def op(name, key, detail=False, many=False, write=False):
        schema = {"type": "array", "items": ref(key)} if many else ref(key)
        reply = (
            {"schema": schema}
            if old
            else {"content": {"application/json": {"schema": schema}}}
        )
        req = {
            "summary": name,
            "parameters": deepcopy(path) if detail else [],
            "responses": {"201" if write else "200": reply},
        }
        if write:
            if old:
                req["parameters"].append(
                    {"name": "data", "in": "body", "required": True, "schema": schema}
                )
            else:
                req["requestBody"] = {"required": True, **reply}
        return req

    doc["paths"].update(
        {
            "/items": {
                "get": op("List own items", "Item", many=True),
                "post": op("Create an item", "Item", write=True),
            },
            "/me": {"get": op("Get the current user", "User")},
            "/items/{id}": {"get": op("Get an item", "Item", True)},
            "/items/{id}/members": {
                "get": op("List item members", "Membership", True, True),
                "put": op("Add a member to an item", "Membership", True, write=True),
            },
        }
    )
    return doc


@pytest.mark.parametrize("old", [False, True])
def test_contract(old):
    d = spec(old)
    desc = protocol.share_describe(d, "/api/items", "name")
    assert desc["read"]["value"] == (0 if old else "reader")
    assert desc == review["share_describe"](d, "/api/items", "name")


@pytest.mark.parametrize(
    "mode",
    [
        "effect",
        "ambiguous",
        "auth",
        "permissions",
        "owner",
        "path",
        "mail",
        "alias",
        "webhook",
        "member",
        "payload",
        "numeric",
        "callback",
        "redirect",
        "extra",
    ],
)
def test_refuse_ambiguous(mode):
    d = spec()
    group = d["paths"]["/items/{id}/members"]
    op = group["put"]
    fields = d["components"]["schemas"]
    relation = fields["Membership"]["properties"]
    if mode == "effect":
        op["description"] = "Changes owner"
    if mode == "ambiguous":
        relation["role"]["enum"].append("viewer")
    if mode == "auth":
        group["get"]["security"] = []
    if mode == "permissions":
        relation["role"]["default"] = "editor"
    if mode == "owner":
        del fields["Item"]["properties"]["owner"]
    if mode == "path":
        d["paths"]["/items/{id}/users"] = group
    if mode == "mail":
        relation["email"] = {"type": "string"}
    if mode == "alias":
        d["paths"]["/users/me"] = d["paths"]["/me"]
    if mode == "webhook":
        d["webhooks"] = {}
    if mode == "member":
        relation["username"]["format"] = "email"
    if mode == "payload":
        op["requestBody"]["content"]["application/json"]["schema"] = {
            "$ref": "#/components/schemas/Item"
        }
    if mode == "numeric":
        relation["role"] = {
            "type": "integer",
            "enum": [0, 1],
            "x-enum-varnames": ["edit", "read"],
        }
    if mode == "callback":
        op["callbacks"] = {}
    if mode == "redirect":
        op["servers"] = [{"url": "https://example.invalid"}]
    if mode == "extra":
        op["parameters"].append({"name": "force", "in": "query", "required": True})
    with pytest.raises((ValueError, KeyError)):
        protocol.share_describe(d, "/api/items", "name")


class Designer(lib["Designer"]):
    mode = ""

    async def complete(self, task, data, schema):
        assert task in {"share_record", "shared_followup"} and len(data["choices"]) == 1
        if task == "shared_followup":
            assert len(data["observed"]) == 16
        assert OWNER not in json.dumps(data) and READER not in json.dumps(data)
        reply = schema(
            choice=int(
                self.mode != "decline"
                and (task == "share_record" or self.mode != "skip_child")
            ),
            first="owner" if self.mode == "owner_first" else "reader",
            purpose="核对新记录共享后的归属和显示",
            expected="同一记录出现在两人各自的列表和详情",
            counterexample="重读后记录丢失或编号改变",
        )
        meta = {
            "task": task,
            "call_record": task + ".json",
            "input_digest": digest(data),
            "request_sent": True,
            "status": "completed",
        }
        self.calls.append(
            {
                "task": task,
                "input_digest": digest(data),
                "status": "completed",
                "runtime": {"framework": "openjiuwen"},
                "underlying_call": meta,
            }
        )
        out = flow.store.ARTIFACTS / "verifyagent" / "model-calls" / meta["call_record"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(
                {"metadata": meta, "unvalidated_model_candidate": reply.model_dump()}
            )
        )
        return reply


def setup(tmp, host, old=False):
    job = lib["setup"](tmp, host, old)
    s = job.state
    p = s["plan"]
    source = tmp / "source.json"
    data = spec(old)
    source.write_text(json.dumps(data))
    p["automation"]["discovery"]["collections"]["candidates"][0].update(
        version=hashlib.sha256(source.read_bytes()).hexdigest(),
        declaration=digest(data),
    )
    p["automation"]["environment"]["onboarding"] = {
        "actor": "member",
        "state": "verified",
        "synthetic_subject": digest(OWNER),
    }
    p["children"] = child_contract.child_policy(p, tmp)
    p["collaboration"] = protocol.share_policy(p, tmp)
    assert p["collaboration"] and p["collaboration"] == review["share_policy"](p, tmp)
    s["digest"] = s["approval"]["digest"] = digest(p)
    peer.seal(s["peer_result"]["samples"][0])
    s["peer_result"].update(
        parent=s["digest"],
        state="recorded",
        onboarding={
            "actor": "member",
            "state": "verified",
            "synthetic_subject": digest(READER),
        },
    )
    return job


async def trial(tmp, mode="", old=False):
    effects = []
    member = {"id": 51, "username": OWNER}
    reader = {"id": 53, "username": READER}
    permission = 0 if old else "reader"
    notes = []
    reqs = []

    async def route(req):
        assert "fresh" not in req.cookies
        if mode == "filtered" and req.path == "/api/items":
            assert req.method == "GET" and dict(req.query) == {"search": marker}
        else:
            assert not req.query
        actor = req.cookies["role"]
        assert actor in ("trialalpha", "trialbeta")
        own = actor == "trialalpha"
        reqs.append((req.method, req.path, own))

        def respond(data, **kwargs):
            answer = web.json_response(data, **kwargs)
            answer.set_cookie("fresh", "must-not-persist")
            return answer

        record = {"id": 41, "name": marker, "owner": member}
        if req.method == "GET":
            if req.path == "/api/me":
                if mode == "same_user" and not own:
                    return respond(dict(reader, id=51))
                if mode == "unbound" and not own:
                    return respond(dict(reader, username=OWNER))
                return respond(member if own else reader)
            if req.path == "/api/items/41":
                if mode == "wrong_owner":
                    record["owner"] = reader
                return respond(record)
            if req.path == "/api/items":
                if mode == "partial":
                    return respond([], headers={"X-Total-Count": "3"})
                if mode == "prior":
                    return respond([record])
                if mode == "not_visible" and not own:
                    return respond([])
                if mode == "id_changed" and effects:
                    return respond([dict(record, id=42)])
                return respond([record] if own or effects else [])
            if req.path == "/api/items/41/members" and own:
                if mode == "prior_members":
                    return respond([dict(member, role=permission)])
                if effects and mode == "wrong_level":
                    return respond([dict(reader, role=2)])
                if effects and mode == "swapped":
                    return respond([dict(reader, id=99, role=permission)])
                return respond([dict(reader, role=permission)] if effects else [])
            if req.path == "/api/notes":
                if not own and (not effects or mode == "private"):
                    return respond([])
                if mode == "different_child" and effects and not own:
                    return respond([dict(notes[0], item_id=2)])
                return respond(notes)
            if req.path == "/api/notes/91" and own and notes:
                return respond(notes[0])
        if req.method == "PUT" and req.path == "/api/items/41/members" and own:
            item = await req.json()
            effects.append(item)
            assert (
                item == {"username": READER, "role": permission} and len(effects) == 1
            )
            if mode == "write_error":
                return respond({}, status=503)
            if mode == "timeout":
                raise TimeoutError
            if mode == "redirect":
                raise web.HTTPFound("/api/me")
            if mode == "bool":
                item = dict(item, role=False)
            if mode == "no_level":
                del item["role"]
            return respond(dict(item, id=88), status=201)
        if (
            req.path == "/api/items/41/notes"
            and own
            and req.method == ("PUT" if old else "POST")
        ):
            notes.append(dict(await req.json(), id=91, item_id=41))
            return respond(notes[0], status=201)
        raise web.HTTPNotFound()

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", route)
    server = web.AppRunner(app)
    await server.setup()
    await web.TCPSite(server, "127.0.0.1", 0).start()
    host = "http://127.0.0.1:" + str(server.addresses[0][1])
    MANAGED_ORIGINS.add(host)
    try:
        job = setup(tmp, host, old)
        s = job.state
        marker = s["actions"][1]["observed_value"]["body"]["name"]
        if mode == "filtered":
            from yanzhen.acceptanything import surfaces

            p = s["plan"]
            param = {
                "name": "search",
                "pointer": "/paths/~1items/get/parameters/0",
                "quote": "Search items by name.",
            }
            case = p["automation"]["discovery"]["cases"][0]
            case["read_scope"] = {"parameter": param}
            p["surface"] = surfaces.surface_policy(p)
            for a, r in zip(
                p["scenarios"][case["id"]]["actions"], s["actions"], strict=True
            ):
                if a["method"] == "GET":
                    a["url"] = "api/items?search=" + marker
                    r["action"] = deepcopy(a)
                    r["observed_value"]["url"] = host + "/" + a["url"]
            s["digest"] = s["approval"]["digest"] = s["peer_result"]["parent"] = digest(
                p
            )
        if mode in ("linked", "private", "skip_child", "different_child"):
            await lib["flow"].run(job, lambda: None)
            review["verify_children"](s, s["plan"])
        if mode == "no_subject":
            s["peer_result"]["onboarding"].pop("synthetic_subject")
        if mode == "mutate":
            (tmp / "source.json").write_text("{}")
        if mode == "foreign":
            s["request"]["url"] = host

        def save():
            for t in s["share_report"]["turns"]:
                for ev in t.get("events", []):
                    if ev["state"] == "pending" and ev["phase"] == "add_reader":
                        assert not effects

        await flow.run(job, save)
        review["verify_share"](s, s["plan"])
        for name in (OWNER, READER, "trialalpha", "trialbeta"):
            assert name not in json.dumps(s["share_report"])
        assert all(
            owned or method == "GET" and "members" not in path
            for method, path, owned in reqs
        )
        with pytest.raises(ValueError):
            await flow.run(job, save)
        return s, effects, reqs
    finally:
        MANAGED_ORIGINS.discard(host)
        await server.cleanup()


@pytest.fixture(autouse=True)
def fixture(monkeypatch, tmp_path):
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    monkeypatch.setattr(flow, "ModelClient", Designer)
    monkeypatch.setattr(lib["flow"], "ModelClient", lib["Designer"])


@pytest.mark.parametrize(
    "mode,status,count",
    [
        ("", "observed", 1),
        ("owner_first", "observed", 1),
        ("filtered", "observed", 1),
        ("decline", "stopped", 0),
        ("prior_members", "precondition_missing", 0),
        ("partial", "precondition_missing", 0),
        ("unbound", "precondition_missing", 0),
        ("same_user", "precondition_missing", 0),
        ("wrong_owner", "precondition_missing", 0),
        ("prior", "precondition_missing", 0),
        ("not_visible", "readback_incomplete", 1),
        ("swapped", "readback_incomplete", 1),
        ("id_changed", "readback_incomplete", 1),
        ("wrong_level", "readback_incomplete", 1),
        ("write_error", "write_unconfirmed", 1),
        ("redirect", "write_unconfirmed", 1),
        ("bool", "write_unconfirmed", 1),
        ("no_level", "write_unconfirmed", 1),
        ("linked", "observed", 1),
        ("private", "observed", 1),
        ("skip_child", "observed", 1),
        ("different_child", "observed", 1),
    ],
)
@pytest.mark.parametrize("old", [True, False])
def test_round(tmp_path, mode, status, count, old, monkeypatch):
    monkeypatch.setattr(Designer, "mode", mode)
    s, changes, reqs = asyncio.run(trial(tmp_path, mode, old))
    first = s["share_report"]["turns"][0]
    assert first["state"] == status
    assert len(changes) == count
    assert any(v["kind"] == "shared_record" for v in observations.scoped(s)) == (
        status == "observed"
    )
    if status == "observed":
        assert len(first["events"]) == 16
    if mode == "not_visible":
        assert not any(path == "/api/items/41" and not own for _, path, own in reqs)
    if mode in ("linked", "private", "skip_child", "different_child"):
        assert (
            first["followup"]["state"]
            == {
                "linked": "observed",
                "private": "owner_only",
                "skip_child": "stopped",
                "different_child": "difference",
            }[mode]
        )


def test_skip_without_subject(tmp_path):
    s, changes, reqs = asyncio.run(trial(tmp_path, "no_subject"))
    assert not changes and not reqs and s["share_report"]["unbound"] == ["r1"]


@pytest.mark.parametrize("mode", ["mutate", "foreign"])
def test_changed(tmp_path, mode):
    with pytest.raises(ValueError):
        asyncio.run(trial(tmp_path, mode))


def test_review(tmp_path):
    original = asyncio.run(trial(tmp_path, "linked", True))[0]
    for mutate in (
        lambda r: r["events"].pop(),
        lambda r: r["events"][5]["body"].update(role=False),
        lambda r: r["events"][5].update(actor="peer"),
        lambda r: r["events"][7].update(path="/api/items/43"),
        lambda r: r["events"][0]["sample"].update(subject=digest("other")),
        lambda r: r["events"][6]["sample"]["users"][0].update(level=True),
        lambda r: r["events"][8]["sample"].update(owner_id=52),
        lambda r: r["followup"]["events"].pop(),
        lambda r: r["followup"].update(state="owner_only"),
        lambda r: r["followup"]["events"][0].update(method="POST"),
        lambda r: r["decision"].update(first="owner"),
        lambda r: r.update(state="unavailable"),
    ):
        s = deepcopy(original)
        j = s["share_report"]
        mutate(j["turns"][0])
        peer.seal(j)
        with pytest.raises((ValueError, AssertionError)):
            review["verify_share"](s, s["plan"])


def test_sync():
    a = Path(protocol.__file__).read_text()
    b = Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py").read_text()

    def inside(text):
        return text.split("# BEGIN COLLABORATION PROTOCOL")[1].split(
            "# END COLLABORATION PROTOCOL"
        )[0]

    assert inside(a) == inside(b)


def test_share_panel(tmp_path):
    from playwright.sync_api import sync_playwright

    state = asyncio.run(trial(tmp_path, "linked"))[0]
    root = Path("yanzhen/web")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 390, "height": 844})
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.set_content(
                (root / "fusion.html")
                .read_text()
                .replace('src="/static/fusion.js"', "")
            )
            page.add_style_tag(path=str(root / "fusion.css"))
            page.add_script_tag(
                content=(root / "fusion.js")
                .read_text()
                .rstrip()
                .removesuffix("init();")
            )
            page.evaluate(
                "s=>document.getElementById('root').innerHTML=recoveryPanel(s)", state
            )

            panel = page.locator("#root .basis").filter(has_text="加入只读成员")
            section = panel.locator(":scope > details")
            assert section.count() == 3
            for pos in (0, 1):
                section.nth(pos).locator(":scope > summary").click()
            assert panel.inner_text().count("HTTP 200") == 19
            assert panel.inner_text().count("HTTP 201") == 1
            assert "关联记录" in panel.inner_text()
            assert "读者" in panel.inner_text()
            assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            assert not errors
        finally:
            browser.close()
