"""Check late binding, one-shot dispatch, fresh identities and child evidence via real HTTP."""

import asyncio
import hashlib
import json
import runpy
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import child_contract as grammar
from yanzhen.acceptanything import child_flow as flow
from yanzhen.acceptanything import observations
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
project = runpy.run_path("tests/test_surface_readback.py")["project"]


def spec(old=False):
    path = {
        "in": "path",
        "name": "id",
        "required": True,
        **({"type": "integer"} if old else {"schema": {"type": "integer"}}),
    }
    record = {
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "name": {"type": "string"},
            "item_id": {"type": "integer"},
        },
    }
    ref = {"$ref": ("#/definitions/" if old else "#/components/schemas/") + "Note"}

    def content(schema):
        return (
            {"schema": schema}
            if old
            else {"content": {"application/json": {"schema": schema}}}
        )

    create = {
        "summary": "Create a note",
        "parameters": [path],
        "responses": {"201": content(ref)},
    }
    if old:
        create["parameters"].append(
            {"name": "note", "in": "body", "required": True, "schema": ref}
        )
    else:
        create["requestBody"] = {"required": True, **content(ref)}
    top = (
        {
            "swagger": "2.0",
            "basePath": "/api",
            "consumes": ["application/json"],
            "produces": ["application/json"],
            "definitions": {"Note": record},
        }
        if old
        else {
            "openapi": "3.0.1",
            "servers": [{"url": "/api"}],
            "components": {"schemas": {"Note": record}},
        }
    )
    return dict(
        **top,
        paths={
            "/items": {"post": {"summary": "Create an item"}},
            "/items/{id}/notes": {"put" if old else "post": create},
            "/notes": {
                "get": {
                    "summary": "List notes",
                    "responses": {"200": content({"type": "array", "items": ref})},
                }
            },
            "/notes/{id}": {
                "get": {
                    "summary": "Get a note",
                    "parameters": [path],
                    "responses": {"200": content(ref)},
                }
            },
        },
    )


@pytest.mark.parametrize("old", [True, False])
def test_only_explicit_bound_child(old):
    data = spec(old)
    pair = grammar.child_describe(data, "/api", "/api/items", "/items/{id}/notes")
    assert pair["list"] == "/api/notes" and pair["method"] == ("PUT" if old else "POST")
    assert pair == review["child_describe"](
        data, "/api", "/api/items", "/items/{id}/notes"
    )
    assert pair["foreign"] == "item_id"


@pytest.mark.parametrize(
    "edit",
    [
        "typ",
        "agent",
        "mail",
        "payment",
        "action",
        "upsert",
        "unknown",
        "body",
        "async",
        "partial",
        "ambiguous",
        "job",
        "root",
        "ref",
        "cross",
        "extra",
        "secret",
        "substitution",
        "unsafe",
        "outbound",
        "external",
        "missing",
        "tier",
        "multi",
    ],
)
def test_no_undocumented_insert(edit):
    data = spec()
    paths = data["paths"]
    create = paths["/items/{id}/notes"]["post"]
    notes = data["components"]["schemas"]["Note"]
    if edit == "typ":
        notes["properties"]["item_id"]["type"] = "string"
    if edit == "agent":
        notes["properties"]["command"] = {"type": "string"}
    if edit in ("mail", "payment", "action", "job"):
        resource = {
            "mail": "emails",
            "payment": "payments",
            "action": "runs",
            "job": "jobs",
        }[edit]
        paths["/items/{id}/" + resource] = paths.pop("/items/{id}/notes")
        create["summary"] = "Create a " + resource[:-1]
        paths["/" + resource] = paths.pop("/notes")
        paths["/" + resource + "/{id}"] = paths.pop("/notes/{id}")
    if edit == "upsert":
        create["description"] = "update existing"
    if edit == "unknown":
        create["parameters"][0]["name"] = "other"
    if edit == "body":
        create["requestBody"] = {"$ref": "#/bad"}
    if edit == "async":
        create["responses"]["202"] = create["responses"].pop("201")
    if edit == "partial":
        paths["/notes"]["get"]["parameters"] = [
            {"name": "scope", "in": "query", "required": True}
        ]
    if edit == "ambiguous":
        paths["/notes/{other}"] = paths["/notes/{id}"]
    if edit == "root":
        create["parameters"].clear()
    if edit == "ref":
        create["requestBody"]["content"]["application/json"]["schema"]["$ref"] = (
            "https://example.invalid/thing"
        )
    if edit == "cross":
        create["servers"] = [{"url": "https://example.invalid"}]
    if edit == "extra":
        notes["required"] = ["address"]
    if edit == "secret":
        notes["properties"]["name"]["writeOnly"] = True
    if edit == "substitution":
        paths["/items"]["post"]["summary"] = "Create a group"
    if edit == "unsafe":
        create["description"] = "Execute scheduled actions"
    if edit == "outbound":
        create["callbacks"] = {}
    if edit == "external":
        create["description"] = "Sends confirmation"
    if edit == "missing":
        del paths["/notes/{id}"]
    if edit == "tier":
        create["security"] = [{"admin": []}]
    if edit == "multi":
        paths["/items/{id}/notes"]["put"] = create
    path = next(k for k in paths if k.startswith("/items/{"))
    with pytest.raises((ValueError, KeyError)):
        grammar.child_describe(data, "/api", "/api/items", path)


class Designer:
    def __init__(self, provider, max_calls):
        self.calls = []
        self.max_calls = max_calls

    async def complete(self, task, data, schema):
        assert task == "extend_collection"
        assert len(data["choices"]) == 1
        answer = schema(
            choice=1,
            peer=data["choices"][0]["peer_available"],
            purpose="创建关联记录",
            expected="重读仍指向父记录",
            counterexample="只在写接口返回，换会话后消失",
        )
        meta = {
            "task": task,
            "call_record": "choice.json",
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
                {"metadata": meta, "unvalidated_model_candidate": answer.model_dump()}
            )
        )
        return answer

    def usage(self):
        return {"calls": self.calls}


def setup(tmp, host, old):
    job = project(host)
    job.bundle = SimpleNamespace(frozen=True)
    job.scope = SimpleNamespace(root=tmp)
    job.sandbox.info = {"snapshot": "1" * 64, "environment": "isolated"}
    source = tmp / "source.json"
    data = spec(old)
    source.write_text(json.dumps(data))
    s = job.state
    s["request"] = {"authorized": True}
    plan = s["plan"]
    plan["project"] = {"source_sha256": "1" * 64}
    entry = plan["automation"]["discovery"]["collections"]["candidates"][0]
    entry.update(
        source=source.name,
        version=hashlib.sha256(source.read_bytes()).hexdigest(),
        declaration=digest(data),
        created=201,
    )
    plan["children"] = grammar.child_policy(plan, tmp)
    assert plan["children"] and plan["children"] == review["child_policy"](plan, tmp)
    s["digest"] = s["approval"]["digest"] = digest(plan)
    return job


async def trial(tmp, mode="", old=False):
    hits = []
    rows = []

    async def route(req):
        actor = req.cookies.get("role")
        hits.append((req.method, req.path, actor, req.cookies.get("fresh")))
        if req.path == "/api/notes" and req.method == "GET":
            if mode == "partial":
                return web.json_response(rows, headers={"X-Total-Count": "2"})
            if mode == "preexisting" and actor == "trialalpha" and not rows:
                return web.json_response(
                    [{"id": 101, "item_id": 42, "name": "initial"}]
                )
            if mode == "peer_change" and actor == "trialbeta" and rows:
                return web.json_response([dict(rows[0], name="other")])
            if mode == "fail_list" and rows and actor == "trialalpha":
                return web.json_response({}, status=500)
            response = web.json_response(
                rows if actor == "trialalpha" or mode == "public" else []
            )
        elif (
            req.path == "/api/items/41/notes"
            and req.method == ("PUT" if old else "POST")
            and actor == "trialalpha"
        ):
            body = await req.json()
            assert set(body) == {"name"} and not rows
            rows.append(
                {
                    "id": 101,
                    "name": body["name"],
                    "item_id": 45 if mode == "wrong" else 41,
                    "description": "private",
                }
            )
            if mode == "refused":
                return web.json_response({}, status=422)
            response = web.json_response(rows[0], status=201)
        elif (
            req.path == "/api/notes/101"
            and req.method == "GET"
            and actor == "trialalpha"
            and rows
        ):
            response = web.json_response(
                dict(rows[0], item_id=43) if mode == "changed" else rows[0]
            )
        else:
            raise web.HTTPNotFound()
        response.set_cookie("fresh", "must-not-persist")
        return response

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", route)
    server = web.AppRunner(app)
    await server.setup()
    await web.TCPSite(server, "127.0.0.1", 0).start()
    host = "http://127.0.0.1:" + str(server.addresses[0][1])
    MANAGED_ORIGINS.add(host)
    try:
        job = setup(tmp, host, old)
        if mode == "unbound":
            job.state["actions"][2]["ok"] = False
        if mode == "owner_only":
            job.state.pop("peer_result")
        if mode == "mutate_source":
            (tmp / "source.json").write_text("{}")
        await flow.run(job, lambda: None)
        s = job.state
        review["verify_children"](s, s["plan"])
        assert "private" not in json.dumps(s["child_report"])
        assert all(v[3] is None for v in hits)
        assert all(
            v[0] == "GET" and v[1] == "/api/notes" for v in hits if v[2] == "trialbeta"
        )
        with pytest.raises(ValueError):
            await flow.run(job, lambda: None)
        return s, hits
    finally:
        MANAGED_ORIGINS.discard(host)
        await server.cleanup()


@pytest.mark.parametrize(
    ("mode", "expected", "size"),
    [
        ("", "not_in_peer_responses", 9),
        ("public", "also_in_peer_responses", 9),
        ("wrong", "insert_unconfirmed", 3),
        ("changed", "difference", 9),
        ("partial", "precondition_missing", 1),
        ("preexisting", "insert_unconfirmed", 3),
        ("peer_change", "peer_difference", 9),
        ("refused", "insert_unconfirmed", 3),
        ("fail_list", "incomplete", 9),
        ("owner_only", "owner_only", 6),
        ("unbound", None, 0),
    ],
)
@pytest.mark.parametrize("old", [True, False])
def test_bound_flow(monkeypatch, tmp_path, mode, expected, size, old):
    monkeypatch.setattr(flow, "ModelClient", Designer)
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    s, hits = asyncio.run(trial(tmp_path, mode, old))
    t = s["child_report"]["turns"]
    facts = observations.child_facts(s["child_report"], s["digest"])
    assert facts == review["child_facts"](s["child_report"], s["digest"])
    assert bool(facts) == (
        expected in ("owner_only", "not_in_peer_responses", "also_in_peer_responses")
    )
    assert not observations.child_facts(s["child_report"], "wrong")
    assert "qa-" not in json.dumps(facts)
    assert (t[0]["state"] if t else None) == expected and len(hits) == size
    assert len([x for x in hits if x[0] != "GET"]) == int(size > 2)


def test_changed_source(monkeypatch, tmp_path):
    monkeypatch.setattr(flow, "ModelClient", Designer)
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    with pytest.raises(ValueError):
        asyncio.run(trial(tmp_path, "mutate_source"))


def test_cli_rejects_changed_events(monkeypatch, tmp_path):
    monkeypatch.setattr(flow, "ModelClient", Designer)
    monkeypatch.setattr(flow.store, "ARTIFACTS", tmp_path)
    original, _ = asyncio.run(trial(tmp_path))
    for thing in (
        "code",
        "stamp",
        "marker",
        "draft",
        "missing",
        "moved",
        "role",
        "query",
        "changed",
        "id",
        "repeat",
        "add",
        "goal",
        "request",
        "body",
        "shape",
        "state",
        "source",
    ):
        s = deepcopy(original)
        j = s["child_report"]
        t = j["turns"][0]
        final = t["events"][-1]
        if thing == "code":
            final["status"] = 404
        if thing == "stamp":
            t["origin"]["receipt"] = "c" * 64
        if thing == "marker":
            t["marker"] = t["control"]
        if thing == "draft":
            t["decision"]["choice"] = 0
        if thing == "missing":
            t["events"].pop()
        if thing == "moved":
            final["path"] = "/api/notes/21"
        if thing == "role":
            t["events"][4]["actor"] = "peer"
        if thing == "query":
            final["method"] = "POST"
        if thing == "changed":
            final["sample"]["rows"][0]["parent"] = 97
        if thing == "id":
            final["sample"]["rows"][0]["id"] = True
        if thing == "repeat":
            t["events"].append(deepcopy(final))
        if thing == "add":
            final["arbitrary"] = "other"
        if thing == "goal":
            t["selected"] = dict(t["selected"], case="renamed")
        if thing == "request":
            t["input_digest"] = "d" * 64
        if thing == "body":
            final["body_digest"] = "a" * 64
        if thing == "shape":
            t["events"][3]["sample"]["scope"] = {}
        if thing == "state":
            t["state"] = "verified"
        if thing == "source":
            s["actions"][1]["ok"] = False
        j["digest"] = digest({k: v for k, v in j.items() if k != "digest"})
        with pytest.raises((ValueError, KeyError, TypeError)):
            review["verify_children"](s, s["plan"])


def test_portable_grammar_is_in_sync():
    block = Path(grammar.__file__).read_text().split("# BEGIN CHILD GRAMMAR", 1)[1]
    cli = (
        Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
        .read_text()
        .split("# BEGIN CHILD GRAMMAR", 1)[1]
    )
    assert (
        block.strip()
        == cli[: cli.index("# END CHILD BINDING") + len("# END CHILD BINDING")].strip()
    )


def test_peer_only_own_collection(tmp_path):
    job = setup(tmp_path, "http://127.0.0.1:8001", True)
    opt = job.state["plan"]["children"]["options"][0]
    nested = dict(opt, list=opt["create"], detail=opt["create"] + "/{child}")
    assert grammar.child_origin(job.state, opt)["peer_available"]
    assert not grammar.child_origin(job.state, nested)["peer_available"]
    with pytest.raises(ValueError):
        grammar.child_request(
            nested, {"peer_available": True}, {}, ("peer", "peer", "list")
        )
