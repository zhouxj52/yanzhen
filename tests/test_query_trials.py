"""The planner is a local double. The HTTP requests and browser identity jars are real."""

import asyncio
import hashlib
import json
import runpy
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import observations
from yanzhen.acceptanything import query_contract as contract
from yanzhen.acceptanything import query_trials as trial
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

helper = runpy.run_path("tests/test_surface_readback.py")
project, review, YES, NO = (helper[k] for k in ("project", "CLI", "YES", "NO"))


def spec(old=True):
    arg = {"name": "term", "in": "query", "description": "Search items by their name."}
    if old:
        arg["type"] = "string"
    else:
        arg["schema"] = {"type": "string"}
    doc = (
        {"swagger": "2.0", "basePath": "/api"}
        if old
        else {"openapi": "3.0.1", "servers": [{"url": "/api"}]}
    )
    doc["paths"] = {"/items": {"get": {"parameters": [arg]}}}
    return doc


@pytest.mark.parametrize("old", [False, True])
def test_exact_declared_only(old):
    d = spec(old)
    assert contract.query_parameters(d, "/api/items") == [
        {
            "name": "term",
            "quote": "Search items by their name.",
            "pointer": "/paths/~1items/get/parameters/0",
        }
    ]
    assert not contract.query_parameters(d, "/other/items")
    assert not contract.query_parameters(d, "/api/items/more")
    assert not contract.query_parameters(d, "/api/other")
    assert strict_schema(trial.QueryPlan)
    grammar = Path(contract.__file__).read_text()
    assert (
        grammar[
            grammar.index("# BEGIN QUERY GRAMMAR") : grammar.index(
                "# END QUERY GRAMMAR"
            )
        ].strip()
        in Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py").read_text()
    )


@pytest.mark.parametrize(
    "change",
    [
        "required",
        "method",
        "type",
        "pattern",
        "duplicate",
        "external",
        "unsupported",
        "effect",
        "negative",
        "removed",
        "schema",
        "default",
        "secret",
        "size",
    ],
)
def test_no_guessing(change):
    d = spec()
    op = d["paths"]["/items"]["get"]
    p = op["parameters"][0]
    if change == "required":
        p["required"] = True
    if change == "method":
        op["requestBody"] = {}
    if change == "type":
        p["type"] = "integer"
    if change == "pattern":
        p["pattern"] = ".+"
    if change == "duplicate":
        op["parameters"].append(dict(p, name="TeRm"))
    if change == "external":
        p["$ref"] = "https://invalid.example"
    if change == "unsupported":
        p["style"] = "matrix"
    if change == "effect":
        p["name"] = "exportPage"
    if change == "negative":
        p["description"] = "Search not supported"
    if change == "removed":
        p["deprecated"] = True
    if change == "schema":
        p["oneOf"] = [{"type": "string"}]
    if change == "default":
        p["description"] = "The text."
    if change == "secret":
        p["description"] = "Search https://example.org"
    if change == "size":
        p["maxLength"] = 12
    assert contract.query_parameters(d, "/api/items") == []


async def run(tmp, mode="", first="saved"):
    requests = []

    async def landing(req):
        param = req.query.get("term")
        if req.path != "/api/items" or mode == "redirect" and req.query:
            raise web.HTTPFound("/unexpected")
        requests.append(
            (
                req.method,
                req.path,
                param,
                req.cookies.get("role"),
                req.cookies.get("seen"),
            )
        )
        rows = [{"id": 41, "name": YES, "related": "not-in-journal"}]
        if param == NO and mode != "ignored":
            rows = [{"id": 46, "name": "irrelevant"}] if mode == "fuzzy" else []
        if param == YES and mode == "partial":
            return web.json_response(rows, headers={"X-Total-Count": "2"})
        if param == YES and mode == "headers":
            return web.json_response(rows, headers={"X-Next-Page": "2"})
        if param == YES and mode == "nested":
            return web.json_response({"results": rows})
        if param == YES and mode == "double":
            return web.json_response(rows * 2)
        if param == YES and mode == "wrong":
            rows[0]["id"] = 42
        if mode == "drift" and len(requests) == 6:
            rows.append({"id": 43, "name": "new"})
        if mode == "down":
            return web.Response(status=503)
        if mode == "invalid":
            return web.Response(
                body=b'[{"id":9,"name":"x","name":"x"}]',
                content_type="application/json",
            )
        if mode == "control" and param == NO:
            rows.append({"id": 46, "name": NO})
        r = web.json_response(
            rows, headers={"X-Total-Count": str(len(rows)), "X-Total-Pages": "1"}
        )
        r.set_cookie("seen", "yes")
        return r

    app = web.Application()
    app.router.add_route("*", "/{rest:.*}", landing)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    try:
        job = project(origin)
        job.bundle = SimpleNamespace(frozen=True)
        state = job.state
        state["model"] = {"calls": []}
        state["design_review"] = []
        plan = state["plan"]
        state["automation"] = plan["automation"]
        plan["automation"]["environment"] = {
            "environment": "isolated",
            "snapshot": "1" * 64,
        }
        job.sandbox.info = plan["automation"]["environment"]
        plan["project"] = {"source_sha256": "1" * 64}
        state["request"] = {"authorized": True}
        d = state["automation"]["discovery"]
        job.scope = SimpleNamespace(root=tmp, report=d)
        source = tmp / "swagger.json"
        source.write_text(json.dumps(spec()))
        d["collections"]["candidates"][0].update(
            source=source.name,
            version=hashlib.sha256(source.read_bytes()).hexdigest(),
            declaration=digest(spec()),
        )
        r = d["cases"][0]
        for x in [r, *plan["contracts"], *plan["surface"]["resources"]]:
            key = "case" if "case" in x else "id"
            x[key] = "req-1"
        plan["scenarios"] = {"req-1": plan["scenarios"].pop("r1")}
        for e in state["actions"]:
            e["contract_id"] = "req-1"
        state["automation"].pop("peer_comparison")
        state.pop("peer_result")
        plan["surface"]["resources"][0]["peers"] = []

        class Model:
            max_calls = 0
            calls = state["model"]["calls"]

            async def complete(self, task, data, schema):
                assert task == "query_contrast"
                assert data["resources"][0]["case"] == "req-1"
                choice = {
                    "case": "req-1",
                    "first": first,
                    "option": 1,
                    "hypothesis": "按名称检索同一记录",
                    "counterexample": "使用其他词仍出现目标记录",
                }
                answer = schema(
                    scenarios=[]
                    if mode == "stop"
                    else [choice] * (2 if mode == "redundant" else 1)
                )
                leaf = {
                    "status": "completed",
                    "input_digest": digest(data),
                    "request_sent": True,
                }
                self.calls.append(
                    {
                        "input_digest": digest(data),
                        "task": task,
                        "status": "completed",
                        "underlying_call": leaf,
                        "runtime": {"framework": "openjiuwen"},
                    }
                )
                state["design_review"].append(
                    {
                        "metadata": leaf,
                        "unvalidated_model_candidate": answer.model_dump(),
                    }
                )
                return answer

        job.flow_model = Model()
        await trial.design(job, lambda: None)
        assert len(job.flow_model.calls) == 1
        state["digest"] = state["approval"]["digest"] = digest(plan)
        if mode == "unverified":
            state["actions"][3]["ok"] = False
        review["query_inputs"](plan, tmp)
        if state["automation"]["query_trials"]["cases"]:
            await trial.run(job, lambda: None)
        review["verify_query_observations"](state, plan)
        assert review["scoped_context"](state, plan) == observations.scoped(state)
        assert "not-in-journal" not in repr(state)
        return state, requests
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.mark.parametrize(
    "mode,expected,count",
    [
        ("", "matched", 6),
        ("wrong", "difference", 6),
        ("ignored", "difference", 6),
        ("fuzzy", "difference", 6),
        ("drift", "unstable", 6),
        ("unverified", "unbound", 0),
        ("partial", "incomplete", 2),
        ("headers", "incomplete", 2),
        ("nested", "incomplete", 2),
        ("invalid", "incomplete", 1),
        ("down", "incomplete", 1),
        ("double", "incomplete", 2),
        ("control", "difference", 6),
        ("redirect", "incomplete", 1),
        ("redundant", None, 0),
        ("stop", None, 0),
    ],
)
def test_http_contrast(tmp_path, mode, expected, count):
    s, requests = asyncio.run(run(tmp_path, mode))
    assert len(requests) == count
    assert all(
        method == "GET"
        and path == "/api/items"
        and role == "trialalpha"
        and cookie is None
        for method, path, _, role, cookie in requests
    )
    if not expected:
        assert not s.get("query_result")
        return
    row = s["query_result"]["samples"][0]
    assert row["state"] == expected, row
    if expected == "matched":
        assert [e[2] for e in requests] == [None, YES, NO, YES, NO, None]


def test_recompute_rejects_false_controls(tmp_path):
    s, requests = asyncio.run(run(tmp_path, first="absent"))
    assert [r[2] for r in requests] == [None, NO, YES, NO, YES, None]
    for mutation in (
        "phase",
        "wrong",
        "identity",
        "scope",
        "model",
        "omission",
        "copy",
        "remove",
        "reorder",
        "claim",
        "count",
        "control",
        "owner",
        "head",
        "digest",
        "entries",
    ):
        state = deepcopy(s)
        result = state["query_result"]
        t = result["samples"][0]
        e = t["events"][1]
        if mutation == "phase":
            e["phase"] = "saved"
        if mutation == "wrong":
            e["method"] = "POST"
        if mutation == "identity":
            t["origin"]["identity"] = digest("wrong")
        if mutation == "scope":
            e["sample"]["scope"]["partial"] = True
        if mutation == "model":
            state["design_review"][0]["unvalidated_model_candidate"]["scenarios"][0][
                "first"
            ] = "saved"
        if mutation == "omission":
            t["events"].pop()
        if mutation == "copy":
            t["events"][1] = deepcopy(t["events"][3])
        if mutation == "remove":
            result["samples"].clear()
        if mutation == "reorder":
            t["events"].reverse()
        if mutation == "claim":
            t["state"] = "difference"
        if mutation == "count":
            e["sample"]["count"] = True
        if mutation == "control":
            e["sample"]["control"] = 1
        if mutation == "owner":
            e["actor"] = "peer"
        if mutation == "head":
            e["sample"]["pagination"] = {"x-total-pages": 2}
        if mutation == "digest":
            e["body_sha256"] = None
        if mutation == "entries":
            e["sample"]["entries"] = [[digest("test"), "saved"]]
        result["chain"] = digest(result["samples"])
        with pytest.raises(ValueError):
            review["verify_query_observations"](state, state["plan"])
    (tmp_path / "swagger.json").write_text("{}")
    with pytest.raises(ValueError):
        review["query_inputs"](s["plan"], tmp_path)


def test_session_loss_is_a_sealed_incomplete_observation(tmp_path, monkeypatch):
    def unavailable(*args):
        raise RuntimeError("not-in-journal")

    monkeypatch.setattr(trial.child_flow, "session", unavailable)
    s, reqs = asyncio.run(run(tmp_path))
    row = s["query_result"]["samples"][0]
    assert not reqs and row["state"] == "incomplete"
    assert len(row["events"]) == 1
    assert row["events"][0]["error"] == "RuntimeError"
    assert row["events"][0]["state"] == "recorded"


def test_query_readback_panel(tmp_path):
    from playwright.sync_api import sync_playwright

    state, _ = asyncio.run(run(tmp_path, "ignored"))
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
            panel = page.locator("#root details").filter(has_text="检索结果有差异")
            panel.locator(":scope > summary").click()
            panel.locator("details > summary").click()
            assert panel.inner_text().count("HTTP 200") == 6
            assert panel.inner_text().count("对照条件下仍有该记录") == 2
            assert "清除筛选" in panel.inner_text()
            assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            assert not errors
        finally:
            browser.close()
