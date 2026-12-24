"""A visible query term does not prove the records were filtered."""

import asyncio
from copy import deepcopy
from html import escape
from pathlib import Path
from runpy import run_path

import pytest
from aiohttp import web

from yanzhen.acceptanything import filter_flow, interactive, obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Action, Run, Target, digest
from yanzhen.verifyagent.security import TargetPolicy

review = run_path(
    str(Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
)
SEARCH = '<form action="/reports" method="get"><input name="term" type="search" value="{}"><button>Search</button></form>'
SUBMIT = '<form method="post" action="/reports"><input name="title"><button>Create</button></form>'
TEXT = (
    "Create a new report shared with another reader and show it in the list after reload."
    "\nSearch for reports by their title."
)


def setup_scope(tmp_path, base):
    s = Scope(tmp_path)
    items = obligations.external(TEXT)
    obligations.register(s, items)
    src = SEARCH.format("")
    reader = dict(
        actor="reader", visited=[dict(path="/reports", status=200, body=digest(src))]
    )
    filter_flow.observe(reader, "/reports", base + "/reports", src)
    s.report["form_discovery"] = [reader]
    opt = dict(
        interactive.candidates(SUBMIT, base + "/reports/new")[0],
        listing="/reports",
        entry="/reports/new",
        actor="user",
    )
    assert not filter_flow.proposals(s.report, opt["listing"], [opt], items, {})
    proposed = filter_flow.proposals(
        s.report, opt["listing"], [opt], items, {"reader": {}}
    )
    match = proposed["reader"]["1"]
    assert match["requirements"] == [2]
    assert interactive.build(
        s,
        items[0],
        opt,
        "user",
        "reader",
        opt["entry"],
        1,
        filter_plan=(match["control"], items[1]),
    )
    return s, proposed, items, opt


def compile_case(scope, target):
    text, cat = scope.finish()
    c = scope.report["cases"][0]
    plan = JourneyPlan(
        cases=[
            dict(
                requirement=c["id"],
                title="跨角色查询",
                steps=c["steps"],
                counterexample="搜索只回显输入值，结果集不变",
            )
        ]
    )
    return compile_journeys(text, cat, target, plan).contracts[0]


@pytest.mark.parametrize(
    "variant", ["valid", "echo_only", "hide_all", "removed", "redirect"]
)
def test_reader_really_searches(tmp_path, monkeypatch, variant):
    monkeypatch.setattr(
        "yanzhen.verifyagent.executor.path", lambda *parts: tmp_path.joinpath(*parts)
    )
    writes, reads, filters = [], [], []

    async def create(req):
        if req.method == "GET":
            return web.Response(text=SUBMIT, content_type="text/html")
        writes.append((await req.post())["title"])
        return web.Response(text="ok", content_type="text/html")

    async def listing(req):
        term = req.query.get("term", "")
        reads.append((req.path, term))
        if term:
            filters.append(term)
        if variant == "redirect" and term and req.path == "/reports":
            raise web.HTTPFound("/wrong?term=" + term)
        rows = [v for v in writes if not term or term == v or variant == "echo_only"]
        if (
            variant == "hide_all"
            and term
            or variant == "removed"
            and len(set(filters)) == 2
        ):
            rows = []
        return web.Response(
            content_type="text/html",
            text="<main>"
            + SEARCH.format(escape(term))
            + "<ul>"
            + "".join("<li>" + escape(v) + "</li>" for v in rows)
            + "</ul></main>",
        )

    async def run():
        app = web.Application()
        app.add_routes(
            [
                web.get("/reports", listing),
                web.get("/reports/new", create),
                web.post("/reports", create),
                web.get("/wrong", listing),
            ]
        )
        srv = web.AppRunner(app)
        await srv.setup()
        await web.TCPSite(srv, "127.0.0.1", 0).start()
        origin = "http://127.0.0.1:" + str(srv.addresses[0][1])
        MANAGED_ORIGINS.add(origin)
        target = Target(
            name="demo",
            base_url=origin + "/",
            authorized=True,
            environment="test",
            identities={"user": {}, "reader": {}},
        )
        s, _, _, _ = setup_scope(tmp_path, origin)
        c = compile_case(s, target)
        ex = ToolExecutor(
            target,
            Run(
                bundle_id="search",
                target_id=target.id,
                contract_digest="test",
                planner="manual",
            ),
            TargetPolicy(target),
        )
        ex.bindings = ex.guarded_form = True
        ex.current_contract = c.id
        try:
            values = []
            for rec in s.operations:
                a = Action(**rec["action"])
                r = await ex.act(a, approved=ex.needs_approval(a))
                if variant == "redirect" and a.id.endswith("_matching"):
                    assert not r["ok"] and "约定列表" in str(r["error"])
                    return
                assert r["ok"], r.get("error")
                for p in c.probes:
                    if p.after_action_id == a.id or (
                        p.phase == "after" and a.id.endswith("_unfiltered")
                    ):
                        e = await ex.probe(p)
                        assert e.provenance["ok"], e.provenance
                        values.append(e.observed_value)
            assert variant != "redirect"
            assert len(writes) == 1
            assert (
                len(filters) == 4
                and filters[:2] == writes * 2
                and filters[2] != writes[0]
                and filters[2] == filters[3]
            )
            assert reads[-1] == ("/reports", "")
            expected = [p.expected for p in c.postconditions]
            assert expected == [False, False, True, True, False, True, False, True]
            assert values == [
                False,
                False,
                True,
                True,
                False,
                variant != "hide_all",
                variant == "echo_only",
                variant != "removed",
            ]
            assert (values == expected) == (variant == "valid")
        finally:
            await ex.close()
            MANAGED_ORIGINS.discard(origin)
            await srv.cleanup()

    asyncio.run(run())


@pytest.mark.parametrize(
    "message",
    [
        "Search is available.",
        "Search reports by date.",
        "Search accounts by title.",
        "Do not search reports by title.",
        "Search reports by subtitle.",
        "Search old reports by title.",
        "Search reports by title is unsupported.",
        "Previously, search reports by title.",
    ],
)
def test_do_not_infer_filter_semantics(message):
    assert not filter_flow.matches(dict(text=message), "/reports", "title")


def test_post_query_rejected(tmp_path):
    scope, choices, items, opt = setup_scope(tmp_path, "http://localhost")
    control = deepcopy(choices["reader"]["1"]["control"])
    control["method"] = "post"
    assert not interactive.build(
        scope,
        items[0],
        opt,
        "user",
        "reader",
        opt["entry"],
        1,
        filter_plan=(control, items[1]),
    )
    assert len(scope.report["cases"]) == 1


@pytest.mark.parametrize(
    "tamper",
    [
        "miss",
        "query-role",
        "clear",
        "result",
        "condition",
        "citation",
        "model",
        "source",
    ],
)
def test_negative_trial_independent_audit(tmp_path, tamper, monkeypatch):
    from types import SimpleNamespace

    base = "http://127.0.0.1:8877"
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", base)
    sc, choices, items, opt = setup_scope(tmp_path, base)
    target = Target(
        name="sample",
        base_url=base + "/",
        authorized=True,
        environment="test",
        identities={"user": {}, "reader": {}},
    )
    contract = compile_case(sc, target)
    obligations.attach(sc)
    obligations.qualify(SimpleNamespace(contracts=[contract]), sc)
    case = sc.report["cases"][0]
    p = dict(feedback_version=3, contracts=[contract.model_dump(mode="json")])
    j = dict(sources=[i["id"] for i in items])
    row = dict(mode="collection", filters=choices)
    model = dict(reader="reader", option=1, filter_requirement=2)
    acts = [Action(**i["action"]).model_dump(mode="json") for i in sc.operations]

    def verify():
        review["check_filter_trial"](p, sc.report, j, row, model, case, opt, acts)

    verify()
    if tamper == "miss":
        acts[-4]["value"] = acts[-8]["value"]
    if tamper == "query-role":
        acts[-7]["actor"] = "user"
    if tamper == "clear":
        acts[-1]["url"] = "elsewhere"
    if tamper == "result":
        p["contracts"][0]["postconditions"][-2]["expected"] = True
    if tamper == "condition":
        p["contracts"][0]["probes"][-1]["locator"]["value"] = "html"
    if tamper == "citation":
        case["basis"].pop()
    if tamper == "model":
        model["filter_requirement"] = 0
    if tamper == "source":
        sc.report["form_discovery"][0]["visited"][0]["body"] = "changed"
    with pytest.raises(ValueError):
        verify()
