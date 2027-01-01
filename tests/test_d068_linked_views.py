"""Public record membership, frozen positive and negative controls."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest
from aiohttp import web

from yanzhen.acceptanything import linked_views as views
from yanzhen.acceptanything import obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import Journey, JourneyPlan, compile_journeys
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.oracle import evaluate
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Action, Run, Target, digest
from yanzhen.verifyagent.security import TargetPolicy

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
CLAIM = "Anyone may browse the public list and per-author views."
A, B = "/books/first/", "/books/second/"
X, Y = "/writers/alice/", "/writers/bob/"
EDGES = {"/": [A, B], A: [X], B: [Y], X: [A], Y: [B]}
PAIR = dict(
    listing="/",
    records="/books/",
    groups="/writers/",
    actor="anonymous",
    population=2,
    items=[dict(detail=A, group=X), dict(detail=B, group=Y)],
)


def scope_at(tmp_path):
    (tmp_path / "README.md").write_text(CLAIM)
    scope = Scope(tmp_path)
    scope.report.update(
        obligations=[
            dict(
                id="b",
                path="README.md",
                line=1,
                version=digest(CLAIM),
                text=CLAIM,
                cases=[],
                origin="repository",
                required=True,
            )
        ],
        blueprints=[
            dict(
                id="draft",
                refs=["b"],
                flow=dict(
                    title="公开书目按作者查看", expected="按作者分组展示所选图书。"
                ),
            )
        ],
    )
    return scope


def target(origin):
    return Target(
        name="临时隔离部署",
        base_url=origin + "/",
        authorized=True,
        environment="test",
        isolation_note="仪器测试的独立临时目录",
        identities={},
    )


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "//outside",
        "https://outside/c",
        "/users/a",
        "/orders/reset",
        "/mail/1/",
        "/records/a?key=1",
        "/a#edit",
        "/b'c",
        "/a/../k",
        "/user/logout/",
        "/a%2Fb/",
    ],
)
def test_no_private_navigation_or_selectors(path):
    assert not views.eligible(path)
    with pytest.raises(ValueError):
        views.selector(path)


def test_no_matching_family_without_two_distinct_records():
    assert not views.families([A, A, B])
    assert views.families([A, B]) == {"/books/": [A, B]}


def test_no_invented_requirement_or_unrelated_public_bullet(tmp_path):
    d = scope_at(tmp_path).report
    [q] = views.options(d, [PAIR])
    assert q["quote"] == CLAIM and q["groups"] == "/writers/"
    assert "items" not in views.observations(q)
    for patch in (
        dict(text="Per-author views are not supported on public pages."),
        dict(text="Public list.\n- Assign a per-author token."),
        dict(text="Per-author views."),
        dict(conflict=True),
        dict(origin="example"),
        dict(origin="semantic"),
        dict(origin="withheld"),
    ):
        assert not list(
            views.clauses({**d, "obligations": [d["obligations"][0] | patch]})
        )


def assemble(scope, base, first):
    option = next(views.options(scope.report, [PAIR]))
    answer = dict(choice=1, first=first, reason="检查每个作者名下的两本图书是否串组")
    ledger = scope.report["linked_views"] = dict(
        protocol=1,
        unresolved=[],
        pairs=[PAIR],
        observations=[
            dict(page=p, links=EDGES[p], count=len(EDGES[p]), hash=digest(EDGES[p]))
            for p in ["/", A, B]
        ],
        rounds=[],
    )
    src = views.payload([option])
    h = digest(src)
    row = dict(
        instruction=src["instruction"],
        input_digest=h,
        options=[option],
        selection=answer,
        call=1,
        state="planned",
    )
    ledger["rounds"].append(row)
    row["case"] = views.contract(scope, option, first, digest([option, answer]))
    obligations.attach(scope)
    text, cat = scope.finish()
    case = scope.report["cases"][0]
    plan = JourneyPlan(
        cases=[
            Journey(
                requirement=case["id"],
                steps=case["steps"],
                title="按作者查看公开图书",
                counterexample="对照作者名下不应列出同一条记录",
            )
        ]
    )
    b = compile_journeys(text, cat, base, plan)
    obligations.qualify(b, scope)
    leaf = dict(status="completed", input_digest=h, request_sent=True)
    call = dict(
        leaf,
        underlying_call=leaf,
        runtime=dict(framework="openjiuwen"),
        task="linked_view_plan",
    )
    record = dict(
        model={"calls": [call]},
        design_review=[dict(metadata=leaf, unvalidated_model_candidate=answer)],
    )
    frozen = dict(
        automation=dict(environment={}),
        contracts=[x.model_dump(mode="json") for x in b.contracts],
        input=dict(catalog=cat.model_dump(mode="json")),
        scenarios={
            case["id"]: dict(
                actions=[x.action.model_dump(mode="json") for x in cat.operations]
            )
        },
    )
    REVIEW["verify_linked_views"](record, frozen, scope.report)
    return b, record, frozen


@pytest.mark.parametrize("first", [1, 2])
def test_reverse_recheck_rejects_shortcuts(tmp_path, first):
    s = scope_at(tmp_path)
    origin = "http://127.0.0.1:43132"
    MANAGED_ORIGINS.add(origin)
    try:
        _, r, p = assemble(s, target(origin), first)
        case = s.report["cases"][0]
        assert len(case["steps"]) == 7
        assert {x["basis"] for x in case["assertions"]} == {"assumption"}
        assert len(case["counterexample"]["contrast_assertions"]) == 6
        for change in (
            lambda r, p, d: d["linked_views"]["unresolved"].append(
                {"page": X, "error": "Interrupted"}
            ),
            lambda r, p, d: d["linked_views"]["observations"][1]["links"].append(Y),
            lambda r, p, d: p["scenarios"]["req-1"]["actions"].pop(),
            lambda r, p, d: d["cases"][0]["counterexample"].update(
                contrast_assertions=[]
            ),
            lambda r, p, d: p["contracts"][0]["postconditions"][-1].update(
                expected=True
            ),
            lambda r, p, d: d["linked_views"]["rounds"][0]["selection"].update(
                first=3 - first
            ),
            lambda r, p, d: r["model"]["calls"][0].update(input_digest="0" * 64),
            lambda r, p, d: r["model"]["calls"][0].update(outcome="unknown"),
            lambda r, p, d: d["linked_views"]["rounds"].clear(),
            lambda r, p, d: d["obligations"][0].update(conflict=True),
        ):
            v = deepcopy((r, p, s.report))
            change(*v)
            with pytest.raises(ValueError):
                REVIEW["verify_linked_views"](*v)
    finally:
        MANAGED_ORIGINS.discard(origin)


@pytest.mark.parametrize("contaminated", [True, False])
def test_browser_detects_wrong_record_on_reload(tmp_path, contaminated):
    async def exercise():
        visits = []

        async def route(req):
            path = req.path
            visits.append(path)
            destinations = EDGES.get(path, [])
            if contaminated and path == X and visits.count(X) > 1:
                destinations = [A, B]
            body = (
                "<main>"
                + "".join(f'<a href="{p}">Item</a>' for p in destinations)
                + "</main>"
            )
            return web.Response(text=body, content_type="text/html")

        app = web.Application()
        app.router.add_get("/{path:.*}", route)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(origin)
        try:
            t = target(origin)
            scope = scope_at(tmp_path)
            job = NS(
                target=t, scope=scope, sandbox=NS(info={}), check_lease=lambda: None
            )
            client = views.syndication.reader(job)
            client.actor = "anonymous"
            try:
                ledger = dict(observations=[], unresolved=[])
                assert [o async for o in views.sample(job, client, ledger)] == [PAIR]
                assert not set((X, Y)).intersection(visits)
            finally:
                await client.tool.close()
            b, _, plan = assemble(scope, t, 1)
            c = b.contracts[0]
            ex = ToolExecutor(
                t,
                Run(
                    bundle_id=b.id,
                    target_id=t.id,
                    contract_digest=b.digest,
                    planner="manual",
                ),
                TargetPolicy(t),
            )
            ex.bindings = True
            ex.current_contract = c.id
            try:
                obs = {}
                steps = plan["scenarios"]["req-1"]["actions"]
                for step in steps:
                    await ex.act(Action(**step), approved=True)
                    for probe in c.probes:
                        if (probe.after_action_id or steps[-1]["id"]) == step["id"]:
                            obs[probe.id] = await ex.probe(probe)
                observed = [evaluate(r, obs)["verdict"] for r in c.postconditions]
                assert len(observed) == 14
                assert observed.count("pass") == 14 - int(contaminated)
                assert visits.count(X) == visits.count(Y) == 2
            finally:
                await ex.close()
        finally:
            MANAGED_ORIGINS.discard(origin)
            await runner.cleanup()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "values, expected",
    [
        ([], "inconclusive"),
        (["passed"], "inconclusive"),
        (["passed", "passed"], "consistent"),
        (["failed", "passed"], "difference"),
        (["failed", "error"], "inconclusive"),
        (["passed", "passed", "passed"], "inconclusive"),
    ],
)
def test_replayed_sample_projection_requires_exact_rule_coverage(values, expected):
    cases = [
        {"kind": "other"},
        {"kind": "linked-views", "id": "a", "assertions": [{"id": "1"}, {"id": "2"}]},
        {"kind": "collection-flow", "id": "ab", "assertions": [{"id": "1"}]},
        {"kind": "collection-flow", "id": "b", "assertions": [{"id": "1"}] * 2},
    ]
    plan = {"automation": {"discovery": {"cases": cases}}}
    replayed = {f"a:{i}": value for i, value in enumerate(values, 1)}
    replayed.update({"ab:1": "passed", "b:1": "passed"})
    assert REVIEW["reviewed_samples"](plan, replayed) == {
        "linked_views_2": expected,
        "collection_flow_3": "consistent",
        "collection_flow_4": "inconclusive",
    }
