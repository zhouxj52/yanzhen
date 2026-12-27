"""Model choices are fixtures in these tests. Chromium and HTTP are real."""

import asyncio
import runpy
from copy import deepcopy
from pathlib import Path

import pytest
from aiohttp import web

from yanzhen.acceptanything import pilot
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire


class Decisions:
    def __init__(self, path):
        self.path = iter(path)
        self.calls = []
        self.max_calls = 0

    async def complete(self, task, data, schema):
        assert task == "autonomous_business"
        assert "private_cookie" not in str(data)
        self.calls.append({"data": data})
        kind, slot = next(self.path, ("stop", ""))
        if kind == "bad":
            return schema(goal=1, choice=999, purpose="过期操作")
        if kind == "stop":
            return schema(goal=1, choice=0, purpose="结束")
        choice = next(
            int(i)
            for i, x in data["choices"].items()
            if x["kind"] == kind and (not slot or x.get("slot", x.get("actor")) == slot)
        )
        return schema(goal=1, choice=choice, purpose="检查状态")


async def site(
    decisions,
    broken=False,
    source=True,
    api=False,
    delayed=False,
    signin=False,
    refuse=False,
    tabs=False,
):
    values = []
    app = web.Application()

    async def home(req):
        if req.method == "POST":
            if refuse:
                raise web.HTTPUnprocessableEntity()
            assert req.cookies["identity"] == "private_cookie_A"
            values.append((await req.post())["title"])
            raise web.HTTPSeeOther("/")
        q = req.query.get("search", "")
        body = "<main><form action='/' method='post'><input name='title'><button>Create</button></form>"
        body += (
            "<form action='/'><input name='search'><button>Search</button></form><ul>"
        )
        body += "".join("<li>" + v + "</li>" for v in values if broken or q in v)
        if signin:
            return web.Response(
                text='<input placeholder="Username"><input type="password">',
                content_type="text/html",
            )
        if tabs:
            body += """<button role="tab" type="button"
                onclick="location.hash='panel=private_cookie_A';this.innerText='Details'">Summary</button>"""
        if delayed:
            body += "<script>const f=document.querySelector('form'); f.onsubmit=e=>{e.preventDefault();setTimeout(()=>f.submit(),430)}</script>"
        return web.Response(text=body + "</ul></main>", content_type="text/html")

    async def objects(req):
        if req.method == "POST":
            record = await req.json()
            values.append(record["title"])
            return web.json_response(record, status=201)
        return web.json_response([{"title": v} for v in values])

    app.router.add_route("*", "/records", objects)
    app.router.add_route("*", "/", home)
    runner = web.AppRunner(app)
    await runner.setup()
    server = web.TCPSite(runner, "127.0.0.1", 0)
    await server.start()
    base = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(base)
    target = Target(
        name="临时隔离部署",
        base_url=base + "/",
        environment="test",
        authorized=True,
        identities={} if signin else {"author": {}, "reader": {}},
    )
    bind(
        target,
        {
            a: {"identity": "private_cookie_" + k}
            for a, k in zip(target.identities, "AB")
        },
    )
    discovery = {
        "obligations": [
            {"id": "spec", "text": "用户可新建并检索记录", "required": True}
        ]
        if source
        else []
    }
    if api:
        discovery["collections"] = {
            "candidates": [
                {
                    "path": "/records",
                    "options": {"title": {}},
                    "pointer": "/body",
                    "created": 201,
                }
            ],
            "probes": [
                {"actor": a, "resource": 1, "observed_collection": True}
                for a in target.identities
            ],
        }
    policy = pilot.mandate(discovery, target)
    log = {"parent": "frozen", "batches": [], "steps": []}
    try:
        agent = pilot.Explorer(
            target, discovery, policy, decisions, lambda: None, lambda: None
        )
        await agent.run(log)
        return log, values
    finally:
        expire(target.id)
        MANAGED_ORIGINS.discard(base)
        await runner.cleanup()


@pytest.mark.parametrize("broken", [False, True])
def test_cross_session_control(broken):
    model = Decisions(
        [
            ("bad", ""),
            ("create", ""),
            ("switch", "reader"),
            ("reload", ""),
            ("search", "R1"),
            ("search", "absent"),
            ("search", "clear"),
        ]
    )
    j, values = asyncio.run(site(model, broken))
    assert len(values) == 1, j
    assert [s["status"] for s in j["steps"]] == [
        "blocked",
        *(["executed"] * 6),
        "stop",
    ], j
    assert [s["after"]["counts"]["R1"] for s in j["steps"][4:7]] == [1, int(broken), 1]
    pending = model.calls[-1]["data"]["pending_checks"]["R1"]
    assert pending["writer"] == "author"
    assert pending["observed_by"] == ["reader"]
    assert pending["searches"] == ["R1", "absent", "clear"]
    assert pilot.summarize(j["steps"])[0]["cross_session"]
    assert j["replays"][0]["state"] == "reobserved"
    contrast = next(r for r in j["replays"] if len(r["observations"]) == 4)
    assert contrast["state"] == ("review" if broken else "reobserved")
    assert pilot.contrasts(j["steps"])[0]["observation"] == (
        "review" if broken else "contrast_observed"
    )
    assert "private_cookie" not in str(j)
    assert j["batches"][0]["stop"] == "model_stop"


def test_no_source_no_write_and_loop_break():
    j, values = asyncio.run(site(Decisions([("create", "")] * 5), source=False))
    assert not values and j["batches"][0]["stop"] == "no_progress"
    assert all(x["kind"] != "create" for r in j["steps"] for x in r["choices"])
    assert len(j["steps"]) == 3


def test_repeat_write():
    j, values = asyncio.run(site(Decisions([("create", ""), ("create", "")])))
    assert len(values) == 1
    assert j["steps"][1]["status"] == "blocked"
    assert not any(x["kind"] == "create" for x in j["steps"][1]["choices"])


def test_untrusted_parameters():
    with pytest.raises(ValueError):
        pilot.PilotMove(goal=1, choice=1, purpose="点击", url="https://example.org")


def test_review_rejects_rewritten_choice():
    verify = runpy.run_path(
        str(Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
    )["verify_pilot"]
    target = Target(
        name="demo",
        environment="test",
        authorized=True,
        base_url="http://127.0.0.1:9875/",
    )
    plan = {
        "target": target.model_dump(),
        "automation": {"discovery": {}},
        "pilot": pilot.mandate({}, target),
    }
    move = {"goal": 1, "choice": 1, "purpose": "刷新"}
    leaf = {"status": "completed", "request_sent": True, "call_record": "r"}
    call = {
        "underlying_call": leaf,
        "provider": "openjiuwen",
        "task": "autonomous_business",
        "status": "completed",
    }
    a = {"kind": "reload"}
    row = {
        "call": 1,
        "batch": ["explore"],
        "goal": "explore",
        "refs": [],
        "status": "executed",
        "move": move,
        "actor": "anonymous",
        "before": {"actor": "anonymous"},
        "after": {"actor": "anonymous", "counts": {}},
        "action": a,
        "choices": [deepcopy(a)],
        "input_digest": "record",
        "authorization": digest([digest(plan), "anonymous", "explore", a, "record", 1]),
    }
    j = {
        "parent": digest(plan),
        "effect": "observation-only",
        "steps": [row],
        "readbacks": [],
        "replays": [],
        "contrasts": [],
        "batches": [{"goals": ["explore"]}],
        "usage": {"calls": [call]},
        "receipts": [{"metadata": leaf, "unvalidated_model_candidate": deepcopy(move)}],
    }
    j["digest"] = digest(j)
    verify({"pilot": j}, plan)
    row["move"]["choice"] = 0
    del j["digest"]
    j["digest"] = digest(j)
    with pytest.raises(ValueError, match="回执"):
        verify({"pilot": j}, plan)


def test_api_object_survives_actor_change():
    decisions = Decisions([("create_api", ""), ("switch", "reader"), ("read_api", "")])
    j, values = asyncio.run(site(decisions, api=True))
    assert len(values) == 1 and j["steps"][2]["api_counts"] == {"R1": 1}, j
    assert pilot.summarize(j["steps"]) == [
        {
            "slot": "R1",
            "write": 1,
            "read": 3,
            "writer": "author",
            "reader": "reader",
            "cross_session": True,
            "count": 1,
        }
    ]


def test_unknown_does_not_resubmit():
    class Timeout(Decisions):
        async def complete(self, task, data, schema):
            self.calls.append({"underlying_call": {"outcome": "unknown"}})
            raise TimeoutError

    model = Timeout([])
    j, values = asyncio.run(site(model))
    assert not values and len(model.calls) == 1
    assert j["batches"][0]["stop"] == "model_unknown"


def test_no_cap_on_goal_inventory():
    all_goals = [{"id": str(i), "title": "目标" * 100} for i in range(1400)]
    assert [g for batch in pilot.chunks(all_goals) for g in batch] == all_goals


def test_partial_rows_are_preserved_but_are_not_executable():
    from yanzhen.acceptanything.blueprints import Blueprints, Outline
    from yanzhen.acceptanything.exploration import Claim, Interpretation

    valid = {
        "sources": [1],
        "title": "检索",
        "expected": "可查",
        "counterexample": "不可查",
        "roles": ["用户"],
        "preconditions": [],
        "steps": ["输入"],
    }
    raw = {"flows": [dict(valid, sources=["1"]), valid, {"title": "缺少字段"}]}
    answer = Blueprints.model_validate(raw)
    assert answer.model_dump() == raw
    assert [isinstance(x, Outline) for x in answer.flows] == [False, True, False]
    claim = {
        "source": 1,
        "quote": "",
        "role": "用户",
        "entity": "记录",
        "condition": "登录",
        "action": "查询",
        "effect": "显示",
        "polarity": "allow",
        "counterexample": "缺失",
    }
    parsed = Interpretation.model_validate(
        {"claims": [dict(claim, source=None), claim]}
    )
    assert [isinstance(x, Claim) for x in parsed.claims] == [False, True]
    assert Blueprints.model_json_schema()["properties"]["flows"]["items"] == {
        "$ref": "#/$defs/Outline"
    }


def test_api_does_not_wait_for_ui(monkeypatch):
    async def unavailable(_):
        raise TimeoutError("client busy")

    monkeypatch.setattr(pilot.Explorer, "ui_snapshot", unavailable)
    model = Decisions([("create_api", ""), ("switch", "reader"), ("read_api", "")])
    j, values = asyncio.run(site(model, api=True))
    assert (
        len(values) == 1 and j["steps"][0]["before"]["browser_error"] == "TimeoutError"
    )
    assert j["steps"][0]["after"]["counts"] == {}
    assert pilot.summarize(j["steps"])[0]["cross_session"]
    assert j["replays"][0]["state"] == "reobserved"
    assert j["replays"][0]["channel"] == "api"
    assert all(a["kind"] in pilot.INDEPENDENT for s in j["steps"] for a in s["choices"])


def test_query_does_not_repeat_on_url_or_count_change():
    model = Decisions(
        [("create", ""), ("search", "R1"), ("search", "absent"), ("search", "clear")]
    )
    j, values = asyncio.run(site(model))
    assert len(values) == 1
    assert pilot.contrasts(j["steps"])[0]["counts"] == [1, 0, 1]
    for i in [2, 3]:
        assert not any(
            a.get("slot") == "R1" and a["kind"] == "search"
            for a in j["steps"][i]["choices"]
        )


def test_async_submit_has_one_receipt():
    model = Decisions([("create", ""), ("reload", "")])
    j, values = asyncio.run(site(model, delayed=True))
    assert len(values) == 1
    assert j["steps"][0]["status"] == "executed", j
    assert pilot.summarize(j["steps"])[0]["count"] == 1


def test_missing_identity_retains_obstacle_without_synthetic_login():
    decisions = Decisions([])
    j, records = asyncio.run(site(decisions, signin=True))
    assert not records and not decisions.calls
    assert j["batches"][0]["stop"] == "identity_required"
    assert j["batches"][0]["obstacle"]["view"]["identity_prompt"] is True


def test_failed_write_is_not_a_query_target():
    j, values = asyncio.run(site(Decisions([("create", "")]), refuse=True))
    first, second = j["steps"]
    assert first["http"] == 422 and first["status"] == "blocked"
    assert first["write_unconfirmed"] and first["marker"] and not values
    assert all(c.get("slot") != "R1" for c in second["choices"])
    assert "R1" not in second["before"]["counts"]
    assert not any(c["kind"] == "create" for c in second["choices"])


def test_batch_timeout_with_unknown_call(monkeypatch):
    class Interrupted(Decisions):
        async def complete(self, task, data, schema):
            self.calls.append({"underlying_call": {"outcome": "unknown"}})
            raise asyncio.CancelledError()

    original = pilot.Explorer.explore

    async def deadline(self, group, journal):
        try:
            return await original(self, group, journal)
        except asyncio.CancelledError as exc:
            raise TimeoutError from exc

    monkeypatch.setattr(pilot.Explorer, "explore", deadline)
    monkeypatch.setattr(pilot, "chunks", lambda groups: [list(groups)] * 2)
    j, values = asyncio.run(site(Interrupted([])))
    assert not values and len(j["batches"]) == 1
    assert j["batches"][0]["stop"] == "model_unknown"
    assert len(j["steps"]) == 1 and j["steps"][0]["status"] == "blocked"


def test_only_public_navigational_queries_and_observed_links():
    base = "http://127.0.0.1:18888/"
    paths = [
        "/?page=2",
        "/?u=/list/notes/",
        "/?page=2&page=3",
        "/?view=delete",
        "/?u=//redirect",
        "/?u=../list",
        "/?token=abc",
        "https://elsewhere.test/?page=2",
        "/?u=add&action=save",
        "/?id=123456789",
    ]
    html = "".join(f'<a href="{url}">List</a>' for url in paths)
    assert [
        x["path"] for x in pilot.navigable_routes(html, base, lambda v: v)
    ] == paths[:2]


def test_stalled_client_reopened_without_resubmitting(monkeypatch):
    original = pilot.Explorer.execute
    observed = []

    async def after_dispatch(self, page, act, row):
        observed.append(self.tool)
        await original(self, page, act, row)
        if act["kind"] == "create":
            raise TimeoutError("lost after dispatch")

    monkeypatch.setattr(pilot.Explorer, "execute", after_dispatch)
    j, values = asyncio.run(site(Decisions([("create", ""), ("reload", "")])))
    assert len(values) == 1
    assert j["steps"][0]["status"] == "blocked" and j["steps"][0]["write_unconfirmed"]
    assert j["steps"][1]["status"] == "executed"
    assert j["client_resets"][0]["after"] == 1
    assert observed[0] is not observed[1]
    assert observed[0].network_budget >= observed[1].network_budget
    assert not any(x["kind"] == "create" for x in j["steps"][1]["choices"])


def test_navigation_dedupe_does_not_starve_next_batch(monkeypatch):
    def pairs(groups):
        first = list(groups)[0]
        yield [first]
        yield [dict(first, id="next-goal")]

    monkeypatch.setattr(pilot, "chunks", pairs)
    j, _ = asyncio.run(
        site(Decisions([("reload", ""), ("stop", ""), ("reload", ""), ("stop", "")]))
    )
    assert [b["operations"] for b in j["batches"]] == [1, 1]
    assert [b["decisions"] for b in j["batches"]] == [2, 2]
    assert j["steps"][2]["goal"] == "next-goal"
    assert all(not b["unattempted"] for b in j["batches"])


def test_uncertain_write_stays_blocked_in_new_batch(monkeypatch):
    monkeypatch.setattr(pilot, "chunks", lambda groups: [list(groups)] * 2)
    j, values = asyncio.run(
        site(Decisions([("create", ""), ("stop", ""), ("stop", "")]), refuse=True)
    )
    assert not values
    assert j["steps"][0]["write_unconfirmed"]
    assert len(j["batches"]) == 2
    assert j["batches"][1]["operations"] == 0
    assert j["batches"][1]["unattempted"] == ["spec"]
    assert not any(o["kind"] == "create" for o in j["steps"][-1]["choices"])
