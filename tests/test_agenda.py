"""Cross-stage history, batch pauses, actor isolation and offline parity."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import agenda, pilot
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
original = {
    "goals": [2, 3],
    "state": "external",
    "observation": "需要外部服务",
    "required": "准备受控的替代端点",
}


def answer(**overrides):
    values = {
        "goal": 1,
        "choice": 1,
        "purpose": "查看新建入口",
        "state": "continue",
        "alternatives": [],
        "evidence": "该身份曾经访问此页",
        "next_requirement": "",
        "defer": [original],
    }
    return pilot.AgendaDecision(**{**values, **overrides})


def test_schema_closed_and_receipts_exact():
    assert strict_schema(pilot.AgendaDecision) is not None
    a = answer()
    assert a.model_dump()["defer"] == [original]
    selected = agenda.pauses(a, [1, 2, 3], 7, str)
    assert set(selected) == {2, 3} and selected[2]["call"] == 7
    row = {
        "move": a.model_dump(),
        "deferred": list(selected.values()),
        "call": 7,
        "choices": [],
        "status": "executed",
    }
    review = verify["review_deferred"]
    assert review(row, [1, 2, 3], {}, True) == selected
    with pytest.raises(ValueError):
        review(row, [1, 2, 3], {}, False)
    with pytest.raises(ValueError):
        review(row, [1, 2], {}, True)
    with pytest.raises(ValueError):
        agenda.pauses(a, [1, 2, 3], 7, lambda _: "[已隐藏]")
    row["deferred"][0]["goal"] = 1
    with pytest.raises(ValueError):
        review(row, [1, 2, 3], {}, True)


@pytest.mark.parametrize("numbers", [[1], [0], [2, 2], [2, 4], [], [True], ["2"]])
def test_repeated_wrong_owner_or_inactive_refused(numbers):
    with pytest.raises(ValueError):
        agenda.pauses(answer(defer=[{**original, "goals": numbers}]), [1, 2, 3], 1, str)


@pytest.mark.parametrize(
    "path", ["/store/new", "/list/", "/create", "/items/add/", "/boards/card", "/new/"]
)
def test_prior_link_scope(path):
    policy = SimpleNamespace(path_prefix="/", validate=lambda p: "http://127.0.0.1" + p)
    first = {"actor": "author", "path": path, "status": 200}
    options = [first, dict(first, actor="writer", status=403), first]
    discovery = {"interaction": {"steps": options}}

    def menu(actor):
        return list(agenda.observed_pages(discovery, actor, set(), policy, str))

    assert not menu("writer") and not menu("guest")
    (single,) = menu("author")
    assert single["visit"] == 1 and single["path"] == path
    step = {"choices": [single], "actor": "author"}
    check = verify["review_deferred"]
    check(step, [], discovery, True)
    first["actor"] = "not-author"
    with pytest.raises(ValueError):
        check(step, [], discovery, True)
    first.update(actor="author", denied=1)
    assert not menu("author")
    with pytest.raises(ValueError):
        check(step, [], discovery, True)


@pytest.mark.parametrize(
    "path",
    [
        "//new",
        "/private/create",
        "/add//",
        "//item",
        "/orders/update",
        "/profile/",
        "/test-mail",
        "/admin/new/",
        "/items/wip?key=x",
        "/boards/#card",
        "/a//b",
        "/posts//add",
        "/new/../record",
        None,
        True,
    ],
)
def test_not_ordinary_pages(path):
    assert not agenda.accessible(path) and not verify["witnessed_path"](path)


def test_checked_observation_uses_only_completed_steps_and_no_page_text():
    action = {"id": "browse", "kind": "navigate", "actor": "anonymous", "url": "/list"}
    case = {
        "id": "R",
        "kind": "linked-views",
        "view_draft": "draft",
        "steps": ["browse"],
        "assertions": [{}],
    }
    plan = {
        "scenarios": {"R": {"actions": [action]}},
        "automation": {"discovery": {"cases": [case]}},
    }
    s = {
        "plan": plan,
        "actions": [
            {
                "contract_id": "R",
                "ok": True,
                "action": action,
                "response": "raw-private",
            }
        ],
        "executed": {"R": "pass"},
    }
    for expected in [True, False]:
        assert agenda.prior_trials(s) == verify["reviewed_prior_trials"](s, plan)
        assert bool(agenda.prior_trials(s)) == expected
        assert "raw-private" not in str(agenda.prior_trials(s))
        s["actions"][0]["ok"] = False


async def real_browser(*, pathways=False):
    reads = []

    async def route(req):
        reads.append(req.path)
        return web.Response(
            text="<main><p>演示页面</p></main>", content_type="text/html"
        )

    app = web.Application()
    app.router.add_get("/", route)
    app.router.add_get("/catalog/new", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)

    class Trace:
        def __init__(self):
            self.calls = []
            self.max_calls = 0

        async def complete(self, task, data, schema):
            self.calls.append(data)
            assert schema is pilot.FormDecision
            if len(self.calls) == 1:
                index = next(
                    int(i)
                    for i, a in data["choices"].items()
                    if a.get("source") == "observed_page"
                )
                return schema(**answer(choice=index).model_dump(), selections=[])
            return schema(
                **answer(
                    choice=0,
                    defer=[],
                    state="missing_entry",
                    next_requirement="可提交的表单",
                ).model_dump(),
                selections=[],
            )

    target = Target(
        name="样本", base_url=origin + "/", authorized=True, environment="test"
    )
    flow = {
        "title": "浏览列表",
        "steps": ["打开"],
        "roles": ["访客"],
        "expected": "出现记录",
        "preconditions": ["已有数据"],
        "counterexample": "无关角色不可见",
    }
    d = {
        "draft_version": 2,
        "blueprints": [
            {"id": str(i), "refs": ["D"], "flow": flow} for i in range(1, 4)
        ],
        "interaction": {
            "steps": [{"actor": "anonymous", "path": "/catalog/new", "status": 200}]
        },
    }
    policy = pilot.mandate(d, target, detailed=True, pathways=pathways)
    log = {
        "parent": digest(policy),
        "steps": [],
        "batches": [],
        "scoped": [],
        "prior_trials": [],
    }
    trace = Trace()
    try:
        agent = pilot.Explorer(target, d, policy, trace, lambda: None, lambda: None)
        await agent.run(log)
        assert reads.count("/catalog/new") == 1 and len(trace.calls) == 2
        pending = trace.calls[-1]
        assert pending["available"]["goal"] == [1]
        assert pending["evidence"]["seen_pages"][0]["path"] == "/"
        (batch,) = log["batches"]
        assert batch["operations"] == 1 and batch["without_business"] == ["1", "2", "3"]
        assert batch["stop"] == "model_stop"
        return policy, d, log
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_live_navigation_keeps_remaining_goal_and_review_rejects_reassignment():
    policy, d, log = asyncio.run(real_browser())
    review = verify["verify_pilot_inputs"]
    review(policy, d, log)
    for corrupt in ("repeat", "offer", "drop", "invent", "move"):
        j = deepcopy(log)
        first, last = j["steps"]
        if corrupt == "repeat":
            last["move"]["goal"] = 2
        if corrupt == "offer":
            last["progress"]["parked"].clear()
        if corrupt == "drop":
            first.pop("deferred")
        if corrupt == "invent":
            last["context"]["evidence"]["seen_pages"][0]["forms"] = 10
        if corrupt == "move":
            first["move"]["defer"][0]["goals"] = [3, 1]
        with pytest.raises(ValueError):
            review(policy, d, j)
