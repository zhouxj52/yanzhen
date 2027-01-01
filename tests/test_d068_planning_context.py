import asyncio
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import pilot
from yanzhen.acceptanything import planning_context as context
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def test_context_only_abstracts_opaque_handles():
    group = [
        dict(
            id=digest(i),
            refs=[digest(100), digest(i + 200)],
            title=f"保存记录{i}",
            roles=["读", "写"],
            steps=["先保存", "重读"],
            expected="都能看到",
            preconditions=["授权"],
            counterexample="不应被改动",
        )
        for i in range(100)
    ]
    old = [
        {
            "goal": group[-1]["id"],
            "actor": "owner",
            "status": "blocked",
            "reason": "未授权",
        },
        {"status": "blocked"},
    ]
    copy = deepcopy([group, old])
    goals, history, key = context.references(group, old)
    assert [group, old] == copy
    assert history[0]["goal"] == 100 and history[1] == old[1]
    for number, g in enumerate(group, 1):
        actual = goals[str(number)]
        assert actual["refs"] == [1, number + 1] and "id" not in actual
        assert dict(g, refs=actual["refs"]) == dict(actual, id=g["id"])
    assert context.references(group[::-1], old)[2] != key
    assert (
        context.references([dict(g, refs=g["refs"][:1]) for g in group], old)[2] != key
    )


def test_form_history_feedback_is_actor_scoped_and_signed():
    first = dict(actor="reader", path="/", options=[], status=403)
    second = dict(
        actor="writer",
        path="/a",
        status=200,
        options=[],
        filtered=[dict(option=dict(kind="create"), reason="no_matching_intent")],
        denied=2,
    )
    third = dict(
        actor="writer",
        path="/",
        status=200,
        options=[dict(kind="search"), dict(kind="open")],
        decisions=[{"case": "bound"}],
    )
    j = dict(
        actors=["reader", "writer"],
        sources=["book"],
        navigation_version=3,
        navigation_prompt="找到合适入口",
    )
    items = {"book": {"text": "搜索书籍"}}
    h = context.navigation_log([first, second, third], "writer")
    assert h == [
        dict(path="/a", status=200, forms=0, links=0, unmatched=1, bound=0, denied=2),
        dict(path="/", status=200, forms=1, links=1, unmatched=0, bound=1),
    ]
    payload = dict(
        instruction=j["navigation_prompt"],
        actor="writer",
        readers=j["actors"],
        options={1: third["options"][1]},
        requirements={1: "搜索书籍"},
        history=h,
    )
    r = dict(call=1, input_digest=digest(payload), options=[third["options"][1]])
    calls = [
        dict(
            input_digest=digest(payload),
            task="interaction",
            underlying_call=dict(input_digest=digest(payload)),
        )
    ]

    def check():
        REVIEW["verify_navigation_feedback"](
            third, r, [first, second], j, items, calls, third["decisions"][:1]
        )

    check()
    third["decisions"].append(r)
    check()
    second["denied"] = 1
    with pytest.raises(ValueError):
        check()


@pytest.mark.parametrize(
    "change",
    [
        "wrong_role",
        "api",
        "copy",
        "error",
        "login",
        "404",
        "blank",
        "document",
        "same",
        "other",
        "empty",
        "paste",
    ],
)
def test_only_visible_exact_managed_navigation_is_a_hint(change):
    d = dict(actor="user", reason="background_write", resource="xhr")
    row = dict(
        action=dict(kind="open", path="/b"),
        http=200,
        actor="user",
        before=dict(path="/a"),
    )
    after = dict(path="/b", actor="user", scene={"empty": False})
    assert context.blocked_view(row, after, [d])
    if change == "wrong_role":
        d["actor"] = "admin"
    if change == "api":
        row["action"]["kind"] = "create_api"
    if change == "copy":
        row["action"]["source"] = "created_record"
    if change == "error":
        after["browser_error"] = "timeout"
    if change == "login":
        after["identity_prompt"] = True
    if change == "404":
        row["http"] = 404
    if change == "blank":
        after["scene"]["empty"] = True
    if change == "document":
        d["resource"] = "document"
    if change == "same":
        row["before"]["path"] = "/b"
    if change == "other":
        d["reason"] = "other"
    if change == "empty":
        after.pop("scene")
    if change == "paste":
        after["path"] = "/c"
    assert not context.blocked_view(row, after, [d])


async def browser(script=None, *, legacy=False):
    writes = []

    async def route(request):
        if request.method != "GET":
            writes.append(request.method)
            return web.Response(status=204)
        n = int(request.match_info.get("n", 0))
        return web.Response(
            text=f"""<html><body><main><h1>下一页 {n}</h1>
        <a href="/item/{n + 1}">下一个</a>
        <script>fetch('/events', {{"method":"POST","body":"private-sample"}}).catch(()=>{{}})</script>
        </main></body></html>""",
            content_type="text/html",
        )

    app = web.Application()
    app.router.add_get("/", route)
    app.router.add_get("/item/{n}", route)
    app.router.add_post("/events", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)

    class Trace:
        max_calls = 0
        calls = []

        async def complete(self, task, data, schema):
            self.calls.append(data)
            if script is not None:
                goal, action = script[len(self.calls)-1]
                number = next((int(i) for i, option in data["choices"].items()
                               if option["kind"] == action), 0)
                return schema(
                    goal=goal, choice=number, purpose="查看可用入口", state=(
                        "continue" if number else "observed" if action == "observed" else "missing_data"),
                    evidence="当前没有符合条件的项目", alternatives=[],
                    next_requirement="两组独立且可对照的记录",
                )
            visit = len(self.calls) <= 4
            choice = (
                next(
                    (int(i) for i, a in data["choices"].items() if a["kind"] == "open"),
                    0,
                )
                if visit
                else 0
            )
            return schema(
                choice=choice,
                goal=1,
                state="continue" if choice else "missing_basis",
                purpose="浏览下一个入口",
                evidence="当前页面仅有导航",
                alternatives=[],
                next_requirement="独立的需求说明",
            )

    target = Target(
        name="测试页面", base_url=origin + "/", environment="test", authorized=True
    )
    discovery = {}
    if script is not None:
        discovery["obligations"] = [
            {"id": str(i), "text": "读取记录 " + str(i), "required": True}
            for i in range(1, 4)
        ]
    policy = pilot.mandate(discovery, target, detailed=True)
    if legacy:
        policy.pop("stop_scope")
    trace = Trace()
    j = dict(parent=digest(policy), steps=[], batches=[])
    agent = pilot.Explorer(target, discovery, policy, trace, lambda: None, lambda: None)
    try:
        await agent.run(j)
        return j, discovery, policy, writes, trace.calls
    finally:
        await agent.tool.close()
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_denied_secondary_posts_are_never_sent_counted_or_replayed():
    j, d, policy, writes, inputs = asyncio.run(browser())
    assert not writes and "private-sample" not in str(j)
    assert [x["status"] for x in j["steps"]] == ["blocked"] * 4 + ["stop"]
    b = j["batches"][0]
    assert (
        b["business_attempts"] == 0
        and b["operations"] == 0
        and b["unattempted"] == ["explore"]
    )
    assert all(
        "restricted_view" in step and "after" not in step for step in j["steps"][:-1]
    )
    assert inputs[-1]["history"][-1]["restricted_view"]["path"] == "/item/4"
    check = REVIEW["verify_pilot_inputs"]
    check(policy, d, j)
    for key in ("reason", "actor", "path", "goal_map", "result", "after", "drop"):
        bad = deepcopy(j)
        row = bad["steps"][1]
        v = row["restricted_view"]
        if key == "reason":
            v["denied"][0]["reason"] = "other"
        if key == "actor":
            v["actor"] = "other"
        if key == "path":
            v["path"] = "/other"
        if key == "goal_map":
            row["goal_map"] = "3" * 64
        if key == "result":
            row["status"] = "executed"
        if key == "after":
            row["after"] = row["before"]
        if key == "drop":
            del row["restricted_view"]
        with pytest.raises((ValueError, KeyError)):
            check(policy, d, bad)


def test_repeated_page_or_failed_action_still_stops():
    known = set()
    visited = set()
    row = dict(restricted_view=dict(actor="writer", path="/data"), status="blocked")
    assert context.stalled(known, 1, "a", row, visited) == 0
    assert context.stalled(known, 2, "b", row, visited) == 3
    assert context.stalled({"b"}, 2, "b", row, set()) == 3
    assert context.stalled([], 2, "a", dict(status="blocked"), visited) == 3


def test_local_stop_keeps_independent_goal_and_all_original_bindings():
    j, d, policy, writes, inputs = asyncio.run(browser([(1, ""), (3, "open"), (3, ""), (0, "")]))
    assert not writes
    assert [row["status"] for row in j["steps"]] == ["stop", "blocked", "stop", "stop"]
    assert j["steps"][1]["goal"] == "3" and j["steps"][1]["restricted_view"]["document"] == 200
    assert [row["available"]["goal"] for row in inputs] == [[1, 2, 3], [2, 3], [2, 3], [2]]
    assert inputs[1]["history"] == [] and inputs[3]["history"][0]["goal"] == 3
    assert [x["goal"] for x in inputs[3]["progress"]["parked"]] == [1, 3]
    assert j["steps"][-1]["closure"] == {"number": 0, "scope": "batch"}
    assert j["batches"][0]["business_attempts"] == j["batches"][0]["operations"] == 0
    verify = REVIEW["verify_pilot_inputs"]
    verify(policy, d, j)
    for mutate in (
        lambda rows: rows[0]["closure"].update(scope="batch"),
        lambda rows: rows[0]["closure"].update(number=True),
        lambda rows: rows[1]["move"].update(goal=1),
        lambda rows: rows[0].update(action={"kind": "open"}),
        lambda rows: rows[1]["progress"].update(parked=[]),
        lambda rows: rows[1]["progress"].update(business_attempts={"1": 1}),
        lambda rows: rows[-1]["move"].update(state="observed"),
        lambda rows: rows[-1].pop("closure"),
    ):
        bad = deepcopy(j)
        mutate(bad["steps"])
        with pytest.raises(ValueError):
            verify(policy, d, bad)
    cut = deepcopy(j)
    cut["steps"] = cut["steps"][:1]
    cut["batches"][0]["decisions"] = 1
    with pytest.raises(ValueError):
        verify(policy, d, cut)


def test_duplicate_pause_cannot_restart_or_advance_a_write():
    j, d, policy, writes, inputs = asyncio.run(browser([(2, ""), (2, "open"), (0, "observed"), (0, "")]))
    assert not writes and len(inputs) == 4
    assert [row["status"] for row in j["steps"]] == ["stop", "blocked", "blocked", "stop"]
    assert not any("action" in row or "authorization" in row for row in j["steps"])
    REVIEW["verify_pilot_inputs"](policy, d, j)


def test_per_goal_stop_exhausts_without_an_extra_call_and_old_plan_stays_unchanged():
    script = [(2, ""), (3, ""), (1, "")]
    for old in (True, False):
        j, d, policy, writes, inputs = asyncio.run(browser(script, legacy=old))
        assert not writes and len(inputs) == (1 if old else 3)
        assert j["batches"][0]["stop"] == "model_stop"
        assert all(("closure" in step) != old for step in j["steps"])
        REVIEW["verify_pilot_inputs"](policy, d, j)
