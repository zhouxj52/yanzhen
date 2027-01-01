"""Real browser turn crosses a simulated deadline. Do not drop the answer."""

import asyncio
import runpy
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import pilot
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


async def drive(monkeypatch):
    paths = []

    async def route(req):
        paths.append(req.path)
        return web.Response(
            text='<main><a href="/list">记录列表</a></main>', content_type="text/html"
        )

    app = web.Application()
    app.router.add_get("/", route)
    app.router.add_get("/list", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    clock = [100.0]
    monkeypatch.setattr(pilot, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    class Trace:
        max_calls = 0

        def __init__(self):
            self.calls = []

        async def complete(self, task, data, schema):
            assert not self.calls
            self.calls.append({"outcome": "completed"})
            clock[0] += 904.0
            choice = next(
                int(i) for i, item in data["choices"].items() if item["kind"] == "open"
            )
            return schema(
                goal=1,
                choice=choice,
                purpose="定位列表",
                state="continue",
                evidence="已发现列表入口",
                alternatives=[],
                next_requirement="",
            )

    target = Target(
        name="示例页面", base_url=origin + "/", environment="test", authorized=True
    )
    d = {
        "blueprints": [
            {
                "id": "B",
                "refs": ["D"],
                "flow": {
                    "title": "浏览列表",
                    "steps": ["打开"],
                    "roles": ["访客"],
                    "expected": "出现记录",
                    "preconditions": ["已有数据"],
                    "counterexample": "不泄漏其他数据",
                },
            }
        ]
    }
    policy = pilot.mandate(d, target, detailed=True)
    j = {"parent": digest(policy), "steps": [], "batches": [], "scoped": []}
    try:
        trace = Trace()
        agent = pilot.Explorer(target, d, policy, trace, lambda: None, lambda: None)
        await agent.run(j)
        review["verify_pilot_inputs"](policy, d, j)
        (batch,) = j["batches"]
        (step,) = j["steps"]
        assert batch["stop"] == "time_budget" and batch["operations"] == 1
        assert (
            batch["without_business"] == ["B"]
            and batch["window_closed"]["elapsed_ms"] == 904000
        )
        assert step["status"] == "executed" and step["http"] == 200 and "/list" in paths
        assert len(trace.calls) == 1
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_close_only_between_turns(monkeypatch):
    asyncio.run(drive(monkeypatch))


@pytest.mark.parametrize(
    "change", ["removed", "short", "clock", "claim", "status", "error", "version"]
)
def test_independent_review_rejects_false_timeout(change):
    policy = {"turn_window_s": 900, "stop_scope": 1, "drafts": ["goal"]}
    receipt = {"elapsed_ms": 900001, "boundary": "before_turn"}
    batch = {"stop": "time_budget", "window_closed": receipt}
    check = review["review_turn_window"]
    check(policy, batch)
    if change == "removed":
        batch.pop("window_closed")
    if change == "short":
        receipt.update(elapsed_ms=899999)
    if change == "clock":
        receipt.update(elapsed_ms=900001.0)
    if change == "claim":
        receipt.update(boundary="model_pending")
    if change == "status":
        batch.update(stop="model_stop")
    if change == "error":
        batch.update(error="TimeoutError")
    if change == "version":
        policy.pop("turn_window_s")
    with pytest.raises(ValueError):
        check(policy, batch)
