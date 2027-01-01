"""Fresh storage, two records, negative controls and standalone review."""

import asyncio
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest
from aiohttp import web

from yanzhen.acceptanything import local_choices as choices
from yanzhen.acceptanything import observations
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
BRIEF = "Bookmarks are stored in local storage and persist after reload."
HTML = """<html><main>
<article><a href="/books/42"><h3>Red novel</h3></a><button type="button" aria-label="Bookmark"></button></article>
<article><a href="/books/54"><h3>Blue novel</h3></a><button type="button" aria-label="Bookmark"></button></article>
</main>
<script>
const key="never-show-this-key";
const read=()=>JSON.parse(localStorage.getItem(key)||'[]');
const selected=(n)=>n.getAttribute('aria-pressed')==='true';
const show=(n,on)=>n.setAttribute('aria-pressed',on?'true':'false');
for(const b of document.querySelectorAll("button")){
 const id=b.previousElementSibling.pathname.split('/').pop();
 show(b,read().includes(id));
 b.addEventListener("click",()=>{
    const prior=read();
    const values=selected(b)?prior.filter(x=>x!==id):[...prior,id];
    show(b,!selected(b));
    localStorage.setItem(key,JSON.stringify(values));
    EXTRA
 })
}
</script></html>"""


class Model:
    def __init__(self, mode):
        self.max_calls = 0
        self.calls = []
        self.reviews = []
        self.mode = mode

    async def complete(self, task, data, schema):
        assert task == "browser_preference" and len(data["options"]) == 1
        assert (
            "Red novel" not in str(data)
            and data["options"]["1"]["basis"]["quote"] == BRIEF
        )
        answer = schema(
            choice=0 if self.mode == "decline" else 1,
            first=2,
            title="书签保留",
            expected="刷新后保留",
            counterexample="刷新后误选另一条",
            reason="已有两本记录",
        )
        meta = {
            "status": "completed",
            "request_sent": True,
            "input_digest": digest(data),
        }
        self.calls.append(
            {
                "task": task,
                "status": "completed",
                "input_digest": digest(data),
                "underlying_call": meta,
                "runtime": {"framework": "openjiuwen"},
            }
        )
        self.reviews.append(
            {"metadata": meta, "unvalidated_model_candidate": answer.model_dump()}
        )
        return answer


def scope(root):
    (root / "guide.md").write_text(BRIEF)
    flow = {
        "title": "书签在浏览器中保留",
        "expected": "从当前会话读回",
        "steps": ["加书签", "刷新"],
        "counterexample": "其他记录不应变化",
    }
    unrelated = {**flow, "title": "不保存最近记录", "steps": ["关闭窗口"]}
    return NS(
        root=root,
        refs=[("guide.md", 1, BRIEF)],
        report={
            "interaction": {
                "steps": [{"actor": "anonymous", "path": "/books/", "status": 200}]
            },
            "obligations": [
                {
                    "id": "A",
                    "path": "guide.md",
                    "origin": "repository",
                    "text": BRIEF,
                    "line": 1,
                }
            ],
            "blueprints": [
                {"id": "D", "refs": ["A"], "flow": flow},
                {"id": "D2", "refs": ["A"], "flow": unrelated},
            ],
        },
    )


async def trial(root, mode):
    requests = []

    async def route(req):
        requests.append([req.method, req.path])
        if req.path == "/":
            return web.Response(
                text='<a href="/books/">Go</a>', content_type="text/html"
            )
        if req.path != "/books/":
            raise web.HTTPNotFound()
        changes = {
            "background": "fetch('/sync',{method:'POST'}).catch(()=>{})",
            "bleed": 'localStorage.setItem(key,\'["42","54"]\');',
            "broken": "localStorage.clear();",
        }
        body = HTML.replace("EXTRA", changes.get(mode, ""))
        if mode == "unsafe":
            body = body.replace('aria-label="Bookmark"', 'aria-label="Delete bookmark"')
        return web.Response(text=body, content_type="text/html")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    try:
        sc = scope(root)
        target = Target(
            name="阅读器", base_url=origin + "/", authorized=True, environment="test"
        )
        plan = {
            "target": target.model_dump(),
            "automation": {
                "environment": {"environment": "isolated"},
                "discovery": sc.report,
            },
            "project": {"source_sha256": "1" * 64},
        }
        state = {"automation": plan["automation"], "gaps": []}
        model = Model(mode)
        job = NS(
            state=state,
            scope=sc,
            flow_model=model,
            project=plan["project"],
            target=target,
            check_lease=lambda: None,
            gap=lambda a, b, **kw: state["gaps"].append((a, b)),
        )
        await choices.plan(job, lambda: None)
        state.update(
            plan=plan,
            digest=digest(plan),
            approval={"approved": True, "digest": digest(plan)},
            model={"calls": model.calls},
            design_review=model.reviews,
        )
        if mode == "unsafe":
            assert not model.calls
        elif mode == "decline":
            assert (
                len(model.calls) == 1
                and "contract" not in plan["automation"]["browser_preference"]
            )
        else:
            assert len(model.calls) == 1, state["gaps"]
            await choices.run(job, lambda: None)
            with pytest.raises(ValueError):
                await choices.run(job, lambda: None)
            assert not any(m != "GET" or p == "/sync" for m, p in requests)
            assert "never-show-this-key" not in json.dumps(
                state
            ) and "Red novel" not in json.dumps(state)
            assert observations.scoped(state) == review["scoped_context"](state, plan)
            assert len(state["preference_result"]["sessions"]) == 2
        review["verify_preference"](state, plan)
        return state
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.fixture(scope="module")
def observed(tmp_path_factory):
    return asyncio.run(trial(tmp_path_factory.mktemp("observed"), "fine"))


def test_positive_and_control(observed):
    row = observed["preference_result"]
    assert row["verdict"] == "consistent", row
    assert [s["record"] for s in row["sessions"]] == [2, 1]
    assert [r["ui"] for r in row["sessions"][0]["events"]] == [
        [False, False],
        [False, True],
        [False, True],
        [False, False],
        [False, False],
    ]
    assert not observed["gaps"]


@pytest.mark.parametrize("mode", ["background", "unsafe", "decline", "broken", "bleed"])
def test_counterexamples(tmp_path, mode):
    s = asyncio.run(trial(tmp_path, mode))
    assert s["gaps"]
    if mode in {"unsafe", "decline"}:
        assert "preference_result" not in s
    elif mode == "background":
        assert s["preference_result"]["verdict"] == "requests_observed"
    else:
        assert s["preference_result"]["verdict"] != "consistent"


@pytest.mark.parametrize(
    "change",
    [
        "slot",
        "paths",
        "authority",
        "basis",
        "story",
        "swap",
        "caller",
        "denied",
        "effect",
        "traffic",
        "storage",
        "distinct",
        "stale",
        "repeated",
        "copy",
        "drop",
        "off",
        "phases",
        "chosen",
        "version",
    ],
)
def test_auditor_rejects_tampered_even_with_new_digests(observed, change):
    s = deepcopy(observed)
    p = s["plan"]
    row = p["automation"]["browser_preference"]
    opt = row["options"][0]
    result = s["preference_result"]
    runs = result["sessions"]
    event = runs[0]["events"][1]
    if change == "slot":
        runs[0]["record"] = 1
    if change == "paths":
        opt["entry"] = "/secret/"
    if change == "authority":
        s["approval"]["approved"] = False
    if change == "basis":
        opt["basis"]["quote"] = "modified"
    if change == "story":
        opt["draft"] = "D2"
    if change == "swap":
        runs.reverse()
    if change == "caller":
        s["design_review"][0]["unvalidated_model_candidate"]["choice"] = 0
    if change == "denied":
        event["denied"] = 1
    if change == "effect":
        event["ui"].reverse()
    if change == "traffic":
        event["traffic"].append(digest(1))
    if change == "storage":
        event["storage"][0]["present"].reverse()
    if change == "distinct":
        runs[1]["events"] = runs[0]["events"]
    if change == "stale":
        runs[0]["events"][2]["storage"] = []
    if change == "repeated":
        event["storage"] *= 2
    if change == "copy":
        opt["items"][1] = opt["items"][0]
    if change == "drop":
        runs[0]["events"].pop()
    if change == "off":
        event["storage"][0]["present"] = [0, 1]
    if change == "phases":
        runs[0]["events"].reverse()
    if change == "chosen":
        row["selection"]["counterexample"] = "刷新后没有保留"
    if change == "version":
        row["contract"]["version"] = 7
    row["contract"]["option"] = digest(opt)
    result["contract"] = digest(row["contract"])
    s["approval"]["digest"] = result["parent"] = s["digest"] = digest(p)
    result["chain"] = digest(runs)
    with pytest.raises(ValueError):
        review["verify_preference"](s, p)


@pytest.mark.parametrize(
    "line",
    [
        "Bookmarks are never stored in local storage.",
        "Only local storage is used.",
        "TODO: bookmark using localStorage",
        "计划不支持在本地存储收藏",
    ],
)
def test_requires_local_record_evidence(line):
    assert not choices.declared(line)
