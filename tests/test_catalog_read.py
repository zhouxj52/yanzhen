"""A browser drives two controlled identities. No external account or model needed."""

import asyncio
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import catalog_read as probe
from yanzhen.acceptanything import pilot
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
FLOW = {
    "title": "读者复查条目",
    "roles": ["编辑", "读者"],
    "steps": ["翻阅内容", "以读者身份核对"],
    "expected": "读者查看对应条目",
    "counterexample": "出现其他条目的标题",
    "preconditions": ["已有两条记录"],
}


async def site(mode, path, *, legacy=False):
    calls = []
    labels = ["Internal Orchid", "Private Willow"]

    async def route(req):
        actor = req.cookies.get("role")
        calls.append((req.method, actor, req.path))
        assert req.method == "GET"
        other = actor == "visitor"
        if req.path == "/":
            body = '<a href="/api/items/">Catalog</a><a href="/articles/">Posts</a><a href="/books/19">Chapter</a>'
        elif mode == "denied" and other:
            raise web.HTTPForbidden()
        elif mode == "login" and other:
            raise web.HTTPFound("/")
        elif req.path == "/books/19":
            changes = other and (
                mode in ("different", "style")
                or mode == "unstable"
                and sum(a == "visitor" and p == req.path for _, a, p in calls) > 1
            )
            weight = 400 if mode == "style" and other else 700
            first = "Changed" if changes and mode != "style" else labels[0]
            body = f"""<h1>Article</h1><form><input value="private@example.test"><p>Hidden</p></form>
                    <p style="font-weight:{weight}">{first}</p>
                    <p hidden>Hidden</p><p aria-hidden="true">Hidden</p>
                    <p role="alert">Hidden</p>
                    <p>{labels[1]} <time>Wednesday</time></p>"""
        elif req.path == "/api/items/":
            data = [
                {
                    "id": i,
                    "title": n,
                    "email": "private@example.test",
                    "nonce": len(calls),
                }
                for i, n in enumerate(labels, 1)
            ]
            if other:
                data.reverse()
                if mode == "different":
                    data.pop()
                if (
                    mode == "unstable"
                    and sum(t[1] == "visitor" and t[2] == req.path for t in calls) > 1
                ):
                    data.pop()
            return web.json_response({"data": {"results": data, "count": 12}})
        elif req.path == "/articles/":
            body = "<h1>Articles</h1>" + "".join(
                f'<article><a href="/articles/{i}"><h2>{n}</h2></a></article>'
                for i, n in enumerate(labels, 1)
            )
            body += '<nav><a href="/articles/1">Unrelated</a></nav>'
        elif req.path in ("/articles/1", "/articles/2"):
            index = int(req.path[-1]) - 1
            if other and mode == "different":
                index = 1 - index
            body = "<h1>" + labels[index] + "</h1>"
            if mode == "duplicate":
                body += "<h2>" + labels[1 - index] + "</h2>"
        else:
            raise web.HTTPNotFound()
        return web.Response(
            text="<html><body><main>" + body + "</main></body></html>",
            content_type="text/html",
        )

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    target = Target(
        name="隔离测试",
        base_url=origin + "/",
        identities={"writer": {}, "reader": {}},
        environment="test",
        authorized=True,
    )
    bind(target, {"writer": {"role": "author"}, "reader": {"role": "visitor"}})
    d = {"draft_version": 2, "blueprints": [{"id": "D", "refs": ["req"], "flow": FLOW}]}
    policy = pilot.mandate(
        d, target, detailed=True, pathways=path == "/books/19" and not legacy
    )
    if legacy:
        policy.pop("location_version")
        policy.pop("sample_version")

    class Trace:
        def __init__(self):
            self.calls = []
            self.max_calls = 0

        async def complete(self, task, data, schema):
            self.calls.append(data)
            step = len(self.calls)
            index = next(
                (
                    int(k)
                    for k, v in data["choices"].items()
                    if (step == 1 and v["kind"] == "open" and v["path"] == path)
                    or (
                        step == 2 and v["kind"] in probe.KINDS and v["peer"] == "reader"
                    )
                ),
                0,
            )
            if step == 3:
                assert not any(
                    o["kind"] in probe.KINDS and o["peer"] == "reader"
                    for o in data["choices"].values()
                )
                assert "sample" in data["history"][-1]["after"]
            return schema(
                goal=1,
                choice=index,
                purpose="核对列表和对照身份",
                evidence="已读取当前页面",
                selections=[],
                alternatives=[],
                defer=[],
                state="continue" if index else "missing_entry",
                next_requirement="核对发布条件",
            )

    trace = Trace()
    j = {
        "steps": [],
        "batches": [],
        "parent": digest(policy),
        "prior_trials": [],
        "scoped": [],
    }
    agent = pilot.Explorer(target, d, policy, trace, lambda: None, lambda: None)
    try:
        if policy.get("visible_version"):

            class Plan:
                async def begin(self, group, journal):
                    return {"pathways": [], "rationale": "需要单独核实正文"}

                async def close_batch(self, *args):
                    pass

            agent.planner = Plan()
        await agent.run(j)
        if path == "/books/19" and not legacy:
            assert not any(
                v in str(trace.calls) for v in labels + ["private@example.test"]
            )
            offer = next(
                x
                for x in trace.calls[1]["choices"].values()
                if x["kind"] == "compare_content"
            )
            assert offer["baseline"]["blocks"] == 2 and offer["baseline"][
                "emphasis"
            ] == [1]
            assert offer["baseline"]["times"] == 1
        assert all(m == "GET" for m, _, _ in calls)
        assert all(row["status"] in {"executed", "stop"} for row in j["steps"]), [
            (x.get("reason"), x["status"]) for x in j["steps"]
        ]
        if not legacy:
            second = j["steps"][1]
            assert second.get("action", {}).get("kind") in probe.KINDS, (
                second["before"],
                [o["kind"] for o in second["choices"]],
            )
            assert len(j["steps"]) == 3 and len(trace.calls) == 3
            assert j["batches"][0]["business_attempts"] == 1
            assert not pilot.summarize(j["steps"])
            assert any(a == "visitor" and p == path for _, a, p in calls)
            assert not any(
                v in str(second["sample_reads"])
                for v in labels + ["private@example.test"]
            )
        review["verify_pilot_inputs"](policy, d, j)
        return policy, d, j
    finally:
        await agent.tool.close()
        expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.mark.parametrize(
    ("path", "mode", "expected"),
    [
        ("/articles/", "original", "same"),
        ("/articles/", "different", "difference"),
        ("/articles/", "duplicate", "difference"),
        ("/articles/", "denied", "denied"),
        ("/api/items/", "original", "same"),
        ("/api/items/", "different", "difference"),
        ("/api/items/", "denied", "denied"),
        ("/api/items/", "unstable", "unstable"),
        ("/api/items/", "login", "unavailable"),
    ],
)
def test_sampled_read_paths(path, mode, expected):
    policy, _, j = asyncio.run(site(mode, path))
    row = j["steps"][1]
    assert row["after"]["sample"]["state"] == expected, row["sample_reads"]
    visits = row["sample_reads"]
    assert [r["actor"] for r in visits] == (
        ["writer", "reader", "reader", "writer"]
        if "api" in path
        else ["writer"] * 3 + ["reader"] * 3
    )
    if mode != "original":
        return
    for issue in (
        "actor",
        "status",
        "path",
        "reorder",
        "omit",
        "bad_state",
        "no_auth",
        "private",
        "change_record",
    ):
        trial = deepcopy(row)
        seen = trial["sample_reads"]
        if issue == "actor":
            seen[1]["actor"] = "anonymous"
        if issue == "status":
            seen[0]["status"] = 500
        if issue == "path":
            seen[1]["path"] = "/unseen/"
        if issue == "reorder":
            seen[0], seen[1] = seen[1], seen[0]
        if issue == "omit":
            seen.pop()
        if issue == "bad_state":
            trial["after"]["sample"]["state"] = "difference"
        if issue == "no_auth":
            trial.pop("authorization")
        if issue == "private":
            seen[0]["value"] = "private"
        if issue == "change_record":
            if "api" in path:
                seen[0]["observed"]["rows"] = 11
            else:
                seen[1]["observations"] = [digest("swapped")]
        with pytest.raises(ValueError):
            review["review_comparison"](policy, trial, set())
    old = deepcopy(policy)
    old.pop("sample_version")
    with pytest.raises(ValueError):
        review["review_comparison"](old, row, set())
    log = set()
    review["review_comparison"](policy, row, log)
    with pytest.raises(ValueError):
        review["review_comparison"](policy, row, log)


def test_no_ambient_permissions():
    policy, _, j = asyncio.run(site("original", "/articles/", legacy=True))
    assert not any(x["kind"] in probe.KINDS for x in j["steps"][1]["choices"])
    assert "sample_version" not in policy and "location_version" not in policy


@pytest.mark.parametrize(
    "raw",
    [
        '{"error":"x","data":[{"id":1,"name":"x"}]}',
        "{}",
        "[]",
        '[{"id":1}]',
        '[{"email":"private@example.test","token":"secret"}]',
        '{"items":[],"rows":[]}',
        '[{"title":null,"status":"ok"}]',
    ],
)
def test_no_private_or_unsupported_inference(raw):
    assert probe.parse(raw) is None


@pytest.mark.parametrize(
    "path",
    [
        "/api/delete/",
        "/api/me/",
        "/api/oauth/",
        "/api/activate/",
        "/billing/2/",
        "/topics//3",
        "/topics/1?key=x",
        "/posts/edit",
        "/topics/2#secret",
        "/topics/../stolen",
        "/api/orders/confirm",
    ],
)
def test_action_paths_not_readable(path):
    assert (
        not probe.link_allowed(path)
        and not probe.page_allowed(path, "compare_json")
        and not probe.page_allowed(path, "compare_pages")
    )


def test_ignore_nonunique_labels():
    assert not list(probe.page_pairs([["One", "/posts/1"], ["One", "/posts/2"]]))
    assert not list(probe.page_pairs([["Two", "/posts/1"], ["One", "/posts/1"]]))
    with pytest.raises(ValueError):
        probe.parse('{"id":1,"id":2,"title":"two"}')


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("original", "same"),
        ("style", "difference"),
        ("different", "difference"),
        ("denied", "denied"),
        ("unstable", "unstable"),
        ("login", "unavailable"),
    ],
)
def test_visible_fresh_sessions(mode, expected):
    policy, d, j = asyncio.run(site(mode, "/books/19"))
    row = j["steps"][1]
    assert row["action"]["kind"] == "compare_content"
    assert row["after"]["sample"]["state"] == expected
    assert [v["actor"] for v in row["sample_reads"]] == [
        "writer",
        "reader",
        "reader",
        "writer",
    ]
    if mode != "original":
        return
    for issue in (
        "duplicate",
        "short",
        "shift",
        "actor",
        "bad_type",
        "missing_version",
        "plaintext",
        "emphasis",
        "modify_prompt",
    ):
        altered = deepcopy(j)
        before = policy.copy()
        turn = altered["steps"][1]
        reads = turn["sample_reads"]
        data = reads[1]["observed"]
        if issue == "duplicate":
            data["blocks"][1]["text"] = data["blocks"][0]["text"]
        elif issue == "short":
            reads.pop()
        elif issue == "shift":
            data["blocks"].reverse()
        elif issue == "actor":
            reads[1]["actor"] = "anonymous"
        elif issue == "bad_type":
            data["blocks"][1]["time"] = 1
        elif issue == "missing_version":
            before.pop("visible_version")
        elif issue == "plaintext":
            data["heading"] = "Private data"
        elif issue == "emphasis":
            turn["after"]["sample"]["checks"][0]["layout"]["emphasis"].clear()
        else:
            turn["action"]["baseline"]["blocks"][0]["text"] = "0" * 64
        with pytest.raises(ValueError):
            review["verify_pilot_inputs"](before, d, altered)


def test_legacy_content_remains_unavailable():
    _, _, j = asyncio.run(site("original", "/books/19", legacy=True))
    assert not any(x["kind"] == "compare_content" for x in j["steps"][1]["choices"])


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/profile",
        "/items/123/delete",
        "/billing",
        "/keys/1",
        "/api/items/",
        "/messages?pwd=1",
        "/items/13/../5",
    ],
)
def test_no_content_replay_on_unapproved_views(path):
    assert not probe.page_allowed(path, "compare_content")
