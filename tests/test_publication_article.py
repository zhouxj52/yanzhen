"""Isolated Chromium, ordinary stale subscriptions and revalidation. Model choice is a fixture."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import syndication as pub
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


async def observe(tmp_path, stale):
    posts, readers, requests = [], [], []
    app = web.Application()

    async def home(req):
        body = '<a href="/new">Add post</a>'
        for k in ["rss", "atom"]:
            body += f'<link rel="alternate" type="application/{k}+xml" href="/{k}">'
        for post in posts:
            body += f'<article><h2><a href="/posts/{post["title"]}#content">{post["title"]}</a></h2></article>'
        return web.Response(text=body, content_type="text/html")

    async def new(req):
        assert req.cookies["identity"] == "private_cookie_A"
        if req.method == "POST":
            posts.append(dict(await req.post()))
            raise web.HTTPSeeOther("/")
        return web.Response(
            text='<form method="post"><input name="title"><textarea name="body"></textarea><button type="submit">Publish</button></form>',
            content_type="text/html",
        )

    async def detail(req):
        readers.append(dict(req.cookies))
        post = posts[0]
        assert req.match_info["id"] == post["title"]
        # Non-stale feeds are paired with a deliberate wrong-detail case.
        body = post["body"] if stale else "unrelated content"
        return web.Response(
            text=f"<main><article><h2>{post['title']}</h2><p>{body}</p></article></main>",
            content_type="text/html",
        )

    async def feed(req):
        assert not req.cookies and not req.query
        force = req.headers.get("Cache-Control") == "no-cache"
        requests.append((req.path, force))
        if stale == "malformed" and posts:
            return web.Response(text="<rss>")
        data = posts if force or not stale else []
        titles = [f"<title>{post['title']}</title>" for post in data]
        if req.path == "/rss":
            output = (
                "<rss><channel>"
                + "".join(f"<item>{t}</item>" for t in titles)
                + "</channel></rss>"
            )
        else:
            output = (
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                + "".join(f"<entry>{t}</entry>" for t in titles)
                + "</feed>"
            )
        return web.Response(
            text=output,
            headers={"Age": "0" if force else "20", "ETag": '"/test"'},
            content_type="application/xml",
        )

    app.router.add_get("/", home)
    app.router.add_route("*", "/new", new)
    app.router.add_get("/posts/{id}", detail)
    app.router.add_get("/rss", feed)
    app.router.add_get("/atom", feed)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    base = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(base)
    target = Target(
        name="临时隔离部署",
        base_url=base + "/",
        environment="test",
        authorized=True,
        identities={"writer": {}},
    )
    bind(target, {"writer": {"identity": "private_cookie_A"}})

    async def complete(task, data, schema):
        assert task == "publication_plan" and len(data["options"]) == 1
        return schema(
            choice=1,
            title="公开订阅",
            counterexample="对照",
            rationale="新增内容",
            order=["rss", "atom"],
        )

    path = "test_plan.md"
    text = "- [ ] Create a new post.\n- [ ] Expected: RSS and Atom feeds show the new post."
    (tmp_path / path).write_text(text)
    scope = SimpleNamespace(
        report={"obligations": []},
        root=tmp_path,
        docs={path: text},
        refs=[(path, 2, text.splitlines()[1])],
    )
    s = {"automation": {}}
    job = SimpleNamespace(
        state=s,
        project={"source_sha256": "2" * 64},
        target=target,
        scope=scope,
        check_lease=lambda: None,
        flow_model=SimpleNamespace(calls=[], max_calls=0, complete=complete),
        gap=lambda *a, **k: None,
    )
    try:
        await pub.plan(job, lambda: None)
        sel = s["automation"]["publication"]["selection"]
        meta = {"status": "completed", "request_sent": True}
        p = {
            "target": target.model_dump(mode="json"),
            "project": job.project,
            "automation": s["automation"],
        }
        s.update(
            plan=p,
            digest=digest(p),
            approval={"approved": True, "digest": digest(p)},
            model={
                "calls": [
                    {
                        "task": "publication_plan",
                        "status": "completed",
                        "runtime": {"framework": "openjiuwen"},
                        "underlying_call": meta,
                    }
                ]
            },
            design_review=[
                {"metadata": meta, "unvalidated_model_candidate": sel.copy()}
            ],
        )
        await pub.run(job, lambda: None)
        r = s["publication_result"]
        assert len(posts) == 1 and readers == [{}, {}], r
        if stale == "malformed":
            assert requests == [("/rss", False), ("/atom", False), ("/rss", False)]
            return s
        assert requests == [("/rss", False), ("/atom", False)] * 3 + (
            [("/rss", True), ("/atom", True)] if stale else []
        )
        return s
    finally:
        expire(target.id)
        MANAGED_ORIGINS.discard(base)
        await runner.cleanup()


@pytest.mark.parametrize("stale", [True, False, "malformed"])
def test_reader_independent_of_feed(tmp_path, monkeypatch, stale):
    monkeypatch.setattr(
        pub,
        "asyncio",
        SimpleNamespace(
            current_task=asyncio.current_task,
            CancelledError=asyncio.CancelledError,
            timeout=asyncio.timeout,
            wait_for=asyncio.wait_for,
            sleep=lambda _: asyncio.sleep(0),
        ),
    )
    s = asyncio.run(observe(tmp_path, stale))
    r = s["publication_result"]
    if stale == "malformed":
        assert r["verdict"] == "blocked" and r["article"]["state"] == "reobserved"
        review["verify_publication"](s, s["plan"])
        return
    assert r["verdict"] == ("review" if stale else "pass")
    assert r["article"]["state"] == ("reobserved" if stale else "review")
    review["verify_publication"](s, s["plan"])
    if not stale:
        return
    assert [x["matched"] for x in r["revalidation"]] == [1, 1]
    for key, value in [
        ("session", r["article"]["observations"][1]["session"]),
        ("objects", [[1, 0], [0, 1]]),
        ("path_digest", "0" * 64),
        ("detail_negative", 1),
        ("actor", "writer"),
    ]:
        broken = deepcopy(s)
        broken["publication_result"]["article"]["observations"][2][key] = value
        with pytest.raises(ValueError):
            review["verify_publication"](broken, s["plan"])
    for key in ("payload", "verdict", "diagnostic", "missing"):
        broken = deepcopy(s)
        row = broken["publication_result"]
        if key == "payload":
            row["write"]["payload_digest"] = "0" * 64
        if key == "verdict":
            row["verdict"] = "pass"
        if key == "diagnostic":
            row["revalidation"][0]["path"] = "/other"
        if key == "missing":
            del row["article"]
        with pytest.raises(ValueError):
            review["verify_publication"](broken, s["plan"])
