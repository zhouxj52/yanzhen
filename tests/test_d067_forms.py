"""Synthetic choices; real Chromium form serialization and HTTP interception."""

import asyncio
from copy import deepcopy
import json
import runpy
from types import SimpleNamespace

from aiohttp import web
import pytest

from yanzhen.acceptanything import blank_forms as forms, pilot, role_contract as rc
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire


review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
MIME = "application/x-www-form-urlencoded"
MULTI = "multipart/form-data"


def request(body, mime=MIME):
    return SimpleNamespace(
        headers={"content-type": mime},
        post_data_buffer=body,
        is_navigation_request=lambda: True,
    )


def test_replay_requires_exact_payload_and_no_files():
    good = b"csrf=one&name=temporary&content="
    pairs = [("name", "temporary"), ("csrf", "one"), ("content", "")]
    assert forms.matches(request(good), MIME, pairs)
    for bad in [
        b"",
        None,
        good + b"&owner=2",
        good + b"&name=temporary",
        good.replace(b"one", b"two"),
        good.replace(b"temporary", b""),
        good + b"&",
    ]:
        assert not forms.matches(request(bad), MIME, pairs)
    assert not forms.matches(request(good, "text/plain"), MIME, pairs)
    mime = MULTI + "; boundary=aa-bb"
    data = b'--aa-bb\r\nContent-Disposition: form-data; name="cover"; filename=""\r\nContent-Type: application/octet-stream\r\n\r\n\r\n--aa-bb--\r\n'
    assert forms.matches(request(data, mime), MULTI, [("cover", "")])
    for bad in (
        data.replace(b'""', b'"name"'),
        data.replace(b"\r\n\r\n\r\n", b"\r\n\r\nx\r\n"),
        data[:-9],
        data + b"x",
    ):
        assert not forms.matches(request(bad, mime), MULTI, [("cover", "")])


async def exercise(encoding, tamper=False):
    app = web.Application()
    writes = []

    async def handle(req):
        if req.method == "POST":
            incoming = await req.post()
            assert incoming["csrf"] == "protected-value"
            assert incoming["description_html"] == "<p></p>"
            writes.append(incoming["name"])
            raise web.HTTPSeeOther("/home")
        html = """
        <form action="/search"><input name="term"><button>Find</button><button>View All</button></form>
        <form action="/log" method="post">
           <select name="entry[category]" required><option value="">Choose</option></select>
           <select name="entry[priority]" required><option value="">Choose</option>
             <option value="hidden-data">Confidential</option></select>
           <button>Save</button>
        </form>"""
        if req.path == "/create-board":
            html += f"""<form enctype="{encoding}" action="/boards" method="post">
              <input name="csrf" type="hidden" value="protected-value"/>
              <input name="name" required>
              <textarea name="description_html">&lt;p&gt;&lt;/p&gt;</textarea>
              <input name="cover" type="file">
              <input name="erase" value="1" type="hidden" disabled>
              <input name="default_group_id" type="hidden" value="">
              <button type="button">Cancel</button>
              <button>Save Board</button></form>"""
            if tamper:
                html += """<script>
                document.forms[2].onsubmit=()=>{
                const field=document.createElement('input');
                field.name="override"; field.value="extra";
                document.forms[2].appendChild(field);
                };</script>"""
        if writes:
            mark = writes[0]
            html += f'<aside><a href="/boards/1"><h4>{mark}</h4></a></aside>'
            html += f'<a href="/boards/1?q=xx"><h4>{mark}</h4></a>'
            html += f'<a href="https://example.net/boards/1"><h4>{mark}</h4></a>'
            if req.query.get("term", "") in mark:
                html += f'<div><a href="/boards/1"><div><h4><span>{mark}</span></h4></div></a></div>'
        return web.Response(text=html, content_type="text/html")

    app.router.add_route("*", "/{path:.*}", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    server = web.TCPSite(runner, "127.0.0.1", 0)
    await server.start()
    base = "http://127.0.0.1:" + str(runner.addresses[0][1])
    MANAGED_ORIGINS.add(base)
    target = Target(
        name="临时隔离部署",
        base_url=base + "/",
        authorized=True,
        environment="test",
        identities={"writer": {}},
    )
    bind(target, {"writer": {"identity": "test"}})
    scope = {"obligations": []}
    policy = pilot.mandate(scope, target, detailed=True)
    exp = pilot.Explorer(target, scope, policy, None, lambda: None, lambda: None)
    try:
        page = await exp.page()
        await page.goto(base + "/create-board")
        before, menu = await exp.ui_snapshot()
        assert before["prerequisites"] == [
            dict(field="category", available=0),
            dict(field="priority", available=1),
        ]
        create = next(x for x in menu if x.get("source") == "blank_form")
        row = dict(
            before=before,
            actor=exp.actor,
            choices=exp.public(menu),
            action=exp.public([create])[0],
            status="executed",
        )
        if tamper:
            with pytest.raises(Exception):
                async with asyncio.timeout(2):
                    await exp.execute(page, create, row)
            assert not writes and not exp.tool.form_sent
            assert any("授权不一致" in x for x in exp.tool.blocks)
            assert exp.tool.form_payload_guard is None and not exp.tool.allow_mutations
            return
        await exp.execute(page, create, row)
        assert writes == [row["marker"]]
        assert exp.tool.form_payload_guard is None and not exp.tool.allow_mutations
        await page.reload()
        row["after"], menu = await exp.ui_snapshot()
        assert row["after"]["counts"] == dict(R1=1)
        assert row["after"]["linked_records"] == dict(R1=[digest("/boards/1")])
        assert all(
            x not in json.dumps(row)
            for x in ("protected-value", "Confidential", "hidden-data", "input[name")
        )
        check = review["review_form_options"]
        check(policy, row, {})
        for fn in [
            lambda r: r["form_proof"].update(path="/other"),
            lambda r: r.pop("form_proof"),
            lambda r: r["form_proof"].update(payload_checked=1),
            lambda r: r["after"]["counts"].update(R1=3),
            lambda r: r["before"]["prerequisites"][0].update(value="leak"),
            lambda r: r["choices"].append(dict(r["action"], edit="#id")),
        ]:
            changed = deepcopy(row)
            fn(changed)
            with pytest.raises((KeyError, ValueError)):
                check(policy, changed, {})
        with pytest.raises(ValueError):
            check({}, row, {})
        before = row["after"]
        for slot, count in (("R1", 1), ("absent", 0), ("clear", 1)):
            act = next(
                x
                for x in menu
                if x.get("slot") == slot and x.get("source") == "simple_query"
            )
            query = dict(
                actor=exp.actor,
                before=before,
                action=act,
                choices=exp.public(menu),
                status="executed",
            )
            await exp.execute(page, act, query)
            before, menu = await exp.ui_snapshot()
            query["after"] = before
            assert before["counts"] == dict(R1=count)
            check(policy, query, exp.markers)
            query["query"] = "changed"
            with pytest.raises(ValueError):
                check(policy, query, exp.markers)
        assert writes == [row["marker"]]
    finally:
        await exp.tool.close()
        expire(target.id)
        MANAGED_ORIGINS.discard(base)
        await runner.cleanup()


@pytest.mark.parametrize("mime", [MIME, MULTI])
@pytest.mark.parametrize("tamper", [False, True])
def test_browser_does_not_send_changed_payload(mime, tamper):
    asyncio.run(exercise(mime, tamper))


def test_route_history_does_not_extend_authority():
    steps = [
        dict(
            call=i,
            status="executed",
            actor="writer",
            action=dict(kind="open", path="/untrusted"),
            after=dict(
                path="/page/" + str(i),
                counts={},
                scene=dict(headings=["Page"], forms=i),
                prerequisites=[],
            ),
        )
        for i in range(50)
    ]
    steps.extend([dict(steps[-1], call=51), dict(steps[-2], status="blocked", call=52)])
    projected = pilot.route_history(steps)
    assert len(projected) == 12 and projected[0]["call"] == 51
    assert projected == review["review_route_history"](
        steps
    ) and "/untrusted" not in str(projected)
    assert [
        g["id"]
        for batch in pilot.chunks(dict(id=i, title="文字" * 100) for i in range(3500))
        for g in batch
    ] == list(range(3500))


def test_member_scope_is_positive_only_and_document_bound():
    add = dict(
        path="manual.md",
        line=8,
        end=8,
        quote="Add the member to this board.",
        sha256="a" * 64,
    )
    read = dict(add, line=10, end=10, quote="The new member can view the board.")
    c = dict(role_number=1, read_ref=2, boundary_ref=1)
    for field, expected in (
        ({}, True),
        (dict(quote="The new member can view the board settings."), False),
        (dict(quote="The new member cannot view the board."), False),
        (dict(quote="You can read the board."), False),
        (dict(quote="The new member can now view the board."), True),
        (dict(quote="The new member can read the card."), False),
        (dict(path="note.md"), False),
        (dict(sha256="b" * 64), False),
        (dict(line=7), False),
        (dict(line=77), False),
    ):
        o = dict(path="/api/boards", refs=[add, dict(read, **field)])
        value = rc.member_read_basis(o, SimpleNamespace(**c))
        assert bool(value) == expected and review["member_read_basis"](o, c) == value
        if value:
            assert value["control"] == "observed_only" and value["basis"] == digest(
                o["refs"]
            )
