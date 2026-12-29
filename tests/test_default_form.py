"""Guard the entire submitted native payload, including defaults and omitted controls."""

import asyncio
import json
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import default_form as df
from yanzhen.acceptanything import pilot
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
PAGE = "/lists/groups/new/"
FORM = """<form method="post">
<input type="hidden" name="_csrf" value="sealed-nonce">
<fieldset><label>Title <input name="title_en" maxlength="64"></label></fieldset>
<input type="text" name="capacity" value="50" required>
<input type="datetime-local" name="due_date">
<input type="checkbox" name="requires_confirmation">
<div role="tablist">
<input role="tab" type="radio" aria-selected="true" name="editor_mode" checked>
<input role="tab" type="radio" aria-selected="false" name="editor_mode">
</div>
<textarea name="body_en"></textarea>
<input type="text" name="background_color" required pattern="#[a-f0-9]{6}" value="#55cc11">
<button type="submit">Save</button>
</form>"""
FLOW = {
    "title": "添加分组",
    "steps": ["新建", "核对原始分组"],
    "expected": "保留已写入的分组",
    "counterexample": "原对象未找到",
    "roles": ["editor"],
    "preconditions": ["可见新建入口"],
}


async def attempt(body=FORM, *, submit=False, legacy=False):
    writes = []

    async def page(req):
        if req.method == "POST":
            writes.append(dict(await req.post()))
            raise web.HTTPFound("/lists/groups/29/")
        if req.path == "/":
            html = '<a href="' + PAGE + '">Add group</a>'
        elif req.path == PAGE:
            html = body
        elif writes and req.path == "/lists/groups/29/":
            html = "<h1>" + writes[-1]["title_en"] + "</h1>"
        else:
            raise web.HTTPNotFound()
        return web.Response(
            text="<!doctype html><body><main>" + html + "</main></body>",
            content_type="text/html",
        )

    app = web.Application()
    app.router.add_route("*", "/{other:.*}", page)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    target = Target(
        authorized=True,
        environment="test",
        name="临时界面",
        base_url=origin + "/",
        identities={"editor": {}},
    )
    bind(target, {"editor": {"role": "temporary-private-session"}})
    d = {"draft_version": 2, "blueprints": [{"id": "D", "refs": ["req"], "flow": FLOW}]}
    policy = pilot.mandate(d, target, detailed=True, pathways=True)
    if legacy:
        policy.pop("composer_version")
    ctl = pilot.Explorer(target, d, policy, None, lambda: None, lambda: None)
    try:
        p = await ctl.page()
        await p.goto(origin + PAGE)
        before, menu = await ctl.ui_snapshot()
        opts = [a for a in menu if a.get("composer") == 1]
        if not submit:
            return opts
        (act,) = opts
        choice = ctl.public([act])[0]
        row = {
            "action": choice,
            "choices": [choice],
            "move": {"choice": 1, "selections": []},
            "actor": "editor",
            "before": before,
        }
        try:
            await ctl.execute(p, act, row)
        except (ValueError, TimeoutError) as exc:
            row.update(status="blocked", error=type(exc).__name__)
        else:
            row.update(status="executed")
        return writes, policy, row
    finally:
        await ctl.tool.close()
        expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def test_real_post_and_recomputed_proof():
    writes, policy, row = asyncio.run(attempt(submit=True))
    review["review_structured_fields"](policy, row)
    assert row["status"] == "executed" and len(writes) == 1
    assert writes[0] == {
        "title_en": row["marker"],
        "_csrf": "sealed-nonce",
        "capacity": "50",
        "due_date": "",
        "editor_mode": "on",
        "body_en": "",
        "background_color": "#55cc11",
    }
    assert "sealed-nonce" not in json.dumps(row)
    assert row["http"] == 302 and row["form_proof"]["payload_checked"]
    for change in (
        "marker",
        "address",
        "legacy",
        "binding",
        "ordinal",
        "role",
        "number",
        "date",
        "colour",
        "tab",
        "field",
        "receipt",
        "extra",
    ):
        trial = deepcopy(row)
        opt = trial["action"]
        flags = policy.copy()
        if change == "marker":
            trial["marker"] = "qa-" + "d" * 16
        if change == "address":
            opt.update(path="/lists/other/new/")
        if change == "legacy":
            del flags["composer_version"]
        if change == "ordinal":
            trial["move"]["selections"] = [{"field": 1, "option": 1}]
        if change == "role":
            trial["actor"] = "reader"
        if change == "number":
            opt["inputs"][1]["value"] = "9001"
        if change == "date":
            opt["inputs"][2]["field"] = "payment_date"
        if change == "colour":
            opt["inputs"][-1]["value"] = "javascript"
        if change == "field":
            opt["inputs"][0]["field"] = "role"
        if change == "tab":
            opt["inputs"][3]["field"] = "publish"
        if change == "receipt":
            trial["structured_fields"]["values"].pop()
        if change == "extra":
            opt["inputs"].append({"field": "also", "required": False, "type": "blank"})
        if change != "binding":
            opt["shape"] = digest(
                {k: v for k, v in opt.items() if k not in ("shape", "slot")}
            )
            trial["structured_fields"]["shape"] = opt["shape"]
        else:
            opt["shape"] = "0" * 64
        with pytest.raises(ValueError):
            review["review_structured_fields"](flags, trial)


@pytest.mark.parametrize(
    "before,after",
    [
        ('<form method="post">', '<form method="post" action="/lists/update/">'),
        ('type="checkbox"', 'type="checkbox" checked'),
        ('type="checkbox"', 'type="checkbox" required'),
        ('name="capacity"', 'name="grant"'),
        ('name="capacity"', 'name="user_id"'),
        ('value="50"', 'value="1000000"'),
        ('name="body_en"', 'name="body_en" required'),
        ('name="body_en"', 'name="body_en" hidden'),
        ('name="title_en"', 'name="title_en" value="saved"'),
        ('role="tablist"', 'role="list"'),
        ('name="editor_mode" checked', 'name="editor_mode"'),
        ("#55cc11", "not-a-colour"),
        ("Save", "Send"),
        ('type="hidden"', 'type="file"'),
        ("_csrf", "id"),
        ('name="title_en"', 'name="name_0" type="password"'),
        ("</form>", '<input name="payment" value="yes"></form>'),
        ("</form>", '<input name="deadline" value="2022"></form>'),
    ],
)
def test_ineligible_controls_not_offered(before, after):
    assert not asyncio.run(attempt(FORM.replace(before, after)))


def test_no_silent_upgrade():
    assert not asyncio.run(attempt(legacy=True))


def test_mutation_before_click_blocks_dispatch():
    body = (
        FORM
        + """<script>document.querySelector('[name=title_en]').oninput=()=>{document.querySelector('[name=capacity]').value='48'}</script>"""
    )
    writes, _, row = asyncio.run(attempt(body, submit=True))
    assert not writes and row["status"] == "blocked" and "form_proof" not in row


def test_default_types_are_unambiguous():
    for field, value in [
        ("priority", "50"),
        ("count", "1e3"),
        ("format", "html"),
        ("revision", "1"),
        ("unit_price", "1"),
        ("default_duration", "0"),
        ("color", "rgba(1,2,3)"),
        ("toggle", "yes"),
    ]:
        assert df.composer_default(field, value) is None
