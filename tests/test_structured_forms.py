"""A browser, a guarded real POST and two independent cookie jars. No model API."""

import asyncio
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import pilot
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")

FORM = """<form method="post" action="/entries" enctype="ENC">
<input type="hidden" name="_csrf" value="form-private">
<label>标题 <input name="title" required></label>
<select name="category" required>
<option value="">Choose</option>
<option value="small-private">Sample label</option>
<option value="second-private">Another label</option></select>
<select name="priority"><option value="1">Low</option><option selected value="2">High</option></select>
<textarea required name="description"></textarea>
<input required type="number" min="5" max="12" name="duration">
<input name="notes"><input type="checkbox" name="highlight">
<button type="submit">Create item</button></form>"""
FLOW = {
    "title": "新增并复查条目",
    "steps": ["创建条目", "在另一个用户的会话确认"],
    "roles": ["writer", "reader"],
    "expected": "读者看到条目",
    "preconditions": ["有可选分类"],
    "counterexample": "不出现在其他分类",
}


def choices():
    return [{"field": 2, "option": 2}]


async def site(
    *, script="", extra="", mime="application/x-www-form-urlencoded", replace=None
):
    writes = []

    async def route(req):
        if req.path == "/":
            html = '<a href="/entries/new">Create</a>'
        elif req.path == "/entries/new":
            body = FORM.replace("ENC", mime)
            if replace:
                body = body.replace(*replace)
            html = body.replace("</form>", extra + "</form>") + script
        elif req.method == "POST":
            data = await req.post()
            writes.append((req.cookies.get("role"), dict(data)))
            raise web.HTTPSeeOther("/entries/" + data["title"])
        elif writes and req.path == "/entries/" + writes[0][1]["title"]:
            html = "<article><h2>" + writes[0][1]["title"] + "</h2></article>"
        else:
            raise web.HTTPNotFound()
        return web.Response(
            text="<html><body><main>" + html + "</main></body></html>",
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
        name="独立部署",
        base_url=origin + "/",
        identities={"writer": {}, "reader": {}},
        environment="test",
        authorized=True,
    )
    bind(target, {"writer": {"role": "author"}, "reader": {"role": "other"}})
    d = {"draft_version": 2, "blueprints": [{"id": "D", "refs": ["req"], "flow": FLOW}]}
    policy = pilot.mandate(d, target, detailed=True)

    class Trace:
        def __init__(self):
            self.calls = []
            self.max_calls = 0

        async def complete(self, task, data, schema):
            assert schema == pilot.FormDecision
            self.calls.append(data)
            step = len(self.calls)
            index = next(
                (
                    int(k)
                    for k, v in data["choices"].items()
                    if (step == 1 and v.get("path") == "/entries/new")
                    or (step == 2 and v.get("source") == "structured_form")
                    or (
                        step == 3
                        and v.get("kind") == "switch"
                        and v["actor"] == "reader"
                    )
                    or (step == 4 and v.get("source") == "created_record")
                ),
                0,
            )
            return schema(
                goal=1,
                choice=index,
                purpose="核对应有的分类",
                evidence="读取当前控件",
                selections=choices() if step == 2 and index else [],
                alternatives=[],
                defer=[],
                state="continue" if index else "missing_entry",
                next_requirement="继续核对类别",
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
        if extra or replace:
            page = await agent.page()
            await page.goto(origin + "/entries/new")
            before, menu = await agent.ui_snapshot()
            assert before["path"] == "/entries/new"
            return [x for x in menu if x["kind"] == "create"]
        await agent.run(j)
        verify["verify_pilot_inputs"](policy, d, j)
        for i, row in enumerate(j["steps"]):
            verify["review_form_options"](policy, row, {})
            verify["review_related_records"](policy, row, j["steps"][:i])
        return policy, j, writes
    finally:
        await agent.tool.close()
        expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.mark.parametrize(
    "mime", ["application/x-www-form-urlencoded", "multipart/form-data"]
)
def test_browser_chosen_fields_and_new_reader(mime):
    assert strict_schema(pilot.FormDecision)
    policy, j, writes = asyncio.run(site(mime=mime))
    row = j["steps"][1]
    assert row["status"] == "executed", (
        row.get("reason"),
        str(row.get("choices"))[:186],
    )
    assert row["http"] == 303 and row["form_proof"]["payload_checked"]
    ((actor, data),) = writes
    assert actor == "author"
    assert data == {
        "_csrf": "form-private",
        "title": row["marker"],
        "description": "d-" + row["marker"][3:],
        "duration": "5",
        "notes": "",
        "category": "second-private",
        "priority": "2",
    }
    assert all(s not in str(j) for s in ["-private", "Sample label", "Another label"])
    assert j["steps"][3]["record_read"]["state"] == "observed"
    assert j["steps"][3]["actor"] == "reader" and j["steps"][3]["http"] == 200
    assert row["structured_fields"]["picks"] == [
        {"field": 2, "option": 2, "via": "model"},
        {"field": 3, "option": 2, "via": "default"},
    ]
    for change in [
        "actor",
        "ordinal",
        "duplicate",
        "wrong_field",
        "value",
        "source",
        "shape",
        "remove",
        "receipt",
    ]:
        r = deepcopy(row)
        if change == "actor":
            r["actor"] = "reader"
        if change == "ordinal":
            r["move"]["selections"][0]["option"] = 1
        if change == "duplicate":
            r["move"]["selections"] *= 2
        if change == "wrong_field":
            r["move"]["selections"][0]["field"] = 5
        if change == "value":
            r["structured_fields"]["values"][2] = digest("fake")
        if change == "source":
            r["action"]["source"] = "manual"
        if change == "shape":
            r["action"]["inputs"][1]["count"] += 1
        if change == "remove":
            r.pop("structured_fields")
        if change == "receipt":
            r["form_proof"]["payload_checked"] = False
        with pytest.raises(ValueError):
            verify["review_form_options"](policy, r, {})


@pytest.mark.parametrize(
    "code",
    [
        "e.target.elements.category.value='small-private'",
        "e.target.elements.notes.value='unapproved'",
        "e.target.action='/elsewhere'",
        "const i=document.createElement('input');i.name='extra';e.target.appendChild(i)",
    ],
)
def test_browser_changed_before_post(code):
    _policy, j, writes = asyncio.run(
        site(
            script="<script>document.addEventListener('submit',e=>{"
            + code
            + "})</script>"
        )
    )
    row = j["steps"][1]
    assert not writes and row["status"] == "blocked" and row.get("write_unconfirmed")
    assert "structured_fields" not in row and "form_proof" not in row
    assert not any(x["kind"] == "create" for x in j["steps"][2]["choices"])


@pytest.mark.parametrize(
    "extra",
    [
        '<input type="hidden" name="account" value="1">',
        '<input name="name" type="file">',
        '<select name="role" required><option value="1">A</option></select>',
        '<input type="checkbox" name="ok" checked>',
        '<input type="email" name="reply">',
        '<button type="submit">Invite</button>',
        '<input type="password" name="pass">',
        '<input required name="title">',
        '<input type="hidden" name="csrf" value="duplicate">',
    ],
)
def test_reject_unsupported_form_without_fallback(extra):
    assert not asyncio.run(site(extra=extra))


@pytest.mark.parametrize(
    "replace",
    [
        ('action="/entries"', 'action="/unrelated"'),
        ('name="title"', 'name="title" value="not blank"'),
        ('min="5"', 'min="5000"'),
        ('method="post"', 'method="post" novalidate'),
        ("second-private", "small-private"),
        ('name="category"', 'name="user_type"'),
        ("Create item", "Publish item"),
        ("Create item", "Create user"),
    ],
)
def test_reject_other_action_or_unavailable_control(replace):
    assert not asyncio.run(site(replace=replace))
