"""Guard the entire submitted native payload, including defaults and omitted controls."""

import asyncio
import json
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import default_form as df
from yanzhen.acceptanything import pilot, row_readback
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


async def attempt(body=FORM, *, submit=False, legacy=False, listing=None):
    writes, sessions = [], []

    async def page(req):
        if req.method == "POST":
            writes.append(dict(await req.post()))
            if listing:
                raise web.HTTPSeeOther("/lists/groups/")
            raise web.HTTPFound("/lists/groups/29/")
        if req.path == "/":
            html = '<a href="' + PAGE + '">Add group</a>'
        elif req.path == PAGE:
            html = body
        elif writes and req.path == "/lists/groups/":
            sessions.append(req.cookies.get("page_seen"))
            title = writes[-1]["title_en"]
            row = "<tr><td><a href='/lists/groups/29/'>" + title + "</a></td></tr>"
            if listing == "stale" and len(sessions) >= 3:
                row = ""
            if listing == "duplicate":
                row += row
            if listing == "login" and len(sessions) > 1:
                row = "<input type=password>"
            if listing == "flash" and len(sessions) > 1:
                row = "<div role=alert>" + title + "</div>"
            if listing == "redirect" and len(sessions) > 1:
                raise web.HTTPFound("/lists/groups/29/")
            if listing == "denied" and len(sessions) > 1:
                raise web.HTTPForbidden()
            response = web.Response(
                text="<main><table><tbody>" + row + "</tbody></table></main>",
                content_type="text/html",
            )
            response.set_cookie("page_seen", "1")
            return response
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
        policy.pop("row_fields_version")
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
            if listing:
                row["authorization"] = digest(["test", choice])
                row["call"] = 3
                row["after"], _ = await ctl.ui_snapshot()
                await row_readback.witness(ctl, row, p)
                return writes, policy, row, sessions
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


@pytest.fixture(scope="module")
def listed_write():
    return asyncio.run(attempt(submit=True, listing="normal"))


def test_persisted_row_in_two_fresh_browsers(listed_write):
    writes, policy, row, sessions = listed_write
    assert len(writes) == 1 and sessions == [None, None, None]
    assert row_readback.list_confirmed(row), row
    review["review_list"](policy, row, [])
    assert (
        pilot.form_feedback.submission_phase(row)
        == review["submission_phase"](row)
        == "fresh_read"
    )
    assert not list(row_readback.list_options([row], "editor"))
    (option,) = row_readback.list_options([row], "reviewer")
    peer = {
        "actor": "reviewer",
        "choices": [option],
        "action": option,
        "status": "executed",
        "http": 200,
        "after": {"actor": "reviewer", "path": "/lists/groups/"},
    }
    proof = peer["after"]["list_read"] = {
        "actor": "reviewer",
        "path": option["path"],
        "slot": option["ref"],
        "marker": digest(row["marker"]),
        "control": digest("qa-1234567812345678"),
        "rows": 1,
        "visible": [1, 0],
        "matches": [1, 0],
        "outcome": "seen",
        "fields": [{"field": "capacity", "state": "unaligned"}],
    }
    review["review_list"](policy, peer, [row])
    for patch in [
        {"actor": "editor"},
        {"http": 302},
        {"after": {"path": "/other/"}},
        {"after": dict(peer["after"], identity_prompt=True)},
        {"after": dict(peer["after"], view_id=5)},
        {
            "after": dict(
                peer["after"],
                list_read=dict(proof, control=row["list_probe"]["control"]),
            )
        },
        {"after": dict(peer["after"], list_read=dict(proof, matches=[0, 0]))},
        {"after": dict(peer["after"], list_read=dict(proof, actor="editor"))},
    ]:
        with pytest.raises(ValueError):
            review["review_list"](policy, {**peer, **patch}, [row])
    with pytest.raises(ValueError):
        review["review_list"](policy, peer, [])
    with pytest.raises(ValueError):
        review["review_list"]({}, row, [])


@pytest.mark.parametrize(
    "mode", ["flash", "duplicate", "stale", "login", "denied", "redirect"]
)
def test_index_without_stable_unique_match(mode):
    writes, policy, row, sessions = asyncio.run(attempt(submit=True, listing=mode))
    assert len(writes) == 1 and sessions == [None] * (3 if mode == "stale" else 2)
    assert not row_readback.list_confirmed(row)
    assert row["list_probe"]["reads"][-1]["outcome"] != "seen"
    assert (
        pilot.form_feedback.submission_phase(row)
        == review["submission_phase"](row)
        == "echo"
    )
    review["review_list"](policy, row, [])


@pytest.mark.parametrize(
    "change",
    [
        "no_probe",
        "context",
        "count",
        "control",
        "actor",
        "path",
        "status",
        "visible",
        "incomplete",
        "wrong_form",
        "unrelated",
        "echo",
        "body",
        "source",
    ],
)
def test_resealed_claims_are_checked_independently(listed_write, change):
    _, policy, original, _ = listed_write
    row = deepcopy(original)
    rec = row["list_probe"]
    a, b = rec["reads"]
    if change == "no_probe":
        del row["list_probe"]
    if change == "context":
        b["context"] = a["context"]
    if change == "count":
        b["matches"][0] = True
    if change == "control":
        b["matches"][1] = 1
    if change == "actor":
        b["actor"] = "manager"
    if change == "path":
        b["path"] = "/another/"
    if change == "status":
        b["status"] = 201
    if change == "visible":
        a["visible"][0] = 2
    if change == "incomplete":
        rec["reads"].pop()
    if change == "wrong_form":
        row["form_proof"]["marker_sha256"] = digest("substitute")
    if change == "unrelated":
        row["collection_return"] = rec["path"] = "/another/"
    if change == "echo":
        rec["control"] = rec["marker"]
    if change == "body":
        rec["reads"][1]["text"] = "plaintext"
    if change == "source":
        row["action"]["source"] = "other"
    rec["chain"] = row_readback.list_binding(row, rec)
    assert not row_readback.list_confirmed(row)
    with pytest.raises(ValueError):
        review["review_list"](policy, row, [])


@pytest.mark.parametrize(
    "path",
    [
        "/lists/",
        "/lists/groups/private",
        "/lists/groups/?q=a",
        "/lists/groups/?",
        "//lists/groups",
        "/lists/groups/123/",
        "/lists/%67roups/",
        "/lists/groups/../groups/",
        "/lists/groups/#x",
        "https://example.org/lists/groups/",
    ],
)
def test_only_the_original_collection_is_a_read_target(path):
    act = {"source": "blank_form", "kind": "create", "path": PAGE}
    for test in (review["list_path"], row_readback.list_path):
        assert test(act, "/lists/groups/") and not test(act, path)
        assert not test(dict(act, path="/account/groups/new/"), "/account/groups/")
