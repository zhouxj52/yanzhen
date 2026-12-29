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
    *,
    script="",
    profile=False,
    extra="",
    mime="application/x-www-form-urlencoded",
    replace=None,
    redirect=None,
    mode="",
    gets=None,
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
            if mode in ("invalid", "unconfirmed", "echo"):
                html = FORM.replace("ENC", mime)
                if mode == "invalid":
                    html = html.replace(
                        'name="title"', 'name="title" aria-invalid="true"'
                    )
                    html = html.replace(
                        "</form>",
                        '<ul class="errorlist"><li>secret-content</li></ul></form>',
                    )
                if mode == "echo":
                    html = "<h2>" + data["title"] + "</h2>" + html
            else:
                raise web.HTTPSeeOther(redirect or "/entries/" + data["title"])
        elif writes and req.path == (redirect or "/entries/" + writes[0][1]["title"]):
            if gets is not None:
                gets.append(req.cookies.get("role"))
            title = writes[0][1]["title"]
            html = "<article><h2>" + title + "</h2></article>"
            if mode.startswith("rows"):
                html = f"<main><ul><li>{title}</li></ul></main>"
                if (mode == "rows-echo" and len(gets) == 4) or (
                    mode == "rows-late" and len(gets) == 5
                ):
                    html = f'<main><p class="toast">{title}</p></main>'
            if mode == "duplicate":
                html += html
            if mode == "stale" and len(gets) > 1:
                html = "<h2>Different object</h2>"
            if mode == "unavailable" and len(gets) > 1:
                raise web.HTTPServiceUnavailable()
            if mode == "denied" and len(gets) > 1:
                raise web.HTTPForbidden()
            if mode == "login":
                html += "<input type=password>"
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
    if mode in ("invalid", "unconfirmed", "echo"):
        d["blueprints"].append({"id": "D2", "refs": ["req2"], "flow": FLOW})
    policy = pilot.mandate(d, target, detailed=True, pathways=profile)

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
                    or (
                        step == 4
                        and v.get("source")
                        == (
                            "created_list"
                            if mode.startswith("rows")
                            else "created_record"
                        )
                    )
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
            if profile:
                return before, menu
            return [x for x in menu if x["kind"] == "create"]
        if mode.startswith("rows"):

            class NoAdvice:
                async def begin(self, group, journal):
                    return None

                async def close_batch(self, *args):
                    pass

            agent.planner = NoAdvice()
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


def test_direct_numeric_redirect_needs_two_independent_witnesses():
    visits = []
    policy, j, writes = asyncio.run(site(redirect="/entries/42", gets=visits))
    # Redirect, two clean owner reads, one model-selected peer read and its independent replay.
    assert j["replays"] and j["replays"][0]["edge"]["reader"] == "reader"
    assert len(writes) == 1 and visits == [
        "author",
        "author",
        "author",
        "other",
        "other",
    ], (
        visits,
        j["steps"][1].get("reason"),
    )
    row = j["steps"][1]
    assert row["redirect_path"] == "/entries/42" and len(row["location_reads"]) == 2
    assert j["steps"][3]["record_read"]["state"] == "observed"
    for field in [
        "actor",
        "path",
        "status",
        "matches",
        "outcome",
        "observations",
        "missing",
        "redirect",
        "control",
    ]:
        wrong = deepcopy(row)
        if field == "missing":
            wrong["location_reads"].pop()
        elif field == "redirect":
            wrong["redirect_path"] = "/other/42"
        elif field == "control":
            wrong["location_control"] = digest(row["marker"])
        else:
            wrong["location_reads"][0][field] = {
                "actor": "reader",
                "path": "/entries/43",
                "status": 403,
                "matches": [True, False],
                "outcome": "difference",
                "observations": ["1" * 64],
            }[field]
        with pytest.raises((KeyError, ValueError)):
            verify["review_related_records"](
                policy, j["steps"][3], [j["steps"][0], wrong, j["steps"][2]]
            )


@pytest.mark.parametrize(
    "mode", ["duplicate", "stale", "unavailable", "denied", "login"]
)
def test_ambiguous_or_incomplete_read_never_becomes_peer_permission(mode):
    visits = []
    policy, j, writes = asyncio.run(
        site(redirect="/entries/42", gets=visits, mode=mode)
    )
    row = j["steps"][1]
    assert len(writes) == 1 and visits and "other" not in visits
    assert not verify["review_location"](policy, row)
    assert all(
        o.get("source") != "created_record" for r in j["steps"] for o in r["choices"]
    )


@pytest.mark.parametrize(
    "path",
    [
        "/entries/0",
        "/entries/42/edit",
        "/accounts/42",
        "/entries/42?return=1",
        "/entries/42#frag",
        "/entries/42.json",
        "/entries/-12",
        "/other/1",
        "/entries//42",
        "/entries/delete/1",
        "/entries/./42",
        "/entries/2/42",
    ],
)
def test_redirect_cannot_choose_an_unrelated_record(path):
    from yanzhen.acceptanything.record_location import eligible

    assert not eligible(
        {"kind": "create", "source": "structured_form", "path": "/entries"}, path
    )


@pytest.mark.parametrize(
    ("mode", "phase"),
    [("invalid", "form_feedback"), ("unconfirmed", "awaiting_read"), ("echo", "echo")],
)
def test_http_success_is_not_a_fresh_read_or_second_write_authorization(mode, phase):
    policy, j, writes = asyncio.run(site(mode=mode))
    assert len(writes) == 1 and "secret-content" not in repr(j)
    row = j["steps"][1]
    assert row["http"] == 200 and row["status"] == "executed"
    assert pilot.form_feedback.submission_phase(row) == phase
    assert verify["submission_phase"](row) == phase
    assert row["before"]["form_signals"] == [
        {
            "fields": 7,
            "required": 4,
            "missing": 4,
            "unavailable": 0,
            "messages": 0,
            "flagged": 0,
        }
    ]
    signal = row["after"]["form_signals"][0]
    assert signal["flagged"] == signal["messages"] == int(mode == "invalid")
    nxt = j["steps"][2]
    assert all(v.get("kind") != "create" for v in nxt["choices"])
    assert nxt["progress"]["submissions"][0]["state"] == phase
    for corrupt in ["state", "extra", "field", "repeat"]:
        bad = deepcopy(nxt)
        if corrupt == "state":
            bad["progress"]["submissions"][0]["state"] = "fresh_read"
        elif corrupt == "repeat":
            bad["choices"].append(dict(row["action"], path=row["action"]["path"] + "/"))
        elif corrupt == "field":
            bad["before"]["form_signals"][0]["fields"] = False
        else:
            bad["before"]["form_signals"][0]["error"] = "sensitive"
        with pytest.raises((ValueError, AssertionError)):
            verify["review_feedback"](
                policy, bad, verify["form_submissions"]([row]), {row["action"]["path"]}
            )


def test_no_submit_feedback_on_unverified_receipt():
    policy, j, _ = asyncio.run(site(redirect="/entries/1337", gets=[]))
    r = j["steps"][1]
    assert (
        pilot.form_feedback.submission_phase(r)
        == verify["submission_phase"](r)
        == "fresh_read"
    )
    for change in (
        {"location_reads": r["location_reads"][:1]},
        {"redirect_path": "/other"},
        {"location_control": digest(r["marker"])},
        {"actor": "stranger"},
        {"http": 200},
        {"form_proof": {}},
        {"status": "blocked"},
    ):
        assert pilot.form_feedback.submission_phase(dict(r, **change)) != "fresh_read"
    legacy = dict(policy)
    legacy.pop("submission_version")
    with pytest.raises((ValueError, AssertionError)):
        verify["review_feedback"](legacy, r, [], set())


def test_new_row_offered_to_peer_and_independently_replayed():
    visits = []
    policy, j, writes = asyncio.run(
        site(mode="rows", redirect="/entries", gets=visits, profile=True)
    )
    assert len(writes) == 1
    assert visits == ["author", "author", "author", "other", "other"], (
        visits,
        [(r.get("reason"), r.get("status")) for r in j["steps"]],
    )
    assert policy["row_version"] == 1
    assert j["steps"][3]["action"]["source"] == "created_list"
    assert j["replays"][0]["edge"]["reader"] == "reader"
    assert j["replays"][0]["edge"]["cross_session"] is True
    assert j["replays"][0]["state"] == "reobserved"
    j["readbacks"] = pilot.summarize(j["steps"])
    verify["verify_replays"](j)
    control = j["steps"][3]["after"]["list_read"]["control"]
    obs = j["replays"][0]["observations"][0]["list_read"]
    assert control != obs["control"]
    obs["matches"] = [0, 0]
    with pytest.raises(ValueError):
        verify["verify_replays"](j)


@pytest.mark.parametrize("mode", ["rows-echo", "rows-late"])
def test_peer_echo_is_not_a_row(mode):
    visits = []
    _, j, writes = asyncio.run(
        site(mode=mode, redirect="/entries", gets=visits, profile=True)
    )
    assert len(writes) == 1
    j["readbacks"] = pilot.summarize(j["steps"])
    verify["verify_replays"](j)
    if mode == "rows-echo":
        assert j["steps"][3]["after"]["counts"] == {"R1": 1}
        assert not j["readbacks"] and not j["replays"]
    else:
        assert j["replays"][0]["state"] == "review"
        j["replays"][0]["state"] = "reobserved"
        with pytest.raises(ValueError):
            verify["verify_replays"](j)
