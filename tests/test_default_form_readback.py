"""Default values are observable facts, not proof of a requirement or of access rules."""

import asyncio
import json
import runpy
from copy import deepcopy

import pytest
from aiohttp import web
from playwright.async_api import async_playwright

from yanzhen.acceptanything import pilot
from yanzhen.acceptanything import row_readback as rr
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import bind, expire

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
FORM = """<form method="post">
<input type="hidden" name="_csrf" value="private-nonce">
<label>Title<input name="title_0" required></label>
<input required name="default_capacity" type="number" value="42">
<input required name="points" type="number" value="6">
<button type="submit">Save</button></form>"""
FLOW = {
    "title": "核对新增记录",
    "steps": ["新增记录", "切换身份独立核对数字"],
    "roles": ["author", "other"],
    "expected": "读者看到提交的值",
    "preconditions": ["已有两个临时账号"],
    "counterexample": "同一行显示不同数字",
}


class MenuPilot:
    """Test double deliberately limited to model decisions. HTTP and browser are real."""

    def __init__(self):
        self.calls = []
        self.max_calls = 0

    async def complete(self, task, data, schema):
        self.calls.append(data)
        n = len(self.calls)
        choice = next(
            (
                int(k)
                for k, v in data["choices"].items()
                if (n == 1 and v.get("path") == "/groups/new")
                or (n == 2 and v.get("source") == "structured_form")
                or (n == 3 and v.get("kind") == "switch" and v.get("actor") == "other")
                or (n == 4 and v.get("source") == "created_list")
            ),
            0,
        )
        return schema(
            goal=1,
            choice=choice,
            purpose="核对隔离样本",
            evidence="已观察到列表和操作",
            selections=[],
            alternatives=[],
            defer=[],
            state="continue" if choice else "missing_entry",
            next_requirement="需要其他业务入口",
        )

    async def begin(self, *args):
        return None

    async def close_batch(self, *args):
        pass


async def selected_view(legacy=False, generated=False):
    title = "title" if generated else "title_0"
    capacity = "capacity" if generated else "default_capacity"
    column = "Capacity" if generated else "Default capacity"
    form = (
        FORM
        if not generated
        else FORM.replace("title_0", title)
        .replace("default_capacity", capacity)
        .replace('value="42"', 'min="42"')
        .replace('value="6"', 'min="6"')
    )
    visits = []
    sent = []

    async def route(req):
        actor = req.cookies.get("role")
        if req.path == "/":
            html = '<a href="/groups/new">Create group</a>'
        elif req.path == "/groups/new" and req.method == "GET":
            html = form
        elif (
            req.path == "/groups/new" and req.method == "POST" and actor == "initiator"
        ):
            sent.append(dict(await req.post()))
            raise web.HTTPSeeOther("/groups")
        elif req.path == "/groups" and req.method == "GET" and sent:
            visits.append((actor, req.cookies.get("opened")))
            value = "42" if actor == "initiator" else "43"
            mark = sent[0][title]
            html = f"""<main><table>
            <thead><tr><th>Title</th><th><a>{column}</a></th><th>Points</th></tr></thead>
            <tbody>
            <tr><td>Another</td><td>43</td><td>7</td></tr>
            <tr><td><a href="/groups/12">{mark}</a></td><td>{value}</td><td>6</td></tr>
            </tbody></table></main>"""
        else:
            raise web.HTTPNotFound()
        resp = web.Response(
            text="<html><body>" + html + "</body></html>", content_type="text/html"
        )
        if req.path == "/groups":
            resp.set_cookie("opened", "yes")
        return resp

    app = web.Application()
    app.router.add_route("*", "/{other:.*}", route)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    MANAGED_ORIGINS.add(origin)
    target = Target(
        authorized=True,
        environment="test",
        name="本地测试",
        base_url=origin + "/",
        identities={"author": {}, "other": {}},
    )
    bind(target, {"author": {"role": "initiator"}, "other": {"role": "observer"}})
    d = {
        "draft_version": 2,
        "blueprints": [{"id": "D", "refs": ["requirement"], "flow": FLOW}],
    }
    policy = pilot.mandate(d, target, detailed=True, pathways=True)
    if legacy:
        policy.pop("row_fields_version")
    journal = {
        "parent": digest(policy),
        "prior_trials": [],
        "scoped": [],
        "steps": [],
        "batches": [],
    }
    model = MenuPilot()
    ctl = pilot.Explorer(target, d, policy, model, lambda: None, lambda: None)
    ctl.planner = model
    try:
        await ctl.run(journal)
        assert len(sent) == 1 and len(journal["steps"]) == 5, [
            (s["status"], s.get("reason", "")) for s in journal["steps"]
        ]
        assert visits == [("initiator", None)] * 3 + [("observer", None)] * 2, visits
        assert "private-nonce" not in json.dumps(journal)
        assert sent[0] == {
            "_csrf": "private-nonce",
            title: journal["steps"][1]["marker"],
            capacity: "42",
            "points": "6",
        }
        review["verify_pilot_inputs"](policy, d, journal)
        for index, step in enumerate(journal["steps"]):
            review["review_form_options"](policy, step, {})
            review["review_related_records"](policy, step, journal["steps"][:index])
            review["review_list"](policy, step, journal["steps"][:index])
        journal["readbacks"] = pilot.summarize(journal["steps"])
        review["verify_replays"](journal)
        return policy, journal, model.calls
    finally:
        await ctl.tool.close()
        expire(target.id)
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


@pytest.fixture(scope="module")
def witnessed():
    return asyncio.run(selected_view())


def test_fresh_evidence_independent_of_identity_and_marker(witnessed):
    _, audit, calls = witnessed
    created = audit["steps"][1]
    reader = audit["steps"][3]
    receipts = created["list_probe"]["reads"]
    assert all([v["state"] for v in o["fields"]] == ["same", "same"] for o in receipts)
    assert (
        reader["action"]["writer_checks"]
        == [{"default_capacity": "same", "points": "same"}] * 2
    )
    assert reader["action"] in calls[3]["choices"].values()
    observed = reader["after"]["list_read"]
    assert [v["state"] for v in observed["fields"]] == ["different", "same"]
    assert observed["fields"][0]["observed"] == digest("43")
    assert [v["column"] for v in observed["fields"]] == [2, 3]
    assert "43" not in [v.get("observed") for v in observed["fields"]]
    assert (
        audit["replays"][0]["observations"][0]["list_read"]["fields"]
        == observed["fields"]
    )
    # A marker can be stable while a business field is different.
    assert audit["replays"][0]["state"] == "reobserved"
    assert "verdict" not in observed and "confirmed" not in observed


def test_matched_generated_numeric_values_only():
    _, audit, _ = asyncio.run(selected_view(generated=True))
    created = audit["steps"][1]
    probe = created["list_probe"]
    assert "composer" not in created["action"]
    assert all(
        [x["state"] for x in o["fields"]] == ["same", "same"] for o in probe["reads"]
    )
    assert probe["check_fields"] == {"capacity": digest("42"), "points": digest("6")}
    read = audit["replays"][0]["observations"][0]["list_read"]
    assert [x["state"] for x in read["fields"]] == ["different", "same"]
    assert read["fields"][0]["header"] == digest("capacity")


def test_legacy_policy_does_not_acquire_new_fields():
    _, audit, _ = asyncio.run(selected_view(legacy=True))
    created = audit["steps"][1]
    reader = audit["steps"][3]
    assert not any("fields" in o for o in created["list_probe"]["reads"])
    assert "fields" not in reader["after"]["list_read"]
    assert (
        "check_fields" not in reader["action"]
        and "writer_checks" not in reader["action"]
    )


@pytest.mark.parametrize(
    "bad",
    [
        "state",
        "order",
        "duplicate",
        "type",
        "width",
        "column",
        "marker_column",
        "marker_type",
        "different_marker",
        "extra",
        "body",
        "rename",
        "renameheader",
        "omitted",
        "version",
        "retry",
        "new",
        "control",
        "rebinding",
        "echo",
        "swapped",
    ],
)
def test_reviewer_does_not_trust_resealed_observations(witnessed, bad):
    original, j, _ = witnessed
    policy = original.copy()
    j = deepcopy(j)
    created = j["steps"][1]
    reader = j["steps"][3]
    probe = created["list_probe"]
    first, second = probe["reads"]
    field = first["fields"][0]
    if bad == "state":
        field["state"] = "different"
    if bad == "order":
        field["column"] = 3
    if bad == "duplicate":
        first["fields"][1] = deepcopy(field)
    if bad == "type":
        field["column"] = True
    if bad == "width":
        field["width"] = 2
    if bad == "column":
        field["column"] = 0
    if bad == "marker_column":
        field["marker_column"] = 2
    if bad == "marker_type":
        field["marker_column"] = True
    if bad == "different_marker":
        field["marker_column"] = 3
    if bad == "extra":
        field["secret"] = "raw"
    if bad == "body":
        field["observed"] = digest("13")
    if bad == "rename":
        field["field"] = "other"
    if bad == "renameheader":
        field["header"] = digest("points")
    if bad == "omitted":
        first.pop("fields")
    if bad == "version":
        policy.pop("row_fields_version")
    if bad == "retry":
        j["replays"][0]["observations"][0]["list_read"]["fields"][0]["state"] = "same"
    if bad == "new":
        reader["after"]["list_read"]["fields"][0]["header"] = digest("another")
    if bad == "control":
        reader["after"]["list_read"]["fields"][0]["state"] = "same"
    if bad == "rebinding":
        probe["check_fields"]["points"] = digest("7")
    if bad == "echo":
        second["fields"][0] = {"field": "default_capacity", "state": "unresolved"}
    if bad == "swapped":
        probe.pop("check_fields")
        for rec in probe["reads"]:
            rec.pop("fields")
    probe["chain"] = rr.list_binding(created, probe)
    with pytest.raises(ValueError):
        review["review_list"](policy, created, j["steps"][:1])
        review["review_list"](policy, reader, j["steps"][:3])
        review["verify_replays"](j)


async def matrix():
    marker = "qa-0011223344556677"
    negative = "qa-8899aabbccddeeff"
    head = "<th>Title</th><th scope=col>Default  capacity</th><th>Age</th>"
    cells = f"<td>{marker}</td><td>42</td><td>43</td>"
    other = "<tr><td>other</td><td>42</td><td>42</td></tr>"
    async with async_playwright() as pw:
        b = await pw.chromium.launch()
        try:
            page = await b.new_page()
            for why, h, c, start, end, result in [
                ("exact", head, cells, "", "", "same"),
                (
                    "case",
                    head.replace("Default  capacity", "DEFAULT-CAPACITY"),
                    cells,
                    "",
                    "",
                    "same",
                ),
                ("different", head, cells.replace("42", "400"), "", "", "different"),
                (
                    "missing",
                    head.replace("Default  capacity", "Capacity"),
                    cells,
                    "",
                    "",
                    "missing",
                ),
                (
                    "ambiguous",
                    head.replace("Age", "default_capacity"),
                    cells,
                    "",
                    "",
                    "ambiguous",
                ),
                ("other", head, cells.replace("42", ""), "", "", "not_decimal"),
                ("units", head, cells.replace("42", "42 min"), "", "", "not_decimal"),
                ("formatted", head, cells.replace("42", "0042"), "", "", "not_decimal"),
                (
                    "private",
                    head,
                    cells.replace("42", "unrelated-secret"),
                    "",
                    "",
                    "not_decimal",
                ),
                (
                    "link",
                    head.replace("scope=col", "scope=row"),
                    cells,
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "unseen",
                    head,
                    cells.replace("<td>42", "<td hidden>42"),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "echo",
                    head,
                    cells.replace("42", "<i role='status'>42</i>"),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "field",
                    head,
                    cells.replace("42", '<input value="42">'),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "rowspan",
                    head,
                    cells,
                    other.replace("<td>other", "<td rowspan=2>other"),
                    "",
                    "unaligned",
                ),
                (
                    "colspan",
                    head,
                    cells.replace("<td>42", "<td colspan=2>42"),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "headers",
                    head,
                    cells.replace("<td>42", '<td headers="something">42'),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "nested",
                    head,
                    cells.replace("42", "<table><tr><td>42</td></tr></table>"),
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "title",
                    head.replace("Title", "Default capacity").replace(
                        "Default  capacity", "X"
                    ),
                    cells,
                    "",
                    "",
                    "unaligned",
                ),
                (
                    "overlap",
                    head,
                    cells,
                    other.replace("other", marker),
                    "",
                    "unresolved",
                ),
                (
                    "negative",
                    head,
                    cells,
                    "",
                    other.replace("other", negative),
                    "unresolved",
                ),
            ]:
                await page.set_content(
                    f"<main><table><thead><tr>{h}</tr></thead><tbody>{start}<tr>{c}</tr>{end}</tbody></table></main>"
                )
                data = await rr.row_counts(
                    page, marker, negative, {"default_capacity": digest("42")}
                )
                data["outcome"] = rr.list_outcome(data)
                assert data["fields"][0]["state"] == result, (why, data)
                assert "unrelated-secret" not in json.dumps(data)
                for fn in (rr.list_field_valid, review["list_field_valid"]):
                    assert fn(data, {"default_capacity": digest("42")}), why
        finally:
            await b.close()


def test_real_browser_only_accepts_aligned_unique_numeric_field():
    asyncio.run(matrix())
