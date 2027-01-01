"""Pair a write with two independent server-side field projections."""

import runpy
from copy import deepcopy
from urllib.parse import urlencode

import pytest

from yanzhen.acceptanything import prepared_forms as forms
from yanzhen.acceptanything import record_fields as rf
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
who = "member"
place = "/entries/new"
marker = "qa-3344556677889900"
control = "qa-1122334455667788"
ref = {
    "form": {
        "actor": who,
        "path": place,
        "fields": [{"field": "section", "available": 2}],
    },
    "evidence": digest("data"),
}
samples = [["note[section]", "32"]]


def interval_form():
    def field(key, value="", **kw):
        return dict(
            name="note[" + key + "]",
            value=value,
            valid=True,
            min=-1,
            max=-1,
            defaulted=True,
            required=False,
            type="text",
            duration_hint=key == "duration",
            **kw,
        )

    start = field("start_time", "11:54 am")
    stop = field("end_time")
    section = field("section", options=["32", "28"], labels=["North", "South"])
    section.update(type="select-one", required=True)
    return {
        "path": place,
        "inputs": [start, field("duration"), stop, section],
        "valid": False,
    }


def update():
    raw = interval_form()
    final = deepcopy(raw)
    final["valid"] = True
    final["inputs"][1].update(value="0:17", defaulted=False)
    final["inputs"][2].update(value="12:11 PM", defaulted=False)
    final["inputs"][3].update(
        value="32", options=["28", "32"], labels=["South", "North"]
    )
    return raw, final


@pytest.mark.parametrize(
    ("text", "num"),
    [
        ("12:00 am", 0),
        ("0:09", 9),
        ("1:03 PM", 783),
        ("12:30\u202fPM", 750),
        ("23:59", 1439),
        ("24:01", None),
        ("13:17 PM", None),
        ("7:60", None),
        ("00:00 AM", None),
        ("10:23:41", None),
    ],
)
def test_clock(text, num):
    assert rf.clock(text) == num


@pytest.mark.parametrize(
    ("i", "edit"),
    [
        (0, {"value": "23:59"}),
        (1, {"duration_hint": False}),
        (1, {"value": "0:00"}),
        (1, {"type": "hidden"}),
        (2, {"required": True}),
        (0, {"defaulted": False}),
    ],
)
def test_no_ambiguous_preset(i, edit):
    initial = interval_form()
    initial["inputs"][i].update(edit)
    assert not rf.interval(initial)


@pytest.mark.parametrize(
    ("i", "edit"),
    [
        (0, {"value": "11:55 am"}),
        (1, {"value": "0:18"}),
        (2, {"value": "12:11 am"}),
        (2, {"valid": False}),
        (2, {"name": "end"}),
        (2, {"required": True}),
        (1, {"type": "hidden"}),
    ],
)
def test_disallow_silent_changes(i, edit):
    before, after = update()
    after["inputs"][i].update(edit)
    assert not rf.normalize(before, after, rf.interval(before))


def test_reject_changed_labels_and_ambiguous_choices():
    before, after = update()
    after["inputs"][3]["labels"][1] = "Elsewhere"
    with pytest.raises(ValueError):
        rf.attest(before, after, samples, None)
    before["inputs"][3]["labels"] = ["North", "  North "]
    assert rf.label_hashes(before, samples) is None


def event(body, submitted):
    out = {"status": 200, "bytes": len(body), "response_sha256": digest(body)}
    out["cells"] = forms.cell_counts(body, marker, control, submitted, out)
    return out


def receipt():
    before, after = update()
    span = rf.interval(before)
    normalized, changes, clock = rf.normalize(before, after, span)
    assert changes == {
        "note[duration]": "0:17",
        "note[end_time]": "12:11 PM",
    } and clock == {"start": 714, "end": 731, "minutes": 17}
    assert normalized["inputs"][2]["value"] == ""
    witness = rf.attest(before, after, samples, clock)
    assert all(x not in str(witness) for x in ("North", "South", "11:54"))
    return witness


html = f"""<table><tbody><tr><td hidden>{marker}</td><td data-field="section"><span>North</span></td>
<td class="col_duration"><span>00:17</span></td></tr></tbody></table>"""


@pytest.mark.parametrize(
    ("changed", "state"),
    [
        (html, "matched"),
        (html.replace("North", "South"), "difference"),
        (html.replace("North", "East"), "difference"),
        (html.replace("00:17", "0:16"), "difference"),
        (html.replace("00:17", "0:17:01"), "unverified"),
        (html.replace("section", "other"), "unverified"),
        (html.replace("section", "duration"), "unverified"),
        (html + html, "unverified"),
        (html.replace(marker, control), "unverified"),
        (
            html.replace("</tr>", '<td data-field="section">North</td></tr>'),
            "unverified",
        ),
        (html.replace("North", "</td></tr><tr><td>North"), "unverified"),
    ],
)
def test_record_fields(changed, state):
    w = receipt()
    events = [event(changed, w) for _ in range(2)]
    trace = {"state": forms.table_state(events), "observations": events}
    assert rf.classify(trace, w) == state
    assert "North" not in str(trace)
    if state == "matched":
        trace["observations"][1] = event(html.replace("North", "South"), w)
        assert rf.classify(trace, w) == "unstable"


@pytest.mark.parametrize(
    "mutate",
    [
        "positive",
        "not_allowed",
        "clock",
        "field",
        "different",
        "duration",
        "status",
        "control",
        "hash",
        "absent",
        "column",
    ],
)
def test_reviewer_recomputes_projection(mutate):
    w = receipt()
    series = [event(html, w) for _ in range(2)]
    probe = {
        "state": forms.table_state(series),
        "observations": series,
        "fields": "matched",
        "submitted": digest(w),
    }
    act = {
        "interval": rf.interval(interval_form()),
        "selection": digest(w["fields"]),
        "required": ref["form"]["fields"],
    }
    policy = {"field_recheck": 1}
    step = {"action": act, "submitted_fields": w}
    first = series[0]
    if mutate == "not_allowed":
        policy["field_recheck"] = True
    if mutate == "clock":
        w["clock"]["start"] += 1
    if mutate == "field":
        w["fields"][0]["field"] = "another"
    if mutate == "different":
        first["projection"]["fields"][0]["value"] = digest("South")
    if mutate == "duration":
        first["projection"]["minutes"] = 15
    if mutate == "status":
        probe["fields"] = "verified"
    if mutate == "control":
        w["fields"][0]["other"] = w["fields"][0]["value"]
    if mutate == "hash":
        w["fields"][0]["value"] = "changed"
    if mutate == "absent":
        first.pop("projection")
    if mutate == "column":
        first["projection"]["fields"][0]["field"] = "other"
    probe["submitted"] = digest(w)
    act["selection"] = digest(w["fields"])

    def check():
        review["review_field_option"](policy, act)
        return review["review_submitted_fields"](policy, step, probe)

    if mutate == "positive":
        assert check() == {"fields": "matched"}
    else:
        with pytest.raises(ValueError):
            check()


def test_browser_authorizes_computed_clock_not_empty_defaults(monkeypatch):
    import asyncio

    asyncio.run(browser_fixture(monkeypatch))


async def browser_fixture(monkeypatch):
    from types import SimpleNamespace

    from playwright.async_api import async_playwright

    url = "http://127.0.0.1:58190"
    monkeypatch.setattr(forms, "MANAGED_ORIGINS", {url})
    async with async_playwright() as api:
        browser = await api.chromium.launch()
        try:
            tab = await browser.new_page()
            await tab.route(
                "**/*",
                lambda route: route.fulfill(
                    content_type="text/html",
                    body="""
             <form method=post>
              <input name="note[start_time]" value="11:54 am">
              <input name="note[duration]" placeholder="0:00" onblur="this.form.elements['note[end_time]'].value='12:11 PM'">
              <input name="note[end_time]">
              <select name="note[section]" required><option value="">Pick one</option>
                    <option value="32">North</option><option value="28">South</option></select>
              <textarea name="note[description]"></textarea>
              <input name="note[_token]" type=hidden value=test-token>
              <button type=submit>Save</button>
             </form>""",
                ),
            )
            await tab.goto(url + place)
            timed, regular = await forms.discover(tab, ref, who, fields=True)
            assert "interval" not in regular and timed["interval"]["minutes"] == 17
            result = {}
            use = await forms.fill(tab, timed, ref, who, marker, receipt=result)
            fields = dict(await tab.locator("form").evaluate("f=>[...new FormData(f)]"))
            assert (
                result["clock"]["minutes"] == 17 and fields["note[duration]"] == "0:17"
            )

            def valid():
                return use(
                    SimpleNamespace(
                        is_navigation_request=lambda: True,
                        headers={"content-type": forms.ENC},
                        post_data_buffer=urlencode(fields).encode("ascii"),
                    )
                )

            assert valid()
            for key, value in (
                ("duration", ""),
                ("end_time", "12:12 PM"),
                ("section", "28"),
                ("_token", "changed"),
            ):
                old = fields["note[" + key + "]"]
                fields["note[" + key + "]"] = value
                assert not valid()
                fields["note[" + key + "]"] = old
        finally:
            await browser.close()
