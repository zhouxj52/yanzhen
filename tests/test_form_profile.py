"""Only structural counters may inform a plan. A profile grants no rights."""

from __future__ import annotations

import asyncio
import json
import runpy
from copy import deepcopy

import pytest
from playwright.sync_api import sync_playwright

from yanzhen.acceptanything import business_plan as bp
from yanzhen.acceptanything import form_profile as profile
from yanzhen.verifyagent.schema import digest

forms = runpy.run_path("tests/test_structured_forms.py")
verify = forms["verify"]


@pytest.mark.parametrize(
    "extra,expected",
    [
        (
            '<select name="status" required><option value="">CHOOSE-PRIVATE</option></select>',
            "empty_required_menu",
        ),
        ('<input name="upload" type=file>', "complex_controls"),
        ("<input type=checkbox name=notify checked>", "nonblank"),
        ("<button name=queue>ACME-PRIVATE</button>", "submit_controls"),
        ("<input type=password name=pass>", None),
    ],
)
def test_profile_from_an_actual_blocked_candidate(extra, expected):
    before, menu = asyncio.run(forms["site"](extra=extra, profile=True))
    assert not [r for r in menu if r["kind"] == "create"]
    if expected is None:
        assert before.get("identity_prompt") and "form_profile" not in before
        return
    assert verify["valid_profile"](before)
    assert profile.valid_profile(before)
    assert expected in before["form_profile"]["forms"][0]["reasons"]
    assert "PRIVATE" not in json.dumps(before["form_profile"])
    steps = [
        {
            "actor": before["actor"],
            "status": "executed",
            "call": 1,
            "before": before,
            "goal": "case1",
            "action": {"kind": "open"},
            "choices": [],
        }
    ]
    assert expected in bp.planning_observations(steps)[0]["structure"]
    assert (
        expected
        in bp.batch_summary([{"id": "case1", "title": "样本"}], steps)[1][0][
            "form_structure"
        ][0]
    )
    assert bp.planning_observations(steps) == verify["planning_observations"](steps)


@pytest.fixture(scope="module")
def view():
    v, _ = asyncio.run(
        forms["site"](extra='<button name="go">Save</button>', profile=True)
    )
    return v


@pytest.mark.parametrize(
    "fault",
    [
        "actor",
        "path",
        "view",
        "scene",
        "hash",
        "disclosure",
        "count",
        "boolean",
        "relabel",
        "private",
        "identity",
    ],
)
def test_validate_facts_before_using_hints(view, fault):
    v = deepcopy(view)
    report = v["form_profile"]
    row = report["forms"][0]
    if fault == "actor":
        v["actor"] = "other"
    if fault == "path":
        v["path"] = "/other/"
    if fault == "view":
        v["view_id"] = 200
    if fault == "scene":
        v["scene"]["forms"] = 0
    if fault == "hash":
        report["binding"] = "0" * 64
    if fault == "disclosure":
        row["label"] = "private"
    if fault == "count":
        row["named"] = row["submit"] + 1
    if fault == "boolean":
        row["required"] = True
    if fault == "relabel":
        row["reasons"] = ["empty_required_menu"]
    if fault == "private":
        v["path"] = "[private]"
    if fault == "identity":
        v["identity_prompt"] = True
    if fault in ("disclosure", "count", "boolean", "relabel", "private"):
        report["binding"] = digest(
            [
                v["actor"],
                v["path"],
                v.get("view_id"),
                v["scene"]["forms"],
                report["forms"],
            ]
        )
    assert not profile.valid_profile(v)
    assert not verify["valid_profile"](v)


def test_derives_owner_on_actor_transition(view):
    step = {
        "choices": [],
        "status": "executed",
        "actor": "outgoing",
        "action": {"kind": "switch", "actor": view["actor"]},
        "before": {},
        "after": view,
        "progress": {"submissions": []},
    }
    policy = {"submission_version": 1, "form_profile_version": 1}
    review = verify["review_feedback"]
    review(policy, step, [], set())
    with pytest.raises(ValueError):
        review({}, step, [], set())
    step["action"]["actor"] = "unrelated"
    with pytest.raises(ValueError):
        review(policy, step, [], set())


def test_forms_are_read_passively():
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            tab = browser.new_page()
            tab.set_content("""<form method="post"><input name="private" required oninvalid="document.title='changed'"><button>OK</button></form>
                <form hidden method="post"><input name="label"></form>
                <form method="post"><input type="password" name="pw"></form><form><input name="q"></form>""")
            rows = tab.evaluate(profile.READ)
            assert len(rows) == 1 and rows[0]["fields"] == rows[0]["required"] == 1
            assert not tab.title()
            assert "private" not in str(rows)
        finally:
            browser.close()
