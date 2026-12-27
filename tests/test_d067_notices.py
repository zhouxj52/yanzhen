from copy import deepcopy
import runpy
import pytest
from yanzhen.acceptanything import pilot_scene as scene
from yanzhen.verifyagent.schema import digest


review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
policy = dict(notice_version=1, scene_version=1, local_views=1)
snapshot = dict(
    actor="manager",
    path="/data",
    view_id=3,
    counts={},
    scene=dict(
        dialogs=0,
        alerts=2,
        controls=8,
        notice_controls=2,
        empty=False,
        busy=0,
        invalid=0,
        forms=1,
        headings=["Records"],
        required=0,
        additional_headings=0,
    ),
)
other = dict(
    snapshot, scene=dict(snapshot["scene"], alerts=0, controls=6, notice_controls=0)
)


@pytest.mark.parametrize("kind", ["open", "home", "reload", "reveal"])
def test_autohide(kind):
    proof = scene.recheck(snapshot, other, kind)
    assert proof["removed"] == 2
    first = deepcopy(snapshot)
    a = dict(kind=kind, path="/detail")
    row = dict(
        actor="manager",
        status="executed",
        move=dict(choice=1),
        action=a,
        choices=[a],
        before=first,
        notice_recheck=proof,
        input_digest="X",
        call=1,
        goal="g",
    )
    row["authorization"] = digest(["p", "manager", "g", a, "X", 1, proof])
    review["verify_notice"](policy, row, "p")
    with pytest.raises(ValueError):
        review["verify_notice"]({}, row, "p")
    for k, v in (
        ("action", dict(kind="create")),
        ("status", "thinking"),
        ("choices", [a, a]),
        ("actor", "owner"),
        ("input_digest", "Y"),
        ("authorization", "wrong"),
        ("before", dict(snapshot, identity_prompt=True)),
    ):
        with pytest.raises(ValueError):
            review["verify_notice"](policy, dict(row, **{k: v}), "p")
    for name, value in (
        ("removed", True),
        ("removed_controls", 0),
        ("unique", False),
        ("observed", dict(proof["observed"], controls=5)),
    ):
        delta = dict(proof, **{name: value})
        with pytest.raises(ValueError):
            review["verify_notice"](
                policy,
                dict(
                    row,
                    notice_recheck=delta,
                    authorization=digest(["p", "manager", "g", a, "X", 1, delta]),
                ),
                "p",
            )


@pytest.mark.parametrize(
    "kind",
    [
        "switch",
        "enter",
        "fill",
        "create",
        "create_api",
        "search",
        "read_api",
        "catalog",
        "revisit",
    ],
)
def test_no_write_or_rebinding(kind):
    assert not scene.recheck(snapshot, other, kind)


@pytest.mark.parametrize(
    "change",
    [
        dict(actor="other"),
        dict(path="/changed"),
        dict(view_id=2),
        dict(counts={"R1": 1}),
    ],
)
def test_other_view(change):
    assert not scene.recheck(snapshot, dict(other, **change), "open")


@pytest.mark.parametrize(
    "key,val",
    [(x, 1) for x in ("busy", "invalid", "dialogs", "required")]
    + [("controls", 5), ("empty", True), ("headings", ["Another"]), ("alerts", 3)],
)
def test_new_alert_or_changed_controls(key, val):
    assert not scene.recheck(
        snapshot, dict(other, scene=dict(other["scene"], **{key: val})), "open"
    )


def test_browser_observation(tmp_path):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as api:
        browser = api.chromium.launch(args=["--disable-background-networking"])
        try:
            tab = browser.new_page()
            tab.set_content(
                '<h1>Records</h1><a href="/detail">Open</a><div role="alert"><button>Close</button></div>'
            )
            read = lambda: dict(
                snapshot,
                scene=scene.describe(
                    tab.evaluate(scene._SCENE), lambda x: x, notices=True
                ),
            )
            before = read()
            tab.get_by_role("alert").evaluate("n=>n.remove()")
            live = read()
            assert scene.recheck(before, live, "open")["removed_controls"] == 1
            assert not scene.recheck(before, live, "create")
            tab.get_by_role("link").evaluate("n=>n.remove()")
            assert not scene.recheck(before, read(), "open")
        finally:
            browser.close()
