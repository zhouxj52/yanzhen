"""Unlinked navigation is a lead, never independent evidence."""

from copy import deepcopy
import runpy
from pathlib import Path
import pytest

from yanzhen.acceptanything import pilot
from yanzhen.acceptanything.entrances import Directory, literal
from yanzhen.verifyagent.schema import Target, digest


def test_no_project_limit_rank_against_basis_and_keep_route_reference():
    routes = [f"section/{n}/" for n in range(673)] + ["desk/books/", "/desk/books/"]
    index = Directory(
        {
            "inventory": {"routes": routes},
            "obligations": [{"id": "doc", "text": "Look up books"}],
        },
        lambda x: x,
    )
    index.focus([dict(title="查看列表", refs=["doc"])])
    seen = []
    while True:
        menu = index.menu("anonymous", set())
        seen.extend(o for o in menu if o["kind"] == "open")
        if menu[-1]["kind"] != "catalog":
            break
        index.position["anonymous"] = menu[-1]["offset"]
    assert seen[0]["route"] == 673
    assert len(seen) == len({o["path"] for o in seen}) == 674
    assert index.menu("member", set())[0] == seen[0]
    assert seen[0] not in index.menu("member", {"/desk/books/"})


@pytest.mark.parametrize(
    "path",
    [
        "//host",
        "/posts/<int:id>",
        "^posts/",
        "https://other/",
        "/users/",
        "/admin/add/",
        "/admin/delete",
        "/jobs/run",
        "/x?token=a",
        "/debug/",
        "__debug__/",
        "/admin/auth/",
        "/p/download",
        "/edit",
        "/..",
        None,
        {},
        "",
    ],
)
def test_do_not_offer_actions_or_nonliteral_routers(path):
    assert literal(path, "admin") is None


def test_actor_and_redactor():
    assert not literal("/admin/pages/", "anonymous")
    assert literal("admin/pages/", "admin") == "/admin/pages/"
    assert not Directory(
        {"inventory": {"routes": ["desk/books/"]}}, lambda _: "[redacted]"
    ).rank("author")


def test_reviewer_checks_selected_entrance_and_actor_continuity():
    verify = runpy.run_path(
        str(Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
    )["verify_pilot"]
    target = Target(
        name="site",
        environment="test",
        authorized=True,
        base_url="http://127.0.0.1:9875/",
        identities={"reader": {}},
    )
    discovery = {"inventory": {"routes": ["books/"]}}
    plan = {
        "target": target.model_dump(),
        "automation": {"discovery": discovery},
        "pilot": pilot.mandate(discovery, target),
    }
    j = dict(
        parent=digest(plan),
        effect="observation-only",
        steps=[],
        readbacks=[],
        replays=[],
        contrasts=[],
        batches=[dict(goals=["explore"])],
        usage={"calls": []},
        receipts=[],
    )

    def step(a, actor, after):
        n = len(j["steps"]) + 1
        leaf = dict(status="completed", request_sent=True, call_record=str(n))
        move = dict(goal=1, choice=1, purpose="观察")
        j["usage"]["calls"].append(
            dict(
                underlying_call=leaf,
                provider="openjiuwen",
                task="autonomous_business",
                status="completed",
            )
        )
        j["receipts"].append(dict(metadata=leaf, unvalidated_model_candidate=move))
        j["steps"].append(
            dict(
                call=n,
                batch=["explore"],
                goal="explore",
                refs=[],
                status="executed",
                move=move,
                actor=actor,
                before=dict(actor=actor),
                after=dict(actor=after, counts={}),
                http=200,
                action=a,
                choices=[a],
                input_digest="x",
                authorization=digest([digest(plan), actor, "explore", a, "x", n]),
            )
        )

    step(dict(kind="switch", actor="anonymous"), "reader", "anonymous")
    step(
        Directory(discovery, lambda x: x).rank("anonymous")[0], "anonymous", "anonymous"
    )

    def check(record):
        verify(dict(pilot=dict(record, digest=digest(record))), plan)

    check(j)
    forged = deepcopy(j)
    forged["steps"][1]["action"]["path"] = "/different"
    with pytest.raises(ValueError, match="冻结路由"):
        check(forged)
    forged = deepcopy(j)
    forged["steps"][1]["actor"] = "reader"
    forged["steps"][1]["before"]["actor"] = "reader"
    with pytest.raises(ValueError, match="角色切换"):
        check(forged)


def test_countercheck_hint_observes_actor_path_and_choice():
    def query(slot, actor="reader"):
        return dict(kind="search", path="/list", field="q", slot=slot)

    def step(slot, count):
        return dict(
            status="executed",
            actor="reader",
            action=query(slot),
            query="probe",
            after=dict(path="/list", counts={"R1": count}),
        )

    actions = [dict(kind="home"), query("absent"), query("clear")]
    steps = [step("R1", 1)]
    assert pilot.countercheck(steps, "reader", actions)["choice"] == 2
    assert not pilot.countercheck(steps, "editor", actions)
    assert not pilot.countercheck(steps, "reader", [])
    steps.append(step("absent", 1))
    assert pilot.countercheck(steps, "reader", actions) == dict(
        actor="reader",
        object="R1",
        next_query="clear",
        choice=3,
        last_query="absent",
        observed=1,
    )
    steps.append(step("clear", 1))
    assert not pilot.countercheck(steps, "reader", actions)
    steps[1]["actor"] = "writer"
    assert not pilot.countercheck(steps[:2], "reader", actions)


def test_pre_directory_mandate_does_not_gain_entrances(monkeypatch):
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:9875")
    target = Target(
        name="site",
        environment="test",
        authorized=True,
        base_url="http://127.0.0.1:9875/",
    )
    d = {"inventory": {"routes": ["books/"]}}
    policy = pilot.mandate(d, target)
    policy.pop("directory_version")
    old = pilot.Explorer(target, d, policy, None, None, None)
    assert not old.directory.rank(old.actor)
    with pytest.raises(ValueError):
        pilot.Explorer(target, d, dict(policy, directory_version=2), None, None, None)
