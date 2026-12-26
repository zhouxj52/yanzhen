"""Goal feedback uses observed interactions only. All model choices are synthetic."""

import asyncio

from tests.test_pilot import Decisions, site
from yanzhen.acceptanything import pilot
from yanzhen.acceptanything.entrances import Directory


def test_per_goal_attempts_exclude_navigation_preparation_and_rejected_actions():
    def event(goal, action, status="executed"):
        return {"goal": goal, "status": status, "action": {"kind": action}}

    group = [{"id": f"g{i}"} for i in range(5)]
    steps = [
        event("g0", "reload"),
        event("g0", "reveal"),
        event("g0", "home"),
        event("g0", "fill"),
        event("g1", "create"),
        event("g2", "search"),
        event("g2", "read_api"),
        event("g3", "switch"),
        event("g3", "open"),
        event("g4", "catalog"),
        dict(event("g4", "create_api", "blocked"), reason="写入回执未确认"),
    ]
    result = pilot.progress(group, steps)
    assert result["preparation_steps"] == {"1": 4, "4": 2, "5": 1}
    assert result["business_attempts"] == {"2": 1, "3": 2}
    assert result["without_business"] == [1, 4, 5]
    assert result["current"] == 5 and result["steps_since_business"] == 4
    assert result["last_obstacle"] == {"5": "写入回执未确认"}


def test_relation_hints_are_indices_of_existing_controls_only():
    directory = Directory(
        {"obligations": [{"id": "doc", "text": "Browse tables"}]},
        lambda text: text,
    )
    directory.focus(
        [
            {"title": "待核对", "refs": ["doc"]},
            {"title": "Movies", "refs": []},
        ]
    )
    assert directory.related(
        [
            {"kind": "home"},
            {"kind": "open", "path": "/movies"},
            {"kind": "search", "field": "Tables"},
            {"kind": "fill", "name": "Tables or movies"},
        ]
    ) == {"1": [3, 4], "2": [2, 4]}
    directory.focus([{"title": "Elsewhere", "refs": []}])
    assert not directory.related([{"kind": "open", "path": "/movies"}])


def test_branch_after_navigation_and_pending_write_uses_current_goal_numbers(
    monkeypatch,
):
    def three(groups):
        first = next(iter(groups))
        yield [first, dict(first, id="second"), dict(first, id="third")]

    class Feedback(Decisions):
        async def complete(self, task, data, schema):
            move = await super().complete(task, data, schema)
            # Change goals without discarding the shared session or resending.
            move.goal = [1, 2, 2, 3, 3][len(self.calls) - 1]
            return move

    monkeypatch.setattr(pilot, "chunks", three)
    model = Feedback(
        [
            ("reload", ""),
            ("create_api", ""),
            ("switch", "reader"),
            ("read_api", ""),
            ("stop", ""),
        ]
    )
    journal, values = asyncio.run(site(model, api=True))
    assert len(values) == 1
    batch = journal["batches"][0]
    assert batch["business_attempts"] == 2
    assert batch["without_business"] == ["spec"]
    assert batch["unattempted"] == []
    assert journal["replays"][0]["state"] == "reobserved"
    before_write = model.calls[1]["data"]["progress"]
    assert before_write["steps_since_business"] == 1
    assert before_write["without_business"] == [1, 2, 3]
    after_write = model.calls[2]["data"]
    assert after_write["progress"]["without_business"] == [1, 3]
    write_id = next(
        key
        for key, row in after_write["choices"].items()
        if row["kind"] == "create_api"
    )
    assert after_write["progress"]["write_goals"][write_id] == [1, 3]
    assert model.calls[3]["data"]["pending_checks"]["R1"]["writer"] == "author"
    assert model.calls[4]["data"]["progress"]["without_business"] == [1]


def test_unconfirmed_write_cannot_be_resubmitted_by_a_different_actor():
    model = Decisions([("create", ""), ("switch", "reader"), ("stop", "")])
    journal, values = asyncio.run(site(model, refuse=True))
    assert not values and journal["steps"][0]["write_unconfirmed"]
    assert journal["steps"][-1]["actor"] == "reader"
    assert all(
        c["kind"] != "create" for step in journal["steps"][1:] for c in step["choices"]
    )
    assert journal["batches"][0]["without_business"] == ["spec"]
    assert journal["batches"][0]["business_attempts"] == 0


def test_an_already_observed_form_can_be_revisited_once_with_a_live_link(monkeypatch):
    async def snapshot(agent):
        path = getattr(agent, "path", "/")
        state = {"actor": agent.actor, "path": path, "counts": {}}
        choices = [{"kind": "reload"}]
        if path in {"/", "/other"}:
            choices.append({"kind": "open", "path": "/books", "label": "Books"})
        else:
            choices.extend(
                [
                    {
                        "kind": "search",
                        "field": "query",
                        "path": path,
                        "slot": "absent",
                    },
                    {"kind": "home"},
                    {"kind": "open", "path": "/other", "label": "Other"},
                ]
            )
        return state, choices

    async def execute(self, page, act, row):
        self.path = act.get("path", "/")
        row["http"] = 200

    monkeypatch.setattr(pilot.Explorer, "ui_snapshot", snapshot)
    monkeypatch.setattr(pilot.Explorer, "execute", execute)
    model = Decisions([("open", ""), ("home", ""), ("open", ""), ("open", "")])
    journal, _ = asyncio.run(site(model))
    assert [step["status"] for step in journal["steps"]] == [
        "executed",
        "executed",
        "executed",
        "executed",
        "stop",
    ]
    assert model.calls[2]["data"]["progress"]["return_choices"] == {"2": ["search"]}
    assert not model.calls[-1]["data"]["progress"]["return_choices"]
    assert journal["steps"][-1]["before"]["path"] == "/other"
    assert not any(a.get("path") == "/books" for a in journal["steps"][-1]["choices"])
    assert journal["batches"][0]["without_business"] == ["spec"]
