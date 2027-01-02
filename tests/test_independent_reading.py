"""Exclusion, replay and scheduling checks for a second reading of business clauses."""

import asyncio
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_planner as planner
from yanzhen.acceptanything import harness_proof as proof
from yanzhen.acceptanything import harness_scope as scope


def materials():
    rows = [
        "Save the entry and read the completed result.",
        "Deleting a record returns a receipt encoded in XML.",
        "See the installation guide for deployment steps.",
        "# Index",
        "Legacy versions use an integer identifier.",
    ]
    p = dict(
        id="p",
        sources=[dict(path="guide.md", line=i, quote=q) for i, q in enumerate(rows, 1)],
        history_sources=[5],
        scope_version=1,
        reread_version=1,
    )
    plan = {
        "primary": {"line": 1, "goal": "save the entry"},
        "excluded": [{"line": 2, "reason": "unsupported output"}],
    }
    t = dict(
        id="t",
        packet="p",
        attempts=[],
        turns=[
            dict(
                action="plan",
                purpose="decomposition",
                status="returned",
                answer=json.dumps(plan),
            )
        ],
    )
    return t, p


def read_again(t, p, reply):
    body = scope.reread_request(t, p, proof.decode, proof._has_statement)

    class Reader:
        async def invoke(self, messages, **options):
            assert len(messages) == 2
            assert messages[0].content == scope.SECOND_READING
            data = json.loads(messages[1].content)
            assert set(data["sources"]) == {"2", "3"}
            assert "unsupported output" not in messages[1].content
            assert "save the entry" not in messages[1].content
            return SimpleNamespace(content=json.dumps(reply))

    asyncio.run(planner.invoke(Reader(), {"model": "test"}, t, "plan", body))
    assert t["turns"][1]["status"] == "returned"
    proof.verify_reading(t, p)


def test_recovered_goals_preserve_exact_source_and_cannot_be_counted_as_executions():
    t, p = materials()
    read_again(
        t,
        p,
        {
            "also": [{"line": 2, "goal": "delete and verify XML receipt"}],
            "excluded": [{"line": 3, "reason": "navigation only"}],
        },
    )
    linked = proof.related_goals(t, p, set(), set(), version=6)
    assert len(linked) == 1
    assert (linked[0]["target"], linked[0]["from_turn"]) == (2, 1)
    child = dict(linked[0], packet="p", turns=[], attempts=[])
    assert not scope.reread_request(child, p, proof.decode, proof._has_statement)
    assert not proof.related_goals(child, p, set(), set(), version=6)
    register = proof.source_register({"packets": [p], "tasks": [t, child]})["entries"]
    assert register[1]["status"] == "pending"
    assert register[1]["initial_exclusion"] == "unsupported output"
    assert register[1]["reading"] == "reopened"
    assert register[2]["status"] == "excluded"
    assert register[2]["reason"] == "navigation only"
    assert register[3]["status"] == register[4]["status"] == "context"


@pytest.mark.parametrize(
    "mutation",
    ["wrong_source", "drop", "double", "changed_input", "new_purpose", "execute"],
)
def test_review_cannot_drift_or_become_an_execution(mutation):
    t, p = materials()
    read_again(t, p, {})
    if mutation == "wrong_source":
        p["sources"][1]["quote"] = "The receipt is in HTML."
    elif mutation == "drop":
        t["turns"].pop()
    elif mutation == "double":
        t["turns"].append(deepcopy(t["turns"][1]))
    elif mutation == "changed_input":
        t["turns"][1]["input"] = "damaged"
    elif mutation == "new_purpose":
        t["turns"][1].pop("purpose")
    else:
        t["attempts"].append({"turn": 1})
    with pytest.raises(ValueError):
        proof.verify_reading(t, p)


@pytest.mark.parametrize(
    "reply",
    [
        {"also": [{"line": 1, "goal": "repeat assigned"}]},
        {"also": [{"line": 5, "goal": "retired version"}]},
        {"also": [{"line": True, "goal": "bool"}]},
        {"also": [{"line": 2, "goal": "  "}]},
        {"also": [{"line": 2, "goal": "fake", "program": "forged"}]},
        {"excluded": [{"line": 2, "reason": "当前环境不支持"}]},
        {"program": "unsupported"},
        None,
    ],
)
def test_missing_or_wrong_scope_is_left_open(reply):
    t, p = materials()
    read_again(t, p, reply)
    assert not proof.related_goals(t, p, set(), set(), version=6)
    register = proof.source_register({"packets": [p], "tasks": [t]})
    assert register["counts"]["unassigned"] == 2


def test_deployed_records_remain_readable_and_unknown_response_is_not_resubmitted():
    t, p = materials()
    old = deepcopy(p)
    del old["reread_version"]
    proof.verify_reading(t, old)
    assert not scope.reread_request(t, old, proof.decode, proof._has_statement)
    t["turns"][0].update(status="unknown")
    assert not scope.reread_request(t, p, proof.decode, proof._has_statement)
    proof.verify_reading(t, p)
