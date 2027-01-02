from copy import deepcopy

import pytest

from yanzhen.acceptanything.api import record_list


def job(number, **links):
    return {
        "id": str(number),
        "status": "completed",
        "created": f"2027-01-0{number}",
        "automation": True,
        "input": {"repository": "repo", "mode": "cloud", "parent": None, **links},
    }


@pytest.mark.parametrize(
    "source, kind",
    [
        ({"resume_reading": "1"}, "reading"),
        ({"resume_reading": "1", "resume_design": True}, "design"),
        ({"resume_business": "1"}, "business"),
    ],
)
def test_history_keeps_retests_separate_from_continuations(source, kind):
    states = [job(3, parent="2"), job(1), job(2, **source), job(4)]
    original = deepcopy(states)
    other, retest, resumed, first = record_list(iter(states))
    assert states == original
    assert other["family"] == "4"
    assert first["family"] == resumed["family"] == retest["family"] == "1"
    assert resumed["continued_from"] == "1"
    assert resumed["continuation"] == kind
    assert resumed["parent"] is None
    assert retest["parent"] == "2"
    assert "continuation" not in retest


def test_history_handles_partial_and_cyclic_archives():
    rows = record_list([job(2, parent="1"), job(3, parent="4"), job(4, parent="3")])
    assert [row["family"] for row in rows] == ["4", "3", "1"]
