"""Rule-specific supporting quotes cannot be inherited from a different check."""

from copy import deepcopy

import pytest

from yanzhen.acceptanything import harness_proof as proof


def sample():
    spec = {
        "checks": [
            {"line": 5, "left": "value", "op": "eq", "expected": "out"},
            {"line": 1, "left": "count", "op": "eq", "expected": 1},
        ],
        "sources": [
            {"line": 71, "quote": "Reading returns the last saved value."},
            {"line": 39, "quote": "Each write increments the counter by 1."},
        ],
    }
    return {"spec": spec, "verdict": "pass"}, {
        "action": "accept",
        "reason": "写入和读回均有对应依据",
        "support": [
            {
                "line": 5,
                "left": "value",
                "quote": "the last saved value",
                "why": "读取的值须为此次写入的字符串",
            },
            {
                "line": 1,
                "left": "count",
                "quote": "increments the counter",
                "why": "从空记录写入一次，计数应为一",
            },
        ],
    }


@pytest.mark.parametrize("verdict", ["pass", "fail"])
def test_assessment_binds_each_rule_to_the_cited_text(verdict):
    attempt, review = sample()
    attempt["verdict"] = verdict
    assert proof.final(attempt, review, version=2) == verdict
    assert proof.final(attempt, dict(review, support=[]), version=1) == verdict
    for key, value in [
        ("quote", "wrong line"),
        ("quote", "the"),
        ("left", "count"),
        ("why", "  "),
        ("line", True),
        ("line", 71),
        ("quote", " "),
    ]:
        bad = deepcopy(review)
        bad["support"][0][key] = value
        assert proof.final(attempt, bad, version=2) == "review"
    for broken in [
        None,
        [],
        [review["support"][0]],
        list(reversed(review["support"])),
        [{}] * 2,
    ]:
        assert proof.final(attempt, dict(review, support=broken), version=2) == "review"
    assert proof.final(dict(attempt, verdict="blocked"), review, version=2) == "blocked"
