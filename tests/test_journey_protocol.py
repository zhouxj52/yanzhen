"""Adversarial contracts for evidence custody, not examples for a specific package."""

import copy
import pytest

from yanzhen.acceptanything import harness_proof as proof


def example():
    return dict(
        title="写入后校验内容",
        why="原文规定读取已存内容",
        program="from store import save,read\nsave('abc')\nx=read()\n{'actual':x}",
        checks=[dict(line=1, left="actual", op="eq", expected="abc")],
    )


def page():
    return dict(
        topic="store",
        sources=[
            dict(
                path="manual.md",
                line=11,
                end=11,
                quote="Reading a saved value returns its original content.",
                sha256="a" * 64,
            )
        ],
        packages=["store"],
        id="p",
    )


def test_no_new_target_or_made_up_rule():
    q = example()
    p = page()
    spec = proof.bind(q, p)
    assert spec["sources"] == p["sources"]
    for k, v in (("line", 3), ("left", "unknown")):
        edited = copy.deepcopy(q)
        edited["checks"][0][k] = v
        with pytest.raises(ValueError):
            proof.bind(edited, p)
    with pytest.raises(ValueError):
        proof.bind(dict(q, program=q["program"].replace(":x}", ":'abc'}")), p)
    for key, value in [
        ("title", "另一个目标"),
        ("program", q["program"].replace("abc", "bcd")),
        ("checks", [dict(q["checks"][0], expected="bcd")]),
    ]:
        with pytest.raises(ValueError):
            proof.bind(dict(q, **{key: value}), p, spec)


def test_observation_is_not_a_verdict():
    spec = proof.bind(example(), page())
    assert (
        proof.assess(spec, {"value": {"actual": "abc"}}, page())["verdict"] == "blocked"
    )
    assert proof.assess(spec, {"error": "ImportError"}, page())["verdict"] == "blocked"
    for k in ("pass", "fail"):
        assert proof.final(dict(verdict=k), None) == "review"
        assert (
            proof.final(dict(verdict=k), dict(action="revise", reason="依据不足"))
            == "review"
        )
        assert (
            proof.final(dict(verdict=k), dict(action="accept", reason="所有规则已核对"))
            == k
        )


def test_archive_rejects_silent_omission():
    policy = {"journeys": {"packets": ["p"], "version": 1}}
    state = {
        "plan": {"automation": {"harness": policy}},
        "journeys": {"tasks": [], "packets": []},
    }
    with pytest.raises((ValueError, KeyError)):
        proof.verify(state)
