"""Only a documented expectation can tell if a matching bare prefix is valid."""

from __future__ import annotations

import copy
import json

import pytest

from yanzhen.acceptanything import harness_predicates as predicates


def check(left, op, expected):
    return {"left": left, "op": op, "expected": expected, "line": 2}


def relation(left, right, op="eq"):
    return {"left": left, "op": op, "right": right, "line": 3}


def evaluate(rules, values, frozen=None):
    original = copy.deepcopy((rules, values, frozen))
    result = predicates.evaluate(rules, values, frozen, explicit_keys=True)
    assert original == (rules, values, frozen)
    assert result == json.loads(json.dumps(result))
    return result


def pair(*extra, value="item-123"):
    return evaluate(
        [relation("saved", "read"), check("read", "prefix", "item-"), *extra],
        {"saved": value, "read": value},
    )


@pytest.mark.parametrize("value", ["item-123", "item-"])
def test_only_prefix_cannot_establish_full_readback(value):
    result = pair(value=value)
    assert result["verdict"] == "blocked"
    assert not result["controls_ok"]
    same, prefix = result["rows"]
    assert same["verdict"] == prefix["verdict"] == "pass"
    assert same["actual"] == same["expected"] == value
    assert same["controls"][-1] == {
        "kind": "prefix_only",
        "actual": "item-",
        "expected": "item-",
        "verdict": "pass",
        "ok": False,
        "rejected_by": [],
    }
    assert "复核" in same["reason"] and "ne" in same["reason"]


@pytest.mark.parametrize(
    "rule",
    [
        check("saved", "ne", "item-"),
        check("read", "eq", "item-123"),
        check("saved", "length", 8),
        check("read", "contains", "123"),
    ],
)
def test_independent_expectation_distinguishes_bare_prefix(rule):
    result = pair(rule)
    assert result["verdict"] == "pass" and result["controls_ok"]
    control = result["rows"][0]["controls"][-1]
    assert control["rejected_by"] == [2] and control["verdict"] == "fail"
    mismatched = pair(rule, value="item-")
    assert mismatched["verdict"] == "fail" and mismatched["controls_ok"]
    assert mismatched["rows"][2]["verdict"] == "fail"


@pytest.mark.parametrize(
    "rule", [check("saved", "eq", "item-"), check("read", "length", 5)]
)
def test_explicit_bare_prefix_contract_is_not_an_error(rule):
    result = pair(rule, value="item-")
    assert result["verdict"] == "pass" and result["controls_ok"]
    control = result["rows"][0]["controls"][-1]
    assert control["confirmed_by"] == [2]
    assert control["rejected_by"] == [] and control["verdict"] == "pass"


def test_frozen_prefix_and_expected_value_have_distinct_roles():
    frozen = {"base": "前缀:"}
    rules = [relation("a", "base", "prefix"), relation("b", "a")]
    values = {"a": "前缀:", "b": "前缀:", **frozen}
    assert evaluate(rules, values, frozen)["verdict"] == "blocked"
    rules.append(relation("b", "base"))
    confirmed = evaluate(rules, values, frozen)
    assert confirmed["verdict"] == "pass"
    assert confirmed["rows"][1]["controls"][-1]["confirmed_by"] == [2]
    assert evaluate(rules, values)["verdict"] == "blocked"
    assert evaluate(rules, {**values, "base": "前"}, frozen)["verdict"] == "blocked"


def test_mutation_follows_equal_field_reads_only():
    field = {"format": "json", "field": "key"}
    rules = [
        relation("file", "generated") | field,
        relation("copy", "generated"),
        check("file", "prefix", "文-") | field,
        check("file", "ne", "文-") | {**field, "field": "other"},
        check("copy", "contains", "文"),
        check("copy", "ne", ""),
        check("generated", "prefix", "文"),
    ]
    data = {"key": "文-123", "other": "ok"}
    values = {"file": json.dumps(data), "generated": data["key"], "copy": data["key"]}
    result = evaluate(rules, values)
    assert result["verdict"] == "blocked"
    for row in result["rows"][:2]:
        assert row["controls"][-1]["actual"] == "文-"
        assert not row["controls"][-1]["ok"]
    rules.append(check("copy", "ne", "文-"))
    confirmed = evaluate(rules, values)
    assert confirmed["verdict"] == "pass"
    for row in confirmed["rows"][:2]:
        assert row["controls"][-1]["rejected_by"] == [7]


def test_keep_genuine_mismatch_unavailable_data_and_simple_prefix_distinct():
    rules = [check("a", "prefix", "x"), relation("a", "b")]
    assert evaluate(rules, {"a": "x1", "b": "x2"})["verdict"] == "fail"
    assert evaluate(rules, {"a": "x1"})["verdict"] == "blocked"
    assert evaluate(rules[:1], {"a": "x"})["verdict"] == "pass"
    assert evaluate(rules, {"a": "x1", "b": "x1"}, {"b": "x1"})["verdict"] == "pass"


def test_unrelated_failure_preserved_without_granting_coverage_to_a_weak_readback():
    rules = [
        check("status", "eq", "sent"),
        relation("a", "b"),
        check("b", "prefix", "x"),
        relation("c", "d"),
        check("d", "prefix", "x"),
        check("c", "ne", "x"),
    ]
    values = {"a": "x1", "b": "x1", "c": "x2", "d": "x2", "status": "queued"}
    result = evaluate(rules, values)
    assert result["verdict"] == "blocked" and not result["controls_ok"]
    failure, weak, _, strong, _, _ = result["rows"]
    assert failure["verdict"] == "fail" and failure["actual"] == "queued"
    assert weak["controls"][-1]["rejected_by"] == [] and weak["reason"]
    assert strong["controls"][-1]["rejected_by"] == [5] and not strong["reason"]
    resolved = evaluate([*rules, check("a", "ne", "x")], values)
    assert resolved["verdict"] == "fail" and resolved["controls_ok"]
    assert resolved["rows"][0] == failure


def test_legacy_controls_remain_replayable():
    rules = [relation("a", "b"), check("a", "prefix", "x")]
    values = {"a": "x", "b": "x"}
    legacy = predicates.evaluate(rules, values, mapping_subsets=False)
    assert legacy["verdict"] == "pass"
    assert legacy == predicates.evaluate(rules, values)
    assert legacy["rows"][0]["controls"][-1] == {
        "kind": "co_error",
        "actual": "",
        "expected": "",
        "verdict": "fail",
        "ok": True,
        "rejected_by": [1],
    }
    assert evaluate(rules, values)["verdict"] == "blocked"
