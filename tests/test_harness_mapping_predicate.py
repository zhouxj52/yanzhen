"""Subset assertions are strict about values, independent sources and legacy receipts."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from yanzhen.acceptanything import harness_predicates as predicates


def check(actual, expected, op="contains", **kwargs):
    rule = {"left": "data", "op": op, "line": 3, "expected": expected}
    before = copy.deepcopy((rule, actual))
    evaluation = predicates.evaluate([rule], {"data": actual}, **kwargs)
    assert (rule, actual) == before
    return evaluation


def test_mapping_subset_is_not_just_a_key_set():
    expected = {"a": 1, "b": {"name": "test", "items": [True, None]}}
    result = check({**expected, "more": "ok"}, expected)
    assert result["verdict"] == "pass"
    controls = result["rows"][0]["controls"]
    assert all(c["ok"] for c in controls)
    assert {c["kind"]: c["verdict"] for c in controls} == {
        "negative": "fail",
        "superset": "pass",
        "missing_key": "fail",
        "wrong_value": "fail",
        "wrong_type": "fail",
        "empty_subset": "blocked",
    }
    for actual in [
        {"a": 1},
        {"b": expected["b"]},
        {"a": 1, "b": {"name": "test", "items": [1, None]}},
        {"a": 1, "b": {**expected["b"], "extra": True}},
    ]:
        assert check(actual, expected)["verdict"] == "fail"


@pytest.mark.parametrize(
    ("actual", "expected", "passes"),
    [
        ({"k": "v"}, {"k": "v"}, True),
        ({"key": True}, {"key": 1}, False),
        ({"key": 1}, {"key": 1.0}, False),
        ({"key": [1, False]}, {"key": [1, 0]}, False),
        ({"key": {"x": False}}, {"key": {"x": 0}}, False),
        ({"key": None}, {"key": None}, True),
        ({}, {"key": None}, False),
        ({"key": []}, {"key": []}, True),
        ({"key": {"x": 1}}, {"key": {}}, False),
        ({"KEY": 1}, {"key": 1}, False),
        ({"_probe": "x", "_probe_": 9}, {"_probe": "x"}, True),
    ],
)
def test_mapping_value_types_and_null_vs_missing(actual, expected, passes):
    result = check(actual, expected)
    assert result["verdict"] == ("pass" if passes else "fail")
    opposite = check(actual, expected, "not_contains")
    assert opposite["verdict"] == ("fail" if passes else "pass")
    assert result["controls_ok"] and opposite["controls_ok"]


@pytest.mark.parametrize(
    ("op", "expected"),
    [
        ("contains", {}),
        ("not_contains", {}),
        ("contains", {"": 3}),
        ("not_contains", {"   ": 4}),
        ("contains", {1: "value"}),
        ("not_contains", {"a": 1, "b": 2}),
        ("contains", {"k": float("inf")}),
    ],
)
def test_empty_or_ambiguous_object_constraints_are_not_success_or_failure(op, expected):
    result = check({"a": 1}, expected, op)
    assert result["verdict"] == "blocked" and not result["controls_ok"]


def test_no_partial_list_membership_or_key_semantics_change():
    for mode in ("contains", "not_contains"):
        for actual, expected in [
            ([{"k": "v", "more": 2}], {"k": "v"}),
            ([{"k": "v"}], {"k": "v"}),
            ([{}], {}),
            ({"k": 1}, "k"),
            ("abc", "b"),
            (["abc"], "a"),
        ]:
            assert check(actual, expected, mode) == check(
                actual, expected, mode, mapping_subsets=False
            )
    assert check([{"k": "v", "more": 2}], {"k": "v"})["verdict"] == "fail"
    assert check([{}], {})["verdict"] == "pass"


def test_legacy_failure_receipt_remains_reproducible():
    result = check({"item": "x"}, {"item": "x"}, mapping_subsets=False)
    assert result == {
        "verdict": "blocked",
        "controls_ok": False,
        "rows": [
            {
                "rule": {
                    "left": "data",
                    "op": "contains",
                    "line": 3,
                    "expected": {"item": "x"},
                },
                "expected": {"item": "x"},
                "actual": {"item": "x"},
                "verdict": "blocked",
                "controls": [],
                "reason": "包含检查需要数组、对象键或文本",
            }
        ],
    }


def test_live_subset_comparison_needs_an_independent_expected_value():
    compare = {"left": "data", "op": "contains", "right": "reference", "line": 1}
    weak = {"left": "reference", "op": "length", "expected": 1, "line": 1}
    frozen = {"reference": {"k": 1}}
    data = {"data": {"k": 1, "id": "doc"}, "reference": {"k": 1}}
    result = predicates.evaluate([compare, weak], data)
    assert result["verdict"] == "blocked"
    assert result["rows"][0]["controls"][-1]["kind"] == "co_error"
    assert result["rows"][0]["controls"][-1]["rejected_by"] == []
    assert predicates.evaluate([compare], data, frozen)["verdict"] == "pass"
    strong = {"left": "reference", "op": "eq", "expected": {"k": 1}, "line": 2}
    verified = predicates.evaluate([compare, strong], data)
    assert verified["verdict"] == "pass"
    joint = verified["rows"][0]["controls"][-1]
    assert joint["rejected_by"] == [1]
    assert joint["actual"]["k"] == joint["expected"]["k"] != 1
    assert (
        predicates.evaluate(
            [compare, strong], {"data": {"k": 0}, "reference": {"k": 0}}
        )["verdict"]
        == "fail"
    )
    for malformed in (
        {"reference": {}, "data": {}},
        {"reference": {"k": True}, "data": {"k": True}},
    ):
        assert predicates.evaluate([compare], malformed, frozen)["verdict"] == "blocked"
    assert (
        predicates.evaluate(
            [compare], {"data": {}, "reference": {}}, {"reference": {}}
        )["verdict"]
        == "blocked"
    )


@pytest.mark.parametrize("fmt", ["json", "yaml"])
def test_document_field_and_anti_duplicate_controls(fmt):
    rule = {
        "line": 3,
        "left": "file",
        "op": "contains",
        "format": fmt,
        "field": "root",
        "expected": {"enabled": True},
    }
    values = {"file": json.dumps({"root": {"enabled": True, "v": 2}})}
    duplicate = '{"root":{"enabled":false,"enabled":true}}'
    if fmt == "yaml":
        pytest.importorskip("yaml")
        values["file"] = "---\nroot:\n  enabled: true\n  v: 2\n---"
        duplicate = "---\nroot:\n  enabled: false\n  enabled: true\n---"
    result = predicates.evaluate([rule], values)
    assert result["verdict"] == "pass"
    assert all(c["ok"] for c in result["rows"][0]["controls"])
    assert predicates.evaluate([rule], {"file": duplicate})["verdict"] == "blocked"


def test_reviewer_runs_without_installed_site_packages():
    code = """
import runpy,sys
m=runpy.run_path(sys.argv[1])
checks=[{"left":"a","op":"contains","expected":{"b":1},"line":2}]
values={"a":{"b":1,"other":False}}
assert m["evaluate"](checks,values,mapping_subsets=True)["verdict"]=="pass"
assert m["evaluate"](checks,values,mapping_subsets=False)["verdict"]=="blocked"
"""
    subprocess.run(
        [sys.executable, "-B", "-I", "-S", "-c", code, str(Path(predicates.__file__))],
        check=True,
    )


@pytest.mark.parametrize("op", ["contains", "not_contains"])
@pytest.mark.parametrize(
    "data",
    [
        {"key": "value"},
        {"other": "key"},
        {"outer": {"response": "key"}},
        {},
    ],
)
def test_explicit_mode_blocks_mapping_to_text_instead_of_reporting_a_business_failure(
    data, op
):
    old = check(data, "key", op, mapping_subsets=False)
    assert old["verdict"] == (
        "pass" if ("key" in data) == (op == "contains") else "fail"
    )
    assert old == check(data, "key", op, explicit_keys=False)
    result = check(data, "key", op, explicit_keys=True)
    assert result["verdict"] == "blocked" and not result["controls_ok"]
    assert (
        "has_key" in result["rows"][0]["reason"]
        and "lacks_key" in result["rows"][0]["reason"]
    )


@pytest.mark.parametrize(
    "data",
    [
        {"key": None},
        {"key": False},
        {"key": 0},
        {"key": {}},
        {"sub": {"key": True}},
        {"other": "key"},
        {"KEY": True},
        {},
    ],
)
def test_explicit_keys_are_about_the_top_level_only(data):
    for op in ("has_key", "lacks_key"):
        result = check(data, "key", op, explicit_keys=True)
        assert result["verdict"] == (
            "pass" if ("key" in data) == (op == "has_key") else "fail"
        )
        assert result["controls_ok"] and all(
            c["ok"] for c in result["rows"][0]["controls"]
        )
        controls = {c["kind"]: c["verdict"] for c in result["rows"][0]["controls"]}
        assert controls["negative"] == "fail"
        assert controls["nested_only"] == controls["value_only"]
        assert controls["null_value"] != controls["nested_only"]


@pytest.mark.parametrize("op", ["has_key", "lacks_key"])
def test_explicit_key_rule_rejects_wrong_types_and_empty_keys(op):
    for bad in ("", "   ", True, 1, None, [], {"k": "v"}):
        with pytest.raises(ValueError):
            predicates.validate(
                [{"left": "a", "line": 1, "expected": bad, "op": op}], ["a"]
            )
        assert check({"ok": True}, bad, op, explicit_keys=True)["verdict"] == "blocked"
    for invalid in ([{"key": True}], "key", 1, False, None):
        assert check(invalid, "key", op, explicit_keys=True)["verdict"] == "blocked"
    dynamic = [{"left": "data", "line": 1, "op": op, "right": "name"}]
    assert (
        predicates.evaluate(
            dynamic, {"data": {"key": True}, "name": 1}, explicit_keys=True
        )["verdict"]
        == "blocked"
    )


@pytest.mark.parametrize("op", ["contains", "not_contains"])
def test_explicit_keys_mode_keeps_strings_lists_and_subsets_unchanged(op):
    for data, expected in [
        (["item", "other"], "item"),
        ("text fragment", "frag"),
        ([{"a": 1}], {"a": 1}),
        ({"a": "b"}, {"a": "b"}),
    ]:
        assert check(data, expected, op, explicit_keys=True) == check(
            data, expected, op, explicit_keys=False
        )


def test_extracting_actual_text_field_is_independent_of_key_presence():
    data = {"response": "text fragment"}
    rule = {
        "left": "object",
        "op": "contains",
        "line": 1,
        "expected": "frag",
        "format": "json",
        "field": "response",
    }
    assert (
        predicates.evaluate([rule], {"object": data}, explicit_keys=True)["verdict"]
        == "pass"
    )
    assert (
        predicates.evaluate(
            [rule], {"object": {"response": "other"}}, explicit_keys=True
        )["verdict"]
        == "fail"
    )
    assert (
        predicates.evaluate(
            [rule], {"object": {"response": {"nested": "frag"}}}, explicit_keys=True
        )["verdict"]
        == "blocked"
    )
