"""Conformance checks against model-provided predicates and their control copies."""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from yanzhen.acceptanything import harness_predicates as predicates


def check(op, value, expected):
    return predicates.evaluate(
        [{"left": "k", "op": op, "expected": expected, "line": 7}], {"k": value}
    )


@pytest.mark.parametrize(
    "op,good,bad,expected",
    [
        ("eq", [{"a": True}], [{"a": 1}], [{"a": True}]),
        ("eq", None, False, None),
        ("ne", 1, True, True),
        ("prefix", "ack_1", "ACK_1", "ack"),
        ("gt", 2, 1, 1),
        ("gte", 1, 0, 1),
        ("lt", 1, 2, 2),
        ("lte", 1, 2, 1),
        ("lte", 10**100, 10**100 + 1, 10**100),
        ("length", ["x"], [], 1),
        ("length", {}, {"x": 0}, 0),
        ("length", "x", "xy", 1),
        ("contains", [True, 2], [1, 2], True),
        ("contains", "abc", "def", "bc"),
        ("contains", {"x": 0}, {"y": "x"}, "x"),
        ("not_contains", "abc", "ABC", "B"),
        ("not_contains", {"x": "y"}, {"y": "x"}, "y"),
        ("not_contains", [1, 2], [2, True], True),
    ],
)
def test_real_and_control_verdict(op, good, bad, expected):
    for v, want in [(good, "pass"), (bad, "fail")]:
        ev = check(op, v, expected)
        assert ev["verdict"] == want
        assert ev["controls_ok"] is True
        row = ev["rows"][0]
        assert row["verdict"] == want and row["actual"] == v
        negative = row["controls"][0]
        assert negative["kind"] == "negative" and negative["verdict"] == "fail"
        assert check(op, negative["actual"], expected)["verdict"] == "fail"


@pytest.mark.parametrize(
    "op,value,expected",
    [
        ("gte", True, 0),
        ("lt", 1, True),
        ("prefix", None, "a"),
        ("prefix", "a", ""),
        ("contains", "", ""),
        ("not_contains", True, 1),
        ("contains", "123", 123),
        ("length", True, 0),
        ("length", [], True),
        ("eq", float("nan"), 0),
        ("ne", {"x": float("inf")}, 123),
        ("gt", "2", 1),
        ("lt", 1, "2"),
    ],
)
def test_types_fail_closed(op, value, expected):
    ev = check(op, value, expected)
    assert ev["verdict"] == "blocked" and not ev["controls_ok"]
    json.dumps(ev, allow_nan=False)


@pytest.mark.parametrize(
    "rule",
    [
        {},
        {"line": False},
        {"line": 0},
        {"line": -1},
        {"line": 1.0},
        {"left": "unknown"},
        {"op": "eval"},
        {"format": "yaml"},
        {"field": "a"},
        {"expected": None, "right": "b"},
        {"right": "a"},
        {"right": "unknown"},
        {"bogus": 0},
        {"expected": float("inf")},
    ],
)
def test_invalid_rule(rule):
    r = {"op": "eq", "line": 1, "left": "a", **rule}
    with pytest.raises(ValueError):
        predicates.validate([r], ["a", "b"])


def test_missing_is_not_null_and_other_rows_are_preserved():
    rules = [
        {"left": "a", "op": "eq", "expected": None, "line": 12},
        {"left": "b", "op": "eq", "expected": 1, "line": 11},
    ]
    rows = predicates.evaluate(rules, {"b": 1})["rows"]
    assert [r["verdict"] for r in rows] == ["blocked", "pass"]
    assert predicates.evaluate(rules, {"a": None, "b": 1})["verdict"] == "pass"
    assert predicates.evaluate([], {})["verdict"] == "blocked"
    assert (
        predicates.evaluate(
            [{"left": "a", "right": "b", "op": "eq", "line": 1}], {"a": None}
        )["verdict"]
        == "blocked"
    )


@pytest.mark.parametrize(
    "fmt,text",
    [
        ("yaml", "---\ncode: 'ord_01' # note\n---\nbody\ncode: ignored"),
        ("yaml", '---\r\ncode: "ord_01"\r\n---\r\n'),
        ("yaml", "---\ncode: ord_01\n---\n"),
        ("json", '{"code":"ord_01", "another":"ord_02"}'),
        ("json", {"code": "ord_01"}),
    ],
)
def test_equivalent_structured_representation(fmt, text):
    checks = [
        {
            "left": "written",
            "op": "eq",
            "right": "generated",
            "line": 22,
            "format": fmt,
            "field": "code",
        },
        {"left": "generated", "op": "prefix", "expected": "ord_", "line": 31},
    ]
    values = {"generated": "ord_01", "written": text}
    before = copy.deepcopy((checks, values))
    predicates.validate(checks, iter(values))
    decision = predicates.evaluate(checks, values)
    assert decision["verdict"] == "pass" and decision["controls_ok"]
    kinds = {m["kind"] for m in decision["rows"][0]["controls"]}
    assert {"equivalent", "co_error", "negative"} <= kinds
    if fmt == "yaml":
        assert "body_only" in kinds
    assert (checks, values) == before
    assert decision == json.loads(json.dumps(decision))
    assert (
        predicates.evaluate(checks, {**values, "generated": "ord_02"})["verdict"]
        == "fail"
    )


@pytest.mark.parametrize(
    "fmt,text",
    [
        ("yaml", "---\nname: test\n---\ncode: yes"),
        ("yaml", "---\n# code: yes\n---\n"),
        ("yaml", "---\ncode: yes"),
        ("yaml", "---\ncode: false\ncode: true\n---\n"),
        ("yaml", "---\ncode: &x true\ny: *x\n---\n"),
        ("yaml", "---\ncode: !!python/object/new:list []\n---\n"),
        ("json", '{"code":false,"code":true}'),
        ("json", '{"code":true, "y":NaN}'),
        ("json", '{"other":{"code":true}}'),
        ("json", '{"code":true'),
    ],
)
def test_partial_duplicate_or_ambiguous_evidence_is_blocked(fmt, text):
    checks = [
        {
            "left": "file",
            "op": "eq",
            "expected": True,
            "format": fmt,
            "field": "code",
            "line": 2,
        }
    ]
    assert predicates.evaluate(checks, {"file": text})["verdict"] == "blocked"


def test_jointly_wrong_linked_values_are_tested_as_a_group():
    checks = [
        {"left": "first", "op": "eq", "right": "second", "line": 1},
        {"left": "third", "op": "eq", "right": "second", "line": 2},
        {"left": "other", "op": "eq", "expected": "valid", "line": 3},
    ]
    values = {"first": "ok", "second": "ok", "third": "ok", "other": "valid"}
    ev = predicates.evaluate(checks, values)
    assert ev["verdict"] == "blocked" and not ev["controls_ok"]
    assert ev["rows"][0]["controls"][-1]["kind"] == "co_error"
    checks.append({"left": "third", "op": "ne", "expected": "", "line": 4})
    ev = predicates.evaluate(checks, values)
    assert ev["verdict"] == "pass" and ev["controls_ok"]
    assert ev["rows"][0]["controls"][-1]["rejected_by"] == [3]
    empty = predicates.evaluate(
        checks, {"first": "", "second": "", "third": "", "other": "valid"}
    )
    assert empty["verdict"] != "pass"


def test_large_batch_has_no_cutoff():
    n = 1400
    checks = [
        {"left": str(i), "op": "eq", "right": str(i + 1), "line": i + 1}
        for i in range(n)
    ]
    checks.append({"left": "0", "op": "eq", "expected": 1, "line": n + 1})
    out = predicates.evaluate(checks, {str(i): 1 for i in range(n + 1)})
    assert out["verdict"] == "pass"
    assert len(out["rows"]) == n + 1


def test_offline_import_without_site_packages():
    code = """
import runpy,sys
m=runpy.run_path(sys.argv[1])
assert m["evaluate"]([dict(left="a",op="eq",expected=1,line=1)],{"a":1})["verdict"]=="pass"
try:
    m["evaluate"]([dict(left="a",format="yaml",field="x",op="eq",expected=1,line=1)],{"a":"---\\nx: 1\\n---\\n"})
except ImportError:
    pass
else:
    raise AssertionError("Missing YAML parser was silently accepted")
"""
    subprocess.run(
        [sys.executable, "-I", "-S", "-c", code, str(Path(predicates.__file__))],
        check=True,
    )


@pytest.mark.parametrize(
    "annotation",
    [
        "!!bool maybe",
        "!!float test",
        "!!timestamp foo",
        "!!int abc",
        "!!omap []",
        "!!seq test",
    ],
)
def test_invalid_yaml_tag_blocks_instead_of_crashing(annotation):
    rule = {
        "left": "data",
        "format": "yaml",
        "field": "item",
        "op": "ne",
        "expected": "a",
        "line": 2,
    }
    values = {"data": f"---\nitem: {annotation}\n---"}
    out = predicates.evaluate([rule], values)
    assert out["verdict"] == "blocked" and not out["controls_ok"]


def test_shared_format_no_readback_and_explicit_blank():
    rules = [{"left": "a", "right": "b", "line": 3, "op": "eq"}]
    assert predicates.evaluate(rules, {"a": "", "b": ""})["verdict"] == "blocked"
    rules.append({"left": "a", "line": 3, "op": "eq", "expected": ""})
    assert predicates.evaluate(rules, {"a": "", "b": ""})["verdict"] == "pass"
    assert predicates.evaluate(rules, {"a": ""})["verdict"] == "blocked"


def test_wrong_body_or_comment_never_proves_frontmatter():
    rules = [
        {
            "left": "file",
            "op": "eq",
            "right": "code",
            "format": "yaml",
            "field": "id",
            "line": 17,
        },
        {"left": "code", "op": "prefix", "expected": "doc_", "line": 18},
    ]
    for header, verdict in [
        ("name: test", "blocked"),
        ("name: test\n# id: doc_01", "blocked"),
        ("id: doc_02", "fail"),
        ("id: 'doc_01'", "pass"),
    ]:
        out = predicates.evaluate(
            rules, {"code": "doc_01", "file": f"---\n{header}\n---\nid: doc_01"}
        )
        assert out["verdict"] == verdict


def test_freeze_literal_aliases_and_input_evidence():
    code = """from example import save
record = {"text": "value", "cost": -10, "empty":None}
a, b = ("a", "b")
alias = record
saved = save(record)
{"old": alias, "new":saved, "title":record["text"], "pair":[a,b], "k":len(record)}
"""
    frozen = predicates.fixed_inputs(code)
    assert frozen == {
        "old": {"text": "value", "cost": -10, "empty": None},
        "title": "value",
        "pair": ["a", "b"],
        "k": 3,
    }
    checks = [{"left": "new", "op": "eq", "right": "old", "line": 1}]
    assert predicates.plan_gaps(checks)
    assert predicates.plan_gaps(checks, frozen=frozen) == []
    values = {**frozen, "new": copy.deepcopy(frozen["old"])}
    assert predicates.evaluate(checks, values, frozen=frozen)["verdict"] == "pass"
    rewritten = copy.deepcopy(values)
    rewritten["new"]["text"] = rewritten["old"]["text"] = "changed"
    result = predicates.evaluate(checks, rewritten, frozen=frozen)
    assert result["verdict"] == "blocked" and "改写" in result["rows"][0]["reason"]


def test_fixed_input_cannot_be_evidence_or_derived_from_target_call():
    source = """import example
x=1
original=x
x=example.compute(x)
{"old":original,"new":x,"value":x*0+7,"computed":len(x)}
"""
    frozen = predicates.fixed_inputs(source)
    assert frozen == {"old": 1}
    checks = [{"left": "old", "op": "eq", "expected": 1, "line": 1}]
    assert predicates.plan_gaps(checks, frozen)
    assert predicates.evaluate(checks, {"old": 1}, frozen)["verdict"] == "blocked"


def test_independent_rule_in_a_chain():
    checks = [
        {"left": "first", "right": "second", "line": 1, "op": "eq"},
        {"left": "third", "right": "second", "line": 2, "op": "eq"},
    ]
    assert predicates.plan_gaps(checks)
    checks.append({"left": "first", "right": "input", "line": 3, "op": "eq"})
    assert predicates.plan_gaps(checks)
    assert not predicates.plan_gaps(checks, {"input": "abc"})
    values = dict.fromkeys(("first", "second", "third", "input"), "abc")
    assert predicates.evaluate(checks, values, {"input": "abc"})["verdict"] == "pass"
