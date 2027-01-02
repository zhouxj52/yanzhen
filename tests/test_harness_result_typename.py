"""v4 permits a terminal type read, never runtime reflection as a tool."""

import ast
import hashlib
import json

import pytest

from yanzhen.acceptanything.harness_witness import inspect_program, witness

PACKAGES = ["sample"]
CHECKS = [{"left": "kind", "op": "eq", "expected": "Record", "line": 2}]


def plan(expr="type(item).__name__", prefix="item = sample.fetch()"):
    return f"import sample\n{prefix}\n{{'kind': {expr}}}"


def recorded(program, value="Record", name="fetch", *, constructor=False):
    """Fixture includes exact spans, even with an inline projection and inner call."""
    call = next(
        n
        for n in ast.walk(ast.parse(program))
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == name
    )
    event = {
        "kind": "call",
        "seq": 1,
        "line": call.lineno,
        "column": call.col_offset,
        "end_line": call.end_lineno,
        "end_column": call.end_col_offset,
        "function": f"src/sample/core.py:18:{name}",
        "direct": True,
    }
    entries = [event]
    if constructor:
        entries.append(
            {
                **event,
                "kind": "construct",
                "seq": 2,
                "function": "src/sample/core.py:Record",
            }
        )
    digest = hashlib.sha256()
    for entry in entries:
        digest.update(
            json.dumps(entry, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        )
    return {
        "channel": "value",
        "source_modules": 1,
        "structural": False,
        "value": {"kind": value},
        "calls": [{"function": event["function"], "caller": call.lineno}],
        "journal": {
            "complete": True,
            "events": entries,
            "count": len(entries),
            "sha256": digest.hexdigest(),
        },
    }


@pytest.mark.parametrize(
    "program",
    [
        plan(),
        plan("type(item[0]).__name__"),
        plan("type(item.user).__name__"),
        plan("type(item['user'][0]).__name__"),
        plan("type(item).__name__", "rows = sample.fetch()\nitem = rows[0]"),
        plan("type(item).__name__", "item = await sample.fetch()"),
        plan("type(sample.fetch()).__name__", ""),
        plan("type((await sample.fetch())[0]).__name__", ""),
    ],
)
def test_projection_uses_the_actual_project_call_and_is_opt_in(program):
    obs = recorded(program)
    assert inspect_program(program, CHECKS, PACKAGES)
    assert witness(program, CHECKS, PACKAGES, obs)
    assert not inspect_program(program, CHECKS, PACKAGES, public_type=True)
    assert not witness(program, CHECKS, PACKAGES, obs, public_type=True)


def test_type_mismatch_is_left_to_the_oracle():
    p = plan()
    assert not witness(p, CHECKS, PACKAGES, recorded(p, "Unexpected"), public_type=True)
    assert witness(p, CHECKS, PACKAGES, recorded(p, False), public_type=True)
    assert witness(p, CHECKS, PACKAGES, recorded(p, "Record()"), public_type=True)


@pytest.mark.parametrize(
    "expr",
    [
        "type(1).__name__",
        "type('Record').__name__",
        "type([]).__name__",
        "type(sample).__name__",
        "type(sample.Record).__name__",
        "type(str(item)).__name__",
        "type(len(item)).__name__",
        "type(item + 2).__name__",
        "type(item == 1).__name__",
        "type(item or 1).__name__",
        "type([item][0]).__name__",
        "type(item._raw).__name__",
        "type(item['_raw']).__name__",
        "type(item['__class__']).__name__",
        "type(item.get('_name')).__name__",
        "type(*[item]).__name__",
        "type(item, other=1).__name__",
        "type(item, (), {}).__name__",
        "type(type(item)).__name__",
        "item.__class__.__name__",
        "type(item).__bases__",
        "getattr(type(item), '__name__')",
        "type(item).__name__.lower()",
        "type(item).__name__ == 'Record'",
        "str(type(item).__name__)",
        "type(item).__name__[:2]",
        "[type(item).__name__]",
        "type(item).__name__ if True else 'Record'",
        "type(sample.fetch(item)).__qualname__",
    ],
)
def test_no_other_reflection_computation_or_local_value(expr):
    assert inspect_program(plan(expr), CHECKS, PACKAGES, public_type=True)


@pytest.mark.parametrize(
    "extra",
    [
        "type = sample.fetch",
        "type: object = sample.fetch",
        "x, type = sample.fetch()",
        "import sample as type",
        "from sample import fetch as type",
        "from sample import type",
        "saved = type",
        "sample.send(type)",
        "sample.send(type(item))",
        "type('Record', (), {})",
        "kind = type(item).__name__",
        "info = item.__dict__",
        "sample.send(item.__class__)",
        "from sample._private import fetch",
        "x = len(item)\nitem = x",
        "x = item['_raw']\nitem = x",
        "item = [item][0]",
    ],
)
def test_shadowing_and_nonterminal_uses_are_forbidden(extra):
    code = plan(prefix=f"item = sample.fetch()\n{extra}")
    assert inspect_program(code, CHECKS, PACKAGES, public_type=True)


def test_input_cannot_shadow_type():
    assert inspect_program(plan(), CHECKS, PACKAGES, ["type"], public_type=True)


@pytest.mark.parametrize(
    "change",
    [
        {"op": "ne"},
        {"op": "contains"},
        {"op": "prefix"},
        {"field": "value", "format": "json"},
        {"right": "kind"},
        {"expected": None},
        {"expected": 11},
        {"expected": "_Internal"},
        {"expected": "int or float"},
        {"expected": "Record()"},
        {"expected": "str "},
        {"expected": "for"},
        {"expected": "package.Record"},
        {"expected": "Record | None"},
    ],
)
def test_only_direct_equality_against_a_single_named_type(change):
    assert inspect_program(plan(), [CHECKS[0] | change], PACKAGES, public_type=True)


def test_unchecked_and_rhs_type_projections_cannot_be_smuggled_in():
    code = plan()[:-1] + ", 'name':item.name}"
    rule = {"op": "eq", "left": "name", "expected": "Record"}
    assert inspect_program(code, [rule], PACKAGES, public_type=True)
    assert inspect_program(
        code,
        CHECKS + [{"left": "name", "op": "eq", "right": "kind"}],
        PACKAGES,
        public_type=True,
    )


def test_constructor_or_an_unrelated_action_is_not_a_witness():
    code = plan(prefix="item = sample.Record()\nsample.fetch()")
    assert witness(code, CHECKS, PACKAGES, recorded(code), public_type=True)
    assert witness(
        code,
        CHECKS,
        PACKAGES,
        recorded(code, name="Record", constructor=True),
        public_type=True,
    )


def test_named_input_echo_is_not_new_evidence():
    p = plan("type(item.user).__name__", "item = sample.fetch(user='actual')")
    assert inspect_program(p, CHECKS, PACKAGES, public_type=True)


def test_v4_reserves_builtin_even_if_no_type_projection_was_discovered():
    p = "from sample import fetch as type\n{'kind':type()}"
    assert not inspect_program(p, CHECKS, PACKAGES)
    assert inspect_program(p, CHECKS, PACKAGES, public_type=True)


def test_two_types_are_witnessed_independently():
    p = "import sample\na=sample.fetch()\nb=sample.other()\n{'kind':type(a).__name__, 'other':type(b).__name__}"
    checks = CHECKS + [CHECKS[0] | {"left": "other"}]
    assert not inspect_program(p, checks, PACKAGES, public_type=True)
    obs = recorded(p)
    obs["value"]["other"] = "Record"
    assert witness(p, checks, PACKAGES, obs, public_type=True)
