"""Regression checks for method readouts across alternative request configurations."""

from __future__ import annotations

import ast
import json

import pytest

from yanzhen.acceptanything.harness_access import hints, scoped_hints
from yanzhen.verifyagent.schema import digest

IMPORT = "from store.api import Reader\n"
PAGE = {
    "topic": "store.api",
    "packages": ["store"],
    "sources": [{"path": "io.md", "sha256": "a" * 64}],
    "usage": [IMPORT + "r = Reader()\nr.read()\nr.fetch()"],
}


def sample(readout, action="read", path="io.md"):
    program = IMPORT + f"r = Reader('sampleMode')\ny = await r.{action}()\n{readout}"
    return {
        "program": program,
        "goal": {
            "topic": "store.api",
            "execution": digest(ast.dump(ast.parse(program))),
        },
        "source": {"path": path, "sha256": "a" * 64},
        "expected": "sampleAnswer",
    }


def test_one_method_can_have_incompatible_mappings_keep_only_the_container():
    plans = [
        sample("y.data"),
        sample("y.state"),
        sample("y.data.get('plain')"),
        sample("y.data['formatted'].title"),
    ]
    before = json.dumps(plans)
    old = hints(PAGE, plans)
    assert "store.api.Reader.read → out.data.get('plain')" in old
    rows = scoped_hints(PAGE, plans)
    assert rows == scoped_hints(PAGE, reversed(plans))
    assert len(rows) == 2
    assert "store.api.Reader.read → out.state" in rows
    assert any(x.startswith("store.api.Reader.read → out.data（") for x in rows)
    assert "缺键与空值" in "".join(rows)
    assert not any(
        s in "".join(rows)
        for s in ["plain", "formatted", "sampleMode", "sampleAnswer", "get(", "["]
    )
    assert json.dumps(plans) == before and hints(PAGE, plans) == old


@pytest.mark.parametrize(
    "expr",
    [
        "y['sampleValue']",
        "y.get('sampleValue')",
        "y.get('sampleValue', {}).get('inner')",
        "y['sampleValue'].label",
    ],
)
def test_mapping_at_root_does_not_recommend_comparing_the_object(expr):
    [row] = scoped_hints(PAGE, [sample(expr)])
    assert row.startswith("store.api.Reader.read → 示例按键取值")
    assert "配置" in row and "缺键与空值" in row
    assert not any(s in row for s in ("out", "sampleValue", "inner", "label", "get("))


def test_single_nested_sample_has_no_branch_key_even_if_repeated():
    plans = [sample("y.record.payload.get('branchOnly').more")] * 99
    [row] = scoped_hints(PAGE, plans)
    assert row.startswith("store.api.Reader.read → out.record.payload（")
    assert "示例" in row and "branchOnly" not in row and ".more" not in row


def test_prefix_reduction_keeps_explicit_methods_siblings_and_names_separate():
    rows = scoped_hints(
        PAGE,
        [
            sample("y.record"),
            sample("y.record.name"),
            sample("y.records.name"),
            sample("y.record.name", "fetch"),
            sample("y['sampleValue']"),
        ],
    )
    assert len(rows) == 4
    assert any(row.startswith("store.api.Reader.read → out.record（") for row in rows)
    assert "store.api.Reader.read → out.record.name" not in rows
    assert "store.api.Reader.fetch → out.record.name" in rows
    assert "store.api.Reader.read → out.records.name" in rows


def test_prefix_selection_precedes_context_budget_and_weights():
    plans = [sample(f"y.detail.entry_{i}") for i in range(120)]
    plans.extend(
        [sample("y.detail", path="another.md"), sample("y.detail.entry_1.name")]
    )
    [row] = scoped_hints(PAGE, plans)
    assert row.startswith("store.api.Reader.read → out.detail（") and "entry" not in row


def test_structural_hint_is_not_emitted_for_a_rejected_program():
    records = [
        sample("y.payload[key]"),
        sample("y.payload['_private']"),
        sample("y.payload.get('password')"),
        sample("y.record['fake'] == 'value'"),
    ]
    records.append({**sample("y.data"), "program": IMPORT + "Reader().read().fake"})
    assert not scoped_hints(PAGE, records)


def test_conditional_annotations_are_included_in_the_page_budget():
    plans = [sample(f"y.branch_{i}['value']") for i in range(80)]
    hints_in_order = scoped_hints(PAGE, plans)
    assert hints_in_order and hints_in_order == scoped_hints(PAGE, reversed(plans))
    assert len(json.dumps(hints_in_order, ensure_ascii=False)) <= 480


def test_nested_dictionary_does_not_make_parent_a_mapping():
    [row] = scoped_hints(PAGE, [sample("y.record"), sample("y.record.extra['code']")])
    assert row.startswith("store.api.Reader.read → out.record（")
    assert "具体字段" in row and "键名" not in row
