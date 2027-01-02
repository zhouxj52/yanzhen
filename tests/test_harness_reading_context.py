"""Supplemental usage is statically extracted; it never supplies expected values."""

import ast
import json

import pytest

from yanzhen.acceptanything import harness_coverage as coverage
from yanzhen.acceptanything import harness_reading as reading
from yanzhen.acceptanything import harness_tools as tools
from yanzhen.verifyagent.schema import digest


def _doc(prose, code):
    return f"## Usage\n{prose}\n```python\n{code}\n```\n"


def _read(root, docs):
    folder = root / "shop"
    folder.mkdir(exist_ok=True)
    (folder / "__init__.py").write_text(
        "raise AssertionError('do not import the target')"
    )
    for path, text in docs.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    examples = tools.examples(docs)
    inventory, _ = coverage.plan(root, docs, examples)
    return reading.source_index(docs, inventory, examples, [], "", local_roots=["shop"])


def _supplements(pages, report):
    for receipt in report["usage_hints"]:
        p = pages[receipt["page"]]
        hints = [
            s
            for d in p["documents"]
            if d["path"] == receipt["path"]
            for s in d["examples"]
            if digest(s) == receipt["usage"]
        ]
        assert len(hints) == 1
        code = hints[0]
        tools.check_program(code)
        assert not coverage.missing(code) and not coverage.external(code)
        compile(code, "<usage>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        yield code


def test_async_wrapper_includes_state_and_repeat_operations_but_no_answers(tmp_path):
    path = "docs/orders.md"
    docs = {
        path: _doc(
            "Order.total returns the sum of items added.",
            """from shop import Order as Basket, Extra
async def example():
    order = Basket("books")
    scratch = Extra()
    order.add(3)
    order.add(3)
    total = await order.total()
    print("precomputed answer")
    return total
""",
        )
    }
    pages, report = _read(tmp_path, docs)
    (usage,) = _supplements(pages, report)
    assert usage.splitlines() == [
        "from shop import Order as Basket",
        "order = Basket('books')",
        "order.add(3)",
        "order.add(3)",
        "await order.total()",
    ]
    assert report["usage_hints"][0]["start"] == 4
    doc = pages[0]["documents"][0]
    assert not doc["obligations"]
    assert "precomputed answer" not in json.dumps(pages)
    assert all(
        docs[path].splitlines()[int(i) - 1] == text for i, text in doc["lines"].items()
    )


def test_uses_standalone_part_without_deleting_a_required_callback(tmp_path):
    docs = {
        "docs/hooks.md": _doc(
            "Order.total returns the current amount.",
            """from shop import Order
def callback(o):
    return o.amount
o=Order(10)
o.apply(callback)
o.total()
""",
        )
    }
    pages, report = _read(tmp_path, docs)
    (usage,) = _supplements(pages, report)
    assert usage == "from shop import Order\nOrder(10)"
    assert ".total()" not in usage and ".apply(" not in usage


@pytest.mark.parametrize(
    "body",
    [
        "def callback(o):\n    return o.total()\napply_action(callback)",
        "def run(apply_action):\n    apply_action(9)",
        "def run():\n    return apply_action._internal(9)",
        "def run():\n    return apply_action('https://example.com')",
        "def run(x):\n    if x:\n        return apply_action(9)",
    ],
)
def test_no_unsupported_call_or_unrelated_module(tmp_path, body):
    docs = {
        "docs/input.md": _doc(
            "apply_action must return the new amount.",
            "from shop import apply_action\n" + body,
        )
    }
    pages, report = _read(tmp_path, docs)
    assert not report["usage_hints"]
    assert not any(
        isinstance(n, ast.Call)
        for p in pages
        for d in p["documents"]
        for code in d["examples"]
        for n in ast.walk(ast.parse(code))
    )


def test_does_not_suggest_a_different_submodule(tmp_path):
    docs = {
        "docs/input.md": _doc(
            "Card returns an identifier.",
            """from shop.cards import Card
from shop.orders import Order
def example():
    return Order(7)
""",
        )
    }
    pages, report = _read(tmp_path, docs)
    assert pages[0]["topic"] == "shop.cards"
    assert not report["usage_hints"]


def test_neighbor_matches_public_symbol_and_keeps_original_pages(tmp_path, monkeypatch):
    monkeypatch.setattr(reading, "_PAGE", 1250)
    docs = {
        "docs/background.md": _doc(
            "Order.cancel returns the current status. " + " " * 458,
            "from shop.orders import Order",
        ),
        "docs/usage.md": _doc(
            "Order.cancel returns the cancellation number. " + " " * 458,
            "from shop.orders import Order\no=Order(10)\no.cancel()",
        ),
    }
    with monkeypatch.context() as original:
        original.setattr(reading, "_complement", lambda *args: [])
        before, _ = _read(tmp_path, docs)
    pages, report = _read(tmp_path, docs)
    assert len(pages) == len(before) == 2
    (usage,) = _supplements(pages, report)
    assert "o.cancel()" in usage
    assert report["usage_hints"][0]["neighbor"]
    assert report["usage_hints"][0]["path"] == "docs/usage.md"

    def references(p):
        return [
            (d["path"], d["lines"], d["obligations"])
            for d in p["documents"]
            if d["lines"]
        ]

    assert [references(p) for p in pages] == [references(p) for p in before]
    assert all(reading._size_json(p) <= 1250 for p in pages)


def test_order_preserves_local_dependency_and_does_not_fill_from_other_scope(tmp_path):
    docs = {
        "docs/usage.md": _doc(
            "Order.confirm returns the confirmed payment.",
            """from shop import Order, Currency
currency = Currency('usd')
def run():
    o = Order(5)
    o.confirm(currency)
    return o
""",
        )
    }
    pages, report = _read(tmp_path, docs)
    (usage,) = _supplements(pages, report)
    assert (
        usage.index("currency = Currency(")
        < usage.index("o = Order(")
        < usage.index("o.confirm(")
    )
