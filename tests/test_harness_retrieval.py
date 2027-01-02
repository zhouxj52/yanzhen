"""Public declarations guide selection only. All returned usage stays verbatim."""

from copy import deepcopy

import pytest

from yanzhen.acceptanything import harness_retrieval as retrieval


def _page(
    uid,
    *codes,
    topic="shop.stock",
    quote="Cart.read returns the stored quantity.",
    signatures="",
):
    return {
        "id": uid,
        "topic": topic,
        "packages": ["shop"],
        "sources": [{"quote": quote}],
        "signatures": signatures,
        "usage": list(codes),
    }


IMPORT = "from shop.stock import Cart"
SETUP = IMPORT + "\nc=Cart()"
READ = SETUP + "\nc.put('apple',3)\nawait c.read('apple')"


def test_retrieves_verbatim_chained_usage_over_constructor():
    current = _page("a", IMPORT)
    pages = [current, _page("b", SETUP, READ)]
    expected = deepcopy(pages)
    seen = set()
    result = retrieval.supplement(current, pages, "缺少先写入再读取的调用示例", seen)
    assert result == [{"packet": "b", "topic": current["topic"], "usage": READ}]
    assert seen == {READ}
    assert pages == expected
    assert "验收标准" in retrieval.USAGE_ONLY


def test_repeated_calls_advance_until_all_distinct_operations_returned(monkeypatch):
    monkeypatch.setattr(retrieval, "_WINDOW", 330)
    current = _page("a", IMPORT)
    actions = {f"{SETUP}\nc.op{i}()" for i in range(108)}
    other = _page("b", *sorted(actions), *sorted(actions))
    seen, returned = set(), set()
    while batch := retrieval.supplement(current, [current, other], "Cart", seen):
        assert retrieval._cost(batch) <= 330
        for item in batch:
            assert item["usage"] not in returned
            returned.add(item["usage"])
    assert seen == returned == actions


def test_does_not_repeat_current_program_or_renamed_and_revalued_variant():
    current = _page("a", READ)
    renamed = (
        READ.replace("c=", "x=")
        .replace("c.", "x.")
        .replace("apple", "lemon")
        .replace("3", "10")
    )
    alternative = SETUP + "\nc.read('abc',strict=True)"
    other = _page("b", renamed, READ, alternative)
    seen = set()
    (got,) = retrieval.supplement(current, [other], "read", seen)
    assert got["usage"] == alternative
    assert not retrieval.supplement(current, [other], "Cart", seen)


def test_query_cannot_create_relationship_or_select_spoofed_import():
    current = _page("a", IMPORT)
    unrelated = _page(
        "b",
        "from shop.stock import Cart, Returns\nReturns().read('key')",
        "from shop.other import Cart\nCart().check()",
        "from shop.stock import Cart\nCart=1\nCart.buy()",
    )
    assert not retrieval.supplement(current, [unrelated], "Returns Cart buy", set())


def test_cross_topic_requires_public_symbol_and_same_project():
    current = _page(
        "a",
        IMPORT,
        quote="MoneyUnit preserves currency. OrderKey.format returns a key.",
    )
    related = "from shop.money import MoneyUnit\nMoneyUnit('abc')"
    wrong = "from thirdparty import MoneyUnit\nMoneyUnit('abc')"
    other = _page("b", related, wrong, topic="shop.money")
    (got,) = retrieval.supplement(current, [other], "MoneyUnit", set())
    assert got["usage"] == related


def test_same_symbol_in_two_modules_does_not_bind_in_error():
    current = _page("a", quote="CheckoutSession.read returns the state.")
    pages = [
        _page(
            area, f"from shop.{area} import CheckoutSession\nCheckoutSession().read()"
        )
        for area in ["returns", "payment"]
    ]
    assert not retrieval.supplement(current, pages, "CheckoutSession", set())
    current["sources"][0]["quote"] = (
        "shop.payment.CheckoutSession.read returns the state."
    )
    (got,) = retrieval.supplement(current, pages, "session", set())
    assert got["packet"] == "payment"


def test_package_alias_does_not_grant_access_to_unrelated_imports():
    current = _page("a", "import shop.stock as s\ns.Cart()", quote="")
    other = _page("b", "import shop.stock as s\ns.Supplier().report()", READ)
    (got,) = retrieval.supplement(current, [other], "report", set())
    assert got["usage"] == READ


@pytest.mark.parametrize(
    "code",
    [
        IMPORT,
        SETUP + "\nassert c.read(1)==8",
        SETUP + "\nc._read(1)",
        SETUP + "\nc.send('https://example.org/test')",
        SETUP + "\nc.save(password='example')",
        SETUP + "\nunknown()",
        SETUP + "\nc.read(...)",
        SETUP + "\nopen('file')",
        SETUP + "\nimport os\nos.getcwd()",
        SETUP + "\nif true: c.read()",
        SETUP + "\nc.read(" + repr("x" * 3400) + ")",
        IMPORT + "\ndef sample(c): return c.read()",
        IMPORT + "\nCart(",
    ],
)
def test_unsafe_unsupported_or_unbounded_program_is_not_a_usage_hint(code):
    assert not retrieval.supplement(
        _page("a", IMPORT), [_page("b", code)], "read", set()
    )


def test_signatures_can_identify_api_and_request_ranks_matching_method():
    current = _page(
        "a", quote="读取最近一次写入结果。", signatures=IMPORT + "\nCart.read(item)"
    )
    other = _page("b", SETUP + "\nc.remove(1)", READ)
    got = retrieval.supplement(current, [other], "Cart.read", set())
    assert got[0]["usage"] == READ


def test_different_fully_qualified_declaration_is_not_ambiguous_even_when_unique():
    current = _page("a", quote="shop.stock.CheckoutSession provides a unique session.")
    other = _page("b", "from shop.depot import CheckoutSession\nCheckoutSession()")
    assert not retrieval.supplement(current, [other], "CheckoutSession", set())


def test_does_not_prevent_a_missing_await_from_being_discovered():
    current = _page("a", READ.replace("await ", ""))
    candidate = _page("b", READ)
    (hit,) = retrieval.supplement(current, [candidate], "read", set())
    assert hit["usage"] == READ


def test_unrequested_mutation_and_explicit_search():
    current = _page("a", IMPORT)
    candidate = _page("b", SETUP + "\nc.delete_all()")
    assert not retrieval.supplement(current, [candidate], "读取", set())
    assert retrieval.supplement(current, [candidate], "删除", set())


def test_rejected_keyword_recovers_actual_constructor_signature():
    current = _page("a", IMPORT)
    other = _page("b", READ, IMPORT + "\nc=Cart(batch=3)\nc.put('apple',3)")
    got = retrieval.supplement(
        current,
        [current, other],
        "Cart.put() got an unexpected keyword argument 'batch'",
        set(),
    )
    assert "Cart(batch=" in got[0]["usage"]
