"""Cross-document linkage is separate from verification and must remain auditable."""

from copy import deepcopy

import pytest

from yanzhen.acceptanything import harness_reading as reading
from yanzhen.acceptanything import harness_requirements as requirements
from yanzhen.verifyagent.schema import digest

USAGE = "from shop.stock import Basket\nb=Basket()\nb.add('tea')\nb.read()"


def _bundle(code=USAGE, path="guide.md", words="Read the stored items."):
    return {
        "topic": "shop.stock",
        "focus": "读取商品清单",
        "documents": [
            {
                "path": path,
                "lines": {"1": words},
                "examples": [code],
                "obligations": ["original"],
            }
        ],
    }


def _link(pages, body, number, path="docs/reference.md", **changes):
    claim = {
        "id": "rule",
        "origin": "repository",
        "line": number,
        "path": path,
        "text": body.splitlines()[number - 1],
        **changes,
    }
    return requirements.attach(pages, {path: body}, [claim], ["shop"])


@pytest.mark.parametrize(
    ("body", "line"),
    [
        (
            "# shop.stock\n## class Basket\n### read\nThe result must omit empty rows.",
            4,
        ),
        ("# shop.stock.Basket.read()\nThe result must omit empty rows.", 2),
        (
            "An empty basket must make `shop.stock.Basket.read()` return an empty list.",
            1,
        ),
        ("An empty basket must make `Basket.read()` return an empty list.", 1),
        ("# 约束\n模块 `shop.stock`。\n`Basket.read()` 必须过滤空条目。", 3),
        ("# 约束\n模块 `shop.stock`。\n`Basket` 的商品清单必须过滤空条目。", 3),
    ],
)
def test_explicit_interface_binds_real_call_and_preserves_source(body, line):
    pages = [_bundle()]
    original = deepcopy(pages)
    report = _link(pages, body, line)
    assert report["added"] == 1 and report["added_pages"] == 0
    (link,) = report["links"]
    assert link["usage"] == digest(USAGE) and link["usage_path"] == "guide.md"
    assert link["call"] in {"shop.stock.Basket.read", "shop.stock.Basket"}
    assert pages[0]["documents"][0] == original[0]["documents"][0]
    addition = pages[0]["documents"][1]
    assert addition["lines"][str(line)] == body.splitlines()[line - 1]
    assert addition["obligations"] == ["rule"] and not addition["examples"]
    assert _link(pages, body, line)["added"] == 0


@pytest.mark.parametrize(
    ("body", "line"),
    [
        ("The field `read` must be numeric.", 1),
        ("The fields `Basket` and `stock` must be present.", 1),
        ("The code must call `read()`.", 1),
        ("Use `shop.stock.Basket.read()`, as recommended.", 1),
        ("Status: draft\n`shop.stock.Basket.read()` must return a list.", 2),
        ("## Draft\n`shop.stock.Basket.read()` must return a list.", 2),
        (
            "The constructor `Basket()` exists.\nA separate object is created.\nThe alias must be uppercase.",
            3,
        ),
        (
            "`shop.stock.Basket.read()` and `shop.stock.Basket.add()` must not be interleaved.",
            1,
        ),
        ("## class shop.stock.Basket\n### submit\nThis must read the first entry.", 3),
        (
            "## class shop.stock.Basket\n### read\n## class shop.other.Order\n### read\nThe result must be present.",
            5,
        ),
        ("```python\nshop.stock.Basket.read() # must return a list\n```", 2),
        ("`shop.stock.Basket.read()` must return password='private-data'.", 1),
    ],
)
def test_no_silent_assignment_of_ambiguous_or_non_authoritative_text(body, line):
    pages = [_bundle()]
    before = deepcopy(pages)
    report = _link(pages, body, line)
    assert report["added"] == 0
    assert pages == before and sum(report["skipped"].values()) == 1


def test_reject_stale_withheld_and_unusable_context():
    pages = [_bundle()]
    body = "`shop.stock.Basket.read()` must return an empty list."
    assert not _link(pages, body, 1, text="old text")["added"]
    assert not _link(pages, body, 1, origin="withheld")["added"]
    assert not _link(pages, body, 1, "docs/templates/draft.md")["added"]
    assert not _link([_bundle("from shop.stock import Basket")], body, 1)["added"]
    assert not _link([_bundle(USAGE + "\nb.send('https://outside.example')")], body, 1)[
        "added"
    ]
    assert not _link(
        [_bundle("from shop.stock import Basket, Product\nProduct().read()")], body, 1
    )["added"]


def test_same_name_in_another_module_is_ambiguous_until_qualified():
    pages = [_bundle(), _bundle(USAGE.replace("shop.stock", "shop.order"))]
    assert not _link(pages, "`Basket.read()` must omit empty rows.", 1)["added"]
    report = _link(pages, "`shop.order.Basket.read()` must omit empty rows.", 1)
    assert report["links"][0]["page"] == 1


def test_existing_same_file_ids_are_preserved_and_context_does_not_create_claims():
    pages = [_bundle()]
    report = _link(
        pages,
        "Read the stored items.\n`Basket.read()` must preserve order.\nAdditional context.",
        2,
        "guide.md",
    )
    assert report["added"] == 1
    doc = pages[0]["documents"][0]
    assert doc["examples"] == [USAGE] and doc["obligations"] == ["original", "rule"]
    assert doc["lines"]["3"] == "Additional context."


def test_capacity_creates_an_independent_page_with_original_usage(monkeypatch):
    monkeypatch.setattr(reading, "_PAGE", 700)
    pages = [_bundle(words="*" * 380)]
    before = deepcopy(pages)
    body = (
        "# shop.stock.Basket.read()\nThe returned values must be sorted alphabetically."
    )
    report = _link(pages, body, 2)
    assert report["added_pages"] == 1 and pages[:1] == before
    assert any(d["examples"] == [USAGE] for d in pages[1]["documents"])
    assert any(
        d["lines"].get("1") == body.splitlines()[0] for d in pages[1]["documents"]
    )
    assert all(reading._size_json(p) <= 700 for p in pages)


def test_import_only_can_disambiguate_but_not_prove_method_usage():
    pages = [_bundle(), _bundle("from shop.orders import Basket")]
    assert not _link(pages, "`Basket.read()` must return fresh data.", 1)["added"]
    assert not _link(pages, "### read()\nMust return fresh data.", 2)["added"]
    assert not _link(pages, "`shop.orders.Basket.read()` must return fresh data.", 1)[
        "added"
    ]
    assert _link(pages, "`shop.stock.Basket.read()` must return fresh data.", 1)[
        "added"
    ]


def test_versioned_article_requires_unchanged_text_and_digest():
    pages = [_bundle()]
    body = "`shop.stock.Basket.read()` must return fresh data."
    assert not _link(pages, body, 1, version="mismatched")["added"]
    assert _link(pages, body, 1, version=digest(body))["added"]
