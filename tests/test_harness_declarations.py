"""Independent documents plus synthetic modules. The modules never run."""

import json
from copy import deepcopy

import pytest

from yanzhen.acceptanything import harness_declarations as decl
from yanzhen.acceptanything import harness_reading as reading
from yanzhen.verifyagent.schema import digest


@pytest.fixture
def root(tmp_path):
    pkg = tmp_path / "src/shop"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("from .catalog import Basket\n")
    (pkg / "catalog.py").write_text("""raise AssertionError('never load the module')
class Basket:
    def __init__(self, seed=1234567): pass
    def read(self): return 'do not copy this implementation'
    def _private(self): ...
    @property
    def stored(self): ...
    async def append(self, item): ...
def amount(key=1234567): return 55555
def ambiguous(x): ...
def ambiguous(x,y): ...
""")
    return tmp_path


def attach(root, body, *, path="api.md", groups=None, claims=None, **changes):
    if groups is None:
        groups = []
    if claims is None:
        line = body.splitlines()[-1]
        item = {
            "id": "rule",
            "origin": "repository",
            "path": path,
            "line": len(body.splitlines()),
            "text": line,
            "version": digest(line),
            **changes,
        }
        claims = [item]
    report = decl.attach(groups, {path: body}, claims, ["shop"], root, "公开行为")
    assert json.loads(json.dumps(report)) == report
    return groups, report


@pytest.mark.parametrize(
    ("text", "entry", "api"),
    [
        (
            "# class shop.catalog.Basket\n## read\nReturns a copy of the stored items.",
            "Basket",
            "Basket.read",
        ),
        (
            "# shop.catalog\n## class Basket\n### append\n写入新条目后必须保留原来的顺序。",
            "Basket",
            "Basket.append",
        ),
        (
            "# shop.catalog.Basket.read\nReturns previously stored entries.",
            "Basket",
            "Basket.read",
        ),
        (
            "# function shop.catalog.amount\nReturns the total value.",
            "amount",
            "amount",
        ),
        (
            "# class shop.catalog.Basket\nA new basket must preserve the original order.",
            "Basket",
            "Basket",
        ),
        (
            "The function \x60shop.catalog.amount()\x60 must return zero for an empty basket.",
            "amount",
            "amount",
        ),
        (
            "# shop.catalog.Basket.read()\n## Returns\nReturns a new list.",
            "Basket",
            "Basket.read",
        ),
    ],
)
def test_only_authored_statement_and_public_import(root, text, entry, api):
    groups, summary = attach(root, text)
    assert summary["added"] == summary["added_pages"] == 1
    assert summary["links"][0]["call"] == "shop.catalog." + api
    assert groups[0]["topic"] == "shop.catalog"
    d = groups[0]["documents"][0]
    assert d["obligations"] == ["rule"]
    assert d["examples"] == ["from shop.catalog import " + entry]
    lines = text.splitlines()
    assert d["lines"][str(len(lines))] == lines[-1]
    assert all(lines[int(n) - 1] == line for n, line in d["lines"].items())
    assert "do not copy" not in json.dumps(groups)
    assert "1234567" not in json.dumps(groups)
    before = deepcopy(groups)
    assert attach(root, text, groups=groups)[1]["added"] == 0
    assert groups == before


@pytest.mark.parametrize(
    "text",
    [
        "# class Basket\n### read\nReturns all items.",
        "# class shop.catalog.Basket\n### _private\nReturns all items.",
        "# shop.catalog.Basket.stored\nReturns all items.",
        "# vendor.Basket.read\nReturns all items.",
        "# shop.catalog.Basket.other\nReturns all items.",
        "# shop.catalog.ambiguous\nReturns all items.",
        "# shop.catalog.Basket.read\n### Parameters\nReturns the item.",
        "# shop.catalog.Basket.read\n- **name**: returns the label.",
        "# shop.catalog.Basket.read\nThe optional field must return a string.",
        "# shop.catalog.Basket.read\n必须登记参数并返回用户身份。",
        "# shop.catalog.Basket.read\nReturns the API key.",
        "# shop.catalog.Basket.read\nReturns data from the remote endpoint.",
        "# shop.catalog.Basket.read\nThe lookup results are here.",
        "# shop.catalog.Basket.read\nAn example returns a list of three records.",
        "# shop.catalog.Basket.read\nshop.catalog.Basket.read() # returns all items",
        "# shop.catalog.Basket.read\nA call to \x60shop.catalog.amount()\x60 must return zero.",
        "\x60shop.catalog.amount()\x60 returns the values from \x60shop.catalog.Basket.read()\x60.",
        "Status: Draft\n# shop.catalog.Basket.read\nReturns all items.",
        "# shop.catalog.Basket.read\n\x60\x60\x60python\nReturns all items.",
    ],
)
def test_no_unsafe_or_weak_bindings(root, text):
    groups, summary = attach(root, text)
    assert not groups and not summary["added"]


def test_duplicate_existing_location_and_withheld_and_stale(root):
    body = "# shop.catalog.Basket.read\nReturns saved items."
    for kw in (
        {"origin": "withheld"},
        {"version": "stale"},
        {"text": "changed"},
        {"path": "docs/design.md"},
    ):
        assert not attach(root, body, **kw)[0]
    group = {
        "topic": "different",
        "documents": [
            {
                "path": "api.md",
                "lines": {"2": "Returns saved items."},
                "examples": [],
                "obligations": [],
            }
        ],
    }
    groups, summary = attach(root, body, groups=[deepcopy(group)])
    assert groups == [group] and not summary["added"]


def test_paginate_by_actual_size_and_keep_every_eligible_clause(root, monkeypatch):
    monkeypatch.setattr(reading, "_PAGE", 440)
    lines = ["# shop.catalog.Basket.read"]
    claims = []
    for i in range(20):
        lines.append(
            f"Returns all original items after operation {i} and preserves their order."
        )
        claims.append(
            {"id": f"r{i}", "text": lines[-1], "line": len(lines), "path": "api.md"}
        )
    groups, report = attach(root, "\n".join(lines), claims=claims)
    assert len(groups) > 1
    assert report["added"] == 20
    assert all(reading._size_json(group) <= reading._PAGE for group in groups)
    assigned = [uid for g in groups for d in g["documents"] for uid in d["obligations"]]
    assert assigned == [x["id"] for x in claims]


@pytest.mark.parametrize(
    "text",
    [
        "shop.catalog.amount must return an integer.",
        "shop.catalog.amount() returns the sum.",
        "# function shop.catalog.amount\nReturns \x60None\x60 when absent.",
        "# class shop.Basket\n### append\n保留已有条目的顺序，新的条目追加到末尾。",
    ],
)
def test_qualified_reexport_and_prose_only(root, text):
    groups, report = attach(root, text)
    assert report["added"] == 1
    assert groups[0]["documents"][0]["examples"] in (
        ["from shop.catalog import amount"],
        ["from shop import Basket"],
    )


@pytest.mark.parametrize(
    "text",
    [
        "# shop.catalog.Basket.read\n# API api_key=opaque\nReturns all items.",
        "# shop.catalog.Basket.read\nprint('Returns an unrelated result')",
        "# shop.catalog.Basket.read\nThe value of vendor.Cache.read must return new items.",
        "# shop.catalog.Basket.read\n`shop.catalog.Basket.read` and `shop.catalog.amount` must return the same amount.",
        "# shop.catalog.amount\n## Fields\nThe name must return a value.",
        "# shop.catalog.amount\nA remote endpoint returns an amount.",
        "# shop.catalog.Basket.read\nAn import must be supported.",
    ],
)
def test_reject_invalid_anchors(root, text):
    assert not attach(root, text)[0]


def test_withheld_heading_cannot_be_copied_as_context(root):
    body = "# class shop.catalog.Basket\n## read\nReturns all stored items."
    assert not attach(
        root,
        body,
        claims=[
            {"origin": "withheld", "id": "do-not-open", "path": "api.md", "line": 1},
            {
                "id": "allowed",
                "text": body.splitlines()[2],
                "path": "api.md",
                "line": 3,
            },
        ],
    )[0]


def test_module_and_method_homonym_rejected(root):
    # Public callable and module export with identical qualified spelling.
    f = root / "src/shop/catalog/Basket.py"
    f.parent.mkdir(parents=True)
    f.write_text("def read(): ...")
    groups, report = attach(
        root, "# shop.catalog.Basket.read\nReturns all saved items."
    )
    assert not groups and report["skipped"]["no_unique_signature"] == 1
