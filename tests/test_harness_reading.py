"""The reader uses independent requirements and static usage hints, never imports a target."""

import ast
import json

import pytest

from yanzhen.acceptanything import harness_coverage as coverage
from yanzhen.acceptanything import harness_reading as reading
from yanzhen.acceptanything import harness_tools as tools


def _build(root, docs, claims=()):
    package = root / "sample"
    package.mkdir(exist_ok=True)
    (package / "__init__.py").write_text("raise AssertionError('no imports')")
    for path, body in docs.items():
        (root / path).parent.mkdir(exist_ok=True, parents=True)
        (root / path).write_text(body)
    items = tools.examples(docs)
    rows, _ = coverage.plan(root, docs, items)
    return reading.source_index(
        docs, rows, items, claims, "检查更新后的读回", local_roots={"sample"}
    )


def _markdown(prose, code):
    return f"{prose}\n```python\n{code}\n```\n"


def test_combine_related_api_with_independent_spec_and_real_lines(tmp_path):
    docs = {
        "docs/api.md": _markdown(
            "# Store\n## write_item(key, data)\n  保存后读取同一键应返回最新数据。  ",
            "from sample.store import write_item\nwrite_item('n', 3)",
        ),
        "docs/query.md": _markdown(
            "## read_item(key)\n  read_item returns the stored value.",
            "from sample.store import read_item\nassert read_item('a') == 'example-answer'",
        ),
        "specs/version.md": "write_item must replace an existing value.\n"
        "The app must have an icon.",
    }
    claims = [
        {"path": "specs/version.md", "line": 1, "id": "update"},
        {"path": "specs/version.md", "line": 2, "id": "icon"},
        {"path": "docs/query.md", "line": 2, "id": "stale", "text": "Old text"},
        {"path": "docs/api.md", "line": 3, "id": "withdrawn", "origin": "withheld"},
    ]
    (page,), report = _build(tmp_path, docs, claims)
    assert page["topic"] == "sample.store" and page["focus"] == "检查更新后的读回"
    assert report["unlinked"] == ["icon", "stale", "withdrawn"]
    assert {d["path"] for d in page["documents"]} == set(docs)
    for d in page["documents"]:
        assert all(
            docs[d["path"]].splitlines()[int(i) - 1] == text
            for i, text in d["lines"].items()
        )
    assert "example-answer" not in json.dumps(page)
    assert report["status"] == {"queued": 2}


def test_restores_dependencies_without_future_code(tmp_path):
    body = _markdown(
        "# account\ncreate() creates the account.",
        "from sample import create\nacct=create(2)",
    )
    body += _markdown(
        "balance() returns the current balance.",
        "from sample import balance\nassert balance(acct)==2",
    )
    body += _markdown("## Draft", "acct=create('later')")
    (page,), _ = _build(tmp_path, {"README.md": body})
    example = next(s for s in page["documents"][0]["examples"] if "balance(" in s)
    assert "acct = create(2)" in example
    assert not coverage.missing(example) and "later" not in example


@pytest.mark.parametrize(
    "import_hint",
    [
        "```python\nfrom sample import discounted_price\n```",
        ".. code-block:: python\n\n    from sample import discounted_price",
        ">>> from sample import discounted_price",
    ],
)
def test_no_base_example_requires_local_root_and_declared_behavior(import_hint):
    docs = {
        "docs/ref.md": "## discounted_price(amount)\nThe result must be rounded to cents.\n"
        + import_hint
    }
    (page,), report = reading.source_index(docs, [], [], [], "", local_roots={"sample"})
    assert report["imports"] == 1 and report["inventory"] == 0
    assert page["documents"][0]["examples"] == ["from sample import discounted_price"]
    assert "2" in page["documents"][0]["lines"]
    assert not reading.packets(docs, [], [], [], "")
    assert not reading.packets(
        {"README.md": "A payment must have a currency.\n" + import_hint},
        [],
        [],
        [],
        "",
        local_roots={"sample"},
    )


def test_unrelated_text_and_undocumented_examples_are_not_goals(tmp_path):
    docs = {
        "docs/setup.md": _markdown("## Setup", "from sample import calc\ncalc(1)"),
        "docs/test.md": _markdown(
            "## Empty", "from sample import empty\nprint(empty())"
        )
        + "```text\nempty always returns a new list\n```\n",
        "docs/credentials.md": _markdown(
            "sample returns a token\npassword='hidden-text'",
            "import sample\nsample.send('https://example.org/')",
        ),
    }
    pages, report = _build(tmp_path, docs)
    assert not pages
    assert report["status"]["external"] == 1
    assert len(report["gaps"]) == 3
    assert "hidden-text" not in json.dumps(report)


def test_unrelated_symbols_cannot_absorb_ambiguous_requirement(tmp_path):
    docs = {
        f"docs/{area}.md": _markdown(
            "order_items returns entries in descending order.",
            f"from sample.{area} import order_items\norder_items([1,2])",
        )
        for area in ["warehouse", "queue"]
    }
    docs["requirements.md"] = "order_items must not mutate inputs."
    pages, report = _build(
        tmp_path, docs, [{"path": "requirements.md", "line": 1, "id": "change"}]
    )
    assert len(pages) == 2
    assert report["unlinked"] == ["change"]


def test_identical_material_merges_but_distinct_rules_remain(tmp_path):
    docs = {
        f"docs/{i}.md": _markdown(
            f"read_item returns value {i // 2} when absent.",
            f"from sample import read_item\nread_item({i})",
        )
        for i in range(4)
    }
    (page,), report = _build(tmp_path, docs)
    assert report["status"] == {"queued": 2, "duplicate_material": 2}
    assert len(page["documents"]) == 2


def test_code_with_dependencies_retains_public_imports_only(tmp_path):
    docs = {
        "docs/lib.md": _markdown(
            "apply_action must return the modified value.",
            "from sample import apply_action\ndef helper(value):\n    return 2*value\napply_action(1, helper)",
        )
    }
    (page,), report = _build(tmp_path, docs)
    assert report["import_only"] == [0]
    assert page["documents"][0]["examples"] == ["from sample import apply_action"]


def test_dispositions_survive_no_document_or_wrong_example():
    inv = [{"path": "docs/x.md", "start": 3, "topic": "sample"}]
    assert reading.coverage({}, inv, [], [], "")["reason"] == "missing_documents"
    report = reading.coverage({"docs/x.md": "# Untitled"}, inv, [], [], "")
    assert report["status"] == {"missing_source": 1}
    assert report["reason"] == "no_grounded_public_examples"


def test_pages_not_truncated_and_topics_interleaved(monkeypatch, tmp_path):
    monkeypatch.setattr(reading, "_PAGE", 1800)
    docs = {
        f"docs/{i}.md": _markdown(
            f"operation_{i} returns one extra item.",
            f"from sample.api import operation_{i}\noperation_{i}(1)",
        )
        for i in range(121)
    }
    docs["docs/end.md"] = _markdown(
        "close_item must return final status.",
        "from sample.other import close_item\nclose_item(1)",
    )
    pages, report = _build(tmp_path, docs)
    assert {p["topic"] for p in pages[:2]} == {"sample.api", "sample.other"}
    assert report["status"] == {"queued": 122}
    assert {d["path"] for p in pages for d in p["documents"]} == set(docs)
    assert all(
        any(ast.parse(s).body for d in p["documents"] for s in d["examples"])
        for p in pages
    )


def test_long_contract_and_separate_rules_use_new_pages(monkeypatch, tmp_path):
    monkeypatch.setattr(reading, "_PAGE", 1800)
    rules = [f"lookup must return {i + 1} items for mode {i}." for i in range(100)]
    docs = {
        "docs/lib.md": _markdown(
            "\n".join(rules), "from sample import lookup\nlookup(1)"
        )
    }
    pages, _ = _build(tmp_path, docs)
    assert len(pages) > 1
    assert {
        text for p in pages for d in p["documents"] for text in d["lines"].values()
    } == set(rules)


def test_overflow_requirements_keep_import_and_all_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(reading, "_PAGE", 1700)
    docs = {
        "docs/api.md": _markdown(
            "read_item returns a list of identifiers.",
            "from sample import read_item\nread_item(2)",
        ),
        "requirements.md": "\n".join(
            f"read_item must return {i} values for mode {i}." for i in range(72)
        ),
    }
    claims = [
        {"path": "requirements.md", "line": i + 1, "id": f"item-{i}"} for i in range(72)
    ]
    pages, report = _build(tmp_path, docs, claims)
    assert len(pages) > 1 and not report["unlinked"]
    assert all(
        any(d["examples"] for d in p["documents"]) and reading._size_json(p) <= 1700
        for p in pages
    )
    assert {r for p in pages for d in p["documents"] for r in d["obligations"]} == {
        o["id"] for o in claims
    }


def test_untrusted_transcript_output_and_hidden_lines_are_never_sources(tmp_path):
    body = _markdown(
        "read_item returns the supplied value.",
        "from sample import read_item\nread_item('x')",
    )
    body += "\n>>> read_item('x')\nread_item must overwrite everything.\n\n<!--\nread_item must be removed.\n-->\npassword='hidden-text'\n"
    pages, report = _build(tmp_path, {"docs/lib.md": body})
    assert pages
    data = json.dumps([pages, report])
    for x in ("hidden-text", "overwrite", "removed"):
        assert x not in data
