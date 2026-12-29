"""Regression for grounded feature reading, before any runtime or model call."""

import runpy

import pytest

from yanzhen.acceptanything import exploration
from yanzhen.acceptanything.discovery import Scope, sha


def passages(root, contents, path="README.md"):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(contents, encoding="utf-8")
    scope = Scope(root)
    scope.report["obligations"] = []
    return scope, list(exploration.blocks(scope))


def test_feature_items_are_verbatim_and_verified(tmp_path):
    doc = (
        "# Notes\n\n## Product features\n\n"
        "- Create public or private notes\n"
        "  only in a group you own\n"
        "  - editors can choose the audience\n"
        "- Docker deployment\n"
        "- You can view the history\n"
        "- [More...](docs/features.md)\n"
        "\n## Support\n\nUsers can report issues.\n"
    )
    scope, rows = passages(tmp_path, doc)
    features = [
        r for r in rows if r["heading"] == "## Product features" and r["line"] > 3
    ]
    assert [(r["line"], r["text"]) for r in features] == [
        (5, "\n".join(doc.splitlines()[4:7])),
        (9, "- You can view the history"),
    ]
    assert any(r["line"] == 14 and r["heading"] == "## Support" for r in rows)
    assert {r["line"] for r in scope.report["design_context"]} >= {8, 10}
    assert scope.report["cases"] == scope.report["obligations"] == []
    claim = exploration.Claim(
        source=1,
        quote="",
        role="owner",
        entity="notes",
        action="new",
        effect="visibility",
        condition="owns group",
        polarity="allow",
        counterexample="wrong group",
    )
    resolved = exploration.ground(scope, claim, {1: features[0]})
    assert resolved["line"] == 5 and resolved["end"] == 7
    assert scope.report["obligations"][0]["required"] is False
    with pytest.raises(ValueError):
        exploration.ground(
            scope,
            claim.model_copy(update={"quote": "without a group"}),
            {1: features[0]},
        )
    verify = runpy.run_path(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )["verify_source"]
    data = doc.encode()
    manifest = {"README.md": {"size": len(data), "sha256": sha(data)}}
    materials = [{"sources": rows}]
    assert verify(tmp_path, manifest, [], materials, offline_design={})[
        "passages"
    ] == len(rows)
    features[0]["line"] = 6
    with pytest.raises(ValueError):
        verify(tmp_path, manifest, [], materials, offline_design={})


def test_chinese_inline_heading_and_numbered_list(tmp_path):
    _, rows = passages(
        tmp_path,
        "### 主要功能\n1. 用户可查看自己的账单\n2. Docker deployment\n3. 读者可以编辑备注",
    )
    assert [r["line"] for r in rows] == [2, 4]
    assert [r["text"] for r in rows] == [
        "1. 用户可查看自己的账单",
        "3. 读者可以编辑备注",
    ]


@pytest.mark.parametrize(
    "doc",
    [
        "# Planned features\n\n- Create an invoice\n- Docker deployment",
        "# Features\n\nUnavailable:\n- Create an invoice\n- Docker deployment",
        "# Features\n\n- [ ] Create an invoice\n- [ ] Docker deployment",
        "# Features\n\n~~~md\n\n- Create an invoice\n- Docker deployment\n\n~~~",
        "# Features\n\n<!-- comment\n\n- Create an invoice\n- Docker deployment\n\n-->",
        "# Features\n\n- Create an invoice\n  only in Docker deployment\n- View your account",
    ],
)
def test_recover_only_independent_siblings(tmp_path, doc):
    _, rows = passages(tmp_path, doc)
    assert all("Create an invoice" not in row["text"] for row in rows)


def test_existing_documents_retain_source_boundaries(tmp_path):
    doc = "## Features\n\n* Create a draft\n* Docker deployment"
    _, rows = passages(tmp_path, doc, "docs/development/design.md")
    assert not rows
    _, rows = passages(tmp_path, doc, "spec.md")
    assert any(row["text"] == doc.split("\n\n")[1] for row in rows)
    _, rows = passages(tmp_path, doc.replace("Docker deployment", "View a draft"))
    assert any(row["text"] == "* Create a draft\n* View a draft" for row in rows)
