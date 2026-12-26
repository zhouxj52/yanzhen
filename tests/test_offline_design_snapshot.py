"""Source checks for frozen plans with no runnable application."""

import hashlib
import json
import runpy

import pytest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
check_source = REVIEW["scoped_source"]
digest = REVIEW["digest"]
READING = "The editor can save a draft.\nThe reader cannot see it."
QUOTE = "save a draft"
PATH = "guide.md"


@pytest.fixture
def plan(tmp_path):
    raw = (
        "\ufeffIntro\r\n" + READING.replace("\n", "\r\n") + "\r\nGET /draft\r\n"
    ).encode()
    (tmp_path / PATH).write_bytes(raw)
    manifest = {PATH: {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}}
    saved = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    discovery = {
        "reading_version": 2,
        "reading": [{"sources": [{"path": PATH, "line": 2, "text": READING}]}],
        "semantics": [{"item": "a", "path": PATH, "line": 2, "quote": QUOTE}],
        "obligations": [
            {
                "id": "a",
                "origin": "semantic",
                "path": PATH,
                "line": 2,
                "text": QUOTE,
                "version": digest(QUOTE),
            },
            {
                "id": "b",
                "origin": "operation",
                "path": PATH,
                "line": 4,
                "text": "GET /draft",
                "version": digest("GET /draft"),
            },
            {"id": "c", "origin": "operator", "text": "Independent requirement."},
        ],
        "draft_batches": [
            {"sources": ["a", "b", "c"], "state": "unavailable"},
            {"sources": ["a", "b", "c"], "state": "read"},
        ],
    }
    return {"project": {"source_sha256": saved}, "automation": {"discovery": discovery}}


def test_independent_materials_do_not_count_as_executed_citations(tmp_path, plan):
    assert check_source(tmp_path, plan, []) == {
        "files": 1,
        "citations": 0,
        "passages": 1,
        "draft_sources": 2,
    }
    # An unavailable reading does not make the entire snapshot unverifiable.
    plan["automation"]["discovery"] = {}
    assert check_source(tmp_path, plan, []) == {
        "files": 1,
        "citations": 0,
        "passages": 0,
        "draft_sources": 0,
    }


def test_snapshot_rejects_change_to_unquoted_source(tmp_path, plan):
    (tmp_path / PATH).write_bytes((tmp_path / PATH).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="摘要"):
        check_source(tmp_path, plan, [])


@pytest.mark.parametrize(
    "changes",
    [
        {"line": 1},
        {"line": True},
        {"path": "../elsewhere"},
        {"text": "The editor can delete a draft."},
    ],
)
def test_reject_edited_reading(tmp_path, plan, changes):
    passage = plan["automation"]["discovery"]["reading"][0]["sources"][0]
    passage.update(changes)
    with pytest.raises(ValueError, match="原文材料"):
        check_source(tmp_path, plan, [])


@pytest.mark.parametrize(
    ("index", "changed"), [(0, "delete a draft"), (1, "GET /published")]
)
def test_reject_rehashed_draft_material_even_outside_reading(
    tmp_path, plan, index, changed
):
    discovery = plan["automation"]["discovery"]
    item = discovery["obligations"][index]
    item.update(text=changed, version=digest(changed))
    if not index:
        discovery["semantics"][0]["quote"] = changed
    with pytest.raises(ValueError, match="草案依据"):
        check_source(tmp_path, plan, [])


def test_no_execution_exception_does_not_weaken_web_citation_guard(tmp_path):
    with pytest.raises(ValueError, match="缺少可核对的验收引用"):
        REVIEW["verify_source"](tmp_path, {}, [])
