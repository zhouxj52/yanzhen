"""A task is a conjunction. A citation supports only the rules bound to it."""

from copy import deepcopy

import pytest

from yanzhen.acceptanything import harness_predicates as compare
from yanzhen.acceptanything import harness_proof as proof


def source(n, quote):
    return {"path": "manual.md", "line": n, "quote": quote}


def bind_quote(quote):
    packet = {
        "id": "p",
        "packages": ["store"],
        "sources": [source(56, quote)],
    }
    request = {
        "title": "读取结果",
        "why": "返回已写入的值",
        "program": "from store import read\n{'actual':read()}",
        "checks": [{"left": "actual", "line": 1, "op": "eq", "expected": "abc"}],
    }
    return proof.bind(request, packet)


@pytest.mark.parametrize(
    "quote",
    [
        None,
        "",
        "  ",
        "# Saved records",
        " > ### get_session_id",
        "### 存储结果说明",
        "## Returns a saved value",
        "<h2>Account registration</h2>",
        "## API\n---",
        "Storage operations\n=======",
        "get_context",
        "store.Client.fetch",
        "store.Client.fetch(key: str) -> str",
        "class Store",
        "async def read(key: str) -> str:",
        ".. py:function:: client.get()",
        "`read(key)`",
        "`read('output was stored')`",
        "from store import read",
        "[Read the manual](manual.md)",
        "**key** (str, optional):",
        "* **name**: str",
        "**name**（str，可选）",
        "| `session_id` | str | optional |",
        "**参数名**：",
        "- **name** (Dict[str, str])",
        "| Name | Type | Description |",
        "| 参数 | 类型 | 说明 | 默认值 |",
    ],
)
def test_labels_are_not_acceptance_criteria(quote):
    with pytest.raises(ValueError, match="引用 1"):
        bind_quote(quote)


@pytest.mark.parametrize(
    "quote",
    [
        "New records retain the supplied name.",
        "Function read returns the saved value.",
        "### User ID\nReading returns the original ID.",
        "- **id** (str, optional): If absent, a UUID is generated.",
        "* **字段**（可选）：若未提供该字段，则自动生成一个空值。",
        "`read()` returns `True`",
        "Returns `True`",
        "默认值：`None`",
        "Default: False",
        "| `count` | 返回当前读数。 | `0` |",
        "读取结果与写入值相同。",
    ],
)
def test_descriptive_api_and_table_rows_remain_citable(quote):
    assert bind_quote(quote)["sources"][0]["quote"] == quote


def task(attempt_id, values):
    # Packet indices 9, 4, 9 map to physical lines 31, 17, 31. The
    # projection must neither sort the indices nor zip rules with sources.
    rules = [
        {"left": "value", "op": "eq", "expected": 4, "line": 9},
        {"left": "status", "op": "eq", "expected": "ok", "line": 4},
        {"left": "copy", "op": "eq", "expected": 4, "line": 9},
    ]
    spec = {
        "checks": rules,
        "sources": [
            source(31, "Both values remain unchanged."),
            source(17, "Returns ok."),
        ],
    }
    evaluation = compare.evaluate(rules, values)
    attempt = {
        "id": attempt_id,
        "spec": spec,
        "evaluation": evaluation,
        "verdict": evaluation["verdict"],
    }
    return {"verdict": attempt["verdict"], "attempts": [attempt], "turns": []}


def project(*tasks):
    obligations = [{"id": "criterion", "path": "manual.md", "line": 17}]
    return proof.projection(list(tasks), obligations)


@pytest.mark.parametrize(
    ("value", "status", "copy", "expected"),
    [
        (4, "ok", 4, ["pass", "pass"]),
        (4, "error", 4, ["pass", "fail"]),
        (3, "ok", 4, ["fail", "pass"]),
        (4, "ok", 3, ["fail", "pass"]),
        (4, "error", 3, ["fail", "fail"]),
    ],
)
def test_votes_follow_rule_citations_not_the_task_verdict(
    value, status, copy, expected
):
    t = task("case1", {"value": value, "status": status, "copy": copy})
    view = project(t)
    links = view["links"]
    assert [x["status"] for x in links] == expected
    assert [x["source"]["line"] for x in links] == [31, 17]
    assert links[1]["id"] == "criterion"
    assert all(row["cases"] == ["case1"] for row in links)
    assert view["references"] == t["attempts"][0]["spec"]["sources"]
    assert view["summary"]["fail"] == int("fail" in expected)
    assert all(set(row) == {"id", "status", "source", "cases"} for row in links)


def test_pending_review_or_invalid_evidence_cannot_cover_a_clause():
    good = task("one", {"value": 4, "status": "ok", "copy": 4})
    for verdict, want in [
        ("review", "review"),
        ("blocked", "blocked"),
        ("pending", "review"),
    ]:
        t = {**good, "verdict": verdict}
        assert [l["status"] for l in project(t)["links"]] == [want, want]
    for mutation in ("missing", "stale", "uncontrolled", "mismatch"):
        t = deepcopy(good)
        evaluation = t["attempts"][0]["evaluation"]
        if mutation == "missing":
            evaluation["rows"].pop()
        if mutation == "stale":
            evaluation["rows"].reverse()
        if mutation == "uncontrolled":
            evaluation["controls_ok"] = False
        if mutation == "mismatch":
            evaluation["rows"][0]["verdict"] = "fail"
        assert [l["status"] for l in project(t)["links"]] == ["blocked", "blocked"]


def test_review_priority_and_latest_attempt_only():
    good = task("first", {"value": 4, "status": "ok", "copy": 4})
    mixed = task("second", {"value": 4, "status": "bad", "copy": 4})
    waiting = task("third", {"value": 4, "status": "ok", "copy": 4})
    waiting["verdict"] = "review"
    prev = deepcopy(mixed["attempts"][0])
    prev["id"] = "prior"
    mixed["attempts"].insert(0, prev)
    view = project(good, mixed, waiting)
    assert [r["status"] for r in view["links"]] == ["review", "fail"]
    assert all(r["cases"] == ["first", "second", "third"] for r in view["links"])
    assert project({"attempts": [], "verdict": "pending", "turns": []})["links"] == []
