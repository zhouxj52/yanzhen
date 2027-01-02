"""A correction must not convert an observed discrepancy into success."""

import pytest
from yanzhen.acceptanything import harness_proof as proof


def approval():
    packet = {
        "id": "p",
        "packages": ["store"],
        "sources": [
            {"quote": "The request must be approved."},
            {"quote": "The total must be at least one."},
        ],
    }
    spec = {
        "title": "审批与金额",
        "why": "审批通过且总额有效",
        "checks": [
            {"left": "status", "op": "eq", "expected": True, "line": 1},
            {"left": "amount", "op": "gte", "expected": 1, "line": 2},
        ],
        "program": "import store\nrec=store.fetch()\n{'status':rec['approved'],'amount':rec['total']}",
    }
    return spec, packet


@pytest.mark.parametrize(
    "old,new",
    [("approved", "submitted"), ("total", "quantity"), ("approved", "approved2")],
)
@pytest.mark.parametrize("kind", ["value", "raw"])
def test_real_failure_not_mutable_on_mixed_blockage(old, new, kind):
    spec, p = approval()
    first = proof.bind(spec, p)
    obs = {kind: {"status": False, "amount": None}}
    rows = proof.predicates.evaluate(spec["checks"], obs[kind])["rows"]
    assert [r["verdict"] for r in rows] == ["fail", "blocked"]
    correction = dict(spec, program=spec["program"].replace(old, new))
    with pytest.raises(ValueError, match="读数"):
        proof.bind(correction, p, first, observation=obs)


def test_correct_only_missing_leaf_named_by_same_rule():
    goal, p = approval()
    broken = dict(goal, program=goal["program"].replace("total", "ttl"))
    first = proof.bind(broken, p)
    err = {"error": "KeyError", "detail": "'ttl'"}
    proof.bind(goal, p, first, observation=err)
    for key, replacement in [
        ("total", "quantity"),
        ("approved", "submitted"),
        ("total", "approved"),
    ]:
        candidate = dict(goal, program=goal["program"].replace(key, replacement))
        with pytest.raises(ValueError):
            proof.bind(candidate, p, first, observation=err)
    for other in ({}, {"error": "TimeoutError"}, dict(err, detail="wrong")):
        with pytest.raises(ValueError):
            proof.bind(goal, p, first, observation=other)


@pytest.mark.parametrize(
    "quote,fragment",
    [
        ("The output is:", "The output is:"),
        ("Processing produces a file.", "Proc"),
        ("成功时的输出如下：", "成功时的输出如下："),
        ("If no value is supplied, the output is:", "the output is:"),
    ],
)
def test_v3_support_not_an_empty_intro(quote, fragment):
    a = {
        "spec": {"checks": [{"left": "ok", "line": 1}], "sources": [{"quote": quote}]},
        "verdict": "pass",
    }
    review = {
        "action": "accept",
        "reason": "ok",
        "support": [{"left": "ok", "line": 1, "quote": fragment, "why": "原文约定"}],
    }
    assert proof.final(a, review, version=2) == "pass"
    assert proof.final(a, review, version=3) == "review"


def test_v3_positive_observation():
    assert proof._support_text(
        "returns the last saved value", "When asked it returns the last saved value."
    )
    assert proof._support_text("会保存当前数值", "成功后会保存当前数值。")


def test_wrapper_requires_real_unambiguous_shape_and_same_leaf():
    goal, p = approval()
    old = proof.bind(goal, p)
    after = dict(
        goal, program=goal["program"].replace("rec['approved']", "rec.data['approved']")
    )
    shape = {"kind": "mapping", "fields": {"approved": {"kind": "bool"}}}
    fields = {"data": shape}
    obs = {
        "error": "TypeError",
        "usage_shape": {
            "output": "status",
            "root": "rec",
            "line": 3,
            "column": 10,
            "shape": {"kind": "object", "fields": fields},
        },
    }
    proof.bind(after, p, old, observation=obs)
    for a, b in [
        ("approved", "submitted"),
        ("data", "elsewhere"),
        ("rec.data", "rec['data']"),
        ("total", "quantity"),
    ]:
        with pytest.raises(ValueError):
            proof.bind(
                dict(after, program=after["program"].replace(a, b)),
                p,
                old,
                observation=obs,
            )
    fields["second"] = shape
    with pytest.raises(ValueError):
        proof.bind(after, p, old, observation=obs)
    with pytest.raises(ValueError):
        proof.bind(after, p, old, observation={"error": "TypeError"})


@pytest.mark.parametrize(
    "original,duplicate",
    [(["a", "b"], ["a", "b", "a"]), ("a\nb", "a\nb\na"), ([False, 0], [0, False, 0])],
)
def test_exactly_one_item_has_multiplicity_control(original, duplicate):
    item = "a" if "a" in original else 0
    rules = [{"left": "rows", "op": "once", "expected": item, "line": 1}]
    ok = proof.predicates.evaluate(rules, {"rows": original})
    assert ok["verdict"] == "pass" and ok["controls_ok"]
    assert {c["kind"] for c in ok["rows"][0]["controls"]} == {
        "positive",
        "negative",
        "duplicate",
    }
    assert proof.predicates.evaluate(rules, {"rows": duplicate})["verdict"] == "fail"


def test_adjacent_duplicate_check_is_too_weak():
    p = {
        "id": "p",
        "sources": [{"quote": "Identical records are ignored."}],
        "packages": ["sample"],
    }
    plan = dict(
        title="去重",
        why="重复添加相同内容只保留一份",
        program="from sample import get\nrec=get()\n{'records':rec}",
        checks=[
            {"left": "records", "op": "contains", "expected": "apple", "line": 1},
            {
                "left": "records",
                "op": "not_contains",
                "expected": "apple apple",
                "line": 1,
            },
        ],
    )
    with pytest.raises(ValueError, match="once"):
        proof.bind(plan, p)


def test_call_hints_come_from_local_doc_and_have_no_expected_output():
    from yanzhen.acceptanything import harness_journeys as journeys

    page = {
        "topic": "stock",
        "packages": ["shop"],
        "sources": [{"path": "spec.md", "line": 10}],
    }
    case = dict(
        id="A",
        expected="do-not-use",
        source={"path": "spec.md", "line": 14},
        goal={"start": 11, "topic": "stock", "operations": ["Cart", "c.put", "c.read"]},
        program="from shop import Cart\nc=Cart()\nc.put(4)\nc.read() # do-not-use",
    )
    assert not journeys.usage_paths(page, [dict(case, source={"path": "other.md"})])
    hints = journeys.usage_paths(page, [case])
    assert hints and "do-not-use" not in str(hints)
    assert "c.read()" in hints[0]["usage"]
    assert (
        journeys.usage_paths(
            page, [dict(case, program=case["program"] + "\nassert x == 'bad'")]
        )
        == []
    )
