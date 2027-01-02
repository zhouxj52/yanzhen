"""Business exceptions require both a written trigger and a direct project raise."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from yanzhen.acceptanything import harness_rejection as contract

PKG = ["shop"]
PROGRAM = """import shop
s = shop.Store()
s.add(-1)
{'outcome': 'returned'}"""
RULE = {"left": "outcome", "line": 2, "op": "raises", "expected": "ValueError"}
TEXT = "当数量为负数时，add 抛出 ValueError。"


def validate(program=PROGRAM, rule=RULE, text=TEXT):
    return contract.validate(program, [rule], [{"quote": text}], PKG)


def seal(events):
    return {
        "events": events,
        "complete": True,
        "count": len(events),
        "sha256": hashlib.sha256(
            "".join(
                json.dumps(e, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                + "\n"
                for e in events
            ).encode()
        ).hexdigest(),
    }


def observed(error="ValueError"):
    events = [
        {
            "seq": 1,
            "kind": "construct",
            "function": "shop/store.py:Store",
            "line": 2,
            "column": 4,
            "end_line": 2,
            "end_column": 16,
            "direct": True,
        },
        {
            "seq": 2,
            "kind": "call",
            "function": "shop/store.py:24:Store.add",
            "line": 3,
            "column": 0,
            "end_line": 3,
            "end_column": 9,
            "direct": True,
        },
    ]
    common = {
        "calls": [{"function": "shop/store.py:24:Store.add", "caller": 3}],
        "journal": seal(events),
    }
    if error is None:
        return {
            **common,
            "value": {"outcome": "returned"},
            "source_modules": 1,
            "channel": "value",
            "structural": False,
        }
    return {
        **common,
        "error": error,
        "detail": "quantity is negative",
        "operation_error": {
            "type": error,
            "line": 3,
            "column": 0,
            "end_line": 3,
            "end_column": 9,
            "seq": 2,
            "file": "shop/store.py",
            "function": "Store.add",
            "definition": 24,
            "raised": 27,
            "prior_complete": True,
        },
    }


def assess(obs, rule=RULE, program=PROGRAM):
    before = copy.deepcopy(obs)
    evaluation, reasons = contract.assess(program, [rule], obs, PKG)
    assert obs == before
    assert bool(reasons) == (evaluation["verdict"] == "blocked")
    return evaluation


def test_positive_rejection_and_meaningful_controls():
    assert validate() is None
    evaluation = assess(observed())
    assert evaluation["verdict"] == "pass" and evaluation["controls_ok"]
    row = evaluation["rows"][0]
    assert row["actual"] == row["expected"] == "ValueError"
    assert row["rule"] == RULE
    assert {c["kind"]: c["verdict"] for c in row["controls"]} == {
        "expected_exception": "pass",
        "missing_evidence": "blocked",
        "wrong_exception": "fail",
        "returned": "fail",
    }
    assert all(c["ok"] and c["synthetic"] for c in row["controls"])
    for error in ("InvalidQuantityError", None):
        got = assess(observed(error))
        assert got["verdict"] == "fail"
        assert got["rows"][0]["actual"] == (error or "returned")


@pytest.mark.parametrize(
    "quote",
    [
        "Raises ValueError if the quantity is negative.",
        "A negative quantity raises a `ValueError`.",
        "**ValueError**: Raised when quantity < 0.",
        "输入小于0时会抛出 `ValueError`。",
        "负值会引发 ValueError。",
        "If quantity < 0, ValueError is raised.",
    ],
)
def test_explicit_trigger(quote):
    assert validate(text=quote) is None


@pytest.mark.parametrize(
    "text",
    [
        "",
        None,
        "ValueError",
        "### Negative quantity raises ValueError",
        "### ValueError\nWhen negative, raises an exception.",
        "Raises ValueError.",
        "When negative, fails.",
        "Negative numbers are invalid. Raises ValueError.",
        "A negative quantity may raise ValueError.",
        "Negative amounts never raise ValueError.",
        "A negative value raises TypeError or ValueError.",
        "Negative numbers do not raise a ValueError.",
        "Raises ValueError if needed.",
        "Invalid input raises OtherValueError.",
        "ValueError is used in the example.",
        "if n < 0: raise ValueError('negative')",
        "负数不抛出 ValueError。",
        "可能会抛出 ValueError，条件是负数。",
        "若为负数抛出 TypeError。",
    ],
)
def test_unsupported_conditions_are_not_oracles(text):
    with pytest.raises(ValueError):
        validate(text=text)


@pytest.mark.parametrize(
    "error",
    [
        "TypeError",
        "KeyError",
        "Exception",
        "OSError",
        "FileNotFoundError",
        "ModuleNotFoundError",
        "ImportError",
        "TimeoutError",
        "AttributeError",
        "ValueErrorFake",
        "SystemError",
        "RuntimeError",
        "BaseError",
        "EnvironmentError",
        "DependencyError",
        "ConnectionError",
        "AssertionError",
        "PermissionError",
    ],
)
def test_runner_or_dependency_error_is_not_a_negative_business_check(error):
    assert assess(observed(error))["verdict"] == "blocked"
    with pytest.raises(ValueError):
        validate(
            rule={**RULE, "expected": error}, text=TEXT.replace("ValueError", error)
        )


@pytest.mark.parametrize(
    "program",
    [
        PROGRAM.replace("shop.Store()", "None"),
        PROGRAM.replace("s.add(-1)", "x=s.add(-1)"),
        PROGRAM.replace("s.add(-1)", "s.add(None)"),
        PROGRAM.replace("s.add(-1)", "s.add(1)"),
        PROGRAM.replace("s.add(-1)", "s.add(bad())"),
        PROGRAM.replace("s.add(-1)", "s.add(-1)\ns.read()"),
        PROGRAM.replace("s.add(-1)", "s.before()\ns.add(-1)"),
        PROGRAM.replace("s.add(-1)", "s._add(-1)"),
        PROGRAM.replace("s.add(-1)", "s.add(*[-1])"),
        PROGRAM.replace("s.add(-1)", "s.add(**{'count':-1})"),
        PROGRAM.replace("s.add(-1)", "s.add(s.value)"),
        PROGRAM.replace("s.add(-1)", "shop.Store().add(-1)"),
        PROGRAM.replace("s.add(-1)", "raise ValueError('negative')"),
        PROGRAM.replace("s.add(-1)", "try:\n s.add(-1)\nexcept Exception:\n pass"),
        PROGRAM.replace("s.add(-1)", "shop.add(-1)"),
        PROGRAM.replace("s.add(-1)", "int('x')"),
        PROGRAM.replace("s.add(-1)", "s.add = shop.bad\ns.add(-1)"),
        PROGRAM.replace("s.add(-1)", "s.add(-1)\nx=1"),
        PROGRAM.replace("shop", "foreign"),
        PROGRAM.replace("returned", "ValueError"),
        PROGRAM.replace("outcome", "actual"),
        PROGRAM.replace("'returned'", "'returned','other':42"),
        PROGRAM.replace("import shop", "from shop import *"),
        "import shop\nshop.Store(-1)\n{'outcome':'returned'}",
        "invalid :)",
    ],
)
def test_source_only_allows_one_unambiguous_call(program):
    with pytest.raises(ValueError):
        validate(program=program)


@pytest.mark.parametrize(
    "changes",
    [
        {"left": "actual"},
        {"op": "eq"},
        {"line": 0},
        {"line": True},
        {"extra": 1},
        {"right": "outcome"},
    ],
)
def test_frozen_rule_shape(changes):
    with pytest.raises(ValueError):
        validate(rule={**RULE, **changes})
    with pytest.raises(ValueError):
        contract.validate(PROGRAM, [RULE, RULE], [{"quote": TEXT}], PKG)


@pytest.mark.parametrize("key", ["journal", "calls", "operation_error", "error"])
def test_required_evidence_cannot_be_dropped(key):
    obs = observed()
    del obs[key]
    assert assess(obs)["verdict"] == "blocked"


@pytest.mark.parametrize(
    "key,value",
    [
        ("type", "RuntimeError"),
        ("line", 2),
        ("end_line", 4),
        ("column", -1),
        ("end_column", 10),
        ("seq", 1),
        ("prior_complete", False),
        ("file", "another.py"),
        ("function", "Store.other"),
        ("definition", 32),
        ("raised", 22),
    ],
)
def test_operation_error_must_match_the_direct_call(key, value):
    obs = observed()
    obs["operation_error"][key] = value
    assert assess(obs)["verdict"] == "blocked"


@pytest.mark.parametrize("error", [None, "ValueError"])
@pytest.mark.parametrize(
    "change",
    [
        {"direct": False},
        {"column": 1},
        {"end_column": 12},
        {"line": 2},
        {"kind": "unawaited"},
        {"function": "foreign/store.py:24:Store.add"},
        {"function": "shop/store.py:24:Store.delete"},
        {"function": "shop/store.py:24:Store.__init__"},
        {"seq": 4},
    ],
)
def test_even_a_resealed_journal_cannot_credit_the_wrong_entry(error, change):
    obs = observed(error)
    events = obs["journal"]["events"]
    events[-1].update(change)
    obs["calls"] = [{"function": events[-1]["function"], "caller": events[-1]["line"]}]
    obs["journal"] = seal(events)
    assert assess(obs)["verdict"] == "blocked"


def test_return_marker_without_execution_cannot_be_a_business_failure():
    obs = observed(None)
    for k in ("channel", "structural", "source_modules", "value"):
        bad = copy.deepcopy(obs)
        del bad[k]
        assert assess(bad)["verdict"] == "blocked"
    for k, v in (("complete", False), ("count", 0), ("sha256", "")):
        bad = copy.deepcopy(obs)
        bad["journal"][k] = v
        assert assess(bad)["verdict"] == "blocked"
    obs["journal"] = seal([])
    obs["calls"] = []
    assert assess(obs)["verdict"] == "blocked"


def test_real_guest_rejection_vs_incidental_failure(tmp_path):
    import subprocess
    import sys

    from yanzhen.acceptanything.harness_tools import DRIVER

    site = tmp_path.resolve() / "project"
    site.mkdir()
    (site / "shop.py").write_text("""
class InvalidQuantityError(Exception):
    pass

class Store:
    def __init__(self, broken=False):
        if broken:
            raise ValueError("cannot prepare")
    def add(self, n):
        if n < 0:
            raise ValueError("quantity is negative")
        return n
    async def write(self, n):
        if n < 0:
            raise InvalidQuantityError("quantity is negative")
        return n
    def parser(self,n):
        return int(n)
    def accidental(self,n):
        return reject(n)
    def dependency(self,n):
        raise ImportError("dependency missing")
    def invalid_type(self,n):
        raise TypeError("wrong input")

def reject(n):
    raise ValueError("unrelated function")
""")

    def run(code):
        import tempfile

        with tempfile.TemporaryDirectory(dir=tmp_path) as root:
            driver = DRIVER.replace("/tmp/project", str(site)).replace(
                "/tmp/work", root + "/work"
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-c", driver, code, "journey"],
                check=True,
                capture_output=True,
            )
            return json.loads(proc.stdout)

    for source, kind, expected in [
        (PROGRAM, "ValueError", "pass"),
        (PROGRAM.replace("s.add", "await s.write"), "InvalidQuantityError", "pass"),
        (PROGRAM.replace("s.add", "await s.write"), "ValueError", "fail"),
        (PROGRAM.replace("-1", "1"), "ValueError", "fail"),
        (PROGRAM.replace("Store()", "Store(broken=True)"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add(-1)", "s.parser('bad')"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add", "s.accidental"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add", "s.dependency"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add", "s.invalid_type"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add", "s.unavailable"), "ValueError", "blocked"),
        (PROGRAM.replace("s.add", "s.write"), "ValueError", "blocked"),
        (
            "from shop import reject\nreject(-1)\n{'outcome':'returned'}",
            "ValueError",
            "pass",
        ),
    ]:
        obs = run(source)
        answer = assess(obs, {**RULE, "expected": kind}, source)
        assert answer["verdict"] == expected, (source, answer, obs)


@pytest.mark.parametrize(
    "phrase",
    [
        "ValueError is raised on failure.",
        "No ValueError is raised for negative quantities.",
        "Negative quantities raise InvalidInputError but not ValueError.",
        "发生异常时抛出 ValueError。",
    ],
)
def test_generic_or_negated_trigger_is_not_evidence(phrase):
    with pytest.raises(ValueError):
        validate(text=phrase)


def test_real_binding_requires_frozen_rule_and_full_source():
    from yanzhen.acceptanything import harness_proof as proof

    request = {
        "title": "拒绝负值",
        "why": "负数无效",
        "program": PROGRAM,
        "checks": [RULE],
    }
    packet = {
        "id": "p",
        "packages": PKG,
        "sources": [{"quote": "前言"}, {"quote": TEXT}],
    }
    spec = proof.bind(request, packet)
    attempt = {"spec": spec, **proof.assess(spec, observed(), packet)}
    assert attempt["verdict"] == "pass"
    support = {"line": 2, "left": "outcome", "quote": TEXT, "why": "负数满足触发条件"}
    review = {"action": "accept", "reason": "明确抛出指定异常", "support": [support]}
    assert proof.final(attempt, review, version=3) == "pass"
    support["quote"] = "add 抛出 ValueError"
    assert proof.final(attempt, review, version=3) == "review"
    with pytest.raises(ValueError):
        proof.bind({**request, "checks": [{**RULE, "line": 1}]}, packet)
