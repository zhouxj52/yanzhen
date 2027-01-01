"""Deterministic predicates over executor-authored evidence, independent of planning."""
from __future__ import annotations

import math
from typing import Callable

from .schema import Evidence, GenericContract, Predicate, digest

RULES: dict[str, Callable] = {}


def register(name: str, rule: Callable):
    if name in RULES:
        raise ValueError("Duplicate predicate rule")
    RULES[name] = rule


def same(a, b):
    # Python's nested container equality also treats True as 1.
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(value, b[key]) for key, value in a.items())
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b


def contains(container, item):
    if isinstance(container, (list, tuple)):
        return any(same(item, value) for value in container)
    if isinstance(container, (str, dict)) and isinstance(item, str):
        return item in container
    raise TypeError('Membership requires compatible JSON types')


def ordered(a, b, *, greater):
    if type(a) not in {int, float} or type(b) not in {int, float} or any(type(x) is float and not math.isfinite(x) for x in (a,b)):
        raise TypeError('Ordering requires finite JSON numbers, never booleans')
    return a >= b if greater else a <= b


def number_equal(a, b):
    # JSON numeric values only. Never convert strings, booleans or large ints to float.
    return all(type(x) is int or (type(x) is float and math.isfinite(x)) for x in (a, b)) and a == b


register("number_eq", number_equal)
register("eq", same)
register("ne", lambda a, b: not same(a, b))
register("contains", contains)
register("not_contains", lambda a, b: not contains(a, b))
register("in", lambda a, b: contains(b, a))
register("not_in", lambda a, b: not contains(b, a))
register("gte", lambda a, b: ordered(a, b, greater=True))
register("lte", lambda a, b: ordered(a, b, greater=False))


def evaluate(assertion: Predicate, observations: dict[str, Evidence], *, prerequisite=False) -> dict:
    left = observations.get(assertion.left)
    right = observations.get(assertion.right_probe) if assertion.right_probe else None
    refs = [e for e in (left, right) if e is not None]
    base = {"assertion_id": assertion.id, "source": assertion.source.model_dump(), "evidence_ids": [e.evidence_id for e in refs]}
    if left is None or (assertion.right_probe and right is None):
        return {**base, "verdict": "blocked", "reason": "Required observation is missing"}
    if any(e.content_hash != digest(e.model_dump(exclude={"content_hash"})) for e in refs):
        return {**base, "verdict": "blocked", "reason": "Evidence content hash mismatch"}
    if any(not e.provenance.get("ok", False) for e in refs):
        return {**base, "verdict": "blocked", "reason": "The observation tool failed"}
    if any(e.provenance.get('checkpoint_ambiguous') for e in refs):
        return {**base, 'verdict':'blocked', 'reason':'Multiple actions matched an unbound checkpoint; review a new version with an explicit action ID'}
    protected = any(e.provenance.get('value_fidelity') == 'protected' for e in refs)
    try:
        actual = left.comparison_value()
        expected = right.comparison_value() if right else assertion.expected
    except ValueError:
        return {**base, 'verdict':'blocked', 'value_protected':True,
                'reason':'Private observation is unavailable; redacted or truncated exports cannot be used to recompute acceptance'}
    try:
        passed = bool(RULES[assertion.op](actual, expected))
    except (TypeError, ValueError, KeyError):
        return {**base, "verdict": "unclear", "reason": "Predicate types are incompatible"}
    verdict = "pass" if passed else "blocked" if prerequisite else "fail"
    result = {**base, "verdict": verdict, "actual": left.observed_value,
              "expected": right.observed_value if right else assertion.expected, "operator": assertion.op}
    if protected:
        # Decisions use private executor values. Output uses display values only.
        for evidence in refs:
            result = evidence.redact_decision(result)
        result.update(value_protected=True, reason='Compared private executor observations; exported display values are not independently recomputable')
    return result


def operation_gaps(contract: GenericContract, trace: list[dict], target=None) -> list[dict]:
    """Only executor-witnessed operations satisfy the immutable action constraints."""
    assertions=[]
    completed_kinds = {x["action"]["kind"] for x in trace if x.get("ok")}
    missing = set(contract.constraints.required_actions) - completed_kinds
    if missing:
        assertions.append({"assertion_id": "required_actions", "verdict": "blocked", "reason": "Required actions were not executed", "missing": sorted(missing), "evidence_ids": []})
    # Two separately approved reads can have the same method and address.
    # Never credit a failed repeat with the first read. Older protocols keep
    # their original coverage representation for independent offline review.
    from .openapi_receipt import TOOL as OPENAPI_DESCRIPTION
    ordered = any(
        t["action"].get("kind") == "http_request"
        and t["action"].get("value") == OPENAPI_DESCRIPTION
        for t in trace
    )
    if ordered:
        prefix = "c" + contract.id.removeprefix("req-") + "_"
    for index,required in enumerate(contract.constraints.required_operations):
        fields={k:v for k,v in required.model_dump().items() if v is not None}
        def matches(action):
            if ordered and (
                index > 1 or action.get("value") != OPENAPI_DESCRIPTION
                or action.get("id") != prefix + ("read", "repeat")[index]
                or action.get("depends_on") != ([prefix + "read"] if index else [])
            ):
                return False
            for key,value in fields.items():
                actual=action.get(key)
                if key=='url' and target is not None:
                    from .security import TargetPolicy, PolicyError
                    try:
                        policy=TargetPolicy(target)
                        actual,value=policy.validate(actual),policy.validate(value)
                    except (ValueError,TypeError,AttributeError):
                        return False
                if not same(actual,value):return False
            return True
        candidates = trace[index:index + 1] if ordered else trace
        if not any(row.get('ok') and matches(row['action']) for row in candidates):
            assertions.append({'assertion_id':'required_operation_'+str(index),'verdict':'blocked','reason':'Required business operation was not witnessed','required_operation':fields,'evidence_ids':[]})
    return assertions


def decide(contract: GenericContract, observations: dict[str, Evidence], trace: list[dict], invariant_results: list[dict] | None = None, *, target=None) -> dict:
    assertions = [evaluate(p, observations) for p in contract.postconditions]
    assertions += invariant_results or []
    assertions += operation_gaps(contract,trace,target)
    verdicts = {a["verdict"] for a in assertions}
    # Missing required operations makes a failed postcondition uninterpretable.
    operation_blocked=any(a['verdict']=='blocked' and a['assertion_id'].startswith('required_') for a in assertions)
    verdict = 'blocked' if operation_blocked else next((v for v in ("fail", "blocked", "unclear") if v in verdicts), "pass")
    failed = sorted(a["assertion_id"] for a in assertions if a["verdict"] == "fail")
    # Concrete markers and timestamps are excluded; the same frozen predicates must fail.
    fingerprint = digest({"contract": contract.id, "failed_predicates": failed}) if failed and verdict=='fail' else ""
    return {"contract_id": contract.id, "title": contract.title, "verdict": verdict, "assertions": assertions, "fingerprint": fingerprint}


def evidence_graph(evidence: list[Evidence], results: list[dict], trace: list[dict]) -> dict:
    nodes = [dict(e.model_dump(mode="json"), node_type="evidence") for e in evidence]
    edges = []
    for result in results:
        nodes.append({"id":result["contract_id"],"node_type":"contract","verdict":result["verdict"]})
        for index,assertion in enumerate(result.get("assertions", [])):
            node_id = result["contract_id"] + ":" + assertion["assertion_id"] + ":" + str(index)
            nodes.append({"id": node_id, "node_type": "assertion", **assertion})
            relation = "contradicts" if assertion["verdict"] == "fail" else "supports" if assertion["verdict"] == "pass" else "depends_on"
            edges.append({"source":node_id,"target":result["contract_id"],"relation":relation})
            for ref in assertion.get("evidence_ids", []):
                edges.append({"source": ref, "target": node_id, "relation": relation})
    by_action = {(e.contract_id, e.action_id): e.evidence_id for e in evidence}
    for item in trace:
        for dep in item["action"].get("depends_on", []):
            source = by_action.get((item["contract_id"], dep))
            target = by_action.get((item["contract_id"], item["action"]["id"]))
            if source and target:
                edges.append({"source": target, "target": source, "relation": "depends_on"})
    return {"nodes": nodes, "edges": edges}
