"""Verify and compare VerifyAgent source-acceptance exports offline."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


class EvidenceError(ValueError):
    """The export is incomplete, unsupported or internally inconsistent."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def digest(value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "JSON contains duplicate keys")
        result[key] = value
    return result


def judge_observation(observation, contract):
    status = observation["status"]
    body_hash = observation["body_sha256"]
    require(type(status) is int and 100 <= status <= 599 and valid_hash(body_hash), "Invalid HTTP observation")
    expected_hash = hashlib.sha256(contract["body"].encode("utf-8")).hexdigest()
    return {
        "expected_status": contract["status"],
        "observed_status": status,
        "status_matches": status == contract["status"],
        "body_matches": body_hash == expected_hash,
    }


def review_pytest(native):
    if native is None:
        return "blocked"
    counts = native["counts"]
    exit_code = native["exit_code"]
    require(type(exit_code) is int and isinstance(counts, dict), "Invalid pytest summary")
    fields = ("total", "failure", "error", "skipped")
    if counts:
        require(all(type(counts.get(key)) is int and counts[key] >= 0 for key in fields), "Invalid pytest counts")
        require(all(counts[key] <= counts["total"] for key in fields[1:]), "Pytest counts exceed total")
    if exit_code == 1 and counts.get("failure"):
        verdict = "fail"
    elif exit_code == 0 and counts.get("total") and not any(counts[key] for key in fields[1:]):
        verdict = "pass"
    else:
        verdict = "blocked"
    require(native["verdict"] == verdict, "Pytest verdict contradicts exit code or counts")
    return verdict


def review_challenge(challenge, contract, requested, business):
    state = challenge["state"]
    require(isinstance(state, str), "Invalid challenge state")
    if state in {"detected", "survived", "inconclusive"}:
        require(requested and business == "pass", "Challenge lacks a passing control")
        change = challenge["change"]
        require(change["operator"] == "replace_route_return_literal", "Unsupported challenge operator")
        require(valid_hash(change["mutant_body_sha256"]), "Invalid challenge body digest")
        observation = challenge["observation"]
        checks = judge_observation(observation, contract)
        expected = "inconclusive"
        if checks["status_matches"]:
            if checks["body_matches"]:
                expected = "survived"
            elif observation["body_sha256"] == change["mutant_body_sha256"]:
                expected = "detected"
        require(state == expected, "Challenge verdict contradicts its observation")
    else:
        require(state in {"not_requested", "no_passing_control", "no_applicable_mutation", "blocked", "not_recorded"},
                "Unknown challenge state")
        if state == "no_passing_control":
            require(requested and business != "pass", "Challenge control status mismatch")
        if state == "not_requested":
            require(not requested, "Challenge request does not match report")
    return {"state": state}


def read_evidence(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
    require(data["format_version"] == 2, "Expected a source-acceptance format_version 2 export")
    frozen, report = data["frozen"], data["report"]
    plan = frozen["plan"]
    require(plan["version"] == 3, "Expected frozen plan version 3")
    identifier = plan["id"]
    contract = plan["contract"]
    require(isinstance(identifier, str) and re.fullmatch(r"[0-9a-f]{32}", identifier), "Invalid run ID")
    require(type(contract["status"]) is int and 100 <= contract["status"] <= 599
            and isinstance(contract["body"], str), "Invalid contract status or body")
    require(plan["contract_digest"] == digest(contract), "Contract digest mismatch")
    require(valid_hash(plan["source_sha256"]), "Invalid source snapshot digest")
    require(frozen["digest"] == digest(plan), "Frozen plan digest mismatch")
    require(data["report_sha256"] == digest(report), "Report digest mismatch")
    require(frozen["review"] == {"workflow_id": f"source-{identifier}", "state": "INPUT_REQUIRED", "node": "confirm"},
            "Missing openJiuwen approval checkpoint")
    state = report["state"]
    require(state in {"completed", "blocked", "interrupted"}, "Expected a terminal report")
    require(report["id"] == identifier, "Report run ID differs from frozen plan")

    confirmation = data["confirmation"]
    if confirmation is not None:
        require(confirmation["digest"] == frozen["digest"], "Confirmation digest mismatch")
    resumed = report.get("workflow_review", {}).get("resumed") is True
    if resumed:
        receipt = report["workflow_review"]
        require(confirmation is not None and receipt.get("confirmation_digest") == frozen["digest"]
                and receipt.get("input_state") == "INPUT_REQUIRED", "Invalid openJiuwen resume receipt")

    incomplete = state == "interrupted" and set(report) == {"id", "state"}
    if not incomplete:
        require(report["plan_digest"] == frozen["digest"], "Report is bound to a different plan")
        require(report["framework"] == "openJiuwen" and report["workflow_id"] == f"source-{identifier}",
                "Report workflow differs from frozen plan")
        require(report["parent"] == plan["parent"], "Report and plan disagree about the original run")

    business = report.get("business", "blocked")
    require(business in {"pass", "fail", "blocked"}, "Unknown business verdict")
    checks = None
    if "observation" in report:
        checks = judge_observation(report["observation"], contract)
    if business != "blocked":
        require(checks is not None, "Business verdict has no HTTP observation")
        expected = "pass" if checks["status_matches"] and checks["body_matches"] else "fail"
        require(business == expected, "Business verdict contradicts the frozen contract and observation")

    native = review_pytest(report.get("native"))
    decision = report.get("decision", "blocked")
    if state == "completed":
        require(resumed and report["workflow_state"] == "COMPLETED", "Missing completed openJiuwen workflow receipt")
        expected = "blocked"
        if "fail" in (native, business):
            expected = "fail"
        elif native == business == "pass":
            expected = "pass"
        require(decision == expected, "Delivery verdict contradicts the check results")
        require("challenge" in report, "Completed run has no challenge status")
    else:
        require(decision == "blocked", "Incomplete run cannot have a final delivery verdict")
    require(type(plan["challenge"]) is bool, "Invalid challenge selection")
    challenge = review_challenge(report.get("challenge", {"state": "not_recorded"}), contract, plan["challenge"], business)
    return plan, report, {
        "id": identifier,
        "state": state,
        "decision": decision,
        "native_pytest": native,
        "business": business,
        "http": checks,
        "challenge": challenge,
        "contract_digest": plan["contract_digest"],
        "approval_resumed": resumed,
    }


def compare(original_plan, original_report, retest_plan, retest_report):
    require(original_report["state"] == retest_report["state"] == "completed", "Comparison requires two completed runs")
    require(retest_plan["parent"] == original_plan["id"] and retest_plan["id"] != original_plan["id"],
            "Retest does not reference this original run")
    require(original_plan["contract_digest"] == retest_plan["contract_digest"], "Retest contract changed")
    before, after = original_report["business"], retest_report["business"]
    require(retest_report["comparison"] == {
        "original_business": before, "current_business": after, "original_decision": original_report["decision"],
    }, "Retest comparison contradicts the two reports")
    return {
        "original_id": original_plan["id"],
        "contract_digest": original_plan["contract_digest"],
        "business_before": before,
        "business_after": after,
        "source_changed": original_plan["source_sha256"] != retest_plan["source_sha256"],
        "image_changed": original_plan["image"] != retest_plan["image"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="original source-acceptance JSON export")
    parser.add_argument("--retest", type=Path, help="retest JSON export referencing the original")
    args = parser.parse_args(argv)
    try:
        original_plan, original_report, original = read_evidence(args.report)
        result = {"verification": "consistent", "original": original}
        if args.retest:
            retest_plan, retest_report, retest = read_evidence(args.retest)
            result["comparison"] = compare(original_plan, original_report, retest_plan, retest_report)
            result["retest"] = retest
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        print(json.dumps({"verification": "invalid", "error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
