"""Reuse only previously sealed reading receipts, never permissions or executions."""

import re
import zipfile
from collections import Counter

from ..verifyagent.schema import digest
from .formats import require

CACHE_ERRORS = (
    OSError,
    ValueError,
    LookupError,
    TypeError,
    AttributeError,
    zipfile.BadZipFile,
    EOFError,
    RuntimeError,
)


class Rejected(ValueError):
    """Expose only local reason codes when continuing without the cache."""


def check(match, code):
    if not match:
        raise Rejected(code)


def restore(loader, submission, project):
    """A missed cache must not block either preparation lane."""
    parent = submission.resume_reading
    if not parent:
        return {}, {}, None
    note = {"version": 1, "parent": parent, "design": submission.resume_design}
    try:
        old = loader(parent, True)
        check(old["id"] == parent, "parent")
        check(old["request"]["repository"] == submission.repository, "repository")
        check(old["request"].get("brief", "") == submission.brief, "requirements")
        frozen = old["plan"]["project"]["provenance"]
        check(frozen["repository"] == project["provenance"]["repository"], "repository")
        check(
            project["provenance"]["commit"] == submission.ref == frozen["commit"],
            "revision",
        )
        previous = index(old, project)
    except CACHE_ERRORS as exc:
        note["fallback"] = str(exc) if isinstance(exc, Rejected) else "archive"
        return {}, {}, note

    note["archive"] = old["sha256"]
    cached = {}
    try:
        if submission.resume_design:
            check(
                old["request"].get("scope_confirmed", False)
                == submission.scope_confirmed,
                "scope",
            )
            cached = designs(old, project)
    except CACHE_ERRORS as exc:
        note["design_fallback"] = str(exc) if isinstance(exc, Rejected) else "design"
    # A request without a terminal result is not a cached answer. A stopped
    # second attempt must also hold the first attempt for the same material.
    for b in old["plan"]["automation"]["discovery"].get("draft_batches", []):
        key = b.get("material")
        if (
            b.get("unknown")
            and isinstance(key, str)
            and re.fullmatch("[0-9a-f]{64}", key)
        ):
            cached["pending:" + key] = pending(old, b, key)
    return previous, cached, note


def pending(old, batch, material):
    """Carry forward a reference only. Never an action, retry or model answer."""
    prior = batch.get("pending_origin") or {}
    n = batch.get("call")
    calls = (old.get("model") or {}).get("calls", [])
    if type(n) is int and 1 <= n <= len(calls):
        outer = calls[n - 1]
        leaf = outer.get("underlying_call") or outer
        ids = {
            k: leaf[k]
            for k in ("call_id", "request_id", "early_turn_id")
            if leaf.get(k)
        }
        origin = dict(parent=old["id"], archive=old["sha256"], number=n, **ids)
    else:
        origin = prior.get("origin") or {"parent": old["id"], "archive": old["sha256"]}
    marker = {
        "parent": old["id"],
        "archive": old["sha256"],
        "origin": origin,
        "material": material,
    }
    marker["seal"] = digest(marker)
    return {"unknown": True, "parent": old["id"], "pending_origin": marker}


def intact(record):
    leaf = record.get("metadata") or {}
    # Legacy providers may lack a response digest. Sol always supplies one.
    if "answer_digest" not in leaf:
        return (
            leaf.get("provider") != "codex_sol"
            and leaf.get("profile") != "codex-stdio-text/1"
        )
    return "unvalidated_model_candidate" in record and leaf["answer_digest"] == digest(
        record["unvalidated_model_candidate"]
    )


def index(old, project):
    plan = old["plan"]
    check(plan["project"]["source_sha256"] == project["source_sha256"], "snapshot")
    check(
        re.fullmatch("[0-9a-f]{64}", old.get("sha256") or "")
        and old["status"] in {"completed", "blocked"}
        and plan["project"]["provenance"]["commit"] == project["provenance"]["commit"]
        and old["workflow_state"] == "COMPLETED"
        and digest(plan) == old["digest"] == old["approval"]["digest"]
        and old["approval"]["approved"],
        "approval",
    )
    discovery = plan["automation"]["discovery"]
    check(discovery.get("reading_version") == 2, "version")
    counts = Counter(digest(r["metadata"]) for r in old["design_review"])
    records = {
        digest(r["metadata"]): r
        for r in old["design_review"]
        if counts[digest(r["metadata"])] == 1
    }
    table = {}
    for batch in discovery.get("reading", []):
        key = digest(batch["sources"])
        if batch.get("unknown"):
            table[key] = pending(old, batch, key)
            continue
        if batch["state"] != "read" or batch.get("rejected"):
            continue
        if "call" not in batch:
            # A previously resumed reading still belongs to its original call.
            # Keep the immediate sealed parent as well as that first origin.
            prior = batch.get("checkpoint") or {}
            origin = prior.get("origin") or {
                k: prior.get(k) for k in ("parent", "archive")
            }
            leaf = (prior.get("record") or {}).get("metadata") or {}
            if (
                prior.get("parent") == (old.get("request") or {}).get("resume_reading")
                and prior.get("runtime") == "openjiuwen"
                and intact(prior.get("record") or {})
                and type(prior.get("call")) is int
                and prior["call"] > 0
                and isinstance(origin, dict)
                and re.fullmatch("[a-f0-9]{32}", str(origin.get("parent", "")))
                and re.fullmatch("[a-f0-9]{64}", str(origin.get("archive", "")))
                and leaf.get("task") == "interpret_requirements"
                and leaf.get("request_sent") is True
                and leaf.get("status") == "completed"
                and leaf.get("outcome") not in {"unknown", "not_sent", "rejected"}
            ):
                table[key] = {
                    **prior,
                    "parent": old["id"],
                    "archive": old["sha256"],
                    "origin": origin,
                }
            continue
        if type(batch["call"]) is not int or not 1 <= batch["call"] <= len(
            old["model"]["calls"]
        ):
            continue
        call = old["model"]["calls"][batch["call"] - 1]
        leaf = call.get("underlying_call") or {}
        if not (
            call["task"] == "interpret_requirements"
            and call["status"] == "completed"
            and leaf.get("request_sent")
            and leaf.get("status") == "completed"
            and leaf.get("outcome") not in {"unknown", "not_sent", "rejected"}
            and call["runtime"]["framework"] == "openjiuwen"
            and digest(leaf) in records
            and intact(records[digest(leaf)])
        ):
            continue
        table[key] = {
            "parent": old["id"],
            "archive": old["sha256"],
            "call": batch["call"],
            "record": records[digest(leaf)],
            "runtime": call["runtime"]["framework"],
        }
    return table


def designs(old, project):
    """Index entire original model answers, never copy accepted cases or execution state.

    A new run can explicitly opt in to first-attempt, fully successful answers.
    Re-validate each flow from the original receipt in the current implementation.
    No cascading through inherited designs.
    """
    from ..verifyagent.security import Redactor
    from .blueprints import Blueprints

    index(old, project)
    request = old["request"]
    plan = old["plan"]
    discovery = plan["automation"]["discovery"]
    require(
        request["ref_kind"] == "commit"
        and request["ref"] == project["provenance"]["commit"]
        and plan["project"]["provenance"]["repository"]
        == project["provenance"]["repository"]
        and discovery.get("draft_version") == 2
        and re.fullmatch(r"[a-f0-9]{64}", old["sha256"]),
        "草案不是同一固定提交的已封存设计",
    )
    calls = old["model"]["calls"]
    records = old["design_review"]
    table = {}
    for row in discovery.get("draft_batches", []):
        number = row.get("call")
        if (
            row.get("state") != "read"
            or row.get("attempt") != 1
            or row.get("correction") != []
            or row.get("declined") != []
            or row.get("rejected") != 0
            or row.get("unknown")
            or type(number) is not int
            or not 1 <= number <= len(calls)
            or "checkpoint" in row
        ):
            continue
        call = calls[number - 1]
        leaf = call.get("underlying_call") or {}
        key = row.get("input_digest")
        if not (
            key
            and call.get("input_digest") == leaf.get("input_digest") == key
            and call.get("task") == leaf.get("task") == "business_outline"
            and call.get("status") == leaf.get("status") == "completed"
            and call.get("outcome") not in ("unknown", "not_sent", "rejected")
            and leaf.get("outcome") == "completed"
            and leaf.get("request_sent") is True
            and (call.get("runtime") or {}).get("framework") == "openjiuwen"
            and leaf.get("request_id")
            and leaf.get("call_id")
        ):
            continue
        matching = [r for r in records if r.get("metadata") == leaf]
        if len(matching) != 1:
            continue
        payload = matching[0].get("unvalidated_model_candidate")
        if (
            not payload
            or digest(payload) != row.get("answer")
            or leaf.get("answer_digest") != row["answer"]
        ):
            continue
        try:
            answer = Blueprints.model_validate(payload)
        except ValueError:
            continue
        if not answer.flows or Redactor()(answer.model_dump()) != payload:
            continue
        receipt = {
            "version": 1,
            "parent": old["id"],
            "archive": old["sha256"],
            "number": number,
            "project": {k: project["provenance"][k] for k in ("commit", "repository")},
            "snapshot": project["source_sha256"],
            "call": call,
            "record": matching[0],
        }
        require(key not in table, "同一设计请求有多份历史回答")
        receipt["seal"] = digest(receipt)
        table[key] = {"receipt": receipt, "answer": answer}
    return table
