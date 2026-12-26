"""Reuse only previously sealed reading receipts, never permissions or executions."""

import re

from ..verifyagent.schema import digest
from .formats import require


def index(old, project):
    plan = old["plan"]
    require(
        old.get("sha256")
        and old["status"] in {"completed", "blocked"}
        and plan["project"]["source_sha256"] == project["source_sha256"]
        and plan["project"]["provenance"]["commit"] == project["provenance"]["commit"]
        and old["workflow_state"] == "COMPLETED"
        and digest(plan) == old["digest"] == old["approval"]["digest"]
        and old["approval"]["approved"],
        "历史任务未封存、未授权或源码快照不同",
    )
    discovery = plan["automation"]["discovery"]
    require(discovery.get("reading_version") == 2, "历史任务的原文格式不兼容")
    records = {digest(r["metadata"]): r for r in old["design_review"]}
    table = {}
    for batch in discovery.get("reading", []):
        key = digest(batch["sources"])
        if batch.get("unknown"):
            table[key] = {"unknown": True, "parent": old["id"]}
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
