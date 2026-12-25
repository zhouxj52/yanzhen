"""Reuse only previously sealed reading receipts, never permissions or executions."""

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
        if batch["state"] != "read" or batch.get("rejected") or "call" not in batch:
            continue
        call = old["model"]["calls"][batch["call"] - 1]
        leaf = call.get("underlying_call") or {}
        if not (
            call["task"] == "interpret_requirements"
            and call["status"] == "completed"
            and leaf.get("request_sent")
            and leaf.get("status") == "completed"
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
