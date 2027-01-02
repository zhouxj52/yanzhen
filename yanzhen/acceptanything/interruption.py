"""Preserve incomplete runs without inferring a verdict or replaying effects."""

from __future__ import annotations

import json
import zipfile
from ..verifyagent.schema import digest
from . import bridge
from .formats import require


def unresolved(state):
    """Point to unfinished dispatch journals, including calls with no transport result."""
    paths = []

    def walk(value, path):
        if isinstance(value, dict):
            status = value.get("state")
            if (
                value.get("status") in ("dispatched", "thinking") and "call" in value
            ) or (
                status in ("planning", "pending", "selected", "executing", "requested", "preparing")
                and any(
                    k in value
                    for k in ("method", "options", "sources", "input_digest", "call")
                )
            ):
                paths.append("/" + "/".join(path))
                # Continue through children: a pending step may contain a pending write.
            for key, child in value.items():
                if isinstance(child, (dict, list)):
                    walk(child, [*path, key.replace("~", "~0").replace("/", "~1")])
        elif isinstance(value, list):
            for i, child in enumerate(value):
                walk(child, [*path, str(i)])

    for key in (
        "automation",
        "pilot",
        "followup",
        "transfer_results",
        "scenario_execution",
        "visibility_results",
        "publication_result",
        "command_result",
        "broadcast_result",
        "pairs_result",
        "role_collection_result",
        "peer_result",
        "surface_report",
        "child_report",
        "share_report",
        "editor_report",
        "business_plan",
        "query_result",
        "lookup_result",
        "preference_result",
        "live_decisions",
        "adaptive",
    ):
        walk(state.get(key), [key])
    return sorted(paths)


def record(state):
    """Use a separate, non-admissible envelope even if a plan was previously approved."""
    if state.get("sha256") or state["status"] not in ("interrupted", "blocked"):
        return False
    if "plan" not in state:
        return False
    for stage in state.get("stages", []):
        if stage.get("status") == "running":
            stage.update(status="interrupted", finished=state["finished"])
    slot = state.get("host_slot")
    if slot and slot.get("state") not in {"released", "finished"}:
        slot.update(state="interrupted", finished=state["finished"])
    state.update(
        integrity=False, decision="inconclusive", project_decision="inconclusive"
    )
    anchor = state["plan"]
    state["interruption"] = dict(
        version=1,
        reason="workflow_incomplete",
        replayed=False,
        prior_state=state.get("workflow_state"),
        approved_digest=(state.get("approval") or {}).get("digest"),
        plan_digest=digest(anchor),
        pending=unresolved(state),
    )
    return True


def committed(directory, previous):
    """A crash may occur between replacing evidence.zip and replacing state.json.

    Only restore an already committed snapshot. Never regenerate a verdict on restart.
    """
    archive = directory / "evidence.zip"
    require(archive.is_file() and not archive.is_symlink(), "证据包不可用")
    stamp = json.loads((directory / "seal-intent.json").read_text(encoding="utf8"))
    fingerprint = bridge.sha(archive.read_bytes())
    require(
        stamp
        == dict(
            id=previous["id"], sha256=fingerprint, workflow=previous["workflow_id"]
        ),
        "归档没有匹配的提交回执",
    )
    manifest = bridge.read_archive(archive)
    with zipfile.ZipFile(archive) as z:
        snapshot = json.loads(z.read("workflow.json"))
    require(
        snapshot["id"] == previous["id"] == directory.name == manifest["id"]
        and manifest["format_version"] == "fusion-v1"
        and "sha256" not in snapshot
        and snapshot["status"] in ("completed", "blocked", "interrupted")
        and all(
            snapshot.get(k) == previous.get(k)
            for k in (
                "created",
                "workflow_id",
                "request",
                "input",
                "digest",
                "approval",
            )
        )
        and snapshot["finished"]
        and snapshot.get("digest") == manifest.get("digest"),
        "归档与中断任务不同",
    )
    if "plan" in snapshot:
        require(
            digest(snapshot["plan"])
            == digest(previous.get("plan"))
            == manifest["digest"],
            "冻结方案已变化",
        )
    if snapshot["decision"] in ("allow", "reject") or snapshot.get(
        "project_decision"
    ) in ("allow", "reject"):
        require(
            snapshot["workflow_state"] == "COMPLETED"
            and snapshot["status"] == "completed"
            and snapshot.get("approval", {}).get("approved") is True
            and snapshot["approval"]["digest"] == manifest["digest"]
            and snapshot["decision"] == snapshot["result"]["gate"]["decision"]
            and "gate-result.json" in manifest["files"]
            and "record.json" in manifest["files"],
            "不能从未确认的终态恢复门禁",
        )
    else:
        require(
            snapshot["decision"] == "inconclusive"
            and snapshot["status"] in ("blocked", "interrupted"),
            "中断结果不完整",
        )
    return dict(snapshot, sha256=fingerprint)
