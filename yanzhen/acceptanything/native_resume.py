"""Resume only sealed, stateless guest work. Never replay a pending command."""

from __future__ import annotations

from copy import deepcopy

from ..verifyagent.schema import now
from . import native_business, native_proof
from .harness_proof import digest, require, sealed


def checkpoint(parent, project, model, discovery_policy):
    """Recheck the parent offline and retain the exact completed event prefix."""
    old = parent["plan"]
    policy = old["automation"]["harness"]
    packets = parent["journeys"]["packets"]
    h = deepcopy(parent["harness"])
    require(
        parent.get("sha256")
        and parent["status"] in ("interrupted", "blocked", "completed")
        and parent["request"]["authorized"] is True
        and parent["approval"]["approved"] is True
        and digest(old) == parent["approval"]["digest"]
        and policy["version"] == 7
        and h["model"] == model
        and policy["policy"] == digest(discovery_policy)
        and policy["journeys"]["policy"] == digest(native_business.POLICY)
        and policy["journeys"].get("review") == digest(native_proof.REVIEW)
        and h["snapshot"]
        == project["source_sha256"]
        == old["project"]["source_sha256"]
        == policy["snapshot"]
        and all(
            old["project"]["provenance"][k] == project["provenance"][k]
            for k in ("repository", "commit")
        )
        and policy["design"] == digest(native_proof.discovery(h))
        and policy["journeys"]["packets"] == [p["id"] for p in packets]
        and all(sealed(p, "id") for p in packets)
        and policy["journeys"]["reading"] == digest(parent["journeys"]["reading"]),
        "不能恢复未授权、不同模型、策略、仓库、提交或快照的任务",
    )
    native_proof.check_events(h, "discovery")
    if "interruption" not in parent:
        native_proof.verify(parent)
    pending = []
    h.pop("summary", None)
    # An unfinished tool cannot vote. Preserve its claim and original digest
    # for an explicit decision by the next session. No automatic re-dispatch.
    if h["steps"] and "receipt" not in h["steps"][-1]:
        step = h["steps"].pop()
        require(
            step["phase"] == "business" and "interruption" in parent,
            "未结束的工具缺少中断声明",
        )
        pending.append(
            dict(tool=step["tool"], arguments=step["arguments"], record=digest(step))
        )
    if h["calls"] and "receipt" not in h["calls"][-1]:
        call = h["calls"].pop()
        require(
            call["phase"] == "business"
            and call["status"] == "unknown"
            and "interruption" in parent,
            "缺少已完成的模型回执",
        )
        pending.append(dict(model_request=digest(call)))
    if h["rounds"] and "receipt" not in h["rounds"][-1]:
        r = h["rounds"][-1]
        require(r["phase"] == "business" and "interruption" in parent, "会话未封存")
        r.update(state="interrupted", reason="restart", finished=parent["finished"])
        r["receipt"] = digest(r)
    if any(r["phase"] == "business" for r in h["rounds"]):
        native_proof.check_events(h)
    saved = native_proof.project(h, policy, packets)
    marker = dict(
        parent=parent["id"],
        archive=parent["sha256"],
        approval=parent["approval"]["digest"],
        snapshot=policy["snapshot"],
        prefix=digest(h),
        pending=pending,
        counts={k: len(h[k]) for k in ("calls", "steps", "rounds")},
    )
    return h, saved, marker


async def restore(c, load, instructions):
    job = c.job
    parent = await job.thread(load, job.req.resume_business, True)
    h, projection, marker = await job.thread(
        checkpoint, parent, job.project, c.config["model"], instructions
    )
    old = parent["plan"]["automation"]["harness"]
    c.selected = old["strategy"]
    c.image = old["image"]
    c.ledger = job.state["harness"] = native_proof.discovery(h)
    c.history = h
    a = job.state["automation"]
    a["harness"] = {
        **{k: v for k, v in old.items() if k != "native_start"},
        "resume": marker,
    }
    a["discovery"] = job.scope.report
    a["environment"]["dependencies"].extend(deepcopy(h["attempts"]))
    job.state["journeys"] = dict(
        version=7,
        packets=parent["journeys"]["packets"],
        reading=parent["journeys"]["reading"],
        **projection,
    )
    await job.acquire_host()
    c.bind_runners()
    for lane in ("environment", "requirements"):
        a["preparation"][lane].update(
            state="ready" if lane == "environment" else "completed", finished=now()
        )
    if marker["pending"]:
        job.gap(
            "resume", "上次未封存的请求未计分，需由智能体决定后续操作", kind="coverage"
        )
    c.progress()
    return True
