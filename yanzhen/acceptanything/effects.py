"""Live alternative reads, and immutable before/after or stale-value controls."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from .. import store
from ..verifyagent.planning import ModelClient
from ..verifyagent.schema import digest
from .exploration import Move, safe


def controls(contracts, results):
    """Use actual observations at the same actor and field. No simulated business outcomes."""
    out = []
    for result in results:
        cid = result["contract_id"]
        if cid not in contracts:
            continue
        probes = {p["id"]: p for p in contracts[cid]["probes"]}
        seen = {}
        for a in result.get("assertions", []):
            probe = probes.get(a["assertion_id"])
            if (
                not probe
                or a.get("verdict") not in {"pass", "fail"}
                or a.get("value_protected")
                or not a.get("evidence_ids")
            ):
                continue
            field = probe["pointer"] or probe["locator"]
            if probe.get("row_count"):
                field = dict(pointer=field, row_count=probe["row_count"])
            if field == "/status":
                continue
            key = digest(
                [probe["actor"], probe["source_type"], field, probe.get("url")]
            )
            for old in seen.get(key, []):
                if digest(old["expected"]) == digest(a["expected"]):
                    continue
                if old["verdict"] != "pass" or a.get("operator") != (
                    "number_eq" if probe.get("row_count") else "eq"
                ):
                    continue
                out.append(
                    dict(
                        contract=cid,
                        actor=probe["actor"],
                        field=field,
                        prior=old["assertion_id"],
                        current=a["assertion_id"],
                        prior_evidence=old["evidence_ids"],
                        current_evidence=a["evidence_ids"],
                        stale_rejected=digest(old["actual"]) != digest(a["expected"]),
                        changed=digest(old["actual"]) != digest(a["actual"]),
                        scope="same-field",
                        outcome=a["verdict"],
                    )
                )
            seen.setdefault(key, []).append(a)
    return out


async def supervise(job, executor, contract, actions, row):
    """An extra observation cannot replace a required step or retry a mutation."""
    action = row["action"]
    writes = (
        action["kind"] == "click"
        or action["kind"] == "http_request"
        and action["method"] not in ("GET", "HEAD")
    )
    if not writes:
        return
    if (
        job.state.get("plan", {}).get("feedback_version") == 3
        and action["kind"] == "click"
        and isinstance(action.get("value"), dict)
        and (action["value"].get("form") or {}).get("method") == "get"
    ):
        # Read-only search navigation has its own contract, no post-write receipt.
        return
    if not any(
        c["id"] == contract.id
        and c["kind"] in {"interactive", "model-flow", "collection-flow"}
        for c in job.scope.report["cases"]
    ):
        return
    job.check_lease()
    records = job.state.setdefault("live_decisions", [])
    parent = records[-1]["digest"] if records else job.state["digest"]
    item = dict(
        parent=parent,
        contract=contract.id,
        action=action["id"],
        receipt=row["evidence_id"],
        ok=row["ok"],
        observations=[],
    )
    records.append(item)
    model = getattr(job, "native_actions", None) or ModelClient("openjiuwen", max_calls=0)
    try:
        # The model can only choose approved future read operations.
        choices = []
        for a in actions[
            1 + next(i for i, a in enumerate(actions) if a.id == action["id"]) :
        ]:
            if a.kind == "click" or a.kind == "http_request" and a.method != "GET":
                break
            if a.kind not in ("navigate", "http_request") or not a.url:
                continue
            try:
                url = executor.policy.validate(executor.resolve(a.url, a.actor))
            except ValueError:
                continue
            if not safe(url) or urlsplit(url).fragment or not safe(a.url):
                continue
            choices.append(dict(id=a.id, actor=a.actor, url=url))
        item["options"] = choices.copy()
        status = (
            (row.get("observed_value") or {}).get("status")
            if isinstance(row.get("observed_value"), dict)
            else None
        )
        while choices:
            data = dict(
                instruction="写入刚刚返回。仅选择一个已授权的只读步骤核实业务状态，优先换身份读回。有异常可换路径，绝不重发写入。0 表示停止额外查询。仅输出编号 choice 和简短中文 purpose。",
                goal=contract.title,
                completed=dict(
                    actor=action["actor"],
                    operation=action["id"],
                    status=status,
                    receipt_ok=row["ok"],
                ),
                options={
                    i + 1: dict(id=x["id"], actor=x["actor"])
                    for i, x in enumerate(choices)
                },
                observations=[
                    dict(step=o.get("id"), status=o.get("status"))
                    for o in item["observations"]
                ],
            )
            model.max_calls += 1
            move = await model.complete("next_observation", data, Move)
            if not safe(move.purpose) or move.choice < 0 or move.choice > len(choices):
                raise ValueError
            if not move.choice:
                item.update(stop="model_stop", last=move.model_dump())
                break
            job.check_lease()
            opt = choices.pop(move.choice - 1)
            obs = dict(**opt, move=move.model_dump())
            item["observations"].append(obs)
            result = await executor.request(opt["actor"], "GET", opt["url"])
            obs.update(status=result["status"], body_digest=digest(result["body"]))
            executor.evidence(
                "http_response",
                dict(
                    method="GET",
                    url=opt["url"],
                    status=result["status"],
                    body_digest=obs["body_digest"],
                ),
                action["id"],
                purpose="supplemental",
                actor=opt["actor"],
            )
            obs["evidence"] = executor.run.evidence[-1].evidence_id
            if 200 <= result["status"] < 300:
                item["stop"] = "observed"
                break
        else:
            item["stop"] = "no_more_approved_reads"
    except Exception as exc:
        item.update(stop="blocked", reason=type(exc).__name__)
    finally:
        item["usage"] = model.usage()
        item["receipts"] = []
        for call in model.calls:
            name = (call.get("underlying_call") or {}).get("call_record")
            if name:
                if not (store.ARTIFACTS / "verifyagent/model-calls" / name).is_file():
                    item.update(stop="blocked", reason="missing_receipt")
                    continue
                item["receipts"].append(
                    json.loads(
                        (store.ARTIFACTS / "verifyagent/model-calls" / name).read_text()
                    )
                )
        item["digest"] = digest(item)
