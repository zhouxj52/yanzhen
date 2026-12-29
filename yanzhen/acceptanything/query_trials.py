"""Contrast a saved object against an unsubmitted search, without additional writes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
from typing import Literal

import httpx
from pydantic import Field

from ..verifyagent.collection_scope import pagination
from ..verifyagent.schema import Strict, digest, now
from ..verifyagent.security import TargetPolicy
from . import child_flow, peer
from . import query_contract as contract
from .exploration import packs, safe
from .formats import require
from .response_scope import whole_collection


class Scenario(Strict):
    case: str = Field(pattern=r"^req-[1-9][0-9]*$")
    option: int = Field(ge=1, strict=True)
    first: Literal["saved", "absent"]
    hypothesis: str = Field(min_length=3, max_length=300)
    counterexample: str = Field(min_length=3, max_length=300)


class QueryPlan(Strict):
    scenarios: list[Scenario]


def offers(scope):
    discovery = scope.report
    items = discovery.get("collections", {}).get("candidates", [])
    for case in discovery.get("cases", []):
        if case["kind"] != "collection-flow":
            continue
        try:
            doc = items[case["resource"] - 1]
            if not contract.query_candidate(case, doc):
                continue
            options = contract.query_doc(scope.root.resolve(), doc)
            options = [q for q in options if safe(q["quote"]) and safe(q["name"])]
            if "read_scope" in case:
                options=[x for x in options if x==case["read_scope"]["parameter"]]
            if options:
                yield contract.query_offer(case, doc, options)
        except (
            OSError,
            KeyError,
            TypeError,
            AttributeError,
            ValueError,
            IndexError,
            RecursionError,
        ):
            # This optional experiment cannot weaken a previously valid collection.
            continue


async def design(job, save):
    sb = job.sandbox
    if (
        "member" not in getattr(sb, "sessions", {})
        or sb.info.get("environment") != "isolated"
        or job.target.namespace_header
    ):
        return
    pool = list(offers(job.scope))
    if not pool:
        return
    model = job.flow_model
    journal = job.state["automation"]["query_trials"] = {
        "version": 1,
        "scope": "observed_filter",
        "rounds": [],
        "cases": [],
    }
    for group in packs(
        {"path": x["path"], "text": json.dumps(x, ensure_ascii=False), "option": x}
        for x in pool
    ):
        job.check_lease()
        prompt = {
            "instruction": contract.QUERY_GUIDE,
            "resources": [r["option"] for r in group.values()],
        }
        batch = {"call": len(model.calls) + 1, "request": prompt, "state": "planning"}
        journal["rounds"].append(batch)
        model.max_calls += 1
        save()
        try:
            answer = (
                await model.complete("query_contrast", prompt, QueryPlan)
            ).model_dump()
            require(
                all(
                    safe(x[k])
                    for x in answer["scenarios"]
                    for k in ("hypothesis", "counterexample")
                ),
                "说明包含敏感信息",
            )
            batch["decision"] = answer
            batch["selected"] = contract.query_selection(batch)
            journal["cases"].extend(batch["selected"])
            batch["state"] = "recorded"
            if len(answer["scenarios"]) != len(batch["selected"]):
                job.gap(
                    "queries", "检索对照未唯一绑定到原参数或缺少说明", kind="planning"
                )
        except Exception as exc:  # noqa: BLE001
            batch.update(state="unavailable", error=type(exc).__name__)
            job.gap(
                "queries",
                "本批检索对照设计未完成 " + type(exc).__name__,
                kind="generation",
            )
        save()


def sample(payload, headers, origin):
    values, scope = whole_collection(payload, headers, envelope=True)
    require(
        origin["pointer"] == "/body" + "".join("/" + k for k in scope["shape"]),
        "列表外层结构改变",
    )
    field = origin["field"]
    require(
        all(peer.valid_id(r.get("id")) and type(r.get(field)) is str for r in values),
        "记录没有可比对的身份或字段",
    )
    # Only identities and equality classes are exported. Order and unrelated data
    # are intentionally irrelevant to whether the target was returned.
    entries = sorted(
        [
            [
                digest(r["id"]),
                "saved"
                if r[field] == origin["marker"]
                else "absent"
                if r[field] == origin["control"]
                else "other",
            ]
            for r in values
        ]
    )
    require(len({r[0] for r in entries}) == len(entries), "列表身份不唯一")
    return {
        "count": len(entries),
        "scope": scope,
        "pagination": pagination(headers),
        "entries": entries,
        "inventory": digest(entries),
        "matches": [v[0] for v in entries if v[1] == "saved"],
        "control": sum(int(v[1] == "absent") for v in entries),
    }


def declared(job, contract_):
    doc = next(
        c
        for c in job.state["plan"]["automation"]["discovery"]["collections"][
            "candidates"
        ]
        if c["path"] == contract_["path"]
    )
    require(
        contract_["option"] in contract.query_doc(job.scope.root.resolve(), doc),
        "检索参数缺乏原文",
    )


async def dispatch(job, row, save):
    child_flow.lease(job)
    c = row["contract"]
    origin = row["origin"]
    require(
        contract.query_witness(job.state, c) == origin
        and c in contract.query_contracts(job.state["plan"]),
        "检索前置条件变化",
    )
    req = contract.query_request(c, origin, len(row["events"]))
    dest = TargetPolicy(job.target).validate(req["path"])
    require(
        dest == job.sandbox.origin + req["path"]
        and req["method"] == "GET"
        and c["path"].startswith("/api/"),
        "检索地址不在当前临时服务",
    )
    entry = {
        **req,
        "time": now(),
        "binding": digest([job.state["digest"], c, origin, req]),
        "state": "pending",
    }
    row["events"].append(entry)
    save()
    try:
        child_flow.lease(job)
        headers, cookies = child_flow.session(job, "member")
        async with (
            asyncio.timeout(24),
            httpx.AsyncClient(
                headers=headers,
                cookies=cookies,
                follow_redirects=False,
                trust_env=False,
                timeout=20,
            ) as client,
            client.stream("GET", dest) as response,
        ):
            entry["status"] = response.status_code
            require(
                not response.history and response.status_code == 200,
                "未取得符合预期的列表响应",
            )
            require(
                response.headers.get("content-type", "").split(";")[0].strip().lower()
                == "application/json",
                "不是 JSON 响应",
            )
            checksum = hashlib.sha256()
            with tempfile.SpooledTemporaryFile(max_size=512 * 1024) as stream:
                async for chunk in response.aiter_bytes():
                    stream.write(chunk)
                    checksum.update(chunk)
                entry["body_sha256"] = checksum.hexdigest()
                stream.seek(0)
                payload = json.load(
                    stream,
                    object_pairs_hook=contract.query_unique,
                    parse_constant=peer._constant,
                )
            entry["sample"] = sample(payload, response.headers, origin)
    except Exception as exc:  # noqa: BLE001 - seal this request, never retry uncertain responses
        entry["error"] = type(exc).__name__
    entry.update(observation=contract.query_expected(entry, origin), state="recorded")
    save()


async def run(job, save):
    state = job.state
    child_flow.lease(job)
    require("query_result" not in state, "检索对照已经执行")
    ledger = state["query_result"] = {"parent": state["digest"], "samples": []}
    try:
        for spec in contract.query_contracts(state["plan"]):
            row = {
                "case": spec["case"],
                "contract": spec,
                "events": [],
                "state": "executing",
            }
            ledger["samples"].append(row)
            save()
            try:
                declared(job, spec)
                witness = contract.query_witness(state, spec)
                if witness:
                    row["origin"] = witness
                    for _ in spec["sequence"]:
                        await dispatch(job, row, save)
                        if row["events"][-1].get("error"):
                            break
            except Exception as exc:  # noqa: BLE001 - keep the remaining cases
                row["error"] = type(exc).__name__
            row["state"] = contract.query_outcome(row)
            if row["state"] not in {"matched","filtered_samples"}:
                job.gap(
                    "queries",
                    row["case"] + " 检索样本未能一致复现，详见分步记录",
                    kind="execution",
                )
            save()
    finally:
        ledger["chain"] = digest(ledger["samples"])
        save()
