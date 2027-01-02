"""Observe an owner-to-reader handoff bound to this run, never to existing users."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import tempfile
from typing import Literal

import httpx
from pydantic import Field, create_model

from .. import store
from ..verifyagent.collection_scope import pagination
from ..verifyagent.planning import ModelClient
from ..verifyagent.response_json import response_json
from ..verifyagent.schema import Strict, digest, now
from ..verifyagent.security import TargetPolicy
from . import collaboration_contract as grammar
from .child_flow import lease, session
from .exploration import safe
from .formats import require
from .response_scope import whole_collection


class CollaborationDecision(Strict):
    choice: int = Field(ge=0, strict=True)
    first: Literal["owner", "reader"]
    purpose: str = Field(min_length=2, max_length=240)
    expected: str = Field(min_length=2, max_length=240)
    counterexample: str = Field(min_length=2, max_length=240)


def decision_schema(size):
    """Bind the schema to this turn, retaining the planner's model-name dispatch."""
    require(positive(size), "缺少可用的协作选项")
    return create_model(
        "CollaborationDecision",
        __base__=CollaborationDecision,
        choice=(
            int,
            Field(ge=0, le=size, strict=True, description="本轮 choices[].option 编号，0 表示停止"),
        ),
    )


def positive(n):
    return type(n) is int and n > 0


def person(data):
    require(
        isinstance(data, dict)
        and positive(data.get("id"))
        and isinstance(data.get("username"), str)
        and not set(data) & {"errors", "error"},
        "缺少独立用户标识",
    )
    return {"id": data["id"], "subject": digest(data["username"])}


def observation(data, headers, action, opt, origin, linked, identities):
    phase, actor, view = action
    many = view in ("linked", "parent") or (view == "members" and phase != "add_reader")
    pg = pagination(headers)
    if many:
        require(type(data) is list, "缺少声明的对象数组")
        records, scope = whole_collection(data, headers)
    else:
        require(
            isinstance(data, dict) and not pg and not set(data) & {"error", "errors"},
            "未取得完整独立记录",
        )
        if view == "self":
            who = person(data)
            require(
                re.fullmatch("qa[0-9a-f]{12}", data["username"]), "未取得本次临时账号"
            )
            identities[actor] = data["username"]
            return who
        if phase == "add_reader":
            require(isinstance(data.get("username"), str), "缺少关系对象")
            value = data[opt["permission"]]
            require(
                type(value) is int
                or isinstance(value, str)
                and value == opt["read"]["value"],
                "成员级别未核实",
            )
            return {
                "users": [{"subject": digest(data["username"]), "level": value}],
                "other": 0,
            }
        records, scope = [data], None
    require(
        all(
            positive(r.get("id")) and not set(r) & {"errors", "error"} for r in records
        ),
        "记录缺少编号",
    )
    fingerprints = [digest(r["id"]) for r in records]
    require(len(set(fingerprints)) == len(records), "列表存在重复编号")
    stats = {
        "count": len(records),
        "identities": fingerprints,
        "scope": scope,
        "pagination": pg,
    }
    if view == "members":
        users = []
        for record in records:
            who = person(record)
            if who["subject"] == origin["reader"]:
                level = record[opt["permission"]]
                require(
                    type(level) is int
                    or isinstance(level, str)
                    and level == opt["read"]["value"],
                    "缺少成员级别",
                )
                users.append({**who, "level": level})
        return {**stats, "users": users, "other": len(records) - len(users)}
    bound = linked or origin
    field = linked["field"] if linked else opt["field"]
    record_id = linked["id"] if linked else origin["parent"]
    require(
        all(
            isinstance(r.get(field), str)
            and (not linked or positive(r.get(linked["foreign"])))
            for r in records
        ),
        "记录没有完整关联字段",
    )
    hits = [r for r in records if r[field] == bound["marker"]]
    owner = person(data["owner"]) if view == "detail" else {}
    return {
        **stats,
        "owner": owner.get("subject"),
        "owner_id": owner.get("id"),
        "controls": sum(r[field] == bound["control"] for r in records),
        "hits": len(hits),
        "same_id": sum(r["id"] == record_id for r in records),
        "same": any(
            r["id"] == record_id
            and (not linked or r[linked["foreign"]] == origin["parent"])
            for r in hits
        ),
    }


async def dispatch(job, turn, action, save, identities, *, linked=None):
    lease(job)
    opt = turn["selected"]
    origin = turn["origin"]
    stage = turn["followup"] if linked else turn
    events = stage["events"]
    require(
        grammar.share_origin(job.state, opt) == origin
        and opt in job.state["plan"]["collaboration"]["options"]
        and not job.state["request"].get("url")
        and action
        == grammar.share_order(stage["decision"]["first"], bool(linked))[len(events)]
        and (
            not linked
            or (
                turn["state"] == "observed"
                and linked == stage["selected"]
                and linked in grammar.share_followups(job.state, origin)
            )
        )
        and (linked or grammar.share_continue(events)),
        "身份、记录或授权已改变",
    )
    request = grammar.share_request(opt, origin, action, linked)
    body = None
    if request["method"] != "GET":
        require(
            not linked
            and action == ("add_reader", "member", "members")
            and not any(e["method"] != "GET" for e in events)
            and digest(identities["member"]) == origin["owner"]
            and digest(identities["peer"]) == origin["reader"]
            and grammar.share_policy(job.state["plan"], job.scope.root.resolve())
            == job.state["plan"]["collaboration"],
            "禁止重复加入、变更账号或超出约定操作",
        )
        body = {"username": identities["peer"], opt["permission"]: opt["read"]["value"]}
    url = TargetPolicy(job.target).validate(request["path"])
    require(url == job.sandbox.origin + request["path"], "地址未绑定本次服务")
    headers, cookies = session(job, request["actor"])
    row = {
        **request,
        "state": "pending",
        "time": now(),
        "binding": digest(
            [job.state["digest"], opt, origin, stage["decision"], linked, request]
        ),
    }
    prior = list(events)
    events.append(row)
    save()
    lease(job)
    try:
        async with (
            asyncio.timeout(18),
            httpx.AsyncClient(
                headers=headers,
                cookies=cookies,
                trust_env=False,
                timeout=15,
                follow_redirects=False,
            ) as client,
            client.stream(request["method"], url, json=body) as response,
        ):
            row["status"] = response.status_code
            require(
                not response.history
                and response.status_code == (201 if body else 200)
                and response.headers.get("content-type", "")
                .split(";", 1)[0]
                .lower()
                .strip()
                == "application/json",
                "与声明状态或格式不同",
            )
            h = hashlib.sha256()
            with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as f:
                async for chunk in response.aiter_bytes():
                    f.write(chunk)
                    h.update(chunk)
                row["body_sha256"] = h.hexdigest()
                f.seek(0)
                data = response_json(f.read())
                row["sample"] = observation(
                    data, response.headers, action, opt, origin, linked, identities
                )
    except (
        httpx.HTTPError,
        TimeoutError,
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
        KeyError,
        OSError,
    ) as exc:
        row["error"] = type(exc).__name__
    row.update(
        state="recorded", observation=grammar.share_observation(prior, row, origin, opt)
    )
    save()


async def decide(job, model, task, turn, prompt, save):
    turn.update(
        call=len(model.calls) + 1, input_digest=digest(prompt), state="planning"
    )
    model.max_calls += 1
    save()
    try:
        size = len(prompt["choices"])
        require(
            all(
                type(item.get("option")) is int and item["option"] == index
                for index, item in enumerate(prompt["choices"], start=1)
            ),
            "本轮协作选项编号不连续",
        )
        schema = decision_schema(size)
        answer = (await model.complete(task, prompt, schema)).model_dump()
        require(
            digest(prompt) == turn["input_digest"]
            and type(answer["choice"]) is int
            and 0 <= answer["choice"] <= size
            and all(
                safe(answer[k]) and re.search("[一-龥]", answer[k])
                for k in ("purpose", "expected", "counterexample")
            )
            and answer["expected"] != answer["counterexample"],
            "协作选择不明确",
        )
    except Exception as exc:  # noqa: BLE001 - retain the call, never replay an unknown decision
        turn.update(error=type(exc).__name__, state="unavailable")
        job.gap(
            "collaboration",
            "模型未给出可审计的协作选择 " + type(exc).__name__,
            kind="planning",
        )
        return None  # Distinct from an explicit, auditable stop (choice=0).
    turn["decision"] = answer
    turn["state"] = "executing" if answer["choice"] else "stopped"
    return answer["choice"]


async def navigate(job, ledger, model, save):
    state = job.state
    options = []
    for opt in state["plan"]["collaboration"]["options"]:
        root = grammar.share_origin(state, opt)
        if root:
            options.append((opt, root))
        else:
            ledger["unbound"].append(opt["case"])
    while options:
        prompt = grammar.share_offer(options, ledger["turns"])
        turn = {}
        ledger["turns"].append(turn)
        n = await decide(job, model, "share_record", turn, prompt, save)
        if not n:
            return
        opt, origin = options.pop(n - 1)
        turn.update(selected=opt, origin=origin, events=[])
        names = {}
        save()
        try:
            for phase in grammar.share_order(turn["decision"]["first"]):
                if not grammar.share_continue(turn["events"]):
                    break
                await dispatch(job, turn, phase, save, names)
        except Exception as exc:  # noqa: BLE001 - ownership lost, no repeat
            turn["error"] = type(exc).__name__
        turn["state"] = grammar.share_outcome(turn)
        save()
        if turn["state"] != "observed":
            job.gap(
                opt["case"],
                "跨角色交接尚未得到完整证据 " + turn["state"],
                kind="coverage",
            )
            continue
        links = grammar.share_followups(state, origin)
        if not links:
            continue
        second = turn["followup"] = {}
        n = await decide(
            job,
            model,
            "shared_followup",
            second,
            grammar.share_continuation(turn, links),
            save,
        )
        if n is None:
            return
        if n == 0:
            continue
        linked = links[n - 1]
        second.update(selected=linked, events=[])
        save()
        try:
            for phase in grammar.share_order(second["decision"]["first"], True):
                await dispatch(job, turn, phase, save, names, linked=linked)
        except Exception as exc:  # noqa: BLE001 - keep both views
            second["error"] = type(exc).__name__
        second["state"] = grammar.share_follow_outcome(second)
        if second["state"] not in {"observed", "owner_only"}:
            job.gap(opt["case"], "共享后关联对象复读不一致或证据不全", kind="coverage")
        save()


async def run(job, save):
    lease(job)
    s = job.state
    require(
        not s["request"].get("url")
        and "share_report" not in s
        and digest(grammar.share_policy(s["plan"], job.scope.root.resolve()))
        == digest(s["plan"]["collaboration"]),
        "已有协作记录或冻结声明不匹配",
    )
    ledger = s["share_report"] = {
        "parent": s["digest"],
        "choice_protocol": grammar.SHARE_CHOICE_PROTOCOL,
        "turns": [],
        "unbound": [],
        "receipts": [],
        "basis": "observation",
    }
    model = getattr(job, "native_actions", None) or ModelClient("openjiuwen", max_calls=0)
    save()
    try:
        await navigate(job, ledger, model, save)
    except Exception as exc:
        ledger["error"] = type(exc).__name__
        raise
    finally:
        ledger["usage"] = model.usage()
        for entry in model.calls:
            ref = (entry.get("underlying_call") or {}).get("call_record")
            if ref:
                raw = store.ARTIFACTS / "verifyagent" / "model-calls" / ref
                ledger["receipts"].append(json.loads(raw.read_text()))
        ledger["digest"] = digest(ledger)
        save()
