"""Model-led child creation and cross-role list observations in a temporary service."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets

import httpx
from pydantic import Field, create_model

from .. import store
from ..verifyagent.collection_scope import pagination
from ..verifyagent.planning import ModelClient
from ..verifyagent.response_json import response_json
from ..verifyagent.schema import Strict, digest, now
from ..verifyagent.security import TargetPolicy
from ..verifyagent.sessions import BrowserSession
from . import child_contract as grammar
from . import surfaces
from .exploration import safe
from .formats import require
from .response_scope import whole_collection


class ChildDecision(Strict):
    choice: int = Field(ge=0, strict=True)
    peer: bool = Field(strict=True)
    purpose: str = Field(min_length=2, max_length=240)
    expected: str = Field(min_length=2, max_length=240)
    counterexample: str = Field(min_length=2, max_length=240)


def decision_schema(size):
    """Bound each answer to the current, filtered menu without changing planner routing."""
    require(type(size) is int and size > 0, "缺少本轮关联选项")
    return create_model(
        "ChildDecision",
        __base__=ChildDecision,
        choice=(
            int,
            Field(
                ge=0,
                le=size,
                strict=True,
                description="本轮 choices[].option 整数编号，0 表示停止",
            ),
        ),
    )


def lease(job):
    surfaces.validate_lease(job)
    plan = job.state["plan"]
    require(
        job.sandbox.info["snapshot"] == plan["project"]["source_sha256"]
        and job.sandbox.info["environment"] == "isolated"
        and job.sandbox.origin.startswith("http://127.0.0.1:")
        and not job.target.namespace_header
        and job.state["approval"]["approved"] is True
        and job.state.get("request", {}).get("authorized") is True
        and not job.state["request"].get("url")
        and job.bundle
        and job.bundle.frozen,
        "子对象验证未绑定到本次独立环境",
    )


def sample(raw, headers, view, opt, turn):
    data = response_json(raw)
    if view == "list":
        require(isinstance(data, list), "集合信封不符合声明")
        records, scope = whole_collection(data, headers)
    else:
        require(isinstance(data, dict) and not pagination(headers), "非完整独立对象")
        records = [data]
        scope = None
    field, foreign = opt["field"], opt["foreign"]
    require(
        all(
            type(r.get("id")) is int
            and r["id"] > 0
            and type(r.get(foreign)) is int
            and r[foreign] > 0
            and isinstance(r.get(field), str)
            and not set(r) & {"error", "errors"}
            for r in records
        ),
        "对象编号或关联字段缺失",
    )
    identities = [digest(r["id"]) for r in records]
    require(len(set(identities)) == len(records), "对象编号不唯一")
    return {
        "count": len(records),
        "identities": identities,
        "scope": scope,
        "pagination": pagination(headers),
        "rows": [
            {"id": r["id"], "parent": r[foreign]}
            for r in records
            if r[field] == turn["marker"]
        ],
        "controls": sum(r[field] == turn["control"] for r in records),
    }


def session(job, actor):
    jar = job.sandbox.sessions["member"] if actor == "member" else job.peer_session
    require(
        isinstance(jar, BrowserSession) and (jar.records or jar.bearer),
        "缺少本次临时身份",
    )
    cookies = httpx.Cookies()
    for item in jar.records:
        cookies.set(
            item["name"], item["value"], domain=item["domain"], path=item["path"]
        )
    headers = {"Accept": "application/json", "Cache-Control": "no-cache"}
    if jar.bearer:
        headers["Authorization"] = jar.bearer
    return headers, cookies


async def dispatch(job, opt, origin, turn, phase, save):
    lease(job)
    require(
        grammar.child_origin(job.state, opt) == origin
        and turn["selected"] == opt
        and turn["origin"] == origin
        and grammar.child_can_continue(turn["events"]),
        "前置对象或写入授权改变",
    )
    expected = grammar.child_order(turn["decision"]["peer"])
    require(phase == expected[len(turn["events"])], "禁止重复派发新增请求")
    request, body = grammar.child_request(opt, origin, turn, phase)
    action, actor, view = phase
    if body:
        require(
            actor == "member"
            and action == "insert"
            and opt in job.state["plan"]["children"]["options"]
            and not any(r["phase"] == "insert" for r in turn["events"])
            and grammar.CHILD_MARK.fullmatch(turn["marker"]),
            "只能在刚创建的父记录下添加一次",
        )
    url = TargetPolicy(job.target).validate(request["path"])
    require(
        url == job.sandbox.origin + request["path"]
        and request["path"].startswith("/api/"),
        "请求地址不在当前临时服务",
    )
    headers, cookies = session(job, actor)
    entry = {
        **request,
        "state": "pending",
        "time": now(),
        "binding": digest(
            [job.state["digest"], opt, origin, turn["decision"], request]
        ),
    }
    before = list(turn["events"])
    turn["events"].append(entry)
    save()
    lease(job)
    try:
        async with (
            asyncio.timeout(18),
            httpx.AsyncClient(
                headers=headers,
                cookies=cookies,
                follow_redirects=False,
                trust_env=False,
                timeout=15,
            ) as client,
            client.stream(entry["method"], url, json=body) as response,
        ):
            entry["status"] = response.status_code
            require(
                not response.history
                and response.status_code == (201 if action == "insert" else 200),
                "未取得契约指定响应",
            )
            require(
                response.headers.get("content-type", "")
                .split(";", 1)[0]
                .strip()
                .lower()
                == "application/json",
                "未取得 JSON",
            )
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                require(len(raw) + len(chunk) <= 131072, "超过当前工具单次响应范围")
                raw.extend(chunk)
            entry["body_sha256"] = hashlib.sha256(raw).hexdigest()
            entry["sample"] = sample(raw, response.headers, view, opt, turn)
    except (
        httpx.HTTPError,
        TimeoutError,
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
    ) as exc:
        entry["error"] = type(exc).__name__
    entry.update(
        state="recorded", observation=grammar.child_observation(before, entry, origin)
    )
    save()


def fresh_markers(s):
    existing = json.dumps(s["plan"], ensure_ascii=False)
    used = {
        t[k]
        for t in s["child_report"]["turns"]
        for k in ("marker", "control")
        if k in t
    }
    first, second = ["qa-" + secrets.token_hex(8) for _ in range(2)]
    require(
        first != second
        and not any(k in existing or k in used for k in (first, second)),
        "当前标记已有用途",
    )
    return first, second


def read_receipt(ref):
    require(re.fullmatch(r"[a-zA-Z0-9_-]+[.]json", ref), "模型回执标识无效")
    record = store.ARTIFACTS / "verifyagent" / "model-calls" / ref
    return json.loads(record.read_text())


async def navigate(job, ledger, model, save):
    state = job.state
    plan = state["plan"]
    options = plan["children"]["options"]
    available = []
    used_calls = set()
    for op in options:
        root = grammar.child_origin(state, op)
        if root:
            available.append((op, root))
        else:
            ledger["unbound"].append({"case": op["case"], "path": op["create"]})
    while available:
        lease(job)
        prompt = grammar.child_prompt(available, ledger, state=state)
        choices = prompt["choices"]
        require(
            len(choices) == len(available)
            and all(
                type(row.get("option")) is int
                and row["option"] == index
                and row["goal"] == opt["case"]
                and row["path"] == opt["create"]
                and row["peer_available"] is origin["peer_available"]
                for index, (row, (opt, origin)) in enumerate(
                    zip(choices, available, strict=True), 1
                )
            ),
            "本轮关联选项与已核对的父记录不符",
        )
        schema = decision_schema(len(available))
        turn = {
            "call": len(model.calls) + 1,
            "input_digest": digest(prompt),
            "context_digest": grammar.child_context_binding(state, available, prompt),
            "state": "planning",
        }
        ledger["turns"].append(turn)
        model.max_calls += 1
        save()
        try:
            reply = await model.complete("extend_collection", prompt, schema)
            answer = schema.model_validate(reply.model_dump()).model_dump()
            n = answer["choice"]
            call = model.calls[-1]
            ref = call["underlying_call"]["call_record"]
            require(
                len(model.calls) == turn["call"]
                and ref not in used_calls
                and grammar.child_choice_matches(
                    call, read_receipt(ref), turn["input_digest"], answer
                ),
                "模型决策与本轮原始回执不同",
            )
            used_calls.add(ref)
            lease(job)
            require(
                digest(prompt)
                == turn["input_digest"]
                == digest(grammar.child_prompt(available, ledger, state=state))
                and turn["context_digest"]
                == grammar.child_context_binding(state, available, prompt)
                and type(n) is int
                and 0 <= n <= len(available)
                and (
                    not answer["peer"]
                    or n > 0
                    and available[n - 1][1]["peer_available"] is True
                )
                and all(
                    safe(answer[k]) and re.search("[一-龥]", answer[k])
                    for k in ("purpose", "expected", "counterexample")
                )
                and answer["expected"] != answer["counterexample"],
                "目标、反例或临时身份不完整",
            )
        except Exception as exc:  # noqa: BLE001 - no retry of an unknown turn
            turn.update(state="unavailable", error=type(exc).__name__)
            job.gap(
                "children",
                "模型没有给出可核对的关联操作 " + type(exc).__name__,
                kind="planning",
            )
            return
        turn["decision"] = answer
        if not n:
            turn.update(state="stopped")
            return
        opt, origin = available.pop(n - 1)
        marker, control = fresh_markers(state)
        turn.update(
            origin=origin,
            selected=opt,
            events=[],
            marker=marker,
            control=control,
            state="executing",
        )
        save()
        try:
            for phase in grammar.child_order(answer["peer"]):
                if not grammar.child_can_continue(turn["events"]):
                    break
                await dispatch(job, opt, origin, turn, phase, save)
        except Exception as exc:  # noqa: BLE001 - preserve all receipts; no repeated insert
            turn["error"] = type(exc).__name__
        turn["state"] = grammar.child_state(turn)
        if turn["state"] not in {
            "owner_only",
            "not_in_peer_responses",
            "also_in_peer_responses",
        }:
            job.gap(
                opt["case"],
                "关联新增与列表、详情复读需要复核 " + turn["state"],
                kind="coverage",
            )
        save()


async def run(job, save):
    lease(job)
    s = job.state
    require(
        "child_report" not in s
        and digest(grammar.child_policy(s["plan"], job.scope.root.resolve()))
        == digest(s["plan"]["children"]),
        "已执行本次新增或声明与冻结计划不同",
    )
    ledger = s["child_report"] = {
        "parent": s["digest"],
        "choice_protocol": grammar.CHILD_CHOICE_PROTOCOL,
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
                ledger["receipts"].append(read_receipt(ref))
        ledger["digest"] = digest(ledger)
        save()
