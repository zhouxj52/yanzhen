"""Resume model-selected goals on objects created by this isolated deployment only."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
from contextvars import ContextVar
from typing import Literal

import httpx
from pydantic import Field

from .. import store
from ..verifyagent.executor import BrowserTraffic, ToolExecutor
from ..verifyagent.planning import ModelClient
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.response_json import response_json
from ..verifyagent.schema import Run, Strict, digest, now
from ..verifyagent.security import TargetPolicy
from ..verifyagent.sessions import BrowserSession
from . import followup_proof as proof
from . import peer, visibility
from . import pilot_observations as samples
from .formats import require


class FollowupChoice(Strict):
    action: Literal["locate", "peer", "page", "change", "read_after", "stop"]
    reason: str = Field(min_length=2, max_length=300)


def principal(obj):
    if not isinstance(obj, dict):
        return None
    for key in ("user", "account", "profile"):
        if isinstance(obj.get(key), dict):
            obj = obj[key]
            break
    for key in ("id", "uid", "userId", "name"):
        if (
            key != "name"
            and peer.valid_id(obj.get(key))
            or key == "name"
            and isinstance(obj.get(key), str)
            and re.fullmatch(r"[a-z]+/[\w-]+", obj[key])
        ):
            return (key, digest([key, str(obj[key])]))
    return None


def identity(obj):
    ref = principal(obj)
    return ref[1] if ref else None


def identifier(obj, base):
    candidates = []
    for key in ("id", "uid", "name"):
        v = obj.get(key)
        if not v:
            continue
        if key == "name":
            prefix = base.split("/")[-1] + "/"
            if not isinstance(v, str) or not v.startswith(prefix):
                continue
            v = v[len(prefix) :]
        if peer.valid_id(v) and re.fullmatch("[a-zA-Z0-9_-]+", str(v)):
            candidates.append(str(v))
    require(len(set(candidates)) == 1, "无法唯一识别本次创建的对象")
    return candidates[0]


def lease(job):
    job.check_lease()
    s = job.state
    plan = s["plan"]
    sb = job.sandbox
    require(
        sb.origin in MANAGED_ORIGINS
        and sb.origin + "/" == job.target.base_url
        and job.target.model_dump() == plan["target"]
        and s["approval"]["approved"]
        and digest(plan) == s["approval"]["digest"] == s["digest"]
        and sb.info["snapshot"]
        == plan["followup"]["snapshot"]
        == plan["project"]["source_sha256"]
        and digest(sb.info["onboarding"])
        == digest(plan["automation"]["environment"]["onboarding"])
        and plan["followup"] == proof.approval(plan),
        "隔离部署、身份、版本或授权发生变化",
    )
    visibility.writer_session(job, "member")


_recoveries = ContextVar("followup_read_recoveries", default=None)


async def exchange(job, who, path, *, patch=None):
    # A failed write can have taken effect. Only read-only operations may
    # wait and resume on the same snapshot and role.
    if patch is not None:
        return await _request(job, who, path, patch=patch)
    try:
        response = await _request(job, who, path)
    except (
        httpx.TimeoutException,
        httpx.NetworkError,
        httpx.RemoteProtocolError,
    ) as exc:
        reason = type(exc).__name__
    else:
        if response[0] not in (502, 503, 504):
            return response
        reason = str(response[0])
    log = _recoveries.get()
    item = {"actor": who, "request": digest(path), "reason": reason, "started": now()}
    if log is not None:
        log.append(item)
    await asyncio.sleep(0.4)
    try:
        status, body = await _request(job, who, path)
        item["status"] = status
        return status, body
    finally:
        item["finished"] = now()


async def _request(job, who, path, *, patch=None):
    lease(job)
    origin = job.sandbox.origin
    jar = job.sandbox.sessions["member"] if who == "member" else job.peer_session
    require(
        isinstance(jar, BrowserSession)
        and who in ("member", "peer")
        and (patch is None or who == "member")
        and re.fullmatch("/api/[a-zA-Z0-9_/-]+", path)
        and TargetPolicy(job.target).validate(path) == origin + path,
        "越出临时部署授权范围",
    )
    cookies = httpx.Cookies()
    for r in jar.records:
        cookies.set(r["name"], r["value"], domain=r["domain"], path=r["path"])
    headers = {"Cache-Control": "no-cache", "Accept": "application/json"}
    if jar.bearer:
        headers["Authorization"] = jar.bearer
    if patch is not None:
        headers.update(Origin=origin, Referer=origin + "/")
    async with httpx.AsyncClient(
        cookies=cookies,
        headers=headers,
        timeout=12,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        request = client.build_request(
            "PATCH" if patch else "GET",
            origin + path,
            **({"json": patch} if patch else {}),
        )
        require(
            "cookie" in request.headers or "authorization" in request.headers,
            "当前身份会话不可用",
        )
        resp = await client.send(request)
        if patch is not None:
            return resp.status_code, None
        if resp.status_code not in (200, 201):
            return resp.status_code, None
        return resp.status_code, response_json(resp.content)


async def view(job, item, audit):
    plan = job.state["plan"]
    tool = ToolExecutor(
        job.target,
        Run(
            bundle_id="followup",
            target_id=job.target.id,
            contract_digest=digest(plan),
            planner="manual",
        ),
        TargetPolicy(job.target),
    )
    tool.bindings = True
    tool.allow_mutations = False
    tool.browser_traffic = BrowserTraffic()
    events = []
    if plan.get("ui_read_transport"):
        tool.ui_reads = (plan["ui_read_transport"], events)
        if plan.get("ui_context_version") == 1:
            audit["session_starts"] = []
            tool.session_start = (plan["ui_session_start"], audit["session_starts"])
            tool.browser_diagnostics = audit["browser_denials"] = {}
            tool.session_epoch = 0
            from . import session_continuity
            tool.identity_guard = session_continuity.guard(plan, lambda: lease(job))
    try:
        page = await tool.page("member")
        if not page.url.startswith(job.sandbox.origin + "/"):
            await page.goto(
                job.sandbox.origin + "/", wait_until="domcontentloaded", timeout=20000
            )
        marker = item["marker"]
        loc = page.get_by_text(marker, exact=True)
        try:
            await loc.first.wait_for(state="visible", timeout=4500)
        except Exception as exc:
            if type(exc).__name__ != "TimeoutError":
                raise
        visible = await loc.count() == 1 and await loc.is_visible()
        tags = (
            await loc.evaluate(
                """e=>{
                    const tags=['strong','b','li','h1','h2','h3','h4','h5','h6','code']
                        .filter(t=>e.closest(t));
                    const item=e.closest('[role="listitem"]');
                    if (item && item.parentElement?.closest('ol,ul,[role="list"]')
                        && !item.closest('[aria-hidden="true"]')) tags.push('role:listitem');
                    return tags;
                }"""
            )
            if visible
            else []
        )
        require(visible or not tool.blocks, "页面读取条件未满足")
        return {
            "matched": proof.displayed(item["format"], visible, tags),
            "visible": visible,
            "tags": tags,
            "reads": list(events),
        }
    finally:
        await tool.close()


async def locate(job, item):
    opt = item["permission"]
    key = opt["field"]
    base = opt["base"]
    spec = job.state["plan"]["automation"]["discovery"]["collections"]["candidates"][
        opt["resource"] - 1
    ]
    original = samples.sample(item["marker"], item["format"])
    code, body = await exchange(job, "member", base)
    require(code == 200, "创建者集合读取失败")
    rows = {"body": body}
    for part in spec["pointer"].split("/")[1:]:
        rows = rows[part]
    require(isinstance(rows, list), "未能定位原集合")
    matches = [r for r in rows if isinstance(r, dict) and r.get(key) == original]
    require(len(matches) == 1, "同一标记未在集合中唯一出现")
    value = identifier(matches[0], base)
    path = base + "/" + value
    status, row = await exchange(job, "member", path)
    require(
        status == 200
        and isinstance(row, dict)
        and identifier(row, base) == value
        and row.get(key) == original,
        "单项与列表记录不符",
    )
    return path, {
        "status": status,
        "object": digest(path),
        "matched": True,
        "value": digest(original),
        "entry": digest(row),
        "private": str(row.get("visibility", "")).lower() == "private",
    }


async def compare(job, item, path, report, save):
    cfg = job.state["plan"]["followup"]
    require(cfg["identity"], "缺少当前账号查询入口")
    if not getattr(job, "peer_session", None):
        require(
            not report.get("registration") and not job.state.get("peer_result"),
            "同一注册已执行或结果未知",
        )
        auth = report["registration"] = {
            "version": 1,
            "state": "pending",
            "method": "form",
            "steps": [],
            "requests": {},
            "denied": 0,
        }
        save()
        try:
            job.peer_session = await peer.replicate(job, auth, transport=True)
        except BaseException:
            auth.update(
                state="unverified",
                stage=(
                    "identity_check"
                    if "comparison" in auth
                    else "registration"
                    if auth["steps"]
                    else "entry"
                ),
            )
            raise
        finally:
            save()
    for me in cfg["identity"]:
        a = await exchange(job, "member", me)
        b = await exchange(job, "peer", me)
        left, right = identity(a[1]), identity(b[1])
        if (
            left
            and right
            and left != right
            and a[0] == b[0] == 200
            and principal(a[1])[0] == principal(b[1])[0]
        ):
            break
    else:
        raise ValueError("未能独立确认两位登录成员")
    if check := (report.get("registration") or {}).get("account_readback"):
        require((me,left,right)==(check["identity"],check["owner"],check["peer"]),
                "对照成员与注册身份不符")
    status, row = await exchange(job, "peer", path)
    require(status in (200, 403, 404), "第二身份未获得可解释响应")
    opt = item["permission"]
    if status == 200:
        require(
            isinstance(row, dict)
            and opt["base"] + "/" + identifier(row, opt["base"]) == path
            and row.get(opt["field"]) == samples.sample(item["marker"], item["format"]),
            "对照账号读取了不同内容",
        )
    code, again = await exchange(job, "peer", me)
    require(code == 200 and identity(again) == right, "对照账号的会话已失效")
    confirmation = {}
    if cfg.get("reuse") == 2:
        code, original = await exchange(job, "member", path)
        require(
            code == 200
            and isinstance(original, dict)
            and opt["base"] + "/" + identifier(original, opt["base"]) == path
            and original.get(opt["field"])
            == samples.sample(item["marker"], item["format"]),
            "对照后无法从创建者会话复查原记录",
        )
        code, owner = await exchange(job, "member", me)
        require(code == 200 and identity(owner) == left, "原创建者会话发生变化")
        confirmation = {
            "owner_rechecked": digest(original[opt["field"]]),
            "owner_identity": left,
        }
    return {
        **confirmation,
        "owner": left,
        "peer": right,
        "identity": me,
        "status": status,
        "visible": status == 200,
        "session_confirmed": True,
    }


async def perform(job, item, events, e, report, save, path):
    action = e["action"]
    opt = item["permission"]
    key = opt["field"]
    lease(job)
    require(action in proof.options(item, events), "操作顺序不符")
    if action == "locate":
        return await locate(job, item)
    require(path and digest(path) == events[0]["result"]["object"], "无法确认原对象")
    if action == "page":
        result = await view(job, item, e)
    elif action == "peer":
        result = await compare(job, item, path, report, save)
    elif action == "change":
        current, seen = await locate(job, item)
        require(
            current == path
            and seen == events[0]["result"]
            and seen["private"]
            and opt["edit"],
            "原对象或可见范围已经变化",
        )
        fresh = samples.sample("qa-" + secrets.token_hex(8), item["format"])
        e.update(expected=digest(fresh), original=seen["value"], state="executing")
        save()
        status, _ = await exchange(job, "member", path, patch={key: fresh})
        result = {"status": status}
    else:
        status, row = await exchange(job, "member", path)
        require(
            status == 200
            and isinstance(row, dict)
            and opt["base"] + "/" + identifier(row, opt["base"]) == path
            and isinstance(row.get(key), str),
            "独立读回失败",
        )
        value = digest(row[key])
        result = {
            "status": status,
            "value": value,
            "changed": value == events[-1]["expected"]
            and value != events[0]["result"]["value"],
        }
    return path, dict(result, object=digest(path))


async def execute_action(job,item,events,turn,report,save,path):
    act=turn["decision"]["action"]
    e = {
        "source": item["id"],
        "call": turn["call"],
        "action": act,
        "started": now(),
        "state": "preparing",
    }
    prior = events.copy()
    events.append(e)
    save()
    repairs = []
    token = _recoveries.set(repairs)
    try:
        path, result = await perform(
            job, item, prior, e, report, save, path
        )
        e.update(state="observed", result=result)
    except Exception as exc:  # noqa: BLE001 - preserve uncertain write outcome
        e.update(
            state="unknown" if e["state"] == "executing" else "blocked",
            error=type(exc).__name__,
        )
    finally:
        _recoveries.reset(token)
        if repairs:
            e["read_recovery"] = repairs
        e.update(finished=now())
        save()
    return path


async def run(job, save):
    s = job.state
    items = proof.sources(s)
    if not items or "followup" in s:
        return
    try:
        lease(job)
    except ValueError:
        # Preserve missing readiness as a separate, replayable non-execution.
        # A permission change must never turn into either a verdict or a retry.
        if s["plan"].get("followup_guard") != 1:
            raise
        pending = {
            "parent": s["digest"],
            "blocked": "session_or_deployment",
            "tasks": [
                {"source": x, "turns": [], "events": [], "status": "unverified"}
                for x in items
            ],
        }
        pending["digest"] = digest(pending)
        s["followup"] = pending
        job.gap(
            "followup",
            "无法再次确认临时身份或部署快照。关联目标未执行。",
            kind="environment",
        )
        save()
        return
    report = s["followup"] = {
        "parent": s["digest"],
        "tasks": [
            {"source": x, "turns": [], "events": [], "status": "pending"} for x in items
        ],
        "receipts": [],
    }
    if s["plan"].get("pilot",{}).get("native_version")==1:
        from . import native_web
        try:
            await native_web.followup(job,report,save,execute_action)
        finally:
            for row in report["tasks"]:
                row["status"]=proof.classify(row["events"])
                if s["plan"]["followup"].get("reuse")==2:
                    row["evidence_index"]=proof.observations(s,row)
                if row["status"]!="observed":
                    job.gap("followup","业务目标仍需核对 "+row["source"]["id"][:12],kind="coverage")
            report["digest"]=digest(report)
            save()
        proof.replay(s)
        return
    model = ModelClient("openjiuwen", max_calls=0)
    try:
        for row in report["tasks"]:
            item = row["source"]
            path = None
            events = row["events"]
            while proof.options(item, events):
                lease(job)
                msg = proof.message(s, item, events)
                turn = {
                    "input": digest(msg),
                    "started": now(),
                    "state": "planning",
                    "call": len(model.calls) + 1,
                }
                row["turns"].append(turn)
                model.max_calls += 1
                save()
                try:
                    choice = await model.complete(
                        "business_followup", msg, FollowupChoice
                    )
                except Exception as exc:  # noqa: BLE001 - preserve other goals after model failure
                    turn.update(error=type(exc).__name__, state="unavailable")
                    break
                turn.update(decision=choice.model_dump(), state="returned")
                act = choice.action
                if act == "stop":
                    break
                if act not in proof.options(item, events):
                    turn["error"] = "invalid_action"
                    break
                path = await execute_action(job,item,events,turn,report,save,path)
            row["status"] = proof.classify(events)
            if s["plan"]["followup"].get("reuse") == 2:
                row["evidence_index"] = proof.observations(s, row)
            if row["status"] != "observed":
                job.gap(
                    "followup",
                    "业务目标仍需核对 " + item["id"][:12] + " " + row["status"],
                    kind="coverage",
                )
    finally:
        report["usage"] = model.usage()
        for call in model.calls:
            leaf = call.get("underlying_call") or {}
            if name := leaf.get("call_record"):
                report["receipts"].append(
                    json.loads(
                        (
                            store.ARTIFACTS / "verifyagent" / "model-calls" / name
                        ).read_text()
                    )
                )
        report["digest"] = digest(report)
        save()
    proof.replay(s)
