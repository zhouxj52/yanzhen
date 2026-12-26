"""Execute documented public-view controls against a private, job-owned service."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time

import httpx

from ..verifyagent import sessions
from ..verifyagent.schema import digest, now
from ..verifyagent.security import TargetPolicy
from . import visibility_contract as vc
from .composer import unique
from .formats import require


def writer_session(job, actor):
    job.check_lease()
    target = job.target
    sb = job.sandbox
    setup = sb.info.get("onboarding") or {}
    require(
        sb.info.get("environment") == "isolated"
        and setup.get("state") == "verified"
        and setup.get("actor") == actor
        and actor in target.identities
        and isinstance(sb.sessions.get(actor), sessions.BrowserSession)
        and not sessions.cookies(target, "anonymous")
        and not sessions.scoped_api_auth(target, "anonymous"),
        "未取得隔离创建者与匿名对照",
    )
    identity = sb.sessions[actor]
    require(
        sessions.browser_cookies(target, actor) == list(identity.records)
        and sessions.scoped_api_auth(target, actor).get("Authorization")
        == identity.bearer
        and (identity.bearer or identity.records),
        "临时测试身份已变化",
    )
    return actor


async def plan(job, save):
    setup = job.sandbox.info.get("onboarding") or {}
    if setup.get("state") != "verified":
        return
    writer = writer_session(job, setup["actor"])
    model = job.flow_model
    drafts = job.scope.report.get("blueprints", [])
    journal = None
    for option in vc.unique_candidates(job.scope):
        if journal is None:
            journal = job.state["automation"]["visibility"] = dict(
                version=2, rounds=[], cases=[]
            )
        path = option["path"]
        data = vc.prompt(option, drafts, writer)
        row = dict(
            option=option, request=data, call=len(model.calls) + 1, state="planning"
        )
        journal["rounds"].append(row)
        model.max_calls += 1
        try:
            choice = await model.complete("visibility_plan", data, vc.Plan)
        except Exception as exc:
            row.update(state="unavailable", error=type(exc).__name__)
            job.gap(
                "visibility-plan",
                "未获得匿名对照方案 " + type(exc).__name__,
                kind="planning",
            )
        else:
            row.update(selection=choice.model_dump())
            if choice.draft == 0:
                row.update(state="declined")
                job.gap(
                    "visibility-plan",
                    path + " 没有可执行的匿名对照方案",
                    kind="planning",
                )
            else:
                try:
                    contract = vc.compile_case(
                        option, writer, job.project["source_sha256"], choice
                    )
                except (ValueError, TypeError, KeyError, IndexError) as exc:
                    row.update(
                        state="rejected",
                        error=str(exc)
                        if type(exc) is ValueError
                        else type(exc).__name__,
                    )
                    job.gap(
                        "visibility-plan",
                        path + " 对照条件不能与独立原文绑定",
                        kind="planning",
                    )
                else:
                    row.update(state="planned")
                    journal["cases"].append(dict(call=row["call"], contract=contract))
        finally:
            save()


def object_data(data):
    if isinstance(data, dict) and "data" in data:
        return data["data"]
    return data


def public_observation(data, field, markers, headers=None):
    from .response_scope import whole_collection

    entries, proof = whole_collection(data, headers, envelope=True)
    require(all(isinstance(x.get(field), str) for x in entries), "缺少可核对的完整集合")
    return dict(
        count=len(entries),
        hits=[sum(x[field] == marker for x in entries) for marker in markers],
        scope=proof,
    )


def entity_id(data):
    key = data.get("id") if isinstance(data, dict) else None
    require(
        type(key) is int
        and key > 0
        or isinstance(key, str)
        and re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", key),
        "未能核对创建对象的唯一标识",
    )
    return key


async def exchange(job, actor, method, path, body):
    job.check_lease()
    require(
        method in ("GET", "POST")
        and (method == "POST") == bool(body)
        and vc.path_ok(path)
        and re.fullmatch(r"/(?:[\w-]+/)*[\w-]+/?", path)
        and not vc.UNSUITABLE.search(path),
        "请求必须在任务内绑定",
    )
    target = job.target
    url = TargetPolicy(target).validate(path)
    cookies = sessions.cookies(target, actor)
    headers = {"Cache-Control": "no-cache", "Accept": "application/json"}
    if actor != "anonymous":
        writer_session(job, actor)
        headers.update(sessions.scoped_api_auth(target, actor))
        headers.update(sessions.api_headers(target, actor))
    else:
        require(not cookies and method == "GET", "匿名会话必须为全新只读会话")
    if method == "POST":
        # Same-origin JSON only, no overrides, redirects, retries or CSRF bypass.
        headers.update(Origin=job.sandbox.origin, Referer=job.sandbox.origin + "/")
    async with httpx.AsyncClient(
        trust_env=False,
        timeout=15,
        follow_redirects=False,
        cookies=cookies,
        headers=headers,
    ) as client:
        request = client.build_request(method, url, **({"json": body} if body else {}))
        require(
            ("cookie" in request.headers or "authorization" in request.headers)
            == (actor != "anonymous"),
            "临时身份不适用于当前操作",
        )
        return await client.send(request)


def summarize(contract, events):
    if not events or not all(x.get("state") == "recorded" for x in events):
        return "blocked"
    n = len(contract["variants"])
    expected = ["baseline"] + ["create", "owner_read"] * n + ["anonymous", "repeat"]
    if [x["phase"] for x in events] != expected:
        return "blocked"
    if events[0]["hits"] != [0] * n:
        return "blocked"
    ids = set()
    for i, v in enumerate(contract["variants"]):
        add, read = events[1 + i * 2 : 3 + i * 2]
        key = add["id"]
        if (
            key in ids
            or read["id"] != key
            or read["values"] != v["values"]
            or not read["matched"]
        ):
            return "blocked"
        ids.add(key)
    after, repeat = events[-2:]
    if after["hits"] != repeat["hits"] or after["hits"][0] != 1:
        return "review"
    return "review" if any(after["hits"][1:]) else "verified"


async def execute(job, case, row, save):
    s = job.state
    contract = case["contract"]
    writer = contract["writer"]
    frozen = s["plan"]["automation"]["visibility"]
    selected = next(d for d in frozen["rounds"] if d["call"] == case["call"])
    choice = vc.Plan.model_validate(selected["selection"])
    require(
        contract
        == vc.compile_case(
            selected["option"], writer, job.project["source_sha256"], choice
        ),
        "创建条件未按模型选择冻结",
    )
    markers = row["markers"]
    require(
        len(markers) == len(set(markers)) == len(contract["variants"])
        and all(re.fullmatch("qa[0-9a-f]{16}", v) for v in markers),
        "标记集合无效",
    )
    name = contract["marker"]
    events = row["events"]

    async def step(phase, actor, path, index=None, body=None):
        writer_session(job, writer)
        require(
            s["approval"]["approved"]
            and digest(s["plan"])
            == s["digest"]
            == s["approval"]["digest"]
            == row["parent"]
            and s["plan"]["target"] == job.target.model_dump(mode="json")
            and row["contract"] == digest(contract),
            "目标或方案已改变",
        )
        method = "POST" if body else "GET"
        event = dict(
            phase=phase,
            actor=actor,
            path=path,
            method=method,
            index=index,
            started=now(),
            state="unknown",
            body_digest=digest(body) if body else None,
            sequence=len(events) + 1,
            prior=digest(events[-1]) if events else row["contract"],
        )
        start = time.monotonic()
        events.append(event)
        save()
        try:
            response = await exchange(job, actor, method, path, body)
            raw = response.content
            event.update(
                state="unconfirmed",
                status=response.status_code,
                size=len(raw),
                response_sha256=hashlib.sha256(raw).hexdigest(),
            )
            require(
                response.status_code in ((200, 201) if body else (200,))
                and (
                    response.headers.get("content-type", "")
                    .split(";", 1)[0]
                    .strip()
                    .lower()
                    == "application/json"
                ),
                "缺少同步 JSON 回执",
            )
            data = json.loads(raw, object_pairs_hook=unique)
            event["content_type"] = "application/json"
            if actor == "anonymous":
                event.update(public_observation(data, name, markers, response.headers))
            else:
                obj = object_data(data)
                event["id"] = entity_id(obj)
                if phase == "owner_read":
                    expected = contract["variants"][index]["values"]
                    event.update(
                        matched=obj.get(name) == markers[index],
                        values={
                            k: obj[k]
                            if obj.get(k)
                            in {p["values"][k] for p in contract["variants"]}
                            else None
                            for k in expected
                        },
                    )
            event.update(
                state="recorded",
                proof=digest({k: v for k, v in event.items() if k != "state"}),
            )
            return event
        finally:
            event.update(finished=now(), ms=round((time.monotonic() - start) * 1000))
            save()

    pre = await step("baseline", "anonymous", contract["view"])
    require(not any(pre["hits"]), "临时标记发生碰撞")
    ids = set()
    for i, v in enumerate(contract["variants"]):
        body = {name: markers[i], **v["values"]}
        created = await step("create", writer, contract["path"], i, body)
        key = created["id"]
        require(key not in ids, "创建标识重复")
        ids.add(key)
        owner = await step(
            "owner_read", writer, contract["detail"].replace("{id}", str(key)), i
        )
        require(
            owner["id"] == key and owner["matched"] and owner["values"] == v["values"],
            "对象状态与冷读不符",
        )
    for name_of_step in ("anonymous", "repeat"):
        await step(name_of_step, "anonymous", contract["view"])


async def run(job, save):
    s = job.state
    journal = s["plan"]["automation"]["visibility"]
    require("visibility_results" not in s, "不能重放可能已生效的提交")
    results = s["visibility_results"] = []
    for case in journal["cases"]:
        c = case["contract"]
        row = dict(
            parent=s["digest"],
            contract=digest(c),
            state="blocked",
            events=[],
            markers=["qa" + secrets.token_hex(8) for _ in c["variants"]],
        )
        results.append(row)
        try:
            await execute(job, case, row, save)
        except Exception as exc:
            row.update(error=type(exc).__name__)
        finally:
            row.update(state=summarize(c, row["events"]), chain=digest(row["events"]))
            if row["state"] != "verified":
                job.gap("visibility", c["path"] + " 匿名对照未证实", kind="execution")
            save()
