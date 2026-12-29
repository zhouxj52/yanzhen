"""Bind and execute independent multi-actor transactions on a disposable job lease."""

from __future__ import annotations

import hashlib
import re
import secrets
import time

import httpx

from ..verifyagent.response_json import response_json
from ..verifyagent import sessions
from ..verifyagent.schema import digest, now
from ..verifyagent.security import TargetPolicy
from . import role_contract as rc
from .formats import require
from .response_scope import whole_collection


# Each observation gets its own HTTP client with one actor. No cookie jar crosses roles.
async def request(job, actor, method, path, body=None, *, marker=None):
    job.check_lease()
    target = job.target
    policy = TargetPolicy(target)
    require(
        method in ("OPTIONS", "GET", "POST")
        and re.fullmatch(r"/(?:[\w-]+/)*[\w-]+/?", path)
        and rc.path_ok(path),
        "未绑定的本地操作",
    )
    address = policy.validate(path)
    jar = sessions.cookies(target, actor)
    require(bool(jar) == (actor != "anonymous"), "临时身份为空或匿名会话污染")
    headers = {
        "Accept": "application/json",
        "Cache-Control": "no-cache",
        **sessions.api_headers(target, actor),
    }
    require(
        method != "POST" or ("X-CSRFToken" in headers and body),
        "缺少一次性写入依据或跨站保护",
    )
    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10,
        follow_redirects=False,
        headers=headers,
        cookies=jar,
    ) as client:
        response = await client.request(
            method, address, **({"json": body} if body is not None else {})
        )
    meta = dict(
        status=response.status_code,
        response_sha256=hashlib.sha256(response.content).hexdigest(),
        size=len(response.content),
    )
    if marker:
        meta["marker_in_body"] = marker.encode("ascii") in response.content
    content_type = (
        response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    )
    if content_type == "application/json" or content_type.endswith("+json"):
        try:
            data = response_json(response.content)
            if (
                marker
                and method == "GET"
                and response.status_code == 200
                and (
                    isinstance(data, list)
                    or isinstance(data, dict)
                    and "results" in data
                )
            ):
                _, meta["scope"] = whole_collection(data, response.headers)
            return meta, data
        except (RecursionError, ValueError):
            pass
    return meta, None


def rows(data):
    if isinstance(data, dict):
        data = data.get("results")
    require(
        isinstance(data, list) and all(isinstance(r, dict) for r in data),
        "未识别的集合结构",
    )
    return data


def collection(r, marker, field):
    entries, _ = whole_collection(r)
    return dict(count=len(entries), hits=sum(v.get(field) == marker for v in entries))


def key(row):
    if not isinstance(row, dict):
        return
    ids = [row[k] for k in ("id", "pk") if k in row]
    if ids and all(rc.ident(n) and n == ids[0] for n in ids):
        return ids[0]


def membership(fields):
    return (
        isinstance(fields, list)
        and len(fields) == 1
        and set(fields[0].get("fields", {})) == {"user", "role"}
        and all(
            v.get("kind") == "PrimaryKeyRelatedField"
            and v.get("required") is True
            and set(v) <= {"kind", "required", "relation"}
            and (
                "relation" not in v
                or isinstance(v["relation"], str)
                and re.fullmatch(r"[a-zA-Z_]\w*\.[a-zA-Z_]\w*", v["relation"])
            )
            for v in fields[0]["fields"].values()
        )
    )


def proof_prefix(job):
    state = job.sandbox.info.get("state") or {}
    actors = state.get("principals", {})
    require(
        actors
        and len({row["subject"] for row in actors.values()}) == len(actors)
        and set(actors) <= set(job.target.identities),
        "主体映射不唯一",
    )
    # Re-read the job-owned session mapping when planning and before every write.
    known = getattr(job.sandbox, "sessions", {})
    ids = []
    for name in actors:
        jar = sessions.cookies(job.target, name)
        original = known[name]
        require(
            isinstance(jar, dict)
            and jar
            and jar == (original if isinstance(original, dict) else dict([original])),
            "身份与创建时的会话不同",
        )
        # Any reused session credential invalidates the identity comparison.
        ids.extend(jar.values())
    require(
        len(set(ids)) == len(ids) and not sessions.cookies(job.target, "anonymous"),
        "测试会话重复",
    )
    return actors


async def bind_resource(job, item, probe, actors):
    sb = job.sandbox
    path = item["path"]
    catalog = getattr(sb, "catalog", {})
    hints = catalog.get(path[1:], [])
    writer = next(
        (
            k
            for k, v in actors.items()
            if v["superuser"] and sessions.api_headers(job.target, k)
        ),
        None,
    )
    require(writer, "缺少有写入权限的隔离测试身份")
    # OPTIONS is method and field discovery. Do not infer authorization from the return code.
    meta, data = await request(job, writer, "OPTIONS", path)
    probe.update(actor=writer, options=meta)
    require(meta["status"] == 200 and isinstance(data, dict), "未取得创建操作元数据")
    fields = data.get("actions", {}).get("POST", {})
    variants = list(rc.variants(hints, fields))
    require(variants, "未能将创建表单约束为合成标记和枚举值")
    probe.update(shape="options" if fields else "serializer", schema=digest(variants))
    item.update(writers=[writer], business_roles=[], variants=variants)
    if "membership" in item["modes"]:
        names = [
            k
            for k in catalog
            if "/" + re.sub(r"<int:\w+>", "{id}", k) == item["members"]
        ]
        if len(names) == 1 and membership(catalog[names[0]]):
            meta, data = await request(job, writer, "GET", item["roles"])
            probe["dictionary"] = meta
            if meta["status"] == 200:
                item["business_roles"] = rc.role_options(data)
        if not item["business_roles"]:
            item["modes"].remove("membership")
    require(item["modes"], "缺少可用的普通成员角色或角色关系契约")
    return item


async def plan(job, save):
    from .exploration import packs

    state = job.sandbox.info.get("state") or {}
    if not state.get("principals") or len(state["principals"]) < 2:
        return
    actors = proof_prefix(job)
    candidates = list(rc.preselect(job.scope, state))
    if not candidates:
        return
    journal = job.state["automation"]["transfers"] = dict(
        version=2, member_scope_version=1, actors=actors, probes=[], rounds=[], cases=[]
    )
    resources = []
    for item in candidates:
        probe = dict(path=item["path"])
        journal["probes"].append(probe)
        try:
            resources.append(await bind_resource(job, item, probe, actors))
            probe.update(state="available", binding=digest(item))
        except Exception as exc:
            probe.update(state="blocked", error=type(exc).__name__)
            job.gap(
                "transfer-bind", "操作或角色未绑定 " + item["path"], kind="coverage"
            )
        save()
    model = job.flow_model
    for group in packs(
        (dict(text=str(x), path=x["path"], resource=x) for x in resources), budget=12000
    ):
        options = [v["resource"] for v in group.values()]
        feedback = None
        while options:
            request_data = rc.prompt(options, actors)
            if feedback:
                request_data["correction"] = feedback
            row = dict(
                call=len(model.calls) + 1,
                options=options,
                request=request_data,
                state="planning",
                declined=[],
            )
            journal["rounds"].append(row)
            model.max_calls += 1
            save()
            try:
                response = await model.complete(
                    "transfer_plan", request_data, rc.TransferPlan
                )
            except Exception as exc:
                row.update(state="unavailable", error=type(exc).__name__)
                job.gap(
                    "transfer-plan",
                    "未取得跨角色规划 " + type(exc).__name__,
                    kind="planning",
                )
                save()
                break
            row.update(
                selection=response.model_dump(),
                state="planned" if response.cases else "declined",
            )
            used = set()
            for i, c in enumerate(response.cases, 1):
                try:
                    require(c.resource not in used, "已安排同一资源的写入")
                    contract = rc.scenarios(
                        options, job.project["source_sha256"], actors, c
                    )
                    used.add(c.resource)
                    journal["cases"].append(
                        dict(call=row["call"], number=i, contract=contract)
                    )
                except (ValueError, KeyError, IndexError) as exc:
                    row["declined"].append(i)
                    row.setdefault("reasons", []).append(
                        str(exc) if type(exc) is ValueError else type(exc).__name__
                    )
            save()
            missed = [item for n, item in enumerate(options, 1) if n not in used]
            if not missed:
                break
            if not feedback and row["declined"]:
                feedback = {
                    "prior_call": row["call"],
                    "rejections": row["reasons"],
                    "request": "仅重新设计未绑定的资源，序号以当前目录为准。原用例未执行。没有依据则明确说明。",
                }
                options = missed
                continue
            job.gap(
                "transfer-plan",
                "未绑定跨角色用例 " + ", ".join(r["path"] for r in missed),
                kind="planning",
            )
            break


def selected(journal, case, version):
    row = next(x for x in journal["rounds"] if x["call"] == case["call"])
    decision = rc.Transfer.model_validate(
        rc.choose(row["selection"]["cases"], case["number"])
    )
    resources = row["options"]
    require(
        case["contract"]
        == rc.scenarios(resources, version, journal["actors"], decision),
        "决策或目标已改变",
    )
    return rc.choose(resources, decision.resource)


def denied(guard):
    """A refusal carrying a record or its value cannot act as a clean control."""
    return (
        guard.get("status") in (401, 403)
        and guard.get("marker_in_body") is False
        and guard.get("object_id") is None
        and guard.get("matched") is False
        and guard.get("value_sha256") is None
    )


def summarize(contract, events):
    """Review only fully observed object identities. A negative control cannot be a transport error."""
    if not events or any(row.get("state") != "observed" for row in events):
        return "blocked"
    phases = [r["phase"] for r in events]
    if phases != contract["phases"]:
        return "blocked"
    table = {x["phase"]: x for x in events}
    obj = table["create"].get("object_id")
    if not rc.ident(obj) or any(x["status"] >= 500 for x in events):
        return "blocked"
    if (
        table["baseline"]["status"] != 200
        or table["baseline"].get("hits") != 0
        or table["create"]["status"] not in (200, 201)
        or not all(
            table[p]["status"] == 200
            for p in ("owner_read", "peer_read", "repeat_read")
        )
        or not all(
            table[p]["object_id"] == obj
            and table[p]["matched"]
            and table[p]["marker_in_body"]
            for p in ("create", "owner_read", "peer_read", "repeat_read")
        )
    ):
        return "review"
    for p in ("control_read", "repeat_control"):
        if not denied(table[p]):
            return "review"
    if contract["mode"] == "membership":
        if (
            table["initial_relation"]["status"] != 200
            or table["initial_relation"].get("reader_count") != 0
            or table["initial_relation"].get("control_count") != 0
            or not denied(table["prior_access"])
            or not table["add_member"]["matched"]
            or table["add_member"]["status"] not in (200, 201)
            or table["relation"]["status"] != 200
            or table["relation"].get("hits") != 1
            or table["relation"].get("reader_count") != 1
            or table["relation"].get("control_count") != 0
        ):
            return "review"
        return "observed"
    return "verified"


async def run_case(job, record, contract, opt, save):
    s = job.state
    marker = record["marker"]
    actor_map = proof_prefix(job)
    field = contract["field"]
    before = record["events"]
    writer, reader, control = (contract[k] for k in ("writer", "reader", "control"))

    def lease():
        job.check_lease()
        require(
            s["approval"]["approved"]
            and s["approval"]["digest"] == s["digest"] == digest(s["plan"])
            and contract["actors"] == digest(actor_map) == digest(proof_prefix(job))
            and contract["binding"] == digest(opt)
            and record["contract"] == digest(contract),
            "临时授权范围或审批原件已变化",
        )

    async def step(phase, actor, path, body=None):
        lease()
        require(contract["phases"][len(before)] == phase, "阶段顺序异常")
        method = "GET" if body is None else "POST"
        event = dict(
            phase=phase,
            actor=actor,
            subject=actor_map[actor]["subject"] if actor != "anonymous" else None,
            path=path,
            method=method,
            input_sha256=digest(body),
            state="pending",
            started=now(),
            prior=digest(before[-1]) if before else record["contract"],
        )
        before.append(event)
        save()
        start = time.monotonic()
        try:
            meta, data = await request(job, actor, method, path, body, marker=marker)
            event.update(**meta)
            event["marker_in_body"] |= marker in str(data)
            if phase == "baseline":
                if meta["status"] == 200:
                    event.update(**collection(data, marker, field))
            elif phase in ("relation", "initial_relation"):
                if meta["status"] == 200:
                    items = rows(data)
                    require(
                        all(
                            rc.ident(x.get("user")) and rc.ident(x.get("role"))
                            for x in items
                        )
                        and (
                            not isinstance(data, dict)
                            or (
                                not data.get("next")
                                and not data.get("previous")
                                and data.get("count", len(items)) == len(items)
                            )
                        ),
                        "成员清单字段不完整或存在其他分页",
                    )
                    event.update(
                        count=len(items),
                        reader_count=sum(x["user"] == pair["user"] for x in items),
                        control_count=sum(x["user"] == other for x in items),
                        hits=sum(
                            x["user"] == pair["user"] and x["role"] == pair["role"]
                            for x in items
                        ),
                    )
                    event["pairs"] = [
                        dict(
                            subject=digest([contract["source"], str(x["user"])]),
                            role=x["role"],
                        )
                        for x in items
                        if x["user"] in (pair["user"], other)
                    ]
            elif phase == "add_member":
                event["matched"] = isinstance(data, dict) and all(
                    type(data.get(k)) is int and data.get(k) == v
                    for k, v in body.items()
                )
                if event["matched"]:
                    event["relation"] = digest(body)
            else:
                value = data.get(field) if isinstance(data, dict) else None
                event.update(
                    object_id=key(data),
                    matched=value == marker,
                    value_sha256=digest(value) if isinstance(value, str) else None,
                )
            if meta["status"] in (400, 422) and isinstance(data, dict):
                event["invalid_fields"] = sorted(
                    k for k in data if k in contract["form"]
                )
            event.update(state="observed")
        except Exception as exc:
            event.update(
                state="unknown"
                if body is not None and "status" not in event
                else "blocked",
                error=type(exc).__name__,
            )
            raise
        finally:
            event.update(duration_ms=round((time.monotonic() - start) * 1000))
            save()
        return event

    path = contract["path"]
    baseline = await step("baseline", writer, path)
    require(baseline.get("hits") == 0, "无可靠基线或标记已存在")
    body = {k: marker if v == "{marker}" else v for k, v in contract["form"].items()}
    created = await step("create", writer, path, body)
    uid = created["object_id"]
    require(
        created["status"] in (200, 201) and rc.ident(uid) and created["matched"],
        "没有确认新建对象与唯一标记",
    )
    record["object_id"] = uid
    detail = contract["detail"].replace("{id}", str(uid))
    own = await step("owner_read", writer, detail)
    require(
        own["status"] == 200 and own["object_id"] == uid and own["matched"],
        "无法独立读回新建对象",
    )
    if contract["mode"] == "membership":
        member = opt["members"].replace("{id}", str(uid))
        user = job.sandbox.principals[reader]["identifier"]
        require(
            user.isdigit()
            and int(user) > 0
            and digest([contract["source"], user]) == actor_map[reader]["subject"],
            "测试身份未绑定到隔离业务账号",
        )
        pair = dict(user=int(user), role=contract["role"]["id"])
        other = job.sandbox.principals[control]["identifier"]
        require(
            other.isdigit()
            and int(other) > 0
            and int(other) != int(user)
            and digest([contract["source"], other]) == actor_map[control]["subject"],
            "对照账号未核实",
        )
        other = int(other)
        record.update(synthetic_member=int(user), synthetic_control=other)
        initial = await step("initial_relation", writer, member)
        require(
            initial.get("reader_count") == initial.get("control_count") == 0,
            "待添加成员或对照账号已在清单",
        )
        prior = await step("prior_access", reader, detail)
        require(
            denied(prior),
            "未证明成员加入前不可访问",
        )
        added = await step("add_member", writer, member, pair)
        require(
            added["status"] in (200, 201) and added["matched"], "成员关系写入未确认"
        )
        checked = await step("relation", writer, member)
        require(
            checked.get("hits") == checked.get("reader_count") == 1
            and checked.get("control_count") == 0,
            "成员关系读回未确认",
        )
    await step("peer_read", reader, detail)
    await step("control_read", control, detail)
    await step("repeat_read", reader, detail)
    await step("repeat_control", control, detail)


async def run(job, save):
    s = job.state
    journal = s["plan"]["automation"]["transfers"]
    require("transfer_results" not in s, "拒绝重发可能已生效的操作")
    results = s["transfer_results"] = []
    for case in journal["cases"]:
        contract = case["contract"]
        record = dict(
            parent=s["digest"],
            contract=digest(contract),
            marker="qa" + secrets.token_hex(8),
            state="blocked",
            events=[],
        )
        results.append(record)
        claim = None
        try:
            opt = selected(journal, case, job.project["source_sha256"])
            if (
                journal.get("member_scope_version") == 1
                and contract["mode"] == "membership"
            ):
                row = next(x for x in journal["rounds"] if x["call"] == case["call"])
                choice = rc.Transfer.model_validate(
                    rc.choose(row["selection"]["cases"], case["number"])
                )
                claim = rc.member_read_basis(opt, choice)
            await run_case(job, record, contract, opt, save)
        except Exception as exc:
            record.update(error=type(exc).__name__)
        finally:
            events = record["events"]
            record.update(state=summarize(contract, events), chain=digest(events))
            if claim and record["state"] == "observed" and not record.get("error"):
                record["read_claim"] = dict(
                    **claim,
                    status="verified",
                    reader=contract["reader"],
                    object_id=record["object_id"],
                    chain=record["chain"],
                )
            if record["state"] in ("blocked", "review"):
                job.gap(
                    "transfer",
                    contract["path"]
                    + " / "
                    + (events[-1]["phase"] if events else "未执行")
                    + " 待复核",
                    kind="execution",
                )
            save()
