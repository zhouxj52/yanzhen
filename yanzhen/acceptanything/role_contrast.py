"""Read-only confirmation of model-chosen role contrasts on the same fresh object.

The result documents observed access. Different accounts can differ in ways other
than the allocated grant. A missing result is not proof of authorization policy.
"""

import asyncio
import hashlib
import secrets
from types import SimpleNamespace

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from .formats import require
from .interactive import record_selector
from .related_records import object_location


def candidates(steps, discovery):
    pair = discovery.get("test_identities") or {}
    if pair.get("mode") != "paired_read" or pair.get("actors") != ["reader", "control"]:
        return
    known = {x["id"] for x in discovery["obligations"] if not x.get("conflict")}
    approved = {
        x["id"]: x["refs"]
        for x in discovery["blueprints"]
        if x["id"] in pair["references"] and x["refs"] and set(x["refs"]) <= known
    }
    writes = {}
    for r in steps:
        if (
            r.get("status") != "executed"
            or not r.get("refs")
            or approved.get(r["goal"]) != r["refs"]
        ):
            continue
        if r["actor"] == pair["source"]:
            if loc := object_location(r):
                writes[loc["call"]] = dict(
                    loc, goal=r["goal"], refs=r["refs"], reads={}
                )
            continue
        actor, a = r["actor"], r.get("action") or {}
        parent = writes.get(a.get("created"))
        if (
            not parent
            or actor not in pair["actors"]
            or a.get("source") != "created_record"
        ):
            continue
        if (
            parent["goal"] == r["goal"]
            and a["kind"] == "open"
            and a["path"] == parent["path"]
            and a["ref"] == parent["slot"]
            and r.get("record_read")
        ):
            parent["reads"][actor] = r["call"]
    for item in writes.values():
        if set(item["reads"]) == set(pair["actors"]):
            yield item


# Only synthetic accounts in visible identity controls qualify. Never retain
# profile data or use an arbitrary match in the page body as identity evidence.
NAMES = r"""nodes=>[...new Set(nodes.flatMap(node=>{
  if(!node.closest('header,nav,button,[role=button],[role=navigation]'))return [];
  const value=node.tagName==="IMG"?node.alt:node.innerText;
  return (value||'').toLowerCase().split(/[^a-z0-9]+/).filter(s=>/^qa[0-9a-f]{12}$/.test(s));
}))]"""


async def visit(tool, page, path):
    url = tool.policy.validate(path)
    res = await page.goto(url, wait_until="domcontentloaded", timeout=14000)
    await tool.settle(page, SimpleNamespace(timeout_ms=5000, id="role_recheck"))
    require(
        res is not None
        and res.request.method == "GET"
        and res.request.redirected_from is None
        and res.url == page.url == url
        and not tool.blocks
        and not tool.allow_mutations,
        "读回跳转或受阻",
    )
    require(
        not await page.locator("input[type=password]:visible").count(), "出现登录提示"
    )
    return res


async def identity(tool, page, op):
    path = op["login"]["comparison_path"]
    require(path == "/", "尚未核实身份入口")
    response = await visit(tool, page, path)
    actors = await page.locator(
        "img[alt]:visible,button:visible,a:visible,[role=button]:visible"
    ).evaluate_all(NAMES)
    require(
        response.status == 200
        and len(actors) == 1
        and digest(actors[0]) == op["marker"]
        and page.url == tool.policy.validate(path),
        "无法确认当前身份",
    )
    return {"path": path, "status": response.status, "marker": op["marker"]}


async def inspect(controller, op, path, marker, absent):
    from .pilot import Explorer

    reader = Explorer(
        controller.target,
        controller.discovery,
        controller.policy,
        None,
        controller.lease,
        controller.save,
    )
    tool = reader.tool
    try:
        require(tool.policy.base_origin in MANAGED_ORIGINS, "仅限当前隔离实例")
        async with asyncio.timeout(60):
            page = await tool.page(op["actor"])
            before = await identity(tool, page, op)
            controller.lease()
            response = await visit(tool, page, path)
            counts = [
                await page.locator(record_selector(m)).count() for m in (marker, absent)
            ]
            body = await response.body()
            require(
                page.url == tool.policy.validate(path)
                and response.status in (200, 401, 403, 404)
                and body
                and not tool.inflight,
                "读回响应不可核对",
            )
            after = await identity(tool, page, op)
            require(before == after and not tool.blocks, "前后身份不一致")
            return {
                "before": before,
                "after": after,
                "actor": op["actor"],
                "path": path,
                "status": response.status,
                "matches": counts[0],
                "absent": counts[1],
                "bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
    finally:
        await tool.close()


def classify(entry, steps):
    observations = entry["observations"]
    if len(observations) != 3 or any(o["absent"] for o in observations):
        return "unverified"
    index = {r["call"]: r for r in steps}
    for o in observations:
        original = index[entry["edge"]["reads"][o["actor"]]]["record_read"]
        if (o["status"], o["matches"], o["path"]) != (
            original["status"],
            original["matches"],
            original["location"],
        ):
            return "unstable"
        if original["state"] not in ("observed", "not_found", "refused"):
            return "unverified"
    first, control, last = observations
    if any(r["status"] != 200 or r["matches"] != 1 for r in [first, last]):
        return "unverified"
    if control["matches"] == 1 and control["status"] == 200:
        return "both_visible"
    if control["matches"] == 0:
        return {403: "control_forbidden", 404: "control_missing"}.get(
            control["status"], "unverified"
        )
    return "unverified"


async def run(controller, j, environment):
    group = j["role_contrasts"] = []
    binding = controller.policy["test_identities"]["binding"]
    sources = [
        x["result"]
        for x in environment.get("recovery", [])
        if x.get("state") == "provisioned" and digest(x.get("result")) == binding
    ]
    steps = j["steps"]
    for edge in candidates(steps, controller.discovery):
        controller.lease()
        marker = next(x["marker"] for x in steps if x["call"] == edge["call"])
        entry = {
            "edge": edge,
            "binding": binding,
            "control": "qa-" + secrets.token_hex(8),
            "observations": [],
            "state": "unverified",
        }
        group.append(entry)
        try:
            require(
                len(sources) == 1
                and entry["control"] not in {r.get("marker") for r in steps},
                "无法绑定测试身份或对照值",
            )
            ops = {op["actor"]: op for op in sources[0]["operations"]}
            require(ops["reader"]["marker"] != ops["control"]["marker"], "角色重复")
            for actor in ("reader", "control", "reader"):
                controller.lease()
                observation = await inspect(
                    controller, ops[actor], edge["path"], marker, entry["control"]
                )
                entry["observations"].append(observation)
                controller.save()
            entry["state"] = classify(entry, steps)
        except Exception as exc:  # noqa: BLE001 - A failed read never justifies another submission.
            entry["error"] = type(exc).__name__
        controller.lease()
        entry["chain"] = digest([j["parent"], entry])
        controller.save()
