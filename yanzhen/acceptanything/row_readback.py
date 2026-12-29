"""Verify a POST-to-index redirect without replaying a write or guessing a detail URL."""

from __future__ import annotations

import asyncio
import re
import secrets
from types import SimpleNamespace
from urllib.parse import urljoin, urlsplit

from ..verifyagent.executor import ToolExecutor
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import Run, digest
from .surfaces import surface_safe

# BEGIN ROW PROOF
ROW_GUIDE = (
    "创建后若自动回到列表，系统会用两个全新会话分别查找唯一记录和未提交的对照。"
    "created_list 是另一身份可独立复查该列表的入口。只记录实际可见性，"
    "列表未出现可能由筛选、分页或身份差异引起，不据此断言权限或验收通过。"
)


ROW_FIELDS_GUIDE = (
    "created_list 的 check_fields 来自已核对的表单提交，限保留的数值默认项或按表单约束填写的数字。"
    "writer_checks 是创建者两次新会话复读的结果。"
    "另一身份打开同一列表时，list_read.fields 核对唯一标记同行、同名表头下显示的数字。"
    "same 表示该次显示与提交相同，different 表示不同；其他值表示未能核实。"
    "字段不可见不代表权限不足；不同也可能来自单位换算或格式化，需要另查独立依据。"
)


def list_expected(row):
    """Return field -> digest of the submitted canonical decimal, excluding all other fields."""
    act = row.get("action") or {}
    if act.get("source") != "structured_form" or not act.get("inputs"):
        return {}
    receipt = row.get("structured_fields") or {}
    values = receipt.get("values", [])
    if (
        receipt.get("shape") != act["shape"]
        or receipt.get("actor") != row["actor"]
        or receipt.get("marker") != digest(row["marker"])
        or len(values) != len(act["inputs"])
    ):
        return {}
    return {
        item["field"]: digest(item["value"])
        for i, item in enumerate(act["inputs"])
        if (
            item.get("type") == "number"
            or (
                act.get("composer") == 1
                and item.get("type") == "retained"
                and item.get("format") == "number"
            )
        )
        and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,48}", item["field"])
        and re.fullmatch(r"[1-9][0-9]{0,3}", item["value"])
        and int(item["value"]) <= 1440
        and values[i] == digest([item["field"], item["value"]])
    }


def list_field_valid(obs, expected):
    if not expected:
        return "fields" not in obs
    fields = obs.get("fields")
    if type(fields) is not list or len(fields) != len(expected):
        return False
    # JSON maps are unordered. Match using the exact field set, including case.
    pending = set(expected)
    used = set()
    for item in fields:
        if type(item) is not dict or not isinstance(item.get("field"), str):
            return False
        name = item["field"]
        if name not in pending:
            return False
        pending.remove(name)
        state = item.get("state")
        if state in ("missing", "ambiguous", "unaligned", "unresolved"):
            if set(item) != {"field", "state"} or (state == "unresolved") != (
                obs["outcome"] != "seen"
            ):
                return False
            continue
        keys = {"field", "state", "column", "marker_column", "width", "header"}
        if (
            obs["outcome"] != "seen"
            or type(item.get("column")) is not int
            or type(item.get("width")) is not int
            or type(item.get("marker_column")) is not int
            or not 1 <= item["marker_column"] <= item["width"]
            or item["marker_column"] == item["column"]
            or not 1 <= item["column"] <= item["width"]
            or item["width"] < 2
            or item["column"] in used
            or item.get("header") != digest(re.sub(r"[-_]", " ", name.lower()))
        ):
            return False
        used.add(item["column"])
        if state == "not_decimal":
            if set(item) != keys:
                return False
        elif (
            set(item) != keys | {"observed"}
            or not isinstance(item["observed"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", item["observed"])
            or state != ("same" if item["observed"] == expected[name] else "different")
        ):
            return False
    return (
        not pending
        and len({(x["width"], x["marker_column"]) for x in fields if "width" in x}) <= 1
    )


def list_path(action, path):
    if (
        action.get("kind") != "create"
        or action.get("source") not in ("structured_form", "blank_form")
        or not surface_safe(path)
        or re.search(r"(?i)install|sign.?out", path)
    ):
        return False
    original = action.get("path", "").rstrip("/")
    return re.sub(r"(?i)/(?:new|create|add)$", "", original) == path.rstrip("/")


def list_redirect(row):
    action = row.get("action") or {}
    path = row.get("collection_return")
    proof = row.get("form_proof") or {}
    return bool(
        list_path(action, path)
        and "redirect_path" not in row
        and "authorization" in row
        and row.get("http") in (302, 303)
        and re.fullmatch(r"qa-[0-9a-f]{16}", row.get("marker", ""))
        and proof.get("payload_checked") is True
        and proof.get("status") == row["http"]
        and proof.get("actor") == row.get("actor")
        and proof.get("marker_sha256") == digest(row["marker"])
        and proof.get("path") == action.get("path")
    )


def list_candidate(row):
    after = row.get("after") or {}
    return bool(
        list_redirect(row)
        and row.get("status") == "executed"
        and after.get("actor") == row["actor"]
        and after.get("path") == row["collection_return"]
        and after.get("counts", {}).get(row["action"]["slot"], 0) > 0
        and not any(after.get(k) for k in ("busy", "identity_prompt", "view_id"))
        and not (after.get("scene") or {}).get("busy")
    )


def list_binding(row, receipt):
    return digest(
        [
            row["authorization"],
            row["action"],
            row["form_proof"],
            {k: v for k, v in receipt.items() if k != "chain"},
        ]
    )


def list_outcome(obs):
    # A flash message, a loose substring or a duplicate row cannot attest a record.
    return (
        "seen"
        if (obs["rows"] > 0 and obs["matches"] == obs["visible"] == [1, 0])
        else "unverified"
    )


def list_receipt_valid(row):
    if not list_candidate(row):
        return False
    rec = row.get("list_probe")
    if not isinstance(rec, dict):
        return False
    expected = list_expected(row) if "check_fields" in rec else {}
    if expected and rec["check_fields"] != expected:
        return False
    if set(rec) != ({"check_fields"} if expected else set()) | {
        "path",
        "actor",
        "slot",
        "marker",
        "control",
        "reads",
        "chain",
    }:
        return False
    reads = rec["reads"]
    if not (
        rec["actor"] == row["actor"]
        and rec["path"] == row["collection_return"]
        and rec["slot"] == row["action"]["slot"]
        and rec["marker"] == digest(row["marker"])
        and isinstance(rec["control"], str)
        and re.fullmatch(r"[a-f0-9]{64}", rec["control"])
        and rec["control"] != rec["marker"]
        and isinstance(reads, list)
        and len(reads) in (1, 2)
        and rec["chain"] == list_binding(row, rec)
    ):
        return False
    contexts = set()
    for i, obs in enumerate(reads):
        base = {"actor", "path", "context", "outcome"}
        if not (
            isinstance(obs, dict)
            and base <= obs.keys()
            and obs["actor"] == rec["actor"]
            and obs["path"] == rec["path"]
            and isinstance(obs["context"], str)
            and re.fullmatch(r"[a-f0-9]{32}", obs["context"])
            and obs["context"] not in contexts
        ):
            return False
        contexts.add(obs["context"])
        if obs["outcome"] == "unavailable":
            return (
                i == len(reads) - 1
                and set(obs) == base | {"reason"}
                and obs["reason"]
                in ("navigation", "restricted", "unstable", "error", "timeout")
            )
        if not (
            set(obs)
            == base
            | {"rows", "matches", "visible", "status"}
            | ({"fields"} if expected else set())
            and list_field_valid(obs, expected)
            and type(obs["status"]) is int
            and obs["status"] == 200
            and type(obs["rows"]) is int
            and obs["rows"] >= 0
            and all(
                type(obs[k]) is list
                and len(obs[k]) == 2
                and all(type(n) is int and n >= 0 for n in obs[k])
                for k in ("matches", "visible")
            )
            and max(obs["matches"]) <= obs["rows"]
            and obs["outcome"] == list_outcome(obs)
        ):
            return False
        if obs["outcome"] != "seen":
            return i == len(reads) - 1
    return len(reads) == 2


def list_confirmed(row):
    return bool(
        row.get("list_probe")
        and list_receipt_valid(row)
        and all(r["outcome"] == "seen" for r in row["list_probe"]["reads"])
    )


def list_options(records, actor):
    # Only the most recent attested marker for a path needs a menu entry.
    paths = set()
    for row in reversed(records):
        path = row["collection_return"]
        if row["actor"] == actor or path in paths:
            continue
        slot = row["action"]["slot"]
        paths.add(path)
        extra = {}
        rec = row["list_probe"]
        if rec.get("check_fields"):
            extra["check_fields"] = dict(rec["check_fields"])
            extra["writer_checks"] = [
                {x["field"]: x["state"] for x in obs["fields"]} for obs in rec["reads"]
            ]
        yield {
            **extra,
            "kind": "open",
            "source": "created_list",
            "path": path,
            "created": row["call"],
            "ref": slot,
            "label": "独立复查列表 " + slot,
        }


def list_readable(action, after, status):
    return bool(
        status == 200
        and after.get("path") == action["path"]
        and not any(after.get(k) for k in ("busy", "identity_prompt", "view_id"))
        and not (after.get("scene") or {}).get("busy")
    )


def list_item_valid(action, actor, proof, marker, control=None):
    expected = action.get("check_fields", {})
    if not isinstance(proof, dict) or set(proof) != (
        {"fields"} if expected else set()
    ) | {
        "actor",
        "path",
        "slot",
        "marker",
        "control",
        "matches",
        "visible",
        "rows",
        "outcome",
    }:
        return False
    negative = proof["control"]
    return bool(
        proof["actor"] == actor
        and proof["path"] == action["path"]
        and proof["slot"] == action["ref"]
        and proof["marker"] == digest(marker)
        and isinstance(negative, str)
        and re.fullmatch("[0-9a-f]{64}", negative)
        and negative != proof["marker"]
        and (control is None or negative == digest(control))
        and type(proof["rows"]) is int
        and proof["rows"] >= 0
        and all(
            type(proof[k]) is list
            and len(proof[k]) == 2
            and all(type(n) is int and n >= 0 for n in proof[k])
            for k in ("matches", "visible")
        )
        and max(proof["matches"]) <= proof["rows"]
        and proof["outcome"] == list_outcome(proof)
        and list_field_valid(proof, expected)
    )


def list_edge(row, slot):
    action = row.get("action") or {}
    if action.get("source") != "created_list":
        return True
    after = row.get("after") or {}
    return (
        slot == action["ref"]
        and after["counts"].get(slot) == 1
        and (after.get("list_read") or {}).get("outcome") == "seen"
    )


# END ROW PROOF


def redirect(client, action, response):
    if client.policy.base_origin not in MANAGED_ORIGINS or response.status not in (
        302,
        303,
    ):
        return
    location = response.headers.get("location")
    if not location or re.search(r"[\x00-\x20\\?#%]|(?:^|/)\.\.?(?:/|$)", location):
        return
    try:
        src = client.policy.validate(action["path"])
        if response.url != src:
            return
        url = client.policy.validate(urljoin(src, location))
        path = urlsplit(url).path
        if (
            url == client.policy.validate(path)
            and client.redact(path) == path
            and list_path(action, path)
        ):
            return path
    except ValueError:
        return


ROW_COUNTS = r"""({marks,fields})=>{
 const show=e=> e.getClientRects().length && e.checkVisibility({visibilityProperty:true,opacityProperty:true})
    && !e.closest('nav,aside,header,footer,dialog,[hidden],[aria-hidden=true],[role=navigation],[role=alert],[role=status],[aria-live],[role=dialog],.toast,.alert,.flash,.messages');
 const rows=[...document.querySelectorAll('tbody tr,[role=row],main li,[role=main] li')].filter(show);
 const labels=rows.map(r=>[r,...r.querySelectorAll('td,th,a,[role=cell],[role=gridcell]')].filter(show).map(e=>e.innerText?.trim()));
 const body=document.body.innerText;
 const result={rows:rows.length, matches:marks.map(m=>labels.filter(c=>c.includes(m)).length),
 visible:marks.map(m=>body.split(m).length-1), busy:[...document.querySelectorAll('[aria-busy=true],[role=progressbar]')].some(show)};
 if (!fields.length) return result;
 const [positive,control]=result.matches, [total,other]=result.visible;
 const row=rows[labels.findIndex(c=>c.includes(marks[0]))];
 const table=row?.closest('table');
 const canon=s=>s.trim().toLowerCase().replace(/[-_]/g,' ').replace(/\s+/g,' ');
 const grid=r=>[...r.cells].every(c=>c.rowSpan===1 && c.colSpan===1 &&
       !c.hasAttribute('headers')&&!c.querySelector('table'));
 result.fields=fields.map(field=>{
   if (positive!==1||control!==0||total!==1||other!==0)return {field,state:'unresolved'};
   if (!row||row.tagName!=='TR'||row.parentElement?.tagName!=='TBODY'||
       !table||table.tHead?.rows.length!==1||!show(table.tHead.rows[0])||
       !grid(table.tHead.rows[0])||!grid(row)||
       [...row.parentElement.rows].some(r=>r!==row&&[...r.cells].some(c=>c.rowSpan!==1)))
     return {field,state:'unaligned'};
   const headers=[...table.tHead.rows[0].cells], cells=[...row.cells];
   if(cells.length<2||cells.length!==headers.length||
      headers.some(h=>h.tagName!=='TH'||(h.scope&&h.scope!=='col')))
      return {field,state:'unaligned'};
   const marked=cells.filter(c=>show(c)&&c.innerText.includes(marks[0]));
   if (marked.length!==1||marked[0].querySelector('[role=alert],[role=status],[aria-live],.toast,.alert,.flash,.messages'))
       return {field,state:'unaligned'};
   const header=canon(field);
   const matches=headers.filter(h=>show(h)&&canon(h.innerText)===header);
   if (!matches.length) return {field,state:'missing'};
   if (matches.length!==1 || fields.filter(k=>canon(k)===header).length!==1)return {field,state:'ambiguous'};
   const i=headers.indexOf(matches[0]), cell=cells[i];
   if(!show(cell)||cell.tagName!=='TD'||cell.querySelector('input,textarea,select,button,form,[role=alert],[role=status],[aria-live]')||
        cell.innerText.includes(marks[0]))return {field,state:'unaligned'};
   const data={field,header,column:i+1,marker_column:cells.indexOf(marked[0])+1,width:headers.length}, raw=cell.innerText.trim();
   // No strings from unrelated columns or arbitrary page content leave the browser.
   return /^(0|[1-9][0-9]{0,3})$/.test(raw)?{...data,raw}:{...data,state:'not_decimal'};
 });
 return result;
}"""


async def row_counts(page, marker, control, expected):
    data = await page.evaluate(
        ROW_COUNTS, {"marks": [marker, control], "fields": list(expected)}
    )
    for item in data.get("fields", []):
        if "header" in item:
            item["header"] = digest(item["header"])
        if "raw" in item:
            item["observed"] = digest(item.pop("raw"))
            item["state"] = (
                "same" if item["observed"] == expected[item["field"]] else "different"
            )
    return data


async def read_item(client, page, action, actor, marker, control=None):
    control = control or "qa-" + secrets.token_hex(8)
    if marker == control:
        raise ValueError("对照与已有对象重合")
    blocked = len(client.blocks)
    counts = await row_counts(page, marker, control, action.get("check_fields", {}))
    if (
        counts.pop("busy")
        or page.url != client.policy.validate(action["path"])
        or client.inflight
        or len(client.blocks) != blocked
        or await page.locator("input[type=password]:visible").count()
    ):
        raise ValueError("列表状态变化，无法核实记录")
    return dict(
        actor=actor,
        path=action["path"],
        slot=action["ref"],
        marker=digest(marker),
        control=digest(control),
        outcome=list_outcome(counts),
        **counts,
    )


async def observe(explorer, row, control, base):
    path = base["path"]
    url = explorer.tool.policy.validate(path)
    client = ToolExecutor(
        explorer.target,
        Run(
            bundle_id="rows",
            target_id=explorer.target.id,
            contract_digest=digest(row["action"]),
            planner="manual",
        ),
        explorer.tool.policy,
    )
    client.bindings = True
    client.network_budget = explorer.tool.network_budget
    try:
        page = await client.page(row["actor"])
        resp = await page.goto(url, wait_until="domcontentloaded", timeout=10000)
        if (
            not resp
            or resp.request.redirected_from
            or resp.url != url
            or resp.status != 200
        ):
            return dict(base, reason="navigation")
        await client.settle(page, SimpleNamespace(timeout_ms=5500, id="row"))
        if (
            page.url != url
            or client.blocks
            or await page.locator("input[type=password]:visible").count()
        ):
            return dict(base, reason="restricted")
        fields = (
            list_expected(row) if explorer.policy.get("row_fields_version") == 1 else {}
        )
        counts = await row_counts(page, row["marker"], control, fields)
        if counts.pop("busy") or page.url != url or client.inflight or client.blocks:
            return dict(base, reason="unstable")
        return dict(base, status=200, outcome=list_outcome(counts), **counts)
    finally:
        explorer.tool.network_budget = client.network_budget
        await client.close()


async def witness(explorer, row, page):
    if (
        not list_candidate(row)
        or explorer.target.namespace_header
        or explorer.tool.policy.base_origin not in MANAGED_ORIGINS
    ):
        return
    control = "qa-" + secrets.token_hex(8)
    if control == row["marker"]:
        return
    rec = {
        "path": row["collection_return"],
        "actor": row["actor"],
        "slot": row["action"]["slot"],
        "marker": digest(row["marker"]),
        "control": digest(control),
        "reads": [],
    }
    if explorer.policy.get("row_fields_version") == 1 and (
        fields := list_expected(row)
    ):
        rec["check_fields"] = fields
    for _ in range(2):
        explorer.lease()
        base = {
            "actor": rec["actor"],
            "path": rec["path"],
            "context": secrets.token_hex(16),
            "outcome": "unavailable",
        }
        try:
            if page.url != explorer.tool.policy.validate(row["collection_return"]):
                rec["reads"].append(dict(base, reason="navigation"))
                break
            async with asyncio.timeout(18):
                result = await observe(explorer, row, control, base)
        except TimeoutError:
            result = dict(base, reason="timeout")
        except Exception:  # noqa: BLE001 - An unavailable reader never triggers a second write.
            result = dict(base, reason="error")
        rec["reads"].append(result)
        if result["outcome"] != "seen":
            break
    rec["chain"] = list_binding(row, rec)
    row["list_probe"] = rec
    explorer.save()
    explorer.lease()
