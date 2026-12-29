"""Repeat a browser observation over real list links or the current JSON document.

A model chooses the test, page and comparison identity from a live menu. No
URLs, code, selectors, field values or response text are taken from the model.
These checks only establish observations for a sample, never a business oracle.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from types import SimpleNamespace
from urllib.parse import urlsplit

from ..verifyagent.executor import ToolExecutor
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import Run, digest
from . import visible_sample
from .exploration import path_ok, safe
from .formats import require
from .interactive import DENY
from .list_titles import TITLE_ROWS, families
from .surfaces import surface_safe

GUIDE = (
    "compare_pages 按当前列表两条不同记录，依次打开详情核对正文标题，"
    "再用新会话反向读取并回查列表。compare_json 复查当前 JSON 文档的可见记录数、"
    "指定业务字段的结构和样本内容摘要。二者仅由真实页面提供。"
    "peer 是可选的另一个视角，同一身份或其他身份均可，按目标选择。"
    "history.after.sample 记录主读者和复读者的结果。same 只代表本次样本一致，"
    "denied 只说明观察到 401/403，difference 是差异线索。不能推断权限应当如何、"
    "完整性或业务通过。不要用重复对比代替真实创建、审批等写入操作。"
)
KINDS = {"compare_pages", "compare_json", "compare_content"}
FIELDS = (
    "id",
    "slug",
    "name",
    "title",
    "label",
    "type",
    "category",
    "status",
    "state",
    "active",
    "description",
    "start",
    "end",
    "start_date",
    "end_date",
    "date_from",
    "date_to",
    "timezone",
    "is_public",
    "published",
    "created_at",
    "updated_at",
    "items",
    "count",
    "total",
)
READABLE = re.compile(
    r"(?i)^/(?:api/)?(?:[a-z][a-z0-9_-]{0,22}/)*[a-z][a-z0-9_-]{0,22}/?$"
)
HEADINGS = r"""() => {
 const eligible = e=> e.checkVisibility({visibilityProperty:true, opacityProperty:true})
    && e.getClientRects().length && !e.closest('form,table,li,nav,aside,footer,header[role=banner],dialog,[role=alert],[role=dialog],[aria-hidden=true],[hidden],[inert],[contenteditable]')
    && !e.querySelector('input,textarea,[contenteditable]');
 const root=document.querySelector('main,[role=main],article');
 if(!root) return [];
 return [...root.querySelectorAll('h1,h2,[role=heading][aria-level="1"],[role=heading][aria-level="2"]')]
  .filter(eligible).map(x=>x.innerText.trim().replace(/\s+/g," ")).filter(Boolean);
}"""
JSON_DOC = r"""() => {
 const node=document.querySelector('body>pre');
 return node && document.querySelectorAll("pre").length===1?node.textContent:null;
}"""


def page_allowed(path, kind):
    if (
        kind not in KINDS
        or not isinstance(path, str)
        or not path_ok(path)
        or not safe(path)
        or DENY.search(path)
    ):
        return False
    if kind == "compare_content":
        return bool(surface_safe(path) or (path.rstrip("/").rsplit("/",1)[-1].isdigit() and link_allowed(path)))
    if kind == "compare_json":
        return bool(
            path not in ("/api", "/api/")
            and READABLE.fullmatch(path)
            and surface_safe(path[4:] if path.startswith("/api/") else path)
        )
    return path == "/" or surface_safe(path)


def link_allowed(path):
    if not isinstance(path, str):
        return False
    root, _, leaf = path.rstrip("/").rpartition("/")
    return bool(
        root
        and "//" not in path
        and page_allowed(root, "compare_pages")
        and len(path) <= 159
        and path_ok(path)
        and not DENY.search(path)
        and safe(path)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,22}", leaf)
        and (leaf.isdigit() or surface_safe("/" + leaf))
    )


def parse(raw):
    def no_dupes(values):
        if len(dict(values)) != len(values):
            raise ValueError("JSON 字段重复")
        return dict(values)

    def invalid(_):
        raise ValueError("JSON 数字异常")

    data = json.loads(raw, object_pairs_hook=no_dupes, parse_constant=invalid)
    envelope = []
    while isinstance(data, dict):
        if set(data) & {"error", "errors", "detail", "message"}:
            return
        keys = [k for k in ("data", "results", "items", "rows", "objects") if k in data]
        if len(keys) != 1 or len(envelope) >= 2 or "id" in data:
            break
        if not isinstance(data[keys[0]], (list, dict)):
            return
        envelope.append(keys[0])
        data = data[keys[0]]
    if isinstance(data, dict) and not envelope and not ({"id", "slug"} & set(data)):
        return
    if isinstance(data, dict) and set(data) & {"error", "errors", "detail", "message"}:
        return
    rows = [data] if isinstance(data, dict) else data
    if (
        not isinstance(rows, list)
        or not rows
        or not all(isinstance(x, dict) for x in rows)
    ):
        return
    names = [k for k in FIELDS if all(k in r for r in rows)]
    if len(names) < 2 or not set(names) & {"id", "slug", "name", "title", "label"}:
        return
    projections = [{k: r[k] for k in names} for r in rows]
    if not all(
        any(
            isinstance(r.get(k), (int, str)) and not isinstance(r[k], bool) and r[k]
            for k in ("id", "slug", "name", "title", "label")
        )
        for r in rows
    ):
        return
    seen = sorted(digest(v) for v in projections)
    return {
        "shape": "object" if isinstance(data, dict) else "array",
        "wrapper": envelope,
        "fields": names,
        "rows": len(rows),
        "distinct": len(set(seen)),
        "sample": digest(seen),
    }


async def document(page):
    if not await page.evaluate(
        """()=> /^application\\/(?:[a-z0-9.-]+\\+)?json$/i.test(document.contentType)"""
    ):
        return
    raw = await page.evaluate(JSON_DOC)
    if not raw:
        return
    try:
        return parse(raw)
    except (TypeError, ValueError, OverflowError, RecursionError):
        return


def page_pairs(entries):
    # Two distinct *labels* as well as two unique links. An ambiguous row
    # count or a repeated label must not turn a swapped detail into a match.
    paths = Counter(path for _, path in entries)
    labels = Counter(title for title, _ in entries)
    for family, items in families(entries).items():
        pair = []
        for title, path in items:
            if not (
                link_allowed(path)
                and labels[title] == paths[path] == 1
                and len(title.strip()) >= 2
            ):
                continue
            pair.append({"path": path, "title": digest(title)})
            if len(pair) == 2:
                yield {"family": family, "records": pair}
                break


async def menu(explorer, page, state):
    if not (
        explorer.tool.policy.base_origin in MANAGED_ORIGINS
        and not explorer.target.namespace_header
        and not state.get("identity_prompt")
        and "view_id" not in state
        and not (state.get("scene") or {}).get("busy")
    ):
        return []
    path = state["path"]
    choices = []
    if page_allowed(path, "compare_json") and (source := await document(page)):
        choices.append({"kind": "compare_json", "path": path, "baseline": source})
    if (
        explorer.policy.get("visible_version") == 1
        and page_allowed(path, "compare_content")
        and not urlsplit(page.url).query
        and not urlsplit(page.url).fragment
        and urlsplit(page.url).path == path
        and (profile := await visible_sample.profile(page))
    ):
        choices.append({"kind": "compare_content", "path": path, "baseline": profile})
    if page_allowed(path, "compare_pages"):
        results = await page.evaluate(TITLE_ROWS)
        for offer in page_pairs(results["entries"] if not results["busy"] else []):
            if any(
                explorer.tool.redact(i["path"]) != i["path"]
                or i["path"] == path
                or not i["path"].startswith(explorer.tool.policy.path_prefix)
                for i in offer["records"]
            ):
                continue
            choices.append({"kind": "compare_pages", "path": path, "baseline": offer})
    return [
        dict(c, peer=peer)
        for c in choices
        for peer in explorer.policy["actors"]
        if key(explorer.actor, dict(c, peer=peer)) not in explorer.sampled
    ]


def key(actor, opt):
    return digest(
        [actor, opt["peer"], opt["kind"], opt["path"], opt["baseline"].get("family")]
    )


def visits(action, actor):
    peer = action["peer"]
    if action["kind"] == "compare_pages":
        a, b = action["baseline"]["records"]
        return [
            (actor, "list", action["path"]),
            (actor, "first", a["path"]),
            (actor, "second", b["path"]),
            (peer, "second", b["path"]),
            (peer, "first", a["path"]),
            (peer, "list", action["path"]),
        ]
    view = "content" if action["kind"] == "compare_content" else "json"
    return [(reader, view, action["path"]) for reader in (actor, peer, peer, actor)]


def classify(action, actor, rows):
    if len(rows) != len(visits(action, actor)) or any(
        r["outcome"] == "unavailable" for r in rows
    ):
        return "unavailable"
    if any(r["outcome"] == "denied" for r in rows):
        if actor != action["peer"] and all(
            r["outcome"] == ("same" if r["actor"] == actor else "denied") for r in rows
        ):
            return "denied"
        return "unavailable"
    if action["kind"] in {"compare_json", "compare_content"}:
        a, b, c, d = rows
        if (
            a.get("observed") != d.get("observed")
            or b.get("observed") != c.get("observed")
            or a["outcome"] != "same"
        ):
            return "unstable"
    if action["kind"] == "compare_pages":
        if rows[0]["outcome"] != "same":
            return "unstable"
        if actor == action["peer"] and any(
            rows[i]["matches"] != rows[5 - i]["matches"] for i in range(3)
        ):
            return "unstable"
    return "same" if all(r["outcome"] == "same" for r in rows) else "difference"


def compact(action, actor, rows):
    return {
        "state": classify(action, actor, rows),
        "peer": action["peer"],
        "checks": [
            {
                "actor": x["actor"],
                "view": x["view"],
                "status": x.get("status"),
                "outcome": x["outcome"],
                **(
                    {"layout": visible_sample.visible_summary(x["observed"])}
                    if x["view"] == "content" and "observed" in x
                    else {}
                ),
            }
            for x in rows
        ],
    }


async def read(explorer, action, actor, view, path):
    explorer.lease()
    url = explorer.tool.policy.validate(path)
    require(urlsplit(url).path == path, "浏览器地址不符")
    rec = {"actor": actor, "view": view, "path": path, "outcome": "unavailable"}
    # Every page has a new context. Do not use the driver's mutable page, or
    # reuse a prior response when cookies/storage change after a navigation.
    client = ToolExecutor(
        explorer.target,
        Run(
            bundle_id="compare",
            target_id=explorer.target.id,
            contract_digest=digest(action),
            planner="manual",
        ),
        explorer.tool.policy,
    )
    client.bindings = True
    client.network_budget = explorer.tool.network_budget
    try:
        page = await client.page(actor)
        resp = await page.goto(url, wait_until="domcontentloaded", timeout=10000)
        if not resp or resp.request.redirected_from or resp.url != url:
            return rec
        rec["status"] = resp.status
        await client.settle(page, SimpleNamespace(timeout_ms=6500, id="sample"))
        if (
            client.blocks
            or page.url != url
            or await page.locator("input[type=password]:visible").count()
        ):
            return rec
        if resp.status in (401, 403):
            return dict(rec, outcome="denied")
        if resp.status != 200:
            return rec
        baseline = action["baseline"]
        if view in {"json", "content"}:
            body = (
                await document(page)
                if view == "json"
                else await visible_sample.profile(page)
            )
            if not body or page.url != url or client.inflight or client.blocks:
                return rec
            return dict(
                rec, observed=body, outcome="same" if body == baseline else "difference"
            )
        if view == "list":
            listings = await page.evaluate(TITLE_ROWS)
            if listings["busy"] or not listings["entries"]:
                return rec
            hits = [[url, digest(title)] for title, url in listings["entries"]]
            # Any duplicated target URL or reused label is ambiguous.
            counts = [
                [
                    sum(1 for url, t in hits if url == o["path"] and t == o["title"]),
                    sum(
                        1 for url, t in hits if (url == o["path"]) != (t == o["title"])
                    ),
                ]
                for o in baseline["records"]
            ]
            expected = [[1, 0], [1, 0]]
        else:
            titles = await page.evaluate(HEADINGS)
            if not titles:
                return rec
            hits = [digest(title) for title in titles]
            counts = [hits.count(o["title"]) for o in baseline["records"]]
            expected = [1, 0] if view in ("first", "created") else [0, 1]
            if view == "created" and len(hits) != 1:
                return rec
        if page.url != url or client.inflight or client.blocks:
            return rec
        return dict(
            rec,
            matches=counts,
            observations=(
                [[digest(url), title] for url, title in hits]
                if view == "list"
                else hits
            ),
            outcome="same" if counts == expected else "difference",
        )
    finally:
        explorer.tool.network_budget -= max(
            0, explorer.tool.network_budget - client.network_budget
        )
        await client.close()


async def execute(explorer, action, row):
    actor = explorer.actor
    require(
        explorer.policy.get("sample_version") == 1
        and explorer.tool.policy.base_origin in MANAGED_ORIGINS
        and actor == row["actor"]
        and action["peer"] in explorer.policy["actors"]
        and key(actor, action) not in explorer.sampled
        and action["path"] == row["before"]["path"]
        and page_allowed(action["path"], action["kind"])
        and not explorer.target.namespace_header
        and action in row["choices"]
        and row.get("authorization"),
        "未授权的样本复查",
    )
    if action["kind"] == "compare_content":
        require(
            explorer.policy.get("visible_version") == 1
            and visible_sample.visible_shape(action["baseline"]),
            "正文初始观察未获批准",
        )
    if action["kind"] == "compare_pages":
        for record in action["baseline"]["records"]:
            path = record["path"]
            require(
                link_allowed(path)
                and path.startswith(explorer.tool.policy.path_prefix)
                and path.rstrip("/").rpartition("/")[0] + "/"
                == action["baseline"]["family"]
                and explorer.tool.redact(path) == path,
                "样本链接变化",
            )
    explorer.sampled.add(key(actor, action))
    events = row["sample_reads"] = []
    for reader, view, path in visits(action, actor):
        explorer.lease()
        if explorer.tool.network_budget <= 0:
            break
        try:
            async with asyncio.timeout(15):
                readback = await read(explorer, action, reader, view, path)
        except Exception as exc:  # noqa: BLE001 - keep partial evidence, never retry a failed write
            readback = {
                "actor": reader,
                "view": view,
                "path": path,
                "outcome": "unavailable",
                "error": type(exc).__name__,
            }
        explorer.lease()
        events.append(readback)
        explorer.save()
    return compact(action, actor, events)
