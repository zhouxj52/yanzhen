"""Navigation through a labelled create button without an href.

A button is only a hint. Bind its blank form and authorize a write separately.
This discovery path only permits a same-collection create document, never
operation URLs, popups, downloads, ambient form submissions or redirects.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..verifyagent.schema import digest
from .formats import require

CREATE = re.compile(r"(?i)(?:create|new|add)(?: new)?|新建|添加|创建|新增")
BUTTONS = "button[type=button]:visible"
DETAIL = r"""b=>{
 if(b.form||b.disabled||b.closest('a,form,header,footer,nav,aside')||b.matches('[onclick],[formaction],[formmethod],[formtarget],[form],[popovertarget],[disabled],[aria-disabled=true]'))return null;
 const labels=[b.innerText,b.title,b.getAttribute('aria-label'),b.getAttribute('data-original-title'),b.getAttribute('data-bs-original-title')]
   .map(x=>x?.trim()).filter(Boolean);
 if(!labels.length||new Set(labels).size!==1)return null;
 return [labels[0], b.name, b.type]
}"""


async def one(page):
    items = page.locator(BUTTONS)
    result = []
    for i, item in enumerate(await items.evaluate_all("els=>els.map(" + DETAIL + ")")):
        if item and CREATE.fullmatch(item[0]):
            result.append((items.nth(i), dict(label=item[0], button=digest(item))))
    if len(result) == 1:
        return result[0]


def destination(base, path):
    return bool(
        re.fullmatch(re.escape(base.rstrip("/")) + r"/(?:create|new|add)/?", path)
    )


async def follow(page, origin, entry, choice):
    initial = origin + entry
    live = await one(page)
    require(page.url == initial and live and live[1] == choice, "新建入口发生变化")
    hits = []

    async def route(r):
        req = r.request
        parsed = urlsplit(req.url)
        if (
            req.method != "GET"
            or req.redirected_from is not None
            or not req.url.startswith(origin + "/")
        ):
            return await r.abort()
        if req.is_navigation_request():
            if (
                hits
                or req.frame != page.main_frame
                or not destination(entry, parsed.path)
                or req.url != origin + parsed.path
            ):
                return await r.abort()
            hits.append(parsed.path)
        elif req.resource_type not in {"script", "font", "image", "stylesheet"}:
            return await r.abort()
        await r.fallback()

    await page.route("**/*", route)
    try:
        async with page.expect_navigation(
            wait_until="domcontentloaded", timeout=7000
        ) as nxt:
            await live[0].click(timeout=3500)
        response = await nxt.value
        require(
            len(hits) == 1
            and page.url == origin + hits[0]
            and response
            and response.status == 200
            and response.url == page.url,
            "新建按钮未到达空白表单",
        )
        return hits[0]
    finally:
        await page.unroute("**/*", route)
