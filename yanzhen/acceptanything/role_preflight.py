"""Probe business prerequisites before assigning disposable test roles.

The probe runs in its own browser contexts. No credentials, user records, DOM
text or field defaults are returned to the model. A route is not a permission
and an observed form is never a write permit.
"""

from __future__ import annotations

import re

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from . import bootstrap, matrix_fixture, role_fixture
from .blank_forms import RESERVED
from .exploration import path_ok, safe
from .formats import require
from .interactive import DENY


def routes(origin, links, permission):
    if not matrix_fixture.allows(permission):
        return []
    entity = matrix_fixture.RIGHT.fullmatch(permission)[1]
    pattern = re.compile(r"/(?:[A-Za-z_-]+/)*" + re.escape(entity) + "/?")
    return sorted(
        {
            href[len(origin) :]
            for href in links
            if isinstance(href, str)
            and href.startswith(origin + "/")
            and pattern.fullmatch(href[len(origin) :])
            and eligible(href[len(origin) :])
        }
    )


def eligible(path):
    return bool(
        path_ok(path)
        and safe(path)
        and not DENY.search(path)
        and not RESERVED.search(path)
    )


def retained(option, paths, form):
    """A ready observation must be reproduced exactly when planning the actual write."""
    if paths is None:
        return True
    if not paths or paths.get("version") != 1:
        return False
    offers = [x for x in paths["options"] if x["permission"] == option["permission"]]
    if len(offers) != 1:
        return False
    if not any(p["state"] == "observed" for p in offers[0]["probes"]):
        return True  # No earlier form. Normal fresh discovery is still required.
    return any(
        p.get("state") == "observed"
        and p["path"] == form["destination"]
        and p["shape"] == digest(form)
        and p["entry"] == form["path"]
        and p["field"] == form["field"]
        for p in offers[0]["probes"]
    )


async def create_entry(page, origin, path):
    """Only an explicit blank-form link or a separately guarded UI button."""
    from . import create_buttons

    hint = await create_buttons.one(page)
    if hint:
        dest = await create_buttons.follow(page, origin, path, hint[1])
        return dest, hint[1]
    links = await page.locator("a[href]:visible").evaluate_all(
        """els=>els.filter(a=>!a.matches('[download],[onclick],[target],[ping]') &&
         !a.closest('form') && (!a.rel || a.rel==='nofollow'))
         .map(a=>[a.href,(a.innerText||a.getAttribute('aria-label')||'').trim()])"""
    )
    options = {
        (url[len(origin) :], label)
        for url, label in links
        if url.startswith(origin + "/")
        and create_buttons.destination(path, url[len(origin) :])
        and create_buttons.CREATE.fullmatch(label)
    }
    require(len(options) == 1, "未发现唯一新建入口")
    dest, label = next(iter(options))
    require(page.url == origin + path, "新建入口发生变化")
    require(eligible(dest), "新建链接不在探测范围")
    response = await page.goto(
        origin + dest, wait_until="domcontentloaded", timeout=7000
    )
    require(
        response
        and response.status == 200
        and response.url == page.url == origin + dest
        and response.request.redirected_from is None
        and response.request.method == "GET",
        "新建链接未到达空白表单",
    )
    return dest, dict(
        label=label, via="link", button=digest(["link", path, dest, label])
    )


class Surface:
    def __init__(self, sb):
        self.sandbox = sb
        self.origin = sb.origin
        self.snapshot = sb.info["snapshot"]

    def check_lease(self):
        sb = self.sandbox
        require(
            sb.origin == self.origin
            and self.origin in MANAGED_ORIGINS
            and sb.info["snapshot"] == self.snapshot
            and sb.info.get("environment") == "isolated"
            and sb.info.get("ready")
            and set(sb.sessions) == {"seed_admin"},
            "隔离入口或会话发生变化",
        )


async def context(browser, surface):
    surface.check_lease()
    ctx = await browser.new_context(service_workers="block", accept_downloads=False)
    try:
        sb = surface.sandbox
        await ctx.add_cookies(list(sb.sessions["seed_admin"].records))
        transport = {"denied": 0, "requests": {}}
        # No 'permit' is set. Any attempt to submit, including a background
        # request from the application, remains denied by the fixture router.
        page = await bootstrap.connect(
            ctx, surface.origin, transport, {"phase": "fixture"}
        )
        return ctx, page, transport
    except BaseException:
        await ctx.close()
        raise


async def home(browser, surface):
    from . import role_collection

    ctx, page, transport = await context(browser, surface)
    try:
        res = await role_collection.go(surface, page, "/")
        require(res.status == 200, "未确认隔离站点首页")
        links = await page.locator("a[href]").evaluate_all("els=>els.map(e=>e.href)")
        return links, transport["denied"]
    finally:
        await ctx.close()


async def probe(browser, surface, path):
    from . import role_collection as rc

    record = dict(path=path, state="unavailable", denied=0)
    try:
        require(eligible(path), "入口不在探测范围")
        ctx, page, log = await context(browser, surface)
        try:
            res = await rc.go(surface, page, path)
            record["status"] = res.status
            require(res.status == 200, "目录不可访问")
            table = page.locator(rc.TABLE)
            require(await table.count() == 1, "可见列表不唯一")
            view = await table.evaluate(rc.MANIFEST)
            require(view["empty"] and view["heads"], "需要空白数据表")
            shape, _, _ = await rc.form_at(page, surface.origin, path)
            surface.check_lease()
            ready = dict(
                shape=digest(shape),
                path=path,
                entry=shape["path"],
                field=shape["field"],
                state="observed",
                empty=True,
            )
        finally:
            await ctx.close()
            record["denied"] = log["denied"]
        record.update(ready)
    except Exception as exc:
        record["reason"] = role_fixture.reason(exc)
    return record


async def observe(browser, sb, actions, save):
    surface = Surface(sb)
    offers = [
        dict(choice=i, permission=o["permission"], probes=[])
        for i, o in enumerate(actions, 1)
    ]
    survey = dict(version=1, snapshot=surface.snapshot, options=offers)
    try:
        links, denied = await home(browser, surface)
        survey.update(home=200, denied=denied)
    except Exception as exc:
        survey["unavailable"] = role_fixture.reason(exc)
        return survey
    seen = {}
    for entry in offers:
        for path in routes(surface.origin, links, entry["permission"]):
            if path not in seen:
                seen[path] = await probe(browser, surface, path)
            entry["probes"].append(dict(seen[path]))
            save()
    return survey
