"""A one-use default preference form on an isolated, verified first-run session."""

from __future__ import annotations

import asyncio
import re
from collections import Counter
from urllib.parse import parse_qsl, urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from .formats import require

# Fields are observed in the browser. Their values never enter a plan, model input or receipt.
FORM = r"""() => {
 if (document.forms.length!==1 || document.querySelector('input[type=password]')) return null;
 const f=document.forms[0];
 if(f.method!=='post' || f.action!==location.href || f.target && f.target!=='_self' ||
    f.enctype!=='application/x-www-form-urlencoded' || f.noValidate)return null;
 const out=[];
 for(const e of f.elements){
  if(e.form!==f||!f.contains(e)||e.disabled||e.hasAttribute('formaction')||
     e.hasAttribute('formmethod')||e.hasAttribute('formtarget')||e.hasAttribute('formenctype')||
     e.hasAttribute('formnovalidate')||!e.validity?.valid)return null;
  if(e.type==='select-one'&&(!e.checkVisibility()||!e.value||e.selectedIndex<0||
     e.options[e.selectedIndex].disabled||!e.options[e.selectedIndex].defaultSelected)) return null;
  if(e.type==='submit'&&!e.checkVisibility())return null;
  out.push({type:e.type,name:e.name,value:e.value,label:e.type==='submit'?(e.innerText||e.value).trim():''})
 }
 return out
}"""

SETUP = re.compile(
    r"/(?:[a-z]{2}(?:[-_][A-Za-z]{2})?/)?(?:setup|first[-_]?run|onboarding|wizard|welcome)/(?:profile|preferences|region|localization|locale|settings|appearance)/?",
    re.I,
)
FIELDS = {
    "language",
    "lang",
    "locale",
    "timezone",
    "time_zone",
    "time_zone_id",
    "region",
    "skin",
    "theme",
    "color_scheme",
    "date_format",
    "time_format",
    "week_start",
}
HIDDEN = {
    "_token",
    "_csrf",
    "csrf",
    "csrf_token",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "reload",
    "_wpnonce",
}
SUBMIT = re.compile(
    r"(?i)next|continue|save(?: and continue)?|finish|下一步|继续|保存|完成|保存并继续"
)


def candidate(path, rows):
    if not SETUP.fullmatch(path) or not isinstance(rows, list):
        return None
    selections = {}
    submitted = 0
    marked = False
    defaults = []
    for row in rows:
        typ, name, val, label = (
            row.get(key) for key in ("type", "name", "value", "label")
        )
        if (
            not all(isinstance(x, str) for x in (typ, name, val, label))
            or name in selections
        ):
            return None
        if typ == "submit" and not name and SUBMIT.fullmatch(label):
            submitted += 1
            continue
        # Allow either a plain field or a single named, non-privileged form namespace.
        match = re.fullmatch(
            r"(?:(?:form|user|profile|preferences|settings|wizard)\[([a-zA-Z_]+)\]|([a-zA-Z_]+))",
            name,
        )
        if not match or not val or any(c in val for c in "\x00\n\r"):
            return None
        field = (match[1] or match[2]).lower()
        if typ == "select-one" and field in FIELDS and field not in defaults:
            defaults.append(field)
        elif typ == "hidden" and field in HIDDEN:
            if field == "reload" and val not in {"0", "1", "true", "false"}:
                return None
            marked |= field != "reload"
        else:
            return None
        selections[name] = val
    if submitted != 1 or not defaults or not marked:
        return None
    return dict(
        kind="initial_preferences",
        path=path,
        preferences=sorted(defaults),
        method="POST",
        strategy="unchanged_defaults",
    ), selections


def authorizes(policy, request):
    if (
        policy.get("sent")
        or request.method != "POST"
        or request.resource_type != "document"
        or request.url != policy["url"]
        or request.frame != policy["frame"]
        or not request.is_navigation_request()
        or request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "application/x-www-form-urlencoded"
    ):
        return False
    try:
        actual = parse_qsl(
            request.post_data or "",
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
        )
    except (ValueError, UnicodeError):
        return False
    if Counter(actual) != Counter(policy["fields"].items()):
        return False
    policy["sent"] = request
    return True


async def progress(sb, browser, identity, values, model, save):
    """Revalidate the session and compare with an anonymous browser after submission."""
    from . import bootstrap
    from .recovery import choose

    origin = sb.origin
    setup = sb.info["onboarding"]
    if (
        setup.get("actor") != "member"
        or setup["state"] != "verified"
        or sb.info.get("environment") != "isolated"
        or origin not in MANAGED_ORIGINS
        or not identity.records
        or identity.bearer
    ):
        return
    start = setup["comparison"][0]["path"]
    if (
        not start
        or start == "/"
        or not re.search(
            r"/(setup|first[-_]?run|onboarding|wizard|welcome)(?:/|$)", start, re.I
        )
    ):
        return
    ctx = await browser.new_context(service_workers="block", accept_downloads=False)
    network = {"phase": "preferences"}
    view = {"denied": 0, "requests": {}}
    history = sb.info.setdefault("recovery", [])
    record = None
    try:
        await ctx.add_cookies(list(identity.records))
        page = await bootstrap.connect(ctx, origin, view, network)
        observed = await page.goto(
            origin + "/", wait_until="domcontentloaded", timeout=18000
        )
        if (
            not observed
            or observed.status != 200
            or not bootstrap.local(origin, page.url)
        ):
            return
        path = urlsplit(page.url).path
        if page.url != origin + path:
            return
        data = candidate(path, await page.evaluate(FORM))
        if not data:
            return
        option, fields = data
        redirects = []
        current = observed.request
        while current is not None:
            hop = await current.response()
            parts = urlsplit(current.url)
            require(
                current.method == "GET"
                and hop
                and not parts.query
                and not parts.fragment
                and current.url == origin + bootstrap.control_path(current.url)
                and bootstrap.local(origin, current.url),
                "未核实首次登录重定向",
            )
            redirects.append({"path": parts.path, "status": hop.status})
            current = current.redirected_from
        redirects.reverse()
        require(
            redirects
            and redirects[0]["path"] == "/"
            and redirects[-1]["path"] == path
            and len(redirects) > 1,
            "未观察到应用入口重定向至偏好设置",
        )
        observation = dict(
            requested="/",
            redirects=redirects,
            identity_verified=True,
            snapshot=sb.info["snapshot"],
            session=setup["actor"],
            entry=start,
            document=path,
            controls=option["preferences"],
            status=observed.status,
            unchanged=True,
        )
        chosen = await choose(model, history, observation, [option], save)
        if not chosen:
            sb.issues.append("临时身份首次偏好设置未获模型选择")
            return
        record = history[-1]
        record["result"] = view
        require(
            page.url == origin + path
            and candidate(path, await page.evaluate(FORM)) == data,
            "初始偏好已变化",
        )
        permit = dict(url=page.url, fields=fields, frame=page.main_frame)
        network["preference_form"] = permit
        try:
            button = page.locator("form").locator(
                "button[type=submit],button:not([type]),input[type=submit]"
            )
            require(await button.count() == 1, "提交按钮不唯一")
            await button.click(timeout=7000)
            request = permit.get("sent")
            require(request, "没有观察到已批准的表单")
            response = await asyncio.wait_for(request.response(), 8)
            require(response is not None, "提交回执未知")
            view["submission"] = {
                "path": path,
                "method": "POST",
                "status": response.status,
                "count": 1,
            }
            require(200 <= response.status < 400, "默认偏好未被接受")
        finally:
            network.pop("preference_form", None)
        await page.wait_for_load_state("domcontentloaded", timeout=12000)
        dest = bootstrap.landing_path(origin, page.url)
        require(
            page.url == origin + dest and dest not in {path, start}, "未观察到新入口"
        )
        view["redirected_to"] = dest
        # A "finish" screen can be transient. Always re-open the real
        # entry in the same cookie context and compare independent sessions.
        received = await page.goto(
            origin + "/", wait_until="domcontentloaded", timeout=18000
        )
        destination = bootstrap.landing_path(origin, page.url)
        view["reentry"] = {
            "path": destination,
            "status": received.status if received else None,
        }
        require(
            received
            and received.status == 200
            and page.url == origin + destination
            and destination not in {path, start},
            "首页仍被首次设置拦截",
        )
        dest = destination
        confirmation = {"requests": {}, "denied": 0}
        jar = await bootstrap.verify(
            browser, ctx, origin, values, confirmation, landing=dest
        )
        view["confirmation"] = confirmation
        require(
            jar and confirmation["comparison"][0]["path"] == dest,
            "更新后未证实成员身份",
        )
        view["entry"] = dest
        view["digest"] = digest(view)
        sb.sessions["member"] = jar
        record.update(state="advanced")
        sb.info["prepared_entry"] = {"actor": "member", "path": dest}
    except asyncio.CancelledError:
        if record is not None and record.get("state") == "selected":
            record.update(state="blocked", error="CancelledError")
        raise
    except Exception as exc:
        if record is not None:
            record.update(state="blocked", error=type(exc).__name__)
            if type(exc) is ValueError and str(exc) in {
                "初始偏好已变化",
                "提交按钮不唯一",
                "没有观察到已批准的表单",
                "提交回执未知",
                "默认偏好未被接受",
                "未观察到新入口",
                "首页仍被首次设置拦截",
                "更新后未证实成员身份",
            }:
                record["reason"] = str(exc)
            sb.issues.append("首次偏好确认未取得可复核的后续状态")
        else:
            sb.info["preference_observation"] = {
                "state": "unavailable",
                "error": type(exc).__name__,
            }
    finally:
        await ctx.close()
        save()
