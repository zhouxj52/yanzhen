"""Create disposable actors through a verified sandbox's *empty* forms.

No account/page contents are sent to a model. Selection is based on independent
requirements, blank form shape, and the least privileges the site offers.
Provisioning never counts as a business check. One exact navigation per permit.
"""

from __future__ import annotations

import asyncio
import re
from collections import deque
from urllib.parse import urlsplit

from ..verifyagent.schema import digest
from . import artisan_identity, bootstrap, recovery
from .blank_forms import matches
from .exploration import safe
from .fixtures import synthetic
from .formats import require
from .preferences import HIDDEN

AREA = r"(?:settings|admin|administration|manage|system|access|dashboard|management)"
SUBJECT = r"(?:users?|members?|accounts?|roles?|groups?)"
CREATE = r"(?:new|create|add)"
# Only links surfaced by the site. Numeric identifiers, edit, deletion and
# changes to an existing account are deliberately outside the protocol.
NAV = re.compile(
    rf"/(?:[a-z]{{2}}/)?(?:{AREA}/)?(?:{AREA}/)?"
    rf"(?:{AREA}|{SUBJECT}(?:/{CREATE})?|{CREATE}[-_/]{SUBJECT})/?",
    re.I,
)
GROUP = re.compile(r"(?:^|/|-)(?:roles?|groups?)(?:/|$)", re.I)
NEW = re.compile(r"(?:^|/)(?:add|new|create)(?:[-_/]|$)", re.I)
MAIL = re.compile(
    r"(?:send (?:user |an? )?(?:invite|invitation|welcome)(?: e-?mail)?|发送(?:用户)?邀请(?:邮件)?)",
    re.I,
)
READ = re.compile(r"(?:viewer|reader|read[ -]?only|只读|阅读者)", re.I)
ROLE_ID = re.compile(r"(?:roles|groups)\[([1-9][0-9]*)\]")
READ_PERMISSION = re.compile(r"permissions\[([a-z][a-z_]{1,40})-(?:view|read)-all\]")
RESTRICTED = re.compile(
    "admin|role|account|user|member|group|security|system|setting|bill|auth|log|secret|"
    "password|key|permission|credential|session|private|backup|token|export|email|audit|invite",
    re.I,
)
ENCODING = "application/x-www-form-urlencoded"
_FORM_SHAPE = r"""(f, allowDetachedSubmit) => ({
 action:f.action, method:f.method, enc:f.enctype,
 plain:(!f.target || f.target==='_self') && !f.noValidate &&
   !f.querySelector('[formaction],[formmethod],[formtarget],[formenctype],[formnovalidate]') &&
   [...f.elements].every(e=>e.form===f &&
     (f.contains(e) || (allowDetachedSubmit && e.type==='submit' &&
       !e.matches('[formaction],[formmethod],[formtarget],[formenctype],[formnovalidate],[onclick]')))),
 controls:[...f.elements].map(e=>({
   name:e.name, type:e.type, value:e.value, checked:e.checked===true, disabled:e.disabled,
   shown:e.checkVisibility(), label:e.type==='checkbox'&&e.labels?.length===1?
     e.labels[0].innerText.trim().replace(/\s+/g,' '):''
 }))
})"""

# The default is containment. A setup wizard may place its single unnamed
# submitter outside the form, still bound to that exact HTML form owner.
SHAPE = "f => (" + _FORM_SHAPE + ")(f, false)"
SETUP_SHAPE = "f => (" + _FORM_SHAPE + ")(f, true)"


def _matches(permit, req):
    if permit.get("matrix"):
        from .matrix_fixture import authorize

        try:
            return authorize(permit, req)
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
            return False
    return matches(req, ENCODING, permit["pairs"])


def authorizes(permit, req):
    """Called by the Playwright route handler, never after the request has left."""
    if (
        not permit
        or permit["sent"]
        or req.method != "POST"
        or req.url != permit["url"]
        or req.frame != permit["frame"]
        or req.resource_type != "document"
        or req.redirected_from is not None
        or not _matches(permit, req)
    ):
        return False
    permit["sent"] = True
    return True


def claims(report):
    refs = {r["id"]: r for r in report.get("obligations", [])}
    result = []
    for bp in report.get("blueprints", []):
        flow = bp["flow"]
        if not bp.get("refs") or not set(bp["refs"]) <= refs.keys():
            continue
        evidence = [refs[key]["text"] for key in bp["refs"]]
        if not (
            len(set(flow.get("roles", []))) >= 2
            or re.search(
                r"(?i)\b(?:roles?|permissions?|read.only|access|viewers?|members?|granted|denied)\b|角色|权限|授权|只读",
                "\n".join(evidence),
            )
        ):
            continue
        if all(safe(v) for v in (*evidence, flow["title"], flow["expected"])):
            result.append(
                dict(
                    blueprint=bp["id"],
                    refs=bp["refs"],
                    title=flow["title"],
                    expected=flow["expected"],
                    basis=evidence,
                )
            )
    return result


def plan(form, url, group=False):
    """Recognize a minimal new-object form. No hidden authority or extra fields."""
    require(
        form["method"] == "post"
        and form["enc"] == ENCODING
        and form["plain"]
        and form["action"] == url
        and NAV.fullmatch(urlsplit(url).path)
        and NEW.search(urlsplit(url).path)
        and bool(GROUP.search(urlsplit(url).path)) == group,
        "未识别为同页新建表单",
    )
    fields, readers, powers, submit, tokens, off = {}, [], [], 0, [], False
    for x in form["controls"]:
        k, t, v = x["name"], x["type"], x["value"]
        require(not x["disabled"] and not x["checked"], "存在默认激活或不可用控件")
        if not k:
            if t == "submit" and x["shown"]:
                submit += 1
            elif t == "checkbox" and not group and MAIL.fullmatch(x["label"]):
                require(not off, "存在多组通知开关")
                off = True
            else:
                require(t == "button", "存在未命名的其他表单控件")
            continue
        require(k not in fields, "存在同名控件")
        fields[k] = t
        if t == "hidden" and k in HIDDEN - {"reload"}:
            require(bool(v), "缺少表单令牌")
            tokens.append(k)
        elif group:
            if k in {"display_name", "name", "description"}:
                require(
                    t in ("text", "textarea") and x["shown"] and not v, "新建名称不为空"
                )
            else:
                require(
                    t == "checkbox"
                    and (
                        k == "mfa_enforced"
                        or re.fullmatch(r"permissions\[[a-zA-Z0-9_-]+\]", k)
                    ),
                    "未知权限字段",
                )
                m = READ_PERMISSION.fullmatch(k)
                if (
                    m
                    and v in ("true", "1", "on")
                    and x["shown"]
                    and not RESTRICTED.search(m[1])
                ):
                    powers.append(k)
        elif k in {"name", "username", "email", "external_auth_id"}:
            require(
                (t == "text" or t == "email" and k == "email")
                and not v
                and (x["shown"] or k == "external_auth_id"),
                "身份字段并非空白",
            )
        elif k in {
            "password",
            "password-confirm",
            "password_confirmation",
            "password_confirm",
        }:
            require(t == "password" and x["shown"] and not v, "密码控件未启用")
        elif k in {"language", "locale"}:
            require(
                t == "select-one"
                and re.fullmatch(r"[A-Za-z]{2,3}(?:[_-][A-Za-z]{2,5})?", v),
                "不是默认语言选项",
            )
        elif k in {"roles[0]", "groups[0]"}:
            require(t == "hidden" and v == "0", "默认组非空")
        elif k in {"send_invite", "send_invitation", "send_welcome_email"}:
            require(t == "hidden" and v in {"false", "0"}, "邮件请求值未关闭")
        else:
            m = ROLE_ID.fullmatch(k)
            require(
                m and v == m[1] and t == "checkbox" and x["shown"], "存在额外身份控件"
            )
            if READ.fullmatch(x["label"]):
                readers.append(k)
    require(len(tokens) == 1 and submit == 1, "缺少唯一的表单令牌或提交按钮")
    result = dict(path=urlsplit(url).path, fields=fields, token=tokens[0])
    if group:
        names = set(fields) & {"display_name", "name"}
        require(len(names) == 1 and powers, "无可验证的读取权限")
        return dict(result, name=names.pop(), permissions=sorted(powers))
    notices = set(fields) & {"send_invite", "send_invitation", "send_welcome_email"}
    require(off and len(notices) == 1, "需要可验证的邮件关闭开关")
    require(
        {"email", "password"} <= fields.keys()
        and {"username", "name"} & fields.keys()
        and any(ROLE_ID.fullmatch(k) for k in fields)
        and sum(t == "password" for t in fields.values()) <= 2,
        "未找到普通账号必需控件",
    )
    return dict(result, notice=notices.pop(), readers=readers)


async def open_form(page, url, group):
    res = await page.goto(url, wait_until="domcontentloaded", timeout=14000)
    require(res and res.status == 200 and page.url == url, "新建入口未就绪")
    await page.wait_for_load_state("networkidle", timeout=10000)
    key = "input[name^='permission']" if group else 'input[type="password"]'
    form = page.locator("form").filter(has=page.locator(key))
    require(await form.count() == 1, "新建表单不唯一")
    if await page.locator("form:visible input[type=radio][name^=permission]").count():
        from . import matrix_fixture

        return await matrix_fixture.open_form(
            page, page.url[: -len(urlsplit(url).path)], urlsplit(url).path, group
        )
    if not group:
        toggle = form.locator("input[type=checkbox]:not([name])")
        require(
            await toggle.count() == 1
            and MAIL.fullmatch(
                await toggle.evaluate(
                    "e=>e.labels?.length===1?e.labels[0].innerText.trim().replace(/\\s+/g,' '):''"
                )
            ),
            "邀请控件不明确",
        )
        if await toggle.is_checked():
            await toggle.uncheck(timeout=3500)
        await form.locator('input[name="password"]').wait_for(
            state="visible", timeout=3500
        )
    raw = await form.evaluate(SHAPE)
    return form, raw, plan(raw, url, group)


async def inspect(page, origin, report):
    seen, queue, subjects, groups = set(), deque(["/"]), [], []
    while queue:
        entry = queue.popleft()
        if entry in seen:
            continue
        seen.add(entry)
        try:
            if NEW.search(entry):
                group = bool(GROUP.search(entry))
                _, _, view = await open_form(page, origin + entry, group)
                (groups if group else subjects).append(view)
                report.append(dict(entry=entry, state="observed", shape=digest(view)))
                continue
            res = await page.goto(
                origin + entry, wait_until="domcontentloaded", timeout=12000
            )
            if not res or res.status != 200 or not bootstrap.local(origin, page.url):
                continue
            urls = await page.locator("a[href]").evaluate_all("els=>els.map(e=>e.href)")
            links = sorted(
                {
                    urlsplit(u).path
                    for u in urls
                    if u.startswith(origin + "/") and NAV.fullmatch(u[len(origin) :])
                }
            )
            button = None
            if (
                GROUP.search(entry)
                and page.url == origin + entry
                and not any(GROUP.search(u) and NEW.search(u) for u in links)
            ):
                from . import create_buttons

                try:
                    await page.wait_for_load_state("networkidle", timeout=4500)
                    hint = await create_buttons.one(page)
                    if hint:
                        landing = await create_buttons.follow(
                            page, origin, entry, hint[1]
                        )
                        if NAV.fullmatch(landing):
                            links.append(landing)
                            button = dict(**hint[1], landing=landing)
                except Exception as exc:
                    report.append(
                        dict(entry=entry, state="unavailable", reason=reason(exc))
                    )
            report.append(
                dict(
                    entry=entry,
                    status=res.status,
                    links=links,
                    **({"create_button": button} if button else {}),
                )
            )
            queue.extend(u for u in links if u not in seen)
        except Exception as exc:  # page data is untrusted; do not log field values
            report.append(dict(entry=entry, state="unsupported", reason=reason(exc)))
    if len(subjects) == 1:
        return subjects[0], groups[0] if len(groups) == 1 else None
    return None, None


def reason(exc):
    return (
        str(exc)
        if type(exc) is ValueError and re.fullmatch(r"[\u4e00-\u9fff]+", str(exc))
        else type(exc).__name__
    )


def options(subject, group, references):
    result = []
    if not subject:
        return result
    base = dict(
        kind="local_member",
        method="POST",
        path=subject["path"],
        shape=digest(subject),
        invite=False,
        source="seed_admin",
    )
    if group:
        for key in group["permissions"]:
            entity = READ_PERMISSION.fullmatch(key)[1]
            refs = [
                r["blueprint"]
                for r in references
                if re.search(rf"(?i)\b{re.escape(entity)}s?\b", "\n".join(r["basis"]))
            ]
            if refs:
                result.append(
                    dict(
                        base,
                        strategy="paired_read",
                        group=group["path"],
                        group_shape=digest(group),
                        permission=key,
                        refs=refs,
                        actors=["reader", "control"],
                    )
                )
    if len(subject["readers"]) == 1:
        result.append(
            dict(
                base,
                strategy="existing_reader",
                role=subject["readers"][0],
                actors=["reader"],
                refs=[r["blueprint"] for r in references],
            )
        )
    return result


def payload(raw, shape, values, item):
    """Rebuild the exact FormData locally. The caller keeps all values in RAM."""
    pairs, edits = [], {}
    for x in raw["controls"]:
        k = x["name"]
        if not k or x["type"] == "checkbox" and k != item:
            continue
        if (
            k in {"name", "username", "display_name", "email"}
            or x["type"] == "password"
        ):
            val = values[
                "email"
                if k == "email"
                else "password"
                if x["type"] == "password"
                else "name"
            ]
            edits[k] = val
        else:
            val = x["value"]
        pairs.append([k, val])
    require(
        not item
        or [k for k, _ in pairs].count(item) == 1
        and shape["fields"][item] == "checkbox",
        "没有找到指定的权限控件",
    )
    return pairs, edits


async def submit(sb, page, network, form, raw, shape, values, item, receipt):
    url = sb.origin + shape["path"]
    pairs, edits = payload(raw, shape, values, item)
    for k, v in edits.items():
        await form.locator(f'[name="{k}"]').fill(v, timeout=3500)
    if item:
        await form.locator(f'[name="{item}"]').check(timeout=3500)
    require(
        await form.evaluate("f=>[...new FormData(f)]") == pairs and page.url == url,
        "提交字段与批准的控件不一致",
    )
    require(
        await asyncio.to_thread(artisan_identity._owned, sb, verified_seed=True),
        "无法复核隔离实例归属",
    )
    permit = dict(url=url, frame=page.main_frame, pairs=pairs, sent=False)
    network["permit"] = permit
    receipt.update(
        path=shape["path"],
        shape=digest(shape),
        fields=[k for k, _ in pairs],
        choice=item,
        marker=digest(values["name"]),
    )
    try:
        async with page.expect_response(
            lambda r: r.request.method == "POST" and r.url == url, timeout=10000
        ) as linked:
            await form.locator("[type=submit],button:not([type])").click(timeout=6000)
        response = await linked.value
        receipt.update(status=response.status)
        if shape.get("notice"):
            receipt["invite"] = False
        require(
            response.status in (200, 201, 302, 303) and permit["sent"],
            "新建表单未返回成功响应",
        )
        await page.wait_for_load_state("domcontentloaded", timeout=7000)
    finally:
        receipt["sent"] = permit["sent"]
        network.pop("permit", None)


async def authenticate(browser, sb, values, receipt, *, entry=None):
    steps = [
        r
        for r in sb.info["onboarding"]["steps"]
        if r["operation"] == "login" and r["completed"]
    ]
    if entry is not None:
        steps = [entry]
    require(len(steps) == 1, "缺少已核验的登录入口")
    login = steps[0]["path"], steps[0]["definition"]
    ctx = await browser.new_context(service_workers="block", accept_downloads=False)
    evidence = receipt["login"] = {"steps": [], "requests": {}, "denied": 0}
    try:
        network = dict(
            phase="inspect",
            provisioned=True,
            prefer_email=True,
            entry=login[0],
            artisan_form=login,
        )
        page = await bootstrap.connect(ctx, sb.origin, evidence, network)
        status = await bootstrap.drive(page, sb.origin, values, evidence, network)
        evidence["result"] = status
        require(
            status == "candidate"
            and sum(
                r["operation"] == "login" and r["completed"] for r in evidence["steps"]
            )
            == 1,
            "普通成员登录未确认",
        )
        jar = await bootstrap.verify(
            browser,
            ctx,
            sb.origin,
            values,
            evidence,
            landing=bootstrap.landing_path(sb.origin, page.url),
            check_avatar=True,
        )
        require(
            jar
            and jar.records
            and not jar.bearer
            and {"account", "avatar"}.intersection(
                evidence["comparison"][0]["signals"]
            ),
            "登录后没有新成员标识或缺少匿名对照",
        )
        return jar
    finally:
        await ctx.close()


async def execute(sb, page, network, browser, action, subject, group, row, save):
    result = row["result"] = dict(operations=[], actors=[])
    sessions = {}
    for actor in action["actors"]:
        op = {"actor": actor}
        result["operations"].append(op)
        is_pair = action["strategy"] == "paired_read"
        if is_pair:
            group_values = synthetic()
            form, raw, current = await open_form(page, sb.origin + group["path"], True)
            require(current == group, "权限组新建表单发生变化")
            op["group"] = {}
            await submit(
                sb,
                page,
                network,
                form,
                raw,
                group,
                group_values,
                action["permission"] if actor == "reader" else None,
                op["group"],
            )
            save()
        form, raw, current = await open_form(page, sb.origin + subject["path"], False)
        if is_pair:
            before, after = subject["fields"], current["fields"]
            require(
                all(after.get(k) == v for k, v in before.items())
                and all(ROLE_ID.fullmatch(k) for k in after.keys() - before.keys())
                and current["readers"] == subject["readers"],
                "权限组以外的字段发生变化",
            )
            fresh = [
                x["name"]
                for x in raw["controls"]
                if x["label"] == group_values["name"]
                and ROLE_ID.fullmatch(x["name"])
                and x["name"] not in before
            ]
            require(
                len(fresh) == 1
                and fresh[0] not in {r.get("choice") for r in result["operations"]},
                "新权限组未在成员表单中唯一读回",
            )
            role = fresh[0]
            op["link"] = dict(
                role=role, label=digest(group_values["name"]), shape=current
            )
        else:
            require(current == subject, "成员新建表单发生变化")
            role = action["role"]
        values = synthetic()
        await submit(sb, page, network, form, raw, current, values, role, op)
        save()
        jar = await authenticate(browser, sb, values, op)
        require(
            jar.records
            not in [s.records for s in (*sb.sessions.values(), *sessions.values())],
            "会话未隔离",
        )
        sessions[actor] = jar
        result["actors"].append(actor)
        save()
    return sessions


async def prepare(sb, report, model, save):
    setup = sb.info.get("onboarding") or {}
    if (
        setup.get("actor") != "seed_admin"
        or setup.get("state") != "verified"
        or set(sb.sessions) != {"seed_admin"}
    ):
        return
    audit, row = {}, None
    try:
        refs = claims(report)
        if not refs or not await asyncio.to_thread(
            artisan_identity._owned, sb, verified_seed=True
        ):
            return
        from playwright.async_api import async_playwright

        audit = sb.info["member_setup"] = dict(
            version=1, state="discovering", navigation=[]
        )
        async with asyncio.timeout(100) as timer, async_playwright() as driver:
            browser = await driver.chromium.launch(
                args=[
                    "--no-proxy-server",
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ]
            )
            try:
                ctx = await browser.new_context(
                    service_workers="block", accept_downloads=False
                )
                await ctx.add_cookies(list(sb.sessions["seed_admin"].records))
                network = {"phase": "fixture"}
                log = audit["transport"] = {"denied": 0, "requests": {}}
                page = await bootstrap.connect(ctx, sb.origin, log, network)
                subject, group = await inspect(page, sb.origin, audit["navigation"])
                login = {}
                if (subject or {}).get("protocol") == "permission_matrix" or (
                    group or {}
                ).get("protocol") == "permission_matrix":
                    from . import matrix_fixture

                    actions, refs = matrix_fixture.grounding(
                        report, refs, subject, group
                    )
                    if actions:
                        login["login"] = await matrix_fixture.login_entry(browser, sb)
                        deltas = {q["blueprint"]: q for q in refs}
                        require(len(deltas) == len(refs), "重复身份参照")
                else:
                    actions = options(subject, group, refs)
                if not actions:
                    audit.update(
                        state="unsupported",
                        reason="没有与需求匹配且可关闭通知的新建表单",
                    )
                    return
                observed = dict(
                    snapshot=sb.info["snapshot"],
                    actor="seed_admin",
                    claims=refs,
                    subject=subject,
                    group=group,
                    navigation=audit["navigation"],
                    **login,
                )
                history = sb.info.setdefault("recovery", [])
                audit.update(state="planning")
                # A model attempt has its own deadline. Slow responses must not consume
                # the browser budget for preparing and proving both new identities.
                timer.reschedule(None)
                if login:
                    from . import role_preflight
                    # Separate read-only contexts have bounded individual waits.
                    # A missing form is an observation, never an instruction to
                    # cancel other candidate roles or unrelated checks.
                    observed["surfaces"] = await role_preflight.observe(
                        browser, sb, actions, save
                    )
                    audit["preflight"] = digest(observed["surfaces"])
                choice = await recovery.choose(model, history, observed, actions, save)
                timer.reschedule(asyncio.get_running_loop().time() + 120)
                row = history[-1]
                audit.update(call=row["call"], state=row["state"])
                if not choice:
                    return
                apply = matrix_fixture.execute if login else execute
                sessions = await apply(
                    sb, page, network, browser, choice, subject, group, row, save
                )
            finally:
                await browser.close()
        # Publish the entire pair or none of it; a partial role preparation must
        # not change the business actors for the rest of the job.
        receipt = dict(
            source="seed_admin",
            mode=choice["strategy"],
            actors=list(sessions),
            read=choice.get("permission"),
            references=choice["refs"],
            binding=digest(row["result"]),
        )
        sb.info.setdefault("state", {})["roles"] = [*sb.sessions, *sessions]
        sb.sessions.update(sessions)
        report["test_identities"] = receipt
        audit["state"] = row["state"] = "provisioned"
    except Exception as exc:
        # Preserve completed login evidence and do not repeat a possibly sent POST.
        if audit:
            status = "unconfirmed" if row and row.get("result") else "blocked"
            audit.update(state=status, reason=reason(exc))
            if row and row["state"] == "selected":
                row.update(state=status, error=audit["reason"])
    finally:
        if audit:
            save()
