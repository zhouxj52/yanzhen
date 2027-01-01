"""First account in a newly migrated disposable deployment. Never reuse a write permit."""

from __future__ import annotations

import asyncio
import hashlib
import re

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from . import bootstrap
from .formats import require


def local_landing(box, path, location):
    """Narrow exception for a same-origin installation redirect, never generic exploration."""
    if not re.fullmatch(r"/(?:[a-z]{2}(?:-[A-Z]{2})?/)?install(?:ation)?/?", path):
        return False
    if (
        not re.fullmatch(r"http://127\.0\.0\.1:\d+", box.origin or "")
        or location not in {path, box.origin + path}
        or (getattr(box, "info", None) or {}).get("environment") != "isolated"
        or not getattr(box, "pending_overlay", None)
        or not box.primary
        or box.primary[0] != "application"
    ):
        return False
    php = box.info.get("php_initialization") or {}
    flask = box.info.get("flask_initialization") or {}
    return bool(
        php.get("state") == "pending"
        and (php.get("profile") or {}).get("mode") == "isolated_new_database"
        and php["profile"].get("kind") == "artisan_migrate"
        or flask.get("isolation") == "fresh"
        and flask.get("network") == "internal"
        and flask.get("state") == "initializing"
        and type(flask.get("before")) is int
        and flask.get("before") == 0
    )


# Identify a *single* form on an empty instance. Account provisioning must not
# depend on any product name, CSS id or translated field value.
ENTRY = re.compile(
    r"/(?:[a-z]{2}(?:-[A-Z]{2})?/)?(?:install(?:ation)?|setup|bootstrap|first[-_]?run|initialize)/?"
)
TITLE = re.compile(
    r"(?i)^(?:(?:create|set up) (?:the |an? )?)?(?:initial |first )?(?:admin(?:istrator)?|superuser) (?:account|user)$|^(?:创建|设置)?(?:初始|首个)?管理员(?:账号|账户)$"
)
CTA = re.compile(
    r"(?i)finish|complete(?: installation| setup)?|create (?:admin(?:istrator)? )?account|完成(?:安装)?|创建管理员"
)
FIXED = {
    "username": "account",
    "user_name": "account",
    "login": "account",
    "email": "email",
    "email_address": "email",
    "name": "name",
    "first_name": "first",
    "last_name": "last",
    "full_name": "name",
    "affiliation": "organisation",
    "company": "organisation",
    "organization": "organisation",
    "organisation": "organisation",
    "password": "password",
    "password_confirm": "repeat",
    "confirm_password": "repeat",
    "password_confirmation": "repeat",
    "repeat_password": "repeat",
}
OPTIONAL = {
    "enable_tracking",
    "tracking",
    "send_usage_data",
    "telemetry",
    "allow_telemetry",
    "enable_telemetry",
}
DORMANT = {"contact_email", "contact_name"}
TOKENS = {"csrf_token", "_csrf", "_token", "csrfmiddlewaretoken", "authenticity_token"}
FORBID = re.compile(
    r"(?i)\b(accept (?:the )?(?:terms|license)|agree to|pay now|reinstall|overwrite|permanent(?:ly)? delete|invite users?|send invitation|verify (?:your )?email|send (?:an? )?(?:verification|welcome) (?:link|email)|reset|upgrade now)\b|接受条款|注册协议|发送邮件|邀请用户|删除数据"
)
TRANSITION = "initial_account"


def eligible(sb):
    env = sb.info
    init = env.get("flask_initialization") or {}
    base = env.get("flask_origin") or {}
    landing = (env.get("readiness_history") or [{}])[-1].get("landing") or {}
    return bool(
        ENTRY.fullmatch(landing.get("path", ""))
        and landing.get("status") == 200
        and env.get("environment") == "isolated"
        and env.get("ready")
        and not sb.sessions
        and sb.origin in MANAGED_ORIGINS
        and re.fullmatch(r"http://127\.0\.0\.1:\d+", sb.origin or "")
        and sb.primary == ("application", 8000)
        and not sb.library
        and not sb.fixture
        and init.get("state") == "ready"
        and init.get("network") == "internal"
        and init.get("isolation") == "fresh"
        and init.get("before") == 0
        and init.get("after", 0) > 0
        and init.get("container") == sb.services.get("application")
        and init.get("database") == sb.services.get("database")
        and base.get("state") == "issued"
        and base.get("plan") == init.get("plan")
        and base.get("lease_sha256")
        == hashlib.sha256((sb.origin + "/").encode()).hexdigest()
    )


def owns(sb):
    from .sandbox import call

    if not eligible(sb) or not sb.networks or sb.net != sb.prefix + "-internal":
        return False
    net = sb.networks[0]
    app = sb.services["application"]
    if not all(re.fullmatch("[a-f0-9]{64}", v) for v in (net, app)):
        return False
    service = call(
        "inspect",
        "--format",
        '{{.Id}} {{index .Config.Labels "yz.job"}} {{.State.Running}} {{.HostConfig.ReadonlyRootfs}} {{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}',
        app,
        check=False,
    )
    network = call(
        "network",
        "inspect",
        "--format",
        '{{.Name}} {{.Internal}} {{index .Labels "yz.job"}}',
        net,
        check=False,
    )
    return (
        service == f"{app} {sb.prefix} true true {net}"
        and network == f"{sb.net} true {sb.prefix}"
    )


def fields(raw, values=None):
    require(
        raw["plain"]
        and raw["method"] == "post"
        and raw["enc"] == "application/x-www-form-urlencoded",
        "初始表单不能确认提交方式",
    )
    roles = {}
    skip = {}
    expected = {}
    indexes = {}
    submit = None
    for i, field in enumerate(raw["controls"]):
        key = field["name"]
        typ = field["type"]
        value = field["value"]
        require(key not in expected and key not in skip, "重复字段无法确认")
        if typ == "submit":
            require(
                submit is None and not key and field["shown"] and not field["disabled"],
                "初始表单缺少唯一提交按钮",
            )
            submit = i
            continue
        if typ == "checkbox" and key in OPTIONAL:
            require(
                not field["checked"] and not field["required"] and field["shown"],
                "已有勾选或必选的外部选项",
            )
            skip[key] = "unchecked"
            continue
        if field["disabled"]:
            require(
                key in DORMANT and not value and typ in {"text", "email"},
                "未识别的停用字段",
            )
            skip[key] = "disabled"
            continue
        if typ == "hidden":
            require(
                key in TOKENS and "csrf" not in roles and value and not field["shown"],
                "隐藏字段不明确",
            )
            roles["csrf"] = key
            expected[key] = value
            continue
        role = FIXED.get(key)
        require(
            role
            and field["shown"]
            and role not in roles
            and (
                typ == "password"
                if role in {"password", "repeat"}
                else typ == "email"
                if role == "email"
                else typ == "text"
            ),
            "存在额外字段或身份冲突",
        )
        require(value == (values[role] if values else ""), "表单已有值或被重新填写")
        roles[role] = key
        expected[key] = value
        indexes[i] = role
    require(
        {"csrf", "password", "repeat", "email"} <= set(roles)
        and submit is not None
        and ("first" in roles) == ("last" in roles)
        and not ("name" in roles and "first" in roles)
        and set(roles) & {"first", "name", "account"}
        and (not set(skip) & DORMANT or set(skip) & OPTIONAL),
        "身份、密码确认或可选项不完整",
    )
    return {"bindings": roles, "omitted": skip, "submit": submit}, indexes, expected


async def inspect_form(page, origin, path, values=None):
    from .role_fixture import SETUP_SHAPE

    require(
        page.url == origin + path and ENTRY.fullmatch(path) and len(page.frames) == 1,
        "安装页发生变化",
    )
    require(await page.locator("form").count() == 1, "需要唯一安装表单")
    form = page.locator("form")
    body = await page.locator("body").inner_text()
    headers = await page.locator(
        "h1:visible,h2:visible,h3:visible,legend:visible,[role=heading]:visible"
    ).all_inner_texts()
    evidence = [s for s in headers if TITLE.fullmatch(" ".join(s.split()))]
    require(
        len(evidence) == 1
        and not FORBID.search(body)
        and not bootstrap.CHALLENGE.search(body),
        "初始身份或交互条件不明确",
    )
    raw = await form.evaluate(SETUP_SHAPE)
    require(raw["action"] == page.url, "不允许提交到其他入口")
    required = await form.evaluate("f=>[...f.elements].map(e=>!!e.required)")
    for el, flag in zip(raw["controls"], required, strict=True):
        el["required"] = flag
    schema, indexes, expected = fields(raw, values)
    buttons = page.locator(
        "button[type=submit]:visible,input[type=submit]:visible,form button:not([type]):visible"
    )
    require(
        await buttons.count() == 1
        and await buttons.first.evaluate(
            """(b,f)=>b.form===f && !b.matches('[onclick],[formaction],[formmethod],[formtarget],[formnovalidate],[formenctype]')""",
            await form.element_handle(),
        ),
        "提交入口不唯一",
    )
    title = await buttons.first.evaluate("(b)=>(b.innerText||b.value||'').trim()")
    require(CTA.fullmatch(title), "提交用途不明确")
    schema.update(heading=" ".join(evidence[0].split()), caption=title)
    return form, buttons.first, schema, indexes, expected


async def prepare(sb, model, save):
    """A claimed setup page never falls through to unprivileged registration."""
    if not eligible(sb):
        return False
    from playwright.async_api import async_playwright

    from .fixtures import synthetic
    from .recovery import choose

    env = sb.info
    if "initial_account" in env or "onboarding" in env:
        return True
    path = env["readiness_history"][-1]["landing"]["path"]
    state = env["initial_account"] = {"version": 1, "state": "inspecting", "path": path}
    log = env["onboarding"] = {
        "version": 1,
        "method": TRANSITION,
        "state": "inspecting",
        "steps": [],
        "denied": 0,
        "requests": {},
    }
    network = {"phase": "fixture"}
    selected = None
    try:
        require(await asyncio.to_thread(owns, sb), "未核实临时实例所有权")
        async with async_playwright() as driver:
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
                page = await bootstrap.connect(ctx, sb.origin, log, network)
                response = await page.goto(
                    sb.origin + "/", wait_until="domcontentloaded", timeout=25000
                )
                require(response and response.status == 200, "初始入口未就绪")
                text = await bootstrap.read_page(page)
                form, button, schema, ids, expected = await inspect_form(
                    page, sb.origin, path
                )
                before = digest(text)
                action = {
                    "kind": TRANSITION,
                    "protocol": 1,
                    "method": "POST",
                    "path": path,
                    "identity": "seed_admin",
                    "schema": schema,
                    "external": False,
                    "attempts": 1,
                }
                observed = {
                    "snapshot": env["snapshot"],
                    "view_sha256": before,
                    "application": env["flask_initialization"]["container"],
                    "plan": env["flask_initialization"]["plan"],
                    "database": "fresh",
                    "status": 200,
                }
                history = env.setdefault("recovery", [])
                state.update(state="awaiting", before=before, action=digest(action))
                if not await choose(model, history, observed, [action], save):
                    state["state"] = log["state"] = "not_selected"
                    return True
                selected = history[-1]
                require(
                    await asyncio.to_thread(owns, sb)
                    and before == digest(await page.locator("body").inner_text()),
                    "授权后页面发生变化",
                )
                form, button, current, controls, secrets = await inspect_form(
                    page, sb.origin, path
                )
                require(
                    (current, controls, secrets) == (schema, ids, expected),
                    "授权后表单发生变化",
                )
                values = synthetic()
                values.update(
                    first=values["account"],
                    last="Tester",
                    organisation="Quality Assurance",
                    repeat=values["password"],
                    email=values["account"] + "@example.org",
                )
                for i, role in ids.items():
                    field = await form.evaluate_handle("(f,n)=>f.elements[n]", i)
                    await field.as_element().fill(values[role])
                form, button, current, controls, posted = await inspect_form(
                    page, sb.origin, path, values
                )
                csrf = schema["bindings"]["csrf"]
                require(
                    current == schema
                    and ids == controls
                    and posted[csrf] == expected[csrf]
                    and await form.evaluate(
                        "f=>[...f.elements].every(e=>!e.willValidate||e.validity.valid)"
                    ),
                    "提交前表单校验失败",
                )
                permit = {"url": page.url, "frame": page.main_frame, "fields": posted}
                state.update(state="dispatching", owned=True)
                log["state"] = "dispatching"
                selected["state"] = "unconfirmed"
                save()
                network.update(phase="first_run", setup_form=permit)
                try:
                    await button.click(timeout=15000)
                    sent = permit.get("sent")
                    require(sent, "提交未发送")
                    reply = await asyncio.wait_for(sent.response(), 10)
                    require(reply is not None, "未取得提交响应")
                    state["submission"] = {
                        "path": path,
                        "method": "POST",
                        "count": 1,
                        "status": reply.status,
                    }
                    require(200 <= reply.status < 400, "提交未获确认")
                finally:
                    network.pop("setup_form", None)
                    network["phase"] = "fixture"
                await page.wait_for_load_state("domcontentloaded", timeout=16000)
                require(bootstrap.local(sb.origin, page.url), "非同源回执")
                landing = bootstrap.landing_path(sb.origin, page.url)
                log["steps"].append(
                    {
                        "path": path,
                        "operation": "account",
                        "before": before,
                        "completed": True,
                        "submission": state["submission"],
                    }
                )
                require(landing != path, "提交后仍在安装入口")
                jar = await bootstrap.verify(
                    browser,
                    ctx,
                    sb.origin,
                    values,
                    log,
                    landing=landing,
                    read_only=True,
                )
                require(
                    jar and jar.records and not jar.bearer, "未核对独立会话与匿名会话"
                )
                sb.sessions["seed_admin"] = jar
                env.setdefault("state", {"framework": "web", "paths": []})["roles"] = (
                    list(sb.sessions)
                )
                log.update(state="verified", actor="seed_admin")
                state.update(state="verified", comparison=digest(log["comparison"]))
                selected.update(state="selected", result=digest(state))
                save()
            finally:
                await browser.close()
    except Exception as error:  # noqa: BLE001 - preserve uncertain submissions without replay
        reason = type(error).__name__
        if state["state"] == "verified":
            log["cleanup_error"] = reason
        else:
            state.update(
                state="unconfirmed" if state["state"] == "dispatching" else "blocked",
                error=reason,
            )
            log.update(state=state["state"], error=reason)
            if selected:
                selected.update(
                    state=state["state"], error=reason, result=digest(state)
                )
    finally:
        if state["state"] != "verified":
            sb.issues.append(
                "首次管理员创建未核实，未授权后续身份操作。状态 " + state["state"]
            )
        save()
    return True
