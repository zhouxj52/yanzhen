"""First-run state for an empty, isolated service. Never a business assertion.

Only job-owned synthetic identities are created via declared initialization or first-run
forms. Browser session credentials are discarded with the isolated job.
"""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import unquote, urljoin, urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.sessions import BrowserSession
from ..verifyagent.schema import Target, digest
from ..verifyagent.security import TargetPolicy
from .formats import require


START = re.compile(
    r"(?i)\b(?:installation|first[- ]?run|initial setup|set up (?:your|the)|create (?:the )?(?:first|initial|admin)|setup wizard|database configuration)\b|首次安装|初始设置|配置数据库"
)
PASSWORD_CHOICE = re.compile(
    r"^\s*(?:(?:log in|sign in|continue) (?:using|with) (?:a |your )?password|use (?:a |your )?password(?: instead)?|使用密码登录|密码登录)\s*$",
    re.I,
)
SIGN_IN = re.compile(r"^\s*(?:sign[ -]?in|log[ -]?in|登录|登陆)\s*$", re.I)
JOIN = re.compile(
    r"^\s*(?:get started|try now|sign up|sign ?up for free|register|create (?:an? |new |your )?account|注册|创建账号|开始使用)\s*[→›]?\s*$",
    re.I,
)
NEXT = re.compile(
    r"^\s*(?:(?:go to )?(?:the )?next(?: step)?|complete installation|finish (?:installation|setup)|continue|下一步|完成安装|继续)\s*$",
    re.I,
)
AUTH = re.compile(
    r"(?i)\b(?:log[\s-]?in|sign[\s-]?in|login|sign up|register|create (?:an? |your |new |the )?(?:admin )?account|installation|setup)\b|登录|注册|初始化|创建账号"
)
DANGEROUS = re.compile(
    r"(?i)(?:payments?|checkout|billing|delete|reset|recovery|invite|newsletter|subscribe|oauth|openid|saml|forgot|forgotten|join.team|connect.account|send.code|charge|delete|transfer|支付|找回|重置|发送|邀请|订阅|删除)"
)
CHALLENGE = re.compile(
    r"(?i)(?:captcha|altcha|verification code|one.time (?:code|password)|verify your email|check your inbox|two.factor|otp\b|验证码|邮箱验证|邮件激活)"
)
AUTH_PATH = re.compile(
    r"(?i)/(?:[^/]+/)*(?:setup(?:[-_]\w+)?|install(?:ation)?|sign[-_]?(?:up|in)|register|log[-_]?in(?:[-_]check)?|signup|auth)(?:\.php)?/?$"
)
SESSION = re.compile(
    r"\b(?:log[\s-]?out|sign[\s-]?out|my account|account settings)\b|退出登录|注销",
    re.I,
)
DENY_PATH = re.compile(
    r"(?i)(?:^|/)(?:delete|remove|billing|payment|checkout|export|import|reset|forgot|invite|unsubscribe|purge|destroy|terminate)(?:[-/_.]|$)"
)
MUTATION = re.compile(
    r"(?i)(?:^|[./_-])(?:setup|install|auth|login|signin|signup|sign-in|sign-up|register|createuser|session|authenticate|access[-_]tokens?|bootstrap|socket\.io)(?:[./_-]|$)"
)
KIND = re.compile(
    r"(?i)^(?:emailorusername|usernameoremail|loginid|accountname)\s*$|(?:^|[^a-z])(?:user(?:name)?|account|login|e-?mail|nickname|name)(?:$|[^a-z])|用户名|账户|邮箱"
)
FORM_JS = """form => [...form.querySelectorAll('input,textarea,select')].map((x,n)=>({
    n,type:x.type,name:[x.name,x.id,x.placeholder,x.autocomplete,...(x.labels||[])].map(v=>typeof v==='string'?v:
      x.type!=='password'?v?.innerText:(()=>{
        const l=v.cloneNode(true);
        l.querySelectorAll('a,button').forEach(el=>el.remove());
        return l.textContent
      })()).join(' '),
    visible:!!(x.getClientRects().length && getComputedStyle(x).visibility!='hidden'),
    required:x.required,disabled:x.disabled,empty:!x.value,checked:x.checked,
    choices:x.tagName==='SELECT'?[...x.options].map(o=>o.value):x.type==='radio'?[x.value]:[]
}))"""


RETURN_KEY = re.compile(
    r"(?:next|continue|return(?:_?url|_?to)?|redirect(?:_?url|_?to)?)",
    re.IGNORECASE | re.ASCII,
)


def _local_query(parsed):
    """A login continuation may encode slashes, never another URL or query."""
    if not AUTH_PATH.fullmatch(parsed.path):
        return not re.search(r"%2f", parsed.query, re.IGNORECASE)
    params = [field.partition("=") for field in parsed.query.split("&")]
    returns = [field for field in params if RETURN_KEY.fullmatch(unquote(field[0]))]
    if not returns:
        return not re.search(r"%2f", parsed.query, re.IGNORECASE)
    if len(returns) != 1 or parsed.fragment:
        return False
    seen = set()
    for key, sep, value in params:
        if not sep or not re.fullmatch(r"[A-Za-z0-9_.~-]+", key) or key.lower() in seen:
            return False
        seen.add(key.lower())
        if not RETURN_KEY.fullmatch(key):
            if not re.fullmatch(r"[A-Za-z0-9_.~-]*", value):
                return False
            continue
        target = unquote(value)
        if (
            not re.fullmatch(r"/[\w./~-]*", target)
            or "//" in target
            or any(part in (".", "..") for part in target.split("/"))
            or DENY_PATH.search(target)
            or DANGEROUS.search(target)
        ):
            return False
    return True


def local(origin, url):
    if re.search(
        r"[\x00-\x20\x7f\\]|%(?:25|5c|2e|[01][0-9a-f]|7f)|%(?![0-9a-f]{2})",
        url,
        re.IGNORECASE,
    ):
        return False
    try:
        raw = urlsplit(url)
        parsed = urlsplit(urljoin(origin + "/", url))
    except ValueError:
        return False
    return (
        parsed.scheme == "http"
        and "http://" + parsed.netloc == origin
        and parsed.hostname == "127.0.0.1"
        and parsed.username is None
        and not url.startswith("///")
        and not (raw.scheme and not raw.netloc)
        and not any(part in (".", "..") for part in raw.path.split("/"))
        and not re.search(r"%2f", parsed.path + parsed.fragment, re.IGNORECASE)
        and not DENY_PATH.search(unquote(parsed.path))
        and _local_query(parsed)
    )


def control_path(url):
    path = urlsplit(url).path
    return (
        path
        if re.fullmatch(r"/[\w./-]*", path) and not re.search(r"(?i)[\w-]{34,}", path)
        else "/"
    )


def root_sign_in(destination, labels):
    if len(labels) != 1 or DANGEROUS.search(destination + " " + labels[0]):
        return False
    if re.search(
        r"(?i)sign[-_ ]?up|register|setup|install|create|初始化|注册|创建", labels[0]
    ):
        return False
    if re.fullmatch(r"(?i)/(?:[\w-]+/)*log[-_]?in[-_]check/?",destination):
        return bool(SIGN_IN.fullmatch(labels[0].strip()))
    return bool(
        re.fullmatch(
            r"(?i)/(?:[^/]+/)*(?:log[-_]?in|sign[-_]?in|session|auth)(?:\.php)?/?",
            destination,
        )
        or (destination == "/" and SIGN_IN.fullmatch(labels[0]))
    )


def strategy(path, text, fields, *, started, created, join, root_login=False):
    """Choose only supported, visible first-run steps. Ambiguity blocks just this provider."""
    items = [
        f
        for f in fields
        if f["visible"]
        and not f["disabled"]
        and f["type"] not in ("hidden", "submit", "button", "reset")
    ]
    if any(
        f["type"] in ("file", "textarea") or CHALLENGE.search(f["name"]) for f in items
    ):
        return
    if CHALLENGE.search(text):
        return
    context = (
        START.search(text)
        or AUTH_PATH.search(path)
        or started
        or join
        or (created and root_login)
    )
    if not context:
        return
    db = [
        f
        for f in items
        if f["type"] in ("select-one", "radio")
        and any(re.fullmatch("(?i)sqlite3?", v) for v in f["choices"])
    ]
    if len(db) == 1 and (
        started or START.search(text) or re.search(r"(?i)setup|install", path)
    ):
        return "database", [(db[0], "sqlite")]
    languages = [
        f
        for f in items
        if f["type"] == "select-one"
        and re.search(r"(?i)language|locale|语言", f["name"])
    ]
    if len(items) == len(languages) == 1 and not created:
        return "language", []
    if not (AUTH.search(text) or AUTH_PATH.search(path) or started or join):
        return
    passwords = [f for f in items if f["type"] == "password"]
    if not 1 <= len(passwords) <= 2:
        return
    if any(
        DANGEROUS.search(f["name"])
        or f["type"] == "checkbox"
        and f["required"]
        and not f["checked"]
        for f in items
    ):
        return
    setup_fields = started and any(
        f["type"] == "select-one"
        and "form" in f["choices"]
        and re.search("(?i)auth|login", f["name"])
        for f in items
    )
    signup = bool(
        len(passwords) == 2
        or join
        or setup_fields
        or re.search(
            r"(?i)sign[-_ ]?up|register|setup|install|create .{0,16}account|初始化|注册|创建账号",
            path + " " + text,
        )
    )
    # Many sign-in forms contain a link offering registration. A password
    # field on a sign-in URL plus link text is not itself an account form.
    if (not created and not join and len(passwords) == 1
            and re.search(r"(?i)/(?:log[-_]?in|sign[-_]?in)(?:\.php)?/?$", path)):
        return
    if not signup and not created:
        return
    if created and len(passwords) > 1:
        return
    values = []
    names = set()
    for field in items:
        kind = field["type"]
        if kind == "password":
            values.append((field, "password"))
        elif (kind == "text" and started and not created
              and re.search(r"(?i)(?:^|[^a-z])(?:site[ _-]?(?:name|title)|title)(?:$|[^a-z])", field["name"])):
            # Never reuse the actor marker in public site metadata.
            values.append((field, "site"))
        elif (
            kind == "text"
            and started
            and not created
            and re.search(
                r"(?i)(?:^|[^a-z])(?:full[_-]?name|display[_-]?name|(?:first|last)[ _-]?name)(?:$|[^a-z])",
                field["name"],
            )
        ):
            values.append((field, "name"))
        elif (
            kind == "text"
            and started
            and not created
            and re.search(
                r"(?i)(?:^|[^a-z])(?:superuser|admin[_-]?user)(?:$|[^a-z])",
                field["name"],
            )
        ):
            if "account" in names:
                return
            names.add("account")
            values.append((field, "account"))
        elif kind in ("text", "email") and (
            kind == "email" or KIND.search(field["name"])
        ):
            label = (
                "email"
                if kind == "email"
                or (
                    re.search(r"(?i)e.?mail|邮箱", field["name"])
                    and not re.search("(?i)user", field["name"])
                )
                else "account"
            )
            if label in names:
                return
            names.add(label)
            values.append((field, label))
        elif (
            kind == "select-one"
            and "form" in field["choices"]
            and re.search(r"(?i)auth|login", field["name"])
        ):
            values.append((field, "form"))
        elif field["required"] and field["empty"]:
            return
    if names:
        return ("login" if created else "account"), values


async def read_page(page, limit=3500):
    try:
        await page.wait_for_function(
            """() => document.body &&
           (document.querySelector('form,input[type=password],a[href]') || document.body.innerText.trim().length>15)""",
            timeout=limit,
        )
    except Exception:
        pass
    await page.wait_for_timeout(220)
    return await page.locator("body").inner_text(timeout=3000)


async def link(page, pattern, origin):
    controls = page.get_by_role("link", name=pattern)
    candidates = {}
    for i in range(await controls.count()):
        elem = controls.nth(i)
        if not await elem.is_visible():
            continue
        ref = await elem.get_attribute("href")
        if not ref:
            continue
        href = urljoin(page.url, ref)
        if local(origin, href) and not DANGEROUS.search(href) and href != page.url:
            candidates[href] = elem
    if len(candidates) == 1:
        return next(iter(candidates.values()))


async def connect(ctx, origin, evidence, network):
    target = Target(
        name="临时隔离部署", base_url=origin + "/", authorized=True, environment="test"
    )
    policy = TargetPolicy(target)

    async def gate(route):
        req = route.request
        try:
            policy.validate(req.url)
            require(local(origin, req.url), "非当前实例")
            if "replay_registration" in network and req.method not in {"GET", "OPTIONS", "HEAD"}:
                from .peer import authorize_once

                from .rpc_observation import handshake,permit
                context=network.get("continuity")
                if context and req.frame==page.main_frame and (read := permit(req,origin,context["reads"],"peer")):
                    evidence.setdefault("reads",[]).append(read)
                elif (context and context.get("signed_out") and req.frame == page.main_frame
                      and not network.get("member") and network.get("phase") in {"inspect", "confirm"}
                      and not network.get("issued") and not network.get("public_session")
                      and (shape := handshake(req, origin))
                      and context["start"] == dict(shape, actor="member")
                      and "authorization" not in req.headers
                      and not ({"cookie", "authorization", "proxy-authorization"} & set(await req.all_headers()))
                      and not await ctx.cookies()
                      and not network.get("public_session") and not network.get("member")
                      and network.get("phase") in {"inspect","confirm"} and not network.get("issued")):
                    # A fresh, empty context must be able to receive the site's
                    # own signed-out response. A network error is not equivalent.
                    network["public_session"] = req
                    evidence.setdefault("public_starts", []).append(
                        dict(shape, phase=network["phase"], anonymous=True)
                    )
                elif (context and req.frame==page.main_frame and network.get("phase")=="confirm"
                      and network.get("member") and not context["used"] and (shape:=handshake(req,origin))
                      and context["start"]==dict(shape,actor="member")):
                    context["used"]=True
                    evidence["session_start"]=shape
                else:
                    authorize_once(network, req)
            elif network.get("phase") == "first_run" and req.method not in {"GET", "OPTIONS", "HEAD"}:
                from .preferences import authorizes
                permit = network.get("setup_form")
                require(permit and req.redirected_from is None and authorizes(permit, req),
                        "安装表单与批准操作不一致或重复提交")
            elif network.get("phase") == "fixture" and req.method not in {"GET","OPTIONS","HEAD"}:
                from .role_fixture import authorizes
                require(authorizes(network.get("permit"), req), "新建表单与批准的操作不一致或已提交")
            elif network.get("phase")=="preferences" and req.method not in {"GET","OPTIONS","HEAD"}:
                from .preferences import authorizes
                permit=network.get("preference_form")
                require(permit and authorizes(permit,req),"偏好表单未批准或已提交")
            elif req.method not in {"GET", "OPTIONS", "HEAD"}:
                path = control_path(req.url)
                setup = network.get("phase") in {
                    "account",
                    "login",
                    "database",
                    "language",
                }
                same_form = (
                    path == network.get("form") and req.resource_type == "document"
                )
                rpc = bool(MUTATION.search(path)) or (
                    setup and path == "/" and req.resource_type == "document"
                )
                # Initial handshake for self-hosted SPAs only. No open-ended browser actions.
                read_only_rpc = bool(
                    re.search(
                        r"(?i)(?:^|/|\.)(?:(?:batch)?get(?:instance|profile|session|current|config|setting|user|context|status)|refreshtoken$|list(?:usersettings|identityproviders)$)|/socket\.io/",
                        path,
                    )
                )
                require(
                    req.method == "POST"
                    and ((setup and (same_form or rpc)) or read_only_rpc),
                    "未批准的准备动作",
                )
            await route.continue_()
        except Exception:
            evidence["denied"] += 1
            if local(origin, req.url):
                from .rpc_observation import remember
                remember(evidence,network,req,origin,"deferred")
                evidence.setdefault("blocked", {})[
                    req.method + " " + control_path(req.url)
                ] = network["phase"]
            await route.abort("blockedbyclient")

    async def socket(ws):
        if "replay_registration" in network or network.get("phase") in {"preferences", "fixture"}:
            await ws.close()
            return
        addr = urlsplit(ws.url)
        if (
            addr.scheme == "ws"
            and "http://" + addr.netloc == origin
            and not addr.username
            and addr.path.startswith("/socket.io/")
        ):
            ws.connect_to_server()
        else:
            evidence["denied"] += 1

    await ctx.route("**/*", gate)
    await ctx.route_web_socket("**/*", socket)
    page = await ctx.new_page()
    page.set_default_timeout(4000)
    page.on("dialog", lambda modal: modal.dismiss())

    def record(response):
        if response.request.resource_type not in (
            "document",
            "xhr",
            "fetch",
        ) or not local(origin, response.url):
            return
        # Only successful, same-origin reads by the synthetic identity can
        # witness session material. Never copy unrelated browser state.
        request = response.request
        if (network.get("member") and request.method == "GET"
                and request.resource_type in {"xhr", "fetch"} and response.status == 200
                and not request.redirected_from):
            bearer = request.headers.get("authorization", "")
            if re.fullmatch(r"Bearer [a-zA-Z0-9_.~-]+", bearer):
                network.setdefault("bearers", set()).add(bearer)
        path = control_path(response.url)
        key = response.request.method + " " + path + " " + str(response.status)
        index = evidence["requests"]
        index[key] = index.get(key, 0) + 1
        if response.status==200 and request.method=="POST":
            from .rpc_observation import remember, handshake
            remember(evidence,network,request,origin,"success")
            ctxinfo = network.get("continuity", {})
            if (network.get("phase")=="confirm" and network.get("member") is True
                    and "replay_registration" in network and ctxinfo.get("used")
                    and ctxinfo.get("account_paths") and request.frame == page.main_frame):
                from .rpc_observation import fingerprint
                shape = fingerprint(request, origin)
                bearer = request.headers.get("authorization", "")
                if (shape and shape[2] and shape[0] in ctxinfo["account_paths"]
                        and re.fullmatch(r"Bearer [a-zA-Z0-9_.~-]+", bearer)):
                    network.setdefault("account_calls",set()).add((shape[0],bearer))
            if ("replay_registration" not in network and network.get("phase")=="confirm"
                    and network.get("member") is False and request.frame == page.main_frame
                    and "authorization" not in request.headers):
                from .rpc_observation import fingerprint
                if shape := fingerprint(request,origin):
                    bank=evidence.setdefault("public_reads",{}).setdefault(shape[0],[])
                    if shape[1] not in bank:
                        bank.append(shape[1])
            if (network.get("phase")=="confirm" and network.get("member") is True
                    and "replay_registration" not in network and request.frame == page.main_frame):
                if start := handshake(request, origin):
                    if evidence.setdefault("session_start",start) != start:
                        evidence["session_start"] = None

    page.on("response", record)
    return page


def equivalent_logins(forms):
    """Prefer a login without a continuation, but never ignore token differences."""
    if not forms or not all(forms):
        return None
    signatures = []
    preferred = []
    for i, (action, fields, bindings) in enumerate(forms):
        normalized = []
        direct = True
        for field in fields:
            name, kind, value, *other = field
            if kind == "hidden" and re.fullmatch(
                r"(?i)(?:return_?url|next|redirect_?to)", name
            ):
                if value and value != "/":
                    if not local("http://" + urlsplit(action).netloc, value):
                        return None
                    direct = False
                value = ""
            normalized.append((name, kind, value, *other))
        signatures.append((action, normalized, bindings))
        if direct:
            preferred.append(i)
    if preferred and all(f == signatures[0] for f in signatures):
        return preferred[0]


async def login_signature(form, plan, action):
    if (
        plan[0] != "login"
        or urlsplit(action).query
        or (await form.get_attribute("method") or "get").lower() != "post"
        or await form.locator("[formmethod],[formaction]").count()
    ):
        return None
    # Only compare in memory. Include hidden values, checked states and submit
    # intent and reject ambiguous names. Never put credentials in the journal.
    fields = await form.evaluate("""f=>Array.from(f.elements,e=>[
        e.name,e.type,e.value,e.checked,e.disabled,e.type==="submit"?e.innerText:"",
        !!(e.hasAttribute("formaction")||e.hasAttribute("formmethod"))
    ])""")
    names = [x[0] for x in fields]
    if len(set(names)) != len(names) or any(x[-1] for x in fields):
        return None
    return (
        action,
        sorted(fields),
        [(field["name"], binding) for field, binding in plan[1]],
    )


async def _artisan_login(page, origin):
    """An unambiguous, local POST login is a prerequisite for CLI provisioning."""
    parsed = urlsplit(page.url)
    if not local(origin, page.url) or parsed.query or parsed.fragment:
        return
    path = control_path(page.url)
    if path != parsed.path:
        return
    text = await page.locator("body").inner_text(timeout=3500)
    if CHALLENGE.search(text) or START.search(text):
        return
    matches = []
    forms = page.locator("form:visible")
    for n in range(await forms.count()):
        form = forms.nth(n)
        if (await form.get_attribute("method") or "").lower() != "post":
            continue
        if await form.locator("[formmethod],[formaction]").count():
            continue
        action = urljoin(page.url, await form.get_attribute("action") or page.url)
        destination = control_path(action)
        if (
            not local(origin, action)
            or destination != urlsplit(action).path
            or urlsplit(action).query
            or urlsplit(action).fragment
        ):
            continue
        labels = await form.locator(
            "button[type=submit]:visible,button:not([type]):visible,input[type=submit]:visible"
        ).evaluate_all("els => els.map(b => b.innerText || b.value || '')")
        if not root_sign_in(destination, labels):
            continue
        plan = strategy(
            destination,
            (await form.inner_text()) + " " + labels[0],
            await form.evaluate(FORM_JS),
            started=False,
            created=True,
            join=False,
            root_login=path == "/",
        )
        if (
            plan
            and plan[0] == "login"
            and sorted(x for _, x in plan[1])
            in (["account", "password"], ["email", "password"])
        ):
            matches.append((path, destination))
    if len(matches) == 1:
        return matches[0]


async def entry_observation(page, origin, text):
    """Record the rendered entry surface without copying HTML, form values or URLs."""
    require(local(origin, page.url), "页面偏离本机服务")
    counts = {}
    for field, selector in (
        ("forms", "form:visible"),
        ("passwords", 'input[type=password]:visible'),
        ("links", "a[href]:visible"),
        ("actions", 'button:visible,input[type=submit]:visible,[role=button]:visible'),
    ):
        counts[field] = await page.locator(selector).count()
    require(local(origin, page.url), "页面偏离本机服务")
    return dict(counts=counts, body_sha256=digest(text), query_present=bool(urlsplit(page.url).query),
                kind="password_form" if counts["passwords"] else
                "interactive" if any(counts.values()) else "no_controls")


async def drive(page, origin, values, evidence, network):
    join = False
    # Public installation titles are visible even when logged out.
    if values.get("account"):
        values = dict(values, site="Validation " + digest(values["account"])[:12])
    started = False
    created = bool(network.get("provisioned"))
    visited = set()
    deadline = time.monotonic() + 85
    await page.goto(
        origin + network.get("entry", "/"), wait_until="domcontentloaded", timeout=15000
    )
    while time.monotonic() < deadline:
        text = await read_page(page)
        if (join or created) and not await page.locator("form:visible").count():
            try:
                await page.wait_for_function(
                    """() => !!document.querySelector("input[type=password]") || !!document.querySelector('form button[type=submit]')""",
                    timeout=1700,
                )
            except Exception:
                pass
            text = await page.locator("body").inner_text(timeout=3500)
        require(local(origin, page.url), "页面偏离本机服务")
        path = control_path(page.url)
        if join and re.search(
            r"(?i)\b(?:registration|sign[- ]?ups?|account creation)\b[^.\n]{0,40}\b(?:disabled|unavailable|closed|invite.only)\b|(?:不开放|禁止|关闭|暂停)注册|注册(?:功能)?已关闭",
            text,
        ):
            evidence["restriction"] = dict(path=path, view_sha256=digest(text))
            return "registration_disabled"
        if (
            CHALLENGE.search(text)
            or await page.locator(
                'iframe[title*="challenge" i],input[autocomplete=one-time-code],altcha-widget,[id*="altcha" i],'
                '[id*="captcha" i],input[name*="captcha" i],iframe[src*="captcha" i]'
            ).count()
        ):
            return "external_confirmation"
        # A login view often mentions the current installation in its footer.
        # Give the explicit identity endpoint priority over page-wide text.
        login_route = re.search(r"(?i)/(?:log[-_]?in|sign[-_]?in)(?:\.php)?/?$", path)
        started = (
            started
            or (not login_route and bool(START.search(text)))
            or bool(re.search(r"(?i)/(setup|install)", path))
        )
        if (
            created
            and network.get("provisioned")
            and not await page.locator("input[type=password]:visible").count()
        ):
            switch = page.get_by_role("button", name=PASSWORD_CHOICE)
            if (
                await switch.count() == 1
                and await switch.is_visible()
                and not any(
                    x["operation"] == "password_form" for x in evidence["steps"]
                )
            ):
                if await switch.evaluate(
                    "b=>b.type==='button' && !b.form && !b.hasAttribute('formaction')"
                ):
                    await switch.click()
                    evidence["steps"].append(
                        dict(
                            operation="password_form",
                            path=path,
                            before=digest(text),
                            completed=True,
                        )
                    )
                    continue
        artisan_form = (
            network.get("artisan_form")
            if not any(row["operation"] == "login" for row in evidence["steps"])
            else None
        )
        if artisan_form and await _artisan_login(page, origin) != artisan_form:
            return "unverified_destination"
        if started and not created and not join and not evidence["steps"] and "plan_setup" in network:
            begin = time.monotonic()
            result = await network["plan_setup"](page, text)
            if result == "opened":
                deadline += time.monotonic() - begin
                continue
            if result:
                return result
        # Floated children can leave a visible form with a zero-height box.
        # Only consider the actual owner of the interactive password inputs.
        forms = page.locator("form:visible")
        if network.get("first_run") == path and not created:
            forms = page.locator("form:has(input[type=password]:visible)")
        eligible = []
        for n in range(await forms.count()):
            form = forms.nth(n)
            action = urljoin(page.url, await form.get_attribute("action") or page.url)
            if not local(origin, action) or DANGEROUS.search(action):
                continue
            controls = await form.evaluate(FORM_JS)
            form_path = path
            root_login = False
            form_label = await form.inner_text()
            if (
                created
                and path == "/"
                and network.get("provisioned")
                and (await form.get_attribute("method") or "get").lower() == "post"
                and not await form.locator("[formmethod],[formaction]").count()
            ):
                # A login dialog may be mounted directly on the root page.
                # Require an explicit local POST destination or a visible
                # sign-in control, plus the existing provisioned account.
                destination = control_path(action)
                labels = await form.locator(
                    "button[type=submit]:visible,button:not([type]):visible,input[type=submit]:visible"
                ).evaluate_all("els => els.map(b => b.innerText || b.value || '')")
                if (
                    destination == urlsplit(action).path
                    and not urlsplit(action).query
                    and root_sign_in(destination, labels)
                ):
                    root_login = True
                    form_path = destination
                    form_label += " " + labels[0]
            plan = strategy(
                form_path,
                form_label,
                controls,
                started=started,
                created=created,
                join=join,
                root_login=root_login,
            )
            if (
                not plan
                and started
                and not created
                and re.fullmatch(r"/(?:setup|install)(?:\.php)?/?", path, re.I)
                and control_path(action) == path
                and not any(
                    x["visible"] and x["type"] not in ("submit", "hidden")
                    for x in controls
                )
                and not re.search(
                    r"(?i)terms of|i agree|accept.*license|使用条款", text
                )
            ):
                label = await form.locator("input[type=submit],button").evaluate_all(
                    "xs=>xs.map(x=>x.value||x.innerText)"
                )
                if len(label) == 1 and re.match(
                    r"(?i)^\s*(?:next|start|continue|begin|let.s go|开始|下一步)\b",
                    label[0],
                ):
                    plan = "language", []
            if plan:
                if network.get("artisan_form") and (
                    plan[0] != "login"
                    or not artisan_form
                    or action != origin + artisan_form[1]
                    or (await form.get_attribute("method") or "").lower() != "post"
                    or await form.locator("[formmethod],[formaction]").count()
                ):
                    continue
                if plan[0] == "account" and not (
                    started
                    or join
                    or re.search("(?i)signup|register|sign[-_]?up", path)
                ):
                    continue
                if root_login and plan[0] != "login":
                    continue
                eligible.append((form, plan, action))
        if len(eligible) > 1:
            chosen = (
                equivalent_logins([await login_signature(*x) for x in eligible])
                if created
                else None
            )
            if chosen is None:
                return "ambiguous_forms"
            evidence["equivalent_logins"] = len(eligible)
            eligible = [eligible[chosen]]
        if eligible:
            form, (kind, fields), action = eligible[0]
            if kind in {s["operation"] for s in evidence["steps"]}:
                if kind == "login" and re.search(
                    r"(?i)terms (?:of (?:use|service)|and conditions)|accept (?:the )?terms|使用条款|同意协议",
                    text,
                ):
                    return "terms_confirmation_required"
                if kind == "login" and any(
                    re.fullmatch(r"POST .+ (?:401|403)", k)
                    for k in evidence["requests"]
                ):
                    return "login_declined"
                return "step_repeated"
            buttons = form.locator(
                "button[type=submit]:visible,button:not([type]):visible,input[type=submit]:visible"
            )
            if (kind in ("account", "login") and not await buttons.count()
                    and not artisan_form and not network.get("first_run")
                    and action == page.url and AUTH_PATH.search(path)
                    and (kind == "login" and created or kind == "account"
                         and (join or re.search(r"(?i)register|sign[-_]?up", path)))):
                # JS forms may have no submitter. The only eligible alternative is
                # an unambiguous non-submitting button matching the current action.
                visible = form.locator("button[type=button]:visible").filter(
                    has_text=JOIN if kind == "account" else SIGN_IN
                )
                if await visible.count() == 1 and await visible.first.evaluate(
                    """(b,f)=>b.form===f && !b.matches('[formaction],[formtarget],[formmethod],[formnovalidate],[popovertarget]')""",
                    await form.element_handle(),
                ):
                    buttons = visible
            if kind == "account" and network.get("first_run"):
                # HTML form owners are authoritative even for a submitter
                # outside a form's box. Do not accept any destination override.
                buttons = page.locator(
                    "button[type=submit]:visible,button:not([type]):visible,input[type=submit]:visible"
                )
                if await buttons.count() != 1 or not await buttons.first.evaluate(
                    """(b,f)=>b.form===f && !b.name && !b.disabled &&
                       !b.matches('[formaction],[formmethod],[formtarget],[formenctype],[formnovalidate],[onclick]')""",
                    await form.element_handle(),
                ):
                    return "ambiguous_submit"
            if await buttons.count() != 1 or DANGEROUS.search(
                await buttons.first.inner_text()
            ):
                return "ambiguous_submit"
            if kind == "account" and not (
                started or join or re.search("(?i)signup|register|sign[-_]?up", path)
            ):
                return "unverified_destination"
            submit_to = urljoin(
                page.url, await buttons.first.get_attribute("formaction") or action
            )
            if (
                not local(origin, submit_to)
                or DANGEROUS.search(submit_to)
                or (
                    kind == "language"
                    and not fields
                    and (await form.get_attribute("method") or "get").lower() == "post"
                    and not AUTH_PATH.search(control_path(submit_to))
                )
            ):
                return "unverified_destination"
            if network.get("prefer_email"):
                fields = [
                    (
                        f,
                        "email"
                        if val == "account" and re.search("(?i)email|邮箱", f["name"])
                        else val,
                    )
                    for f, val in fields
                ]
            if (
                kind == "account"
                and started
                and re.fullmatch(r"/(?:setup|install)(?:\.php)?/?", path, re.I)
            ):
                # Only replace the local wildcard URL offered by a first-run
                # form. Never edit hidden controls or a configured public host.
                for x in controls:
                    if (
                        x["type"] not in ("url", "text")
                        or not x["visible"]
                        or x["disabled"]
                    ):
                        continue
                    control = form.locator("input,textarea,select").nth(x["n"])
                    if not re.fullmatch(
                        r"(?i)www|(?:base|site|app)[_-]?url",
                        await control.get_attribute("name") or "",
                    ):
                        continue
                    if (
                        re.fullmatch(
                            r"http://0\.0\.0\.0:8080/?", await control.input_value()
                        )
                        and await control.is_editable()
                    ):
                        await control.fill(origin + "/")
                        evidence["public_origin"] = "gateway"
            stage = dict(
                operation=kind,
                path=path,
                definition=control_path(submit_to),
                fields=[v for _, v in fields],
                before=digest(text),
                completed=False,
            )
            evidence["steps"].append(stage)
            if "replay_registration" in network:
                from .peer import guard_form

                guard_form(network, stage)
            for field, binding in fields:
                c = form.locator("input,textarea,select").nth(field["n"])
                if binding == "sqlite":
                    option = next(
                        v for v in field["choices"] if re.fullmatch(r"(?i)sqlite3?", v)
                    )
                    if field["type"] == "radio":
                        if not await c.is_checked():
                            layout = c.locator("xpath=ancestor::form[1]")
                            identifier = await c.get_attribute("id")
                            if (
                                identifier
                                and re.fullmatch(r"[\w-]+", identifier)
                                and await layout.locator(
                                    'label[for="' + identifier + '"]'
                                ).count()
                                == 1
                            ):
                                await layout.locator(
                                    'label[for="' + identifier + '"]'
                                ).click()
                            else:
                                await c.check()
                    else:
                        await c.select_option(option)
                elif binding == "form":
                    await c.select_option("form")
                else:
                    await c.fill(values[binding])
            network.update(phase=kind, form=control_path(submit_to))
            if kind in {"account", "login"}:
                network.update(member=True, bearers=set())
            before = page.url
            if kind == "account" and network.get("first_run"):
                from .first_run import account
                permit = await account(page, form, origin, network, values, fields)
                if not permit:
                    return "setup_unverified_form"
                network.update(phase="first_run", setup_form=permit)
                try:
                    await buttons.first.click(timeout=12000)
                    sent = permit.get("sent")
                    if not sent:
                        return "setup_unconfirmed"
                    response = await asyncio.wait_for(sent.response(), 10)
                    if not response:
                        return "setup_unknown"
                    stage["submission"] = dict(method="POST", path=network["first_run"],
                                                count=1, status=response.status)
                    if not 200 <= response.status < 400:
                        return "setup_rejected"
                finally:
                    network.pop("setup_form", None)
                    network.update(phase="inspect")
            else:
                await buttons.first.click()
            if kind == "account":
                created = True
                network["provisioned"] = True
                join = False
            stage["completed"] = True
            delay = 30 if kind == "database" else 6
            end = time.monotonic() + delay
            while time.monotonic() < end:
                await page.wait_for_timeout(350)
                if page.url != before:
                    break
                try:
                    if (
                        kind == "database"
                        and not await page.locator(
                            "form:visible button[type=submit]:visible"
                        ).count()
                    ):
                        continue
                    if await page.locator("body").inner_text() != text:
                        break
                except Exception:
                    break
            continue
        if (
            created
            and started
            and not any(
                r["operation"] in ("login", "return_home") for r in evidence["steps"]
            )
            and not SESSION.search(text)
        ):
            evidence["steps"].append(
                dict(
                    operation="return_home",
                    path=path,
                    before=digest(text),
                    completed=True,
                )
            )
            network["phase"] = "inspect"
            await page.goto(origin + "/", wait_until="domcontentloaded", timeout=15000)
            continue
        if created and (values["account"] in text or SESSION.search(text)):
            return "candidate"
        is_next = started and await link(page, NEXT, origin)
        if (
            created
            and network.get("provisioned")
            and not any(
                x["operation"] in ("open_login", "login") for x in evidence["steps"]
            )
        ):
            candidate = await link(page, SIGN_IN, origin)
            kind = "open_login"
        elif is_next:
            candidate = is_next
            kind = "continue"
        elif not started and not created:
            candidate = await link(page, JOIN, origin)
            kind = "register"
            if candidate:
                join = True
            elif not any(
                x["operation"] == "find_registration" for x in evidence["steps"]
            ):
                candidate = await link(page, SIGN_IN, origin)
                kind = "find_registration"
        else:
            candidate = None
        if not candidate:
            if created:
                return "candidate"
            if not evidence["steps"]:
                evidence["entry_observation"] = await entry_observation(page, origin, text)
                return "unavailable"
            return "unbound_step"
        stamp = (page.url, kind, await candidate.get_attribute("href"))
        if stamp in visited:
            return "repeated_navigation"
        visited.add(stamp)
        evidence["steps"].append(
            dict(operation=kind, path=path, before=digest(text), completed=False)
        )
        await candidate.click()
        evidence["steps"][-1]["completed"] = True
    return "deadline"


def separate_public_account(member, anonymous):
    # A public byline is not an identity witness. Require opposite visible
    # session controls in two new contexts before removing it as a signal.
    if (
        anonymous["signals"] == ["account"]
        and anonymous["sign_in"]
        and not member["sign_in"]
        and {"logout-button", "account", "logout"} == set(member["signals"])
    ):
        for row in (member, anonymous):
            row["shared_signals"] = ["account"]
            row["signals"].remove("account")


def landing_path(origin, url):
    """Replay only the safe, observed post-login document, never its parameters."""
    from .entrances import literal

    if not local(origin, url):
        return "/"
    parts = urlsplit(url)
    path = control_path(url)
    if parts.query or parts.fragment or path != parts.path or AUTH_PATH.search(path):
        return "/"
    return literal(path, "admin") or "/"


async def browser_binding(source, origin, bearers):
    """Bind only a single observed, job-local access token, never a refresh token."""
    if len(bearers) != 1 or origin not in MANAGED_ORIGINS:
        return None
    from ..verifyagent.sessions import BROWSER_TOKEN

    bearer = next(iter(bearers))
    items = [
        item["name"]
        for entry in (await source.storage_state()).get("origins", [])
        if entry["origin"] == origin
        for item in entry["localStorage"]
        if re.fullmatch(BROWSER_TOKEN, item["name"]) and "Bearer " + item["value"] == bearer
    ]
    if len(items) == 1:
        return BrowserSession.capture([], bearer, storage_binding=(origin, items[0]))


async def verify(browser, source, origin, values, evidence, *, landing="/", check_avatar=False, observed=(), read_only=False, continuity=None):
    landing = landing_path(origin, origin + landing)
    evidence["comparison_path"] = landing
    jar = BrowserSession.capture(await source.cookies()).records
    binding = await browser_binding(source, origin, observed)
    if not jar and not binding:
        return
    evidence["comparison"] = []
    signs = []
    bearer = None
    for actor in ["member", "anonymous"]:
        context = await browser.new_context(
            service_workers="block", accept_downloads=False,
            storage_state=binding.browser_state(origin) if binding and actor == "member" else None,
        )
        try:
            if actor == "member":
                await context.add_cookies(list(jar))
            session = {"phase": "confirm", "member": actor == "member"}
            if read_only:
                session["replay_registration"] = {}
                if continuity:
                    session["continuity"]=continuity
            page = await connect(context, origin, evidence, session)
            res = await page.goto(
                origin + landing, wait_until="domcontentloaded", timeout=14000
            )
            text = await read_page(page, 7000)
            await page.wait_for_timeout(850)
            text = await page.locator("body").inner_text(timeout=4000)
            matches = [
                label
                for label, flag in (
                    (
                        "account",
                        values["account"] in text
                        or bool(
                            await page.locator("strong,button,a,span")
                            .filter(has_text=values["account"])
                            .count()
                        ),
                    ),
                    ("logout", SESSION.search(text)),
                    (
                        "logout-button",
                        await page.locator("button:visible,a[href]:visible")
                        .filter(has_text=SESSION)
                        .count(),
                    ),
                )
                if flag
            ]
            if check_avatar and re.fullmatch(r"qa[0-9a-f]{12}", values.get("account", "")):
                # Narrow, synthetic-only account binding. Some UIs show only a
                # profile image, including the account in its accessible name.
                if await page.locator("img[alt]:visible").evaluate_all(
                    r"""(images, name) => images.some(img =>
                        img.alt.toLowerCase().split(/[^a-z0-9]+/).includes(name) &&
                        img.closest('header, nav, button, [role=button], [role=navigation]'))""",
                    values["account"],
                ):
                    matches.append("avatar")
            witness = dict(
                actor=actor,
                status=res.status if res else None,
                path=control_path(page.url),
                signals=matches,
                view_sha256=digest(text),
                sign_in=bool(
                    await page.locator("input[type=password]:visible").count()
                    or AUTH_PATH.search(control_path(page.url))
                ),
            )
            signs.append(witness)
            evidence["comparison"].append(witness)
            if actor == "member":
                jar = BrowserSession.capture(await context.cookies()).records
                if len(session.get("bearers", set())) == 1:
                    bearer = next(iter(session["bearers"]))
                if read_only and continuity and session.get("account_calls"):
                    from .peer import confirm_account

                    candidate = await confirm_account(origin,values,continuity,session["account_calls"],evidence)
                    if not candidate or (bearer and candidate != bearer):
                        return None
                    bearer = candidate
        finally:
            await context.close()
    member, anon = signs
    separate_public_account(member, anon)
    if (
        (jar or binding)
        and (not binding or (binding.bearer == bearer and member["signals"]))
        and anon["status"] in (200, 401, 403)
        and member["status"] == 200
        and member["view_sha256"] != anon["view_sha256"]
        and not member["sign_in"]
        and not anon["signals"]
        and (
            member["signals"]
            or (
                anon["sign_in"]
                and member["path"] != anon["path"]
                and not AUTH_PATH.search(member["path"])
            )
        )
    ):
        evidence["api_session"] = "temporary" if bearer else "cookies"
        if binding:
            evidence["browser_binding"] = "same_origin_replayed"
            return BrowserSession.capture(jar, bearer, storage_binding=binding.storage_binding)
        return BrowserSession.capture(jar, bearer)


async def advance_verified(sb, callback, browser, jar, values, *, limit=390):
    """A model turn can outlive login. Its failure must not erase the session proof."""
    try:
        async with asyncio.timeout(limit):
            await callback(browser, jar, values)
    except Exception as exc:
        sb.info["preference_observation"] = dict(state="unavailable", error=type(exc).__name__)
        sb.issues.append("首次登录后续准备未完成，已保留独立身份验证记录")


async def prepare(sb, *, entry="/", on_verified=None, setup_planner=None):
    if (
        sb.sessions
        or sb.library
        or not sb.origin
        or sb.origin not in MANAGED_ORIGINS
        or not re.fullmatch(r"http://127\.0\.0\.1:\d+", sb.origin)
        or not sb.info.get("ready")
    ):
        return
    from playwright.async_api import async_playwright

    evidence = sb.info["onboarding"] = dict(
        version=1, state="not_started", steps=[], requests={}, denied=0
    )
    network = {"phase": "inspect", "entry": entry}
    from .fixtures import synthetic, bootstrap_cli

    try:
        seeded = getattr(sb, "fixture", None)
        values = seeded or synthetic()
        if seeded:
            network["provisioned"] = True
            network["prefer_email"] = (
                "account"
                not in sb.info.get("identity_seed", {}).get("bindings", {}).values()
            )
            evidence["method"] = "declared_seed"
        async with asyncio.timeout(110) as login_timer, async_playwright() as driver:
            browser = await driver.chromium.launch(
                args=[
                    "--no-proxy-server",
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ]
            )
            try:
                context = await browser.new_context(
                    service_workers="block", accept_downloads=False
                )
                page = await connect(context, sb.origin, evidence, network)
                if setup_planner and not seeded:
                    from .first_run import select

                    async def plan_setup(current, text):
                        return await select(sb, current, text, *setup_planner, evidence, network, login_timer)

                    network["plan_setup"] = plan_setup
                status = await drive(page, sb.origin, values, evidence, network)
                role = "seed_admin" if seeded or network.get("first_run") else "member"
                if (
                    status in {"unavailable", "unbound_step"}
                    and not seeded
                    and sb.info.get("php_initialization")
                    and not sb.info.get("identity_cli")
                    and all(
                        row["operation"] == "find_registration"
                        for row in evidence["steps"]
                    )
                    and (login := await _artisan_login(page, sb.origin))
                ):
                    is_console=sb.info["php_initialization"].get("profile",{}).get("kind")=="doctrine_migrate"
                    if is_console:
                        from .console_identity import provision
                    else:
                        from .artisan_identity import provision
                    source="console" if is_console else "artisan"
                    fixture = await asyncio.to_thread(provision, sb)
                    if fixture:
                        values = fixture
                        role = sb.info["identity_"+source]["actor"]
                        evidence["method"] = "declared_"+source
                        await context.close()
                        context = await browser.new_context(
                            service_workers="block", accept_downloads=False
                        )
                        network = dict(
                            phase="inspect",
                            provisioned=True,
                            prefer_email=not is_console or "username" not in sb.info["identity_console"]["arguments"],
                            entry=login[0],
                            artisan_form=login,
                        )
                        page = await connect(context, sb.origin, evidence, network)
                        status = await drive(page, sb.origin, values, evidence, network)
                        if (
                            status == "candidate"
                            and sum(
                                r["operation"] == "login" and r["completed"]
                                for r in evidence["steps"]
                            )
                            != 1
                        ):
                            status = "login_unconfirmed"
                if (
                    status in {"registration_disabled", "unavailable"}
                    and sb.info.get("identity_cli")
                    and not seeded
                ):
                    fixture = await asyncio.to_thread(bootstrap_cli, sb)
                    if fixture:
                        values = fixture
                        evidence["method"] = "declared_cli"
                        await context.close()
                        context = await browser.new_context(
                            service_workers="block", accept_downloads=False
                        )
                        network = {"phase": "inspect", "provisioned": True}
                        page = await connect(context, sb.origin, evidence, network)
                        status = await drive(page, sb.origin, values, evidence, network)
                evidence["state"] = status
                if status == "candidate":
                    landing = landing_path(sb.origin, page.url)
                    jar = await verify(browser, context, sb.origin, values, evidence,
                                       landing=landing, observed=network.get("bearers", ()))
                    if jar:
                        sb.sessions[role] = jar
                        if role == "member" and "method" not in evidence:
                            # Retain only a fingerprint to bind later self-profile observations.
                            sb.registration_subject = digest(values["account"])
                            evidence["synthetic_subject"] = sb.registration_subject
                        state = sb.info.setdefault(
                            "state", dict(framework="web", roles=[], paths=[])
                        )
                        state["roles"] = list(sb.sessions)
                        evidence["state"] = "verified"
                        evidence["actor"] = role
                        if on_verified and role == "member":
                            login_timer.reschedule(None)
                            await advance_verified(sb, on_verified, browser, jar, values)
                            login_timer.reschedule(asyncio.get_running_loop().time() + 20)
                    else:
                        evidence["state"] = "unverified"
            finally:
                await browser.close()
    except Exception as exc:
        # Locate the failed adapter operation without recording request URLs or form values.
        tb = exc.__traceback__
        location = None
        while tb:
            if tb.tb_frame.f_code.co_filename == __file__:
                location = {
                    "operation": tb.tb_frame.f_code.co_name,
                    "line": tb.tb_lineno,
                }
            tb = tb.tb_next
        if evidence.get("state") == "verified":
            evidence["cleanup_error"] = type(exc).__name__
        else:
            evidence.update(state="error", error=type(exc).__name__, location=location)
    if evidence["state"] not in ("verified", "unavailable"):
        sb.issues.append("首次运行状态未证实 " + evidence["state"])
