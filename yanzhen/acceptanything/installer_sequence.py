"""An unattended, numbered first-use wizard on a brand-new private deployment.

No discovery of mutation URLs, input invention, command arguments or retries.
Only a request paused in the page's main frame can be granted a single send.
A new read-only session must see a real sign-in form before ordinary onboarding.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import Target, digest
from ..verifyagent.security import TargetPolicy
from . import artisan_identity, bootstrap, first_run, recovery
from .formats import require
from .provider_readiness import QUERIES
from .sandbox import call

AUTH = re.compile(
    r"/(?:[a-z]{2}(?:-[A-Z]{2})?/)?(?:login|log-in|signin|sign-in|signup|sign-up|register|registration)/?"
)
ENTRY = first_run.ENTRY
FRESH = re.compile(
    r"(?i)\b(?:installation|installing|initial setup|setup wizard|first[- ]run)\b|首次安装|初始化向导"
)
BAD = re.compile(
    r"(?i)(?:delete|drop|reset|remove|purge|uninstall|reinstall|overwrite|export|import|destroy|account|payment|admin|webhook|credential|password|shell|console|redirect|callback|upload|download|proxy|url|script|token|updateuser)"
)
STATIC = re.compile(
    r"/(?:[\w@+~-][\w.@+~-]*/)*[\w@+~-][\w.@+~-]*\.(?:js|mjs|css|png|svg|webp|jpg|jpeg|gif|woff2?|ttf|ico|avif)"
)
POSITION = {"step", "index", "position", "stepIndex", "step_index"}
CSRF = {"_token", "csrf", "_csrf", "csrf_token", "csrfToken", "_csrf_token"}
IDENTITY = re.compile(
    r"(?i)(?:^|_)(?:users?|members?|admins?|accounts?|identities|principals?|customers?|profiles?)$"
)
HEX = re.compile("[0-9a-f]{64}")
PROVIDERS = {"mysql": "mariadb", "mariadb": "mariadb", "pgsql": "postgres"}
METADATA = {
    "migrations",
    "configuration",
    "config",
    "configurations",
    "settings",
    "cache",
    "cache_locks",
}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _parse_pairs(items):
    value = dict(items)
    require(len(value) == len(items), "duplicate")
    return value


def _strict(data):
    def reject(_):
        raise ValueError("nonfinite")

    require(isinstance(data, bytes), "body")
    raw = json.loads(
        data.decode("utf-8"), object_pairs_hook=_parse_pairs, parse_constant=reject
    )
    require(isinstance(raw, dict), "object")
    return raw


def _query(cid, provider):
    """Read only aggregate counts, through the separately provisioned DB client."""
    mysql = provider == "mariadb"
    query = QUERIES[provider].replace('"SELECT 1"', '"$1"')
    require('"$1"' in query, "unknown provider")

    def sql(statement):
        return call(
            "exec", cid, "sh", "-ec", query, "counts", statement, timeout=20
        ).splitlines()

    tables = sql(
        "SELECT table_name FROM information_schema.tables WHERE table_schema="
        + ("database()" if mysql else "'public'")
        + " AND table_type='BASE TABLE' ORDER BY table_name"
    )
    require(
        tables
        and len(set(tables)) == len(tables)
        # Database identifiers are quoted below. A leading digit is legal,
        # and a numeric prefix must never make a table disappear from counts.
        and all(re.fullmatch("[A-Za-z0-9_]+", t) for t in tables),
        "invalid inventory",
    )
    schema = "" if mysql else '"public".'
    quote = chr(96) if mysql else '"'
    amounts = {}
    for offset in range(0, len(tables), 64):
        section = tables[offset : offset + 64]
        statement = " UNION ALL ".join(
            f"SELECT '{t}', COUNT(*) FROM {schema}{quote}{t}{quote}" for t in section
        )
        for line in sql(statement):
            name, count = line.split("\t" if mysql else "|")
            require(
                name in section and name not in amounts and count.isdecimal(),
                "invalid count",
            )
            amounts[name] = int(count)
    require(set(amounts) == set(tables), "incomplete inventory")
    return amounts


def _inventory(sb, initial=False):
    env = sb.info
    init = env["php_initialization"]
    app = artisan_identity._owned(sb)
    require(
        app
        and not sb.sessions
        and not sb.fixture
        and not sb.library
        and not env.get("state", {}).get("roles")
        and not any(
            key in env
            for key in (
                "onboarding",
                "identity_artisan",
                "identity_seed",
                "initial_account",
                "member_setup",
            )
        )
        and env["snapshot"] == sb.project["source_sha256"]
        and HEX.fullmatch(env["snapshot"])
        and init["entry"] == "artisan migrate --no-interaction"
        and init["app_env"] == "staging"
        and init["profile"]["framework"] == "laravel",
        "unowned",
    )
    roles = {r["name"]: r for r in env["services"]}
    require(
        len(roles) == len(env["services"])
        and set(roles) == {"application", "database", "yz-edge"}
        and set(sb.services) == set(roles)
        and len(set(sb.services.values())) == 3
        and len(sb.networks) == len(set(sb.networks)) == 2
        and all(HEX.fullmatch(net) for net in sb.networks)
        and roles["application"]["stages"] == ["install", "migrate", "serve"]
        and roles["application"]["port"] == 8080
        and env["ready"]["application"] == "application"
        and env["ready"].get("status") in (301, 302, 303, 307, 308)
        and not env["ready"].get("partial")
        and env["ready"].get("probe") == "/"
        and env["ready"].get("ui") is None
        and all(
            r["container"] == sb.services[name] and HEX.fullmatch(r["container"])
            for name, r in roles.items()
        ),
        "lease",
    )
    provider = PROVIDERS[init["profile"]["database"]]
    db = roles["database"]
    require(
        db["requested"].partition(":")[0] == provider
        and db["probe"]["state"] == "ready"
        and db["probe"]["method"] == "database-query",
        "database",
    )
    for name in ("database", "yz-edge"):
        cid = sb.services[name]
        lease = call(
            "inspect",
            "--format",
            '{{.Id}} {{index .Config.Labels "yz.job"}} {{.State.Running}} {{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}}',
            cid,
            check=False,
        ).split()
        require(
            lease[:3] == [cid, sb.prefix, "true"]
            and sorted(lease[3:])
            == sorted(sb.networks if name == "yz-edge" else sb.networks[:1]),
            "lease",
        )
    require(
        call("port", sb.services["yz-edge"], "80/tcp")
        == sb.origin.removeprefix("http://"),
        "gateway",
    )
    # An isolated network must not contain another client able to share this database.
    members = call(
        "network",
        "inspect",
        "--format",
        "{{range $id, $entry := .Containers}}{{$id}} {{end}}",
        sb.networks[0],
    ).split()
    require(sorted(members) == sorted(sb.services.values()), "shared database network")
    counts = _query(db["container"], provider)
    actors = [name for name in counts if IDENTITY.search(name)]
    require(
        actors
        and counts.get("migrations", 0) > 0
        and all(counts[name] == 0 for name in actors),
        "identity",
    )
    business = sum(value for name, value in counts.items() if name not in METADATA)
    require(not initial or business == 0, "populated")
    return {
        "application": app,
        "database": db["container"],
        "gateway": sb.services["yz-edge"],
        "migrations": counts["migrations"],
        "tables": len(counts),
        "identity_tables": len(actors),
        "identities": 0,
        "business_rows": business,
        "counts_sha256": digest(counts),
    }


def _path(origin, url):
    require(bootstrap.local(origin, url), "origin")
    path = bootstrap.control_path(url)
    require(origin + path == url and not BAD.search(path), "path")
    return path


async def _landing(ctx, origin, *, after=False):
    """GETs only, no auto-follow, no scripts or subresources until the page qualifies."""
    path = "/"
    chain = []
    while True:
        require(
            path not in [r["path"] for r in chain]
            and (
                path in ("/", "/home", "/home/")
                or AUTH.fullmatch(path)
                or not after
                and ENTRY.fullmatch(path)
            ),
            "redirect",
        )
        url = origin + path
        result = await ctx.request.get(
            url, timeout=12000, max_redirects=0, max_retries=0
        )
        require(result.url == url, "different page")
        chain.append({"path": path, "status": result.status})
        if result.status in (301, 302, 303, 307, 308):
            require(not ENTRY.fullmatch(path), "ambiguous installer redirect")
            target = result.headers["location"]
            require(
                target.startswith("/")
                and not target.startswith("//")
                or target.startswith(origin + "/"),
                "location",
            )
            require(bootstrap.local(origin, target), "unsafe location")
            path = _path(origin, urljoin(url, target))
            continue
        require(
            result.status == 200
            and result.headers.get("content-type", "").split(";")[0].strip().lower()
            == "text/html",
            "html",
        )
        return chain, result


def _page(raw):
    soup = BeautifulSoup(raw, "html.parser")
    if (
        soup.find(
            [
                "form",
                "iframe",
                "object",
                "embed",
                "button",
                "input",
                "select",
                "textarea",
            ]
        )
        or not soup.body
    ):
        return None
    text = " ".join(soup.body.stripped_strings)
    caption = " ".join(
        tag.get_text(" ", strip=True) for tag in soup.select("title,h1,h2")
    )
    if (
        not FRESH.search(caption)
        or not FRESH.search(text)
        or first_run.TERMS.search(text)
        or bootstrap.CHALLENGE.search(text)
    ):
        return None
    values = soup.select('meta[name="csrf-token"],meta[name="csrf_token"]')
    if len(values) != 1:
        return None
    value = values[0].get("content", "")
    if re.fullmatch("[A-Za-z0-9_.~-]{16,256}", value):
        return value


def _form(origin, path, raw):
    require(AUTH.fullmatch(path), "not identity")
    soup = BeautifulSoup(raw, "html.parser")
    forms = soup.select('form:has(input[type="password"])')
    require(
        len(forms) == 1
        and not soup.find(
            "base", href=lambda v: v and v not in {"/", origin, origin + "/"}
        ),
        "form",
    )
    form = forms[0]
    require(
        form.get("method", "").lower() == "post"
        and not form.select("[formaction],[formmethod]")
        and form.get("action") in {path, origin + path}
        and all(
            not field.get("value") for field in form.select('input[type="password"]')
        )
        and form.select(
            'input[type="email"],input[type="text"],input[autocomplete="username"]'
        ),
        "identity form",
    )


def _shape(req, page, origin, path, proof, *, headers=None, no_referrer=False):
    require(
        req.method == "POST"
        and req.resource_type in {"fetch", "xhr"}
        and req.frame == page.main_frame
        and page.url == origin + path
        and not req.redirected_from
        and not req.is_navigation_request(),
        "request",
    )
    endpoint = _path(origin, req.url)
    require(
        re.fullmatch(
            re.escape(path.rstrip("/"))
            + r"/(?:(?:start|continue|advance|next|run|process|apply|perform|execute)?[-_]?(?:step|phase|stage|task|action|command)|next|advance|continue)/?",
            endpoint,
            re.IGNORECASE | re.ASCII,
        ),
        "endpoint",
    )
    headers = req.headers if headers is None else headers
    require(
        headers.get("content-type", "").lower().replace(" ", "")
        in {"application/json", "application/json;charset=utf-8"}
        and headers.get("origin") == origin
        and headers.get("host", origin[7:]) == origin[7:]
        # Only a response policy captured on the exact installer landing
        # may suppress Referer. Never infer this from a missing header.
        and (
            "referer" not in headers
            if no_referrer
            else headers.get("referer") == origin + path
        )
        and headers.get("sec-fetch-site", "same-origin") == "same-origin"
        and not any(
            k in headers
            for k in (
                "authorization",
                "proxy-authorization",
                "content-encoding",
                "x-http-method-override",
            )
        )
        and all(
            k
            in {
                "content-type",
                "accept",
                "origin",
                "referer",
                "user-agent",
                "accept-language",
                "x-requested-with",
                "cache-control",
                "pragma",
                "accept-encoding",
                "cookie",
                "content-length",
                "connection",
                "host",
                "dnt",
                "priority",
            }
            or k.startswith(("sec-ch-", "sec-fetch-"))
            for k in headers
        )
        and headers.get("accept", "*/*").lower().replace(" ", "")
        in {"application/json", "*/*", "application/json,text/plain,*/*"}
        and headers.get("x-requested-with", "XMLHttpRequest") == "XMLHttpRequest",
        "headers",
    )
    data = _strict(req.post_data_buffer)
    require(
        len(data) == 2 and len(set(data) & POSITION) == len(set(data) & CSRF) == 1,
        "fields",
    )
    (field,) = set(data) & POSITION
    (guard,) = set(data) & CSRF
    number = data[field]
    require(type(number) is int and number >= 0 and data[guard] == proof, "values")
    return (endpoint, field, guard), number


def _reply(raw):
    data = _strict(raw)
    positive = []
    next_step = []
    for key, value in data.items():
        name = key.replace("_", "").lower()
        if name in {"error", "failed", "success", "ok"}:
            require(type(value) is bool, "outcome")
            positive.append(not value if name in {"error", "failed"} else value)
        if name in {"done", "finished", "complete", "completed"}:
            require(value is True, "not done")
        if name in {"errorcode", "errormessage", "errors"}:
            require(value in (None, "", []), "failure")
        if name in {
            "nexturl",
            "redirect",
            "location",
            "retry",
            "retryafter",
            "command",
            "args",
            "execute",
            "action",
            "callback",
            "nextcommand",
        }:
            raise ValueError("indirect action")
        if re.fullmatch(
            r"(?:hasnext|hasmore)(?:step|phase|task|command|action|stage|steps|tasks|commands|stages|phases|actions)?|continue|more",
            name,
        ):
            require(type(value) is bool, "continuation")
            next_step.append(value)
    require(positive and all(positive) and len(next_step) == 1, "unclear")
    return next_step[0]


async def _safe_context(browser):
    context = await browser.new_context(service_workers="block", accept_downloads=False)

    async def reject(ws):
        await ws.close()

    await context.route_web_socket("**/*", reject)
    return context


class Paused:
    """Keep the exact paused browser request, never manufacture a write from a model answer."""

    def __init__(self, page, origin, path, proof, landing):
        self.page = page
        self.origin = origin
        self.path = path
        self.proof = proof
        self.landing = landing
        self.no_referrer = bool(
            landing is not None
            and landing.url == origin + path
            and landing.status == 200
            and landing.headers.get("referrer-policy", "").strip().lower()
            == "no-referrer"
        )
        self.queue = asyncio.Queue()
        self.active = False
        self.closed = False
        self.conflict = False
        self.held = set()

    async def cancel(self):
        # A paused route is still waiting for a Playwright decision even after
        # fetch() returned. Resolve it explicitly before closing the context.
        self.closed = True
        for route in tuple(self.held):
            try:
                await route.abort("blockedbyclient")
            finally:
                self.held.discard(route)

    async def gate(self, route):
        req = route.request
        try:
            path = _path(self.origin, req.url)
            require(
                not self.closed
                and req.frame == self.page.main_frame
                and not req.redirected_from,
                "frame",
            )
            if req.method == "GET":
                if req.is_navigation_request() and path == self.path and self.landing:
                    result, self.landing = self.landing, None
                    await route.fulfill(response=result)
                    return
                require(
                    not req.is_navigation_request()
                    and req.resource_type in {"script", "stylesheet", "font", "image"}
                    and STATIC.fullmatch(path)
                    and not req.post_data_buffer,
                    "asset",
                )
                asset = await route.fetch(max_redirects=0, max_retries=0, timeout=12000)
                require(asset.status == 200 and asset.url == req.url, "asset response")
                await route.fulfill(response=asset)
                return
            # request.headers can omit credential-related headers. Inspect the full set
            # while the browser request is still paused; none are persisted.
            shape = _shape(
                req,
                self.page,
                self.origin,
                self.path,
                self.proof,
                headers=await req.all_headers(),
                no_referrer=self.no_referrer,
            )
            require(
                not self.active and not self.closed and not self.conflict, "parallel"
            )
            self.active = True
            self.held.add(route)
            self.queue.put_nowait((route, shape))
            return
        except Exception:  # noqa: BLE001 - reject every unrecognized browser request
            if req.method != "GET" and not self.closed:
                self.conflict = True
                self.queue.put_nowait(None)
            await route.abort("blockedbyclient")

    async def receive(self, timeout):
        item = await asyncio.wait_for(self.queue.get(), timeout)
        require(item and not self.conflict, "unexpected mutation")
        return item

    async def validate(self):
        require(
            self.page.url == self.origin + self.path
            and not self.closed
            and not self.conflict
            and self.active
            and not await self.page.locator(
                "form,iframe,object,embed,button,input,select,textarea"
            ).count()
            and await self.page.locator(
                'meta[name="csrf-token"],meta[name="csrf_token"]'
            ).get_attribute("content", timeout=2000)
            == self.proof,
            "page changed",
        )
        visible = await self.page.locator("body").inner_text(timeout=2000)
        require(
            FRESH.search(visible)
            and not first_run.TERMS.search(visible)
            and not bootstrap.CHALLENGE.search(visible)
            and not self.conflict,
            "changed",
        )
        return digest(visible)


async def _execute(sb, model, save, browser, ctx):
    origin = sb.origin
    previous = sb.info["readiness_history"][-1]["landing"]
    chain, landing = await _landing(ctx, origin)
    path = chain[-1]["path"]
    require(
        path == previous["path"]
        and previous["status"] == 200
        and type(previous["hops"]) is int
        and previous["hops"] == len(chain) - 1
        and sb.info["ready"]["status"] == chain[0]["status"],
        "landing changed",
    )
    source = await landing.body()
    proof = _page(source)
    if not proof:
        return True
    # Only static HTML has been read. Check isolation and row counts before any script runs.
    preflight = await asyncio.to_thread(_inventory, sb, True)
    page = await ctx.new_page()
    gate = Paused(page, origin, path, proof, landing)
    await ctx.route("**/*", gate.gate)
    try:
        return await _drive(sb, model, save, browser, gate, chain, source, preflight)
    finally:
        await gate.cancel()


async def _drive(sb, model, save, browser, gate, chain, source, preflight):
    origin, path, proof, page = gate.origin, gate.path, gate.proof, gate.page
    await page.goto(origin + path, wait_until="domcontentloaded", timeout=15000)
    try:
        route, (channel, first) = await gate.receive(4)
    except TimeoutError:
        return True
    require(first in (0, 1), "start")
    endpoint = digest(channel)
    before = await asyncio.to_thread(_inventory, sb, True)
    require(before == preflight, "preflight changed")
    view = await gate.validate()
    choice = {
        "kind": "installer_sequence",
        "protocol": 1,
        "path": path,
        "method": "POST",
        "encoding": "json",
        "fields": "sequence_and_page_guard",
        "channel_sha256": endpoint,
        "channel": list(channel),
        "start": first,
        "database": "isolated_new_database",
        "mail": False,
    }
    observation = {
        "snapshot": sb.info["snapshot"],
        "source_sha256": _sha(source),
        "view_sha256": view,
        "landing": chain,
        "before": before,
        "status": 200,
        "identity": False,
    }
    history = sb.info.setdefault("recovery", [])
    # The planner journals its choice before its first suspension. A second
    # observer may have reached the same landing concurrently. It must stop.
    require(not _attempted(sb.info), "already attempted")
    approved = digest([observation, [choice]])
    async with asyncio.timeout(360):
        selected = await recovery.choose(model, history, observation, [choice], save)
    if selected != choice or not history:
        sb.issues.append("模型未批准首次引导，未提交步骤")
        return False
    row = history[-1]
    receipt = row["sequence"] = {"events": [], "outcome": "blocked"}
    row["state"] = "blocked"

    def record():
        receipt["digest"] = digest(
            [row["binding"], {k: v for k, v in receipt.items() if k != "digest"}]
        )
        save()

    try:
        record()
        require(
            type(row["selection"]["choice"]) is int
            and row["selection"]["choice"] == 1
            and row["binding"] == approved == digest([observation, [choice]])
            and row["options"] == [choice]
            and row["observed"] == observation,
            "selection changed",
        )
        while True:
            events = receipt["events"]
            index = len(events)
            expected = first + index
            require(
                _shape(
                    route.request,
                    page,
                    origin,
                    path,
                    proof,
                    headers=await route.request.all_headers(),
                    no_referrer=gate.no_referrer,
                )
                == (channel, expected),
                "changed sequence",
            )
            now = await asyncio.to_thread(_inventory, sb, index == 0)
            require(
                all(now[k] == before[k] for k in ("application", "database", "gateway"))
                and sb.origin == origin,
                "instance",
            )
            if not index:
                require(now == before, "database changed")
            seen = await gate.validate()
            require(index or seen == view, "view changed")
            event = {
                "index": expected,
                "channel_sha256": endpoint,
                "view_sha256": seen,
                "before": now,
                "state": "pending",
                "request_sha256": _sha(route.request.post_data_buffer),
                "method": "POST",
            }
            previous = events[-1] if events else None
            event["binding"] = digest([row["binding"], previous, event])
            events.append(event)
            row["state"] = "unconfirmed"
            receipt["outcome"] = "unconfirmed"
            record()
            require(
                not gate.conflict
                and page.url == origin + path
                and sb.origin == origin
                and history[-1] is row
                and row["binding"] == approved
                and digest([row["observed"], row["options"]]) == approved
                and type(row["selection"]["choice"]) is int
                and row["selection"]["choice"] == 1,
                "concurrent",
            )
            response = await route.fetch(max_redirects=0, max_retries=0, timeout=60000)
            event["status"] = response.status
            require(response.url == route.request.url, "different response")
            content = await response.body()
            event["response_sha256"] = _sha(content)
            event["response_bytes"] = len(content)
            if response.status == 403 and index:
                event["state"] = "refused"
                receipt["outcome"] = "refused"
                record()
                break
            require(
                200 <= response.status < 300
                and response.headers.get("content-type", "")
                .split(";")[0]
                .strip()
                .lower()
                == "application/json",
                "response",
            )
            more = _reply(content)
            event.update(state="acknowledged", more=more)
            record()
            if not more:
                break
            gate.active = False
            await route.fulfill(response=response)
            gate.held.discard(route)
            route, shape = await gate.receive(15)
            require(shape == (channel, expected + 1), "sequence gap")
        await gate.cancel()
        require(not gate.conflict, "ambiguous")
        async with asyncio.timeout(50):
            verify = await _safe_context(browser)
            try:
                follow, result = await _landing(verify, origin, after=True)
                html = await result.body()
                _form(origin, follow[-1]["path"], html)
            finally:
                await verify.close()
            after = await asyncio.to_thread(_inventory, sb)
            require(
                all(
                    after[k] == before[k]
                    for k in ("application", "database", "gateway")
                )
                and sb.origin == origin,
                "instance",
            )
        receipt["readback"] = {
            "landing": follow,
            "form": "local_identity",
            "source_sha256": _sha(html),
            "after": after,
        }
        if event["state"] == "refused":
            sb.issues.append(
                "首次引导末次请求被拒绝（403），已独立观察到注册或登录入口，未重放"
            )
        else:
            receipt["outcome"] = "complete"
            row["state"] = "selected"
        return True
    except (Exception, asyncio.CancelledError) as exc:
        row["error"] = type(exc).__name__
        raise
    finally:
        gate.closed = True
        record()


def _attempted(env):
    return any(
        o.get("kind") in {"installer_sequence", "first_run"}
        for r in env.get("recovery", [])
        for o in r.get("options", [])
    )


async def prepare(sb, model, save):
    """False stops ordinary onboarding. A paused or submitted action is never replayed."""
    env = sb.info
    if _attempted(env):
        return False
    profile = (env.get("php_initialization") or {}).get("profile", {})
    if (
        profile.get("kind") != "artisan_migrate"
        or not isinstance(getattr(sb, "origin", None), str)
        or sb.origin not in MANAGED_ORIGINS
        or not re.fullmatch(r"http://127\.0\.0\.1:\d+", sb.origin)
        or profile.get("mode") != "isolated_new_database"
        or env.get("environment") != "isolated"
        or sb.sessions
        or sb.library
        or sb.fixture
        or "onboarding" in env
    ):
        return True
    if profile.get("database") not in PROVIDERS:
        return True
    landing = (env.get("readiness_history") or [{}])[-1].get("landing") or {}
    if (
        landing.get("status") != 200
        or not ENTRY.fullmatch(landing.get("path", ""))
        or env.get("php_initialization", {}).get("state") != "service_responded"
    ):
        return True
    try:
        TargetPolicy(
            Target(
                name="首次引导",
                base_url=sb.origin + "/",
                authorized=True,
                environment="test",
            )
        )
        from playwright.async_api import async_playwright

        async with async_playwright() as driver:
            browser = await driver.chromium.launch(
                args=[
                    "--no-proxy-server",
                    "--disable-quic",
                    "--disable-background-networking",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ]
            )
            try:
                ctx = await _safe_context(browser)
                try:
                    return await _execute(sb, model, save, browser, ctx)
                finally:
                    await ctx.close()
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001 - fail closed without affecting independent checks
        sb.issues.append("首次引导未核实，已停止自动提交：" + type(exc).__name__)
        return False
