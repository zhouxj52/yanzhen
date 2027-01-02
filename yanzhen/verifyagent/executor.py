"""Trusted Web/API tools. No eval, shell, caller scripts, or caller-authored evidence."""
from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from urllib.parse import urlsplit

import httpx

from .schema import Action, Evidence, Locator, Probe, Run, Target, now, digest
from .security import PolicyError, Redactor, TargetPolicy, secret_headers
from .repository import path
from .collection_scope import pagination
from .pointers import json_pointer, count_rows
from .response_json import http_payload, response_json
from .openapi_receipt import TOOL as OPENAPI_DESCRIPTION
from .bindings import materialize
from .sessions import cookies, api_headers, browser_cookies, browser_state, scoped_api_auth


def locate(page, locator: Locator):
    if locator.by == "text":
        return page.get_by_text(locator.value, exact=True)
    if locator.by in {"row_button", "row_cell"}:
        cell = page.get_by_role("cell", name=locator.value, exact=True)
        if locator.by == "row_cell":
            return cell
        row = page.get_by_role("row").filter(has=cell)
        if re.fullmatch(r"[\u3400-\u9fff]{2}",locator.role):
            return row.get_by_role("button",name=re.compile(r"^"+r"\s*".join(locator.role)+"$"))
        return row.get_by_role("button", name=locator.role, exact=True)
    if locator.by == "role":
        return page.get_by_role(locator.role, name=locator.value, exact=True)
    if locator.by == "label":
        return page.get_by_label(locator.value, exact=True)
    if locator.by == "placeholder":
        return page.get_by_placeholder(locator.value, exact=True)
    if locator.by == "testid":
        return page.get_by_test_id(locator.value)
    return page.locator("css=" + locator.value)


class RepeatedBrowserDenial(TimeoutError):
    """The pilot could not settle with the same denied background request."""


class BrowserTraffic:
    """Pace bursts per page without letting background fetches spend API calls.

    Only managed pilot sessions opt in. The counters span client resets within
    a batch. No path, actor, request body or query is exported.
    """

    def __init__(self):
        self.stats = dict(seen=0, paced=0, saturated=0, denied=0)

    @staticmethod
    def rejection(activity, request, stamp):
        # Per page. Never retain the URL, query, body or actor in the journal.
        # A single fan-out on startup does not establish a persistent loop.
        recent = activity.setdefault("rejected", {})
        for key in [k for k, (_, last, _) in recent.items() if stamp - last > 1.25]:
            del recent[key]
        key = hash((request.method, urlsplit(request.url).path))
        start, _, count = recent.get(key, (stamp, stamp, 0))
        recent[key] = (start, stamp, count + 1)

    @staticmethod
    def repeating(activity, stamp):
        return any(count >= 8 and last - start >= 2 and stamp - last < 0.75
                   for start, last, count in activity.get("rejected", {}).values())

    def page(self):
        ready = {}
        available = 0.0

        async def pace(request):
            nonlocal available
            stamp = time.monotonic()
            key = (request.method, urlsplit(request.url).path)
            if len(ready) > 96:
                for k in [k for k, v in ready.items() if v <= stamp]:
                    del ready[k]
            # Virtual token buckets. Permit short fan-outs at startup. Never
            # accumulate an unbounded queue of route callbacks during a loop.
            due = max(stamp, ready.get(key, 0.0) - 2.75, available - 2.0)
            if due - stamp > 1:
                self.stats["saturated"] += 1
                raise PolicyError("页面请求过于密集，当前读取未执行")
            ready[key] = max(stamp, ready.get(key, 0.0)) + 0.25
            available = max(stamp, available) + 1 / 32
            if due > stamp:
                self.stats["paced"] += 1
                await asyncio.sleep(due - stamp)

        return pace


class ToolExecutor:
    def __init__(self, target: Target, run: Run, policy: TargetPolicy):
        self.target, self.run, self.policy = target, run, policy
        self.redact = Redactor(target)
        self.clients, self.contexts, self.pages = {}, {}, {}
        for actor in target.identities:
            self.redact.values.update(c["value"] for c in browser_cookies(target,actor))
            self.redact.values.update(api_headers(target,actor).values())
            for value in scoped_api_auth(target,actor).values():
                self.redact.values.update([value,value[7:]])
        self.driver = self.browser = None
        self.namespace = uuid.uuid4().hex
        self.allow_mutations = False
        self.form_guard = None
        self.current_action = "setup"
        self.current_contract = ""
        self.blocks = []
        # Code only. Never persist attempted URLs, bodies, or headers.
        self.denial_receipts = []
        self.denied_assets = []
        self.response_tasks = []
        self.bindings = False
        self.response_terminal = None
        self.ui_checkpoints = {}
        self.inflight = set()
        self.ui_reads = None
        self.browser_diagnostics = None
        self.session_start = None
        self._renewed = {}
        self.identity_guard = None
        self._session_candidate = None
        self._closing = False
        self.page_activity = {}
        self.last_activity = 0.0
        self.browser_traffic = None
        self.network_budget = 300
        self.started = time.monotonic()

    def headers(self, actor):
        headers = secret_headers(self.target, actor)
        if self.target.namespace_header:
            if self.target.namespace_header.lower() in {k.lower() for k in headers}:
                raise PolicyError("Identity cannot override the sandbox namespace")
            headers[self.target.namespace_header] = self.namespace
        return headers

    async def request(self, actor: str, method: str, url: str, body=None, *, creation=None, description=False, written_json=False):
        if method not in {"GET", "HEAD"} and not self.allow_mutations:
            raise PolicyError("This write requires explicit action approval")
        bound = getattr(self, "bindings", False) is True
        if written_json:
            from .projects import MANAGED_ORIGINS
            if (not bound or actor != "anonymous" or method != "GET" or body is not None
                    or creation is not None or self.policy.base_origin not in MANAGED_ORIGINS
                    or self.policy.path_prefix != "/"):
                raise PolicyError("书面 JSON 判据只允许在隔离仓库环境匿名读取")
        if description:
            from .openapi_receipt import PATH, summarize
            from .projects import MANAGED_ORIGINS
            if (not bound or actor != "anonymous" or method != "GET" or body is not None
                    or creation is not None or self.policy.base_origin not in MANAGED_ORIGINS
                    or self.policy.path_prefix != "/" or not PATH.fullmatch("/" + url)):
                raise PolicyError("规范检查只允许隔离环境中的同源匿名读取")
        if creation is not None:
            from .projects import MANAGED_ORIGINS
            if (not bound or self.policy.base_origin not in MANAGED_ORIGINS
                    or method not in ("PUT","POST") or not isinstance(creation,str)
                    or not re.fullmatch("[0-9a-f]{64}", creation)
                    or not isinstance(body,dict) or not any(
                        key in ("title","label","name","subject") and isinstance(value,str)
                        and re.fullmatch("qa-[0-9a-f]{16}",value) for key,value in body.items())):
                raise PolicyError("创建必须绑定隔离环境中的契约和测试标记")
        if actor not in self.clients:
            from .network import PinnedTransport
            transport = PinnedTransport(urlsplit(self.policy.base_origin).hostname, self.policy.pinned_ip) if self.policy.pinned_ip else None
            self.clients[actor] = httpx.AsyncClient(headers=self.headers(actor), cookies=cookies(self.target,actor), transport=transport, timeout=10, trust_env=False, follow_redirects=False)
        for _ in range(5):
            self.network_budget -= 1
            if self.network_budget < 0:
                raise PolicyError("Network request budget exhausted")
            checked = self.policy.validate(url)
            extra={}
            if bound:
                if method=="POST" or creation is not None:
                    extra.update(api_headers(self.target,actor))
                if not written_json and urlsplit(checked).path.startswith("/api/") and (method in ("GET","POST") or creation is not None):
                    extra.update(scoped_api_auth(self.target,actor))
            if description or written_json:
                # Reconfirm without the first response's cookies, including a
                # session silently set during a redirect. Never follow redirects.
                self.clients[actor].cookies.clear()
                extra["Cache-Control"] = "no-cache"
            async with self.clients[actor].stream(method, checked, json=body, headers=extra) as response:
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > 131072:
                        raise PolicyError("HTTP response exceeds 128 KiB")
                if description:
                    summary = summarize(data, response.headers.get("content-type", ""), "/" + url, response.status_code, self.current_action)
                    return dict(status=response.status_code, body=summary, url=checked, method=method, representation=OPENAPI_DESCRIPTION)
                if response.status_code == 422 and response.headers.get("X-YZ-Invocation-Error") == "1":
                    from .projects import MANAGED_ORIGINS
                    if self.policy.base_origin in MANAGED_ORIGINS and checked == self.policy.base_origin + "/invoke":
                        raise ValueError("隔离调用器未取得可核对的返回值")
                if response.status_code in {301, 302, 303, 307, 308}:
                    # Do not silently turn a mutating redirect into a GET.
                    if method not in {"GET", "HEAD"}:
                        raise PolicyError("Mutating redirects require a new reviewed action")
                    if bound:
                        # An endpoint redirecting to a login page is not HTTP 200.
                        return {"status": response.status_code, "body": {}, "url": checked, "method": method}
                    from urllib.parse import urljoin
                    url = self.policy.validate(urljoin(checked, response.headers.get("location", "")))
                    continue
                payload, representation = http_payload(data, response.headers.get("content-type", ""))
                result={"status": response.status_code, "body": payload, "url": checked, "method": method}
                if bound:
                    result["representation"] = representation
                if method=="GET" and isinstance(payload,(list,dict)):
                    try:
                        meta=pagination(response.headers)
                        if meta:
                            result["list_totals"]=meta
                    except ValueError:
                        result["partial_collection"]=True
                    if response.status_code==206:
                        result["partial_collection"]=True
                return result
        raise PolicyError("Redirect budget exhausted")

    async def page(self, actor: str):
        if actor in self.pages:
            if self.page_activity.get(self.pages[actor],{}).get("stalled"):
                raise RepeatedBrowserDenial("repeated_unapproved_request")
            return self.pages[actor]
        if self.browser is None:
            from playwright.async_api import async_playwright
            try:
                self.driver = await async_playwright().start()
            except NotImplementedError as exc:
                raise RuntimeError('Browser subprocess is unavailable on this event loop. On Windows start the service without --reload or multiple workers.') from exc
            args = ["--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic", "--no-proxy-server"]
            if self.policy.pinned_ip:
                args.append(f'--host-resolver-rules=MAP {urlsplit(self.policy.base_origin).hostname} {self.policy.pinned_ip}')
            self.browser = await self.driver.chromium.launch(headless=True, args=args)
        context = await self.browser.new_context(storage_state=browser_state(self.target, actor), java_script_enabled=not getattr(self,"server_forms",False), extra_http_headers=self.headers(actor), service_workers="block", accept_downloads=False, viewport={"width":1200,"height":800})

        records = browser_cookies(self.target,actor)
        if records:
            await context.add_cookies(records)

        traffic = self.browser_traffic
        pace = traffic.page() if traffic else None

        async def gate(route):
            separate = False
            request = route.request
            from .projects import MANAGED_ORIGINS
            try:
                if self._closing:
                    await route.abort("blockedbyclient")
                    return
                self.policy.validate(request.url)
                from urllib.parse import urlsplit
                # Vite may issue thousands of same-origin module GETs. Preserve
                # the separate business request limit and mutation approval.
                asset = (self.policy.base_origin in MANAGED_ORIGINS and request.method=="GET"
                         and request.resource_type in {"script","stylesheet","font","image"}
                         and not re.match(r"^/(api|graphql)(/|$)",urlsplit(request.url).path))
                separate = (traffic is not None and not asset and self.bindings
                            and self.policy.base_origin in MANAGED_ORIGINS)
                if separate:
                    traffic.stats["seen"] += 1
                    if request.method in {"GET", "HEAD", "OPTIONS"}:
                        await pace(request)
                elif not asset:
                    self.network_budget -= 1
                if not separate and self.network_budget < 0:
                    raise PolicyError("Network request budget exhausted")
                if request.method not in {"GET", "HEAD", "OPTIONS"} and not self.allow_mutations:
                    if (self.ui_reads and self.bindings and not self.form_guard
                            and self.policy.base_origin in MANAGED_ORIGINS
                            and request.frame == page.main_frame):
                        from ..acceptanything.rpc_observation import permit, denial, handshake
                        permits, events = self.ui_reads
                        receipt = permit(request, self.policy.base_origin, permits, actor)
                        if not receipt and actor=="anonymous" and not records and separate:
                            from ..acceptanything.rpc_observation import public_permit
                            receipt = public_permit(request,self.policy.base_origin, permits,
                                                    getattr(self,"public_read_samples",{}))
                        if receipt:
                            if separate:
                                await pace(request)
                            # Throttling may have outlived the session. A late route
                            # must not dispatch or mutate the sealed audit trail.
                            if self._closing:
                                await route.abort("blockedbyclient")
                                return
                            if (actor == "member" and self.identity_guard and actor in self._renewed
                                    and request.url == self.policy.base_origin + receipt["path"]):
                                self._session_candidate = request
                            events.append(receipt)
                            await route.continue_()
                            return
                        # The original protocol is job-scoped. New plans bind a
                        # single startup to each new synthetic member context.
                        if (self.session_start and records and actor=="member" and separate
                                and self.current_action=="setup" and not self._closing
                                and self.page_activity.get(page,{}).get("initial") is True):
                            auth, uses = self.session_start
                            shape = handshake(request, self.policy.base_origin)
                            epoch = getattr(self,"session_epoch",None)
                            eligible = (not uses if epoch is None else
                                        all(u["context"] < epoch for u in uses))
                            if eligible and shape and auth==dict(shape,actor=actor):
                                uses.append(dict(actor=actor, kind="startup",
                                                 **({"context":epoch} if epoch is not None else {})))
                                if epoch is not None:
                                    self._renewed[actor]=(context,records,request)
                                await route.continue_()
                                return
                        if self.browser_diagnostics is not None and not self._closing:
                            code = denial(request,self.policy.base_origin,permits,actor)
                            counts = self.browser_diagnostics
                            counts[code] = counts.get(code,0) + 1
                    raise PolicyError("Browser write has no action approval")
                if self.form_guard and request.method not in {"GET","HEAD","OPTIONS"}:
                    if (request.method,request.url)!=self.form_guard or self.form_sent or (
                            getattr(self, "form_owner", None) is not None and (
                                request.frame != self.form_owner.main_frame or request.resource_type != "document"
                            )
                    ):
                        raise PolicyError("表单写入偏离已冻结目标或重复提交")
                    validator = getattr(self, "form_payload_guard", None)
                    if validator is not None and not validator(request):
                        raise PolicyError("实际提交字段与授权不一致")
                    self.form_sent=True
                    self.submission=request
                await route.continue_()
            except (ValueError, TypeError) as exc:
                if separate:
                    traffic.stats["denied"] += 1
                    if str(exc) == "Browser write has no action approval":
                        if request.resource_type in ("fetch", "xhr") and page in self.page_activity:
                            activity = self.page_activity[page]
                            traffic.rejection(activity, request, time.monotonic())
                            if (not activity.get("stalled") and self.current_action=="setup"
                                    and getattr(self,"session_epoch",None) is not None
                                    and BrowserTraffic.repeating(activity,time.monotonic())):
                                # Quiesce persistent background traffic between two
                                # model turns without reissuing any business action.
                                activity["stalled"]=True
                                asyncio.create_task(self._stop_polling(page))
                        # A delayed rejection cannot become a permitted write.
                        try:
                            await pace(request)
                        except PolicyError:
                            pass
                # Continue to deny external traffic. A decorative image isn't a required business request.
                if self.bindings and self.policy.base_origin in MANAGED_ORIGINS and request.resource_type=="image" and request.method=="GET" and str(exc)=="Cross-origin requests and redirects are blocked":
                    self.denied_assets.append({"type":"image","decision":"blocked","reason":"external_origin"})
                else:
                    self.blocks.append(self.redact(str(exc)))
                    reason = "other"
                    if (self.bindings and self.policy.base_origin in MANAGED_ORIGINS
                            and request.method=="POST" and request.resource_type in ("fetch","xhr")
                            and str(exc)=="Browser write has no action approval"):
                        # Only reached after same-origin validation. The POST
                        # remains blocked, even if the document itself loaded.
                        reason = "background_write"
                    self.denial_receipts.append({"reason":reason, "actor":actor,
                                                  "resource":request.resource_type})
                await route.abort("blockedbyclient")

        async def route_request(route):
            try:
                await gate(route)
            except Exception as exc:
                # A denied request may finish aborting during disposal. Never
                # fall through to an unguarded network request during teardown.
                if not self._closing or type(exc).__name__ != "TargetClosedError":
                    raise
        await context.route("**/*", route_request)
        await context.route_web_socket("**/*", lambda socket: socket.close())
        page = await context.new_page()
        page.set_default_timeout(4000)
        page.on("dialog", lambda dialog: dialog.dismiss())

        def response_received(response):
            action_id, contract_id = self.current_action, self.current_contract
            task = asyncio.create_task(self.record_response(response, action_id, contract_id))
            self.response_tasks.append(task)

        if self.bindings:
            activity = self.page_activity[page] = {"requests":set(), "at":time.monotonic(), "initial":True}
            def request_started(request):
                if request.resource_type in {"xhr","fetch","document"}:
                    activity["requests"].add(request)
                    activity["at"]=time.monotonic()
                    self.inflight.add(request)
                    self.last_activity = time.monotonic()

            def request_ended(request):
                if request in activity["requests"]:
                    activity["requests"].discard(request)
                    activity["at"]=time.monotonic()
                self.inflight.discard(request)
                self.last_activity = time.monotonic()

            def subscription_started(response):
                # A confirmed SSE subscription remains open for the lifetime of
                # the page. Exclude only this exploratory waiter. The formal
                # evidence path still tracks the connection until it closes.
                req = response.request
                if (traffic is None or req not in activity["requests"]
                        or req.resource_type not in {"fetch", "xhr"}
                        or req.method != "GET" or response.status != 200
                        or self.policy.base_origin not in MANAGED_ORIGINS
                        or urlsplit(req.url)[:2] != urlsplit(self.policy.base_origin)[:2]
                        or req.headers.get("accept", "").strip().lower() != "text/event-stream"
                        or response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                        != "text/event-stream"):
                    return
                activity["requests"].discard(req)
                activity["at"] = time.monotonic()
                activity["subscriptions"] = activity.get("subscriptions", 0) + 1

            from .projects import MANAGED_ORIGINS
            page.on("response", subscription_started)
            page.on("request", request_started)
            page.on("requestfinished", request_ended)
            page.on("requestfailed", request_ended)
        page.on("response", response_received)
        self.contexts[actor], self.pages[actor] = context, page
        if not self.bindings or not cookies(self.target,actor):
            from .projects import MANAGED_ORIGINS
            # Cold module compilation can exceed the locator timeout. This only
            # changes initial navigation, never the frozen action timeouts.
            initial_ms = 45000 if self.policy.base_origin in MANAGED_ORIGINS else 4000
            await page.goto(self.policy.validate(self.target.base_url), wait_until="domcontentloaded", timeout=initial_ms)
        return page

    def evidence(self, source_type: str, value, action_id: str, *, ok=True, error=None, artifact=None, contract_id=None, **provenance):
        from .oracle import same
        display = self.redact(value)
        protected = not same(value, display)
        evidence = Evidence(run_id=self.run.id, contract_id=contract_id or self.current_contract, action_id=action_id, source_type=source_type,
                            observed_value=display, artifact_reference=artifact,
                            provenance=self.redact({"executor":"yanzhen.verifyagent.ToolExecutor/v1", "ok":ok, "error":error, "namespace":self.namespace,
                                                    **provenance, 'value_fidelity':'protected' if protected else 'exact'})).seal()
        if protected and source_type in {'dom_text','dom_visible','http_json','http_status','tool_result'}:
            if len(json.dumps(value, ensure_ascii=False).encode('utf-8')) <= 131072:
                evidence.protect_value(value, self.redact)
        self.run.evidence.append(evidence)
        return evidence

    async def record_response(self, response, action_id, contract_id):
        try:
            checked = self.policy.validate(response.url)
            if response.request.resource_type not in {"fetch", "xhr", "document"}:
                return
            value = {"url":checked, "method":response.request.method, "status":response.status}
            length = response.headers.get("content-length")
            if length and int(length) <= 32768 and "json" in response.headers.get("content-type", ""):
                value["body"] = response_json(await response.body())
            self.evidence("http_response", value, action_id, contract_id=contract_id)
        except Exception:
            # An auxiliary network capture cannot erase a completed deterministic probe.
            return

    async def observe(self, actor="anonymous"):
        if self.target.interface == "api":
            result = await self.request(actor, "GET", self.target.base_url)
            value = self.redact({"api_entry":result,"actors":["anonymous", *self.target.identities]})
            self.evidence("api_snapshot", value, "observe")
            return value
        page = await self.page(actor)
        # Browser-generated descriptors only; no arbitrary script is accepted from a planner.
        elements = await page.locator("button, a, input, textarea, select, [data-testid], [role=status]").evaluate_all("els => els.slice(0,60).map(e=>({tag:e.tagName.toLowerCase(),id:e.id,role:e.getAttribute('role'),text:(e.innerText||'').slice(0,120),label:e.getAttribute('aria-label')||Array.from(e.labels||[]).map(l=>l.innerText).join(' ').slice(0,120),placeholder:e.getAttribute('placeholder'),testid:e.getAttribute('data-testid'),type:e.getAttribute('type'),name:e.name,href:e.getAttribute('href')}))")
        for item in elements:
            if item['testid']:
                item['locator'] = {'by':'testid','value':item['testid']}
            elif item['tag']=='button' and item['text'].strip():
                item['locator'] = {'by':'role','role':'button','value':item['text'].strip()}
            elif item['role'] == 'status':
                item['locator'] = {'by':'role','role':'status','value':item['label'] or ''}
                if not item['label']:
                    item['locator'] = {'by':'css','value':'[role="status"]'}
            elif item['label']:
                item['locator'] = {'by':'label','value':item['label']}
        text = (await page.locator("body").inner_text())[:10000]
        value = self.redact({"url":page.url, "text":text, "elements":elements, "actors":["anonymous", *self.target.identities], "network_blocks":self.blocks[-5:]})
        self.evidence("page_snapshot", value, "observe")
        return value

    @staticmethod
    def needs_approval(action: Action):
        # Click/fill/select may trigger autosave or form submissions in unknown applications.
        return action.kind in {"click", "fill", "select"} or (action.kind == "http_request" and action.method not in {"GET", "HEAD"})

    async def act(self, action: Action, approved=False):
        self.current_action = action.id
        self.allow_mutations = approved
        self.form_guard=None
        self.form_sent=False
        self.submission=None
        before_assets=len(self.denied_assets)
        before_blocks = len(self.blocks)
        started = time.monotonic()
        value, error, ok, artifact = None, None, False, None
        try:
            for attempt in range(action.retries + 1):
                try:
                    async with asyncio.timeout(action.timeout_ms / 1000 + 1):
                        value = await self._act(action)
                    break
                except Exception:
                    if self.needs_approval(action) or attempt == action.retries:
                        raise
            if len(self.blocks) > before_blocks:
                raise PolicyError(self.blocks[-1])
            ok = True
        except Exception as exc:
            error = {"type":type(exc).__name__, "message":self.redact(str(exc))[:600], "category":"policy" if isinstance(exc, PolicyError) else "tool"}
        finally:
            self.allow_mutations = False
        if self.response_tasks:
            pending, self.response_tasks = self.response_tasks, []
            await asyncio.gather(*pending, return_exceptions=True)
        page = self.pages.get(action.actor)
        screenshot_redaction = 'not_applicable'
        if page:
            try:
                directory = path("runs", self.run.id)
                directory.mkdir(parents=True, exist_ok=True)
                artifact = "screen-" + uuid.uuid4().hex + ".png"
                from .screenshots import capture_masked, POLICY
                await capture_masked(page, directory / artifact, self.redact.values)
                screenshot_redaction = POLICY
            except Exception:
                artifact = None
                screenshot_redaction = 'unavailable'
        observation = self.evidence("tool_result", value, action.id, ok=ok, error=error, artifact=artifact,
                                    action_digest=digest(action), screenshot_redaction=screenshot_redaction, denied_assets=self.denied_assets[before_assets:])
        row = {"contract_id":self.current_contract, "action":self.redact(action.model_dump(mode="json")), "action_digest":digest(action), "ok":ok,
               "observed_value":observation.observed_value,
               "error":error, "evidence_id":observation.evidence_id, "duration_ms":round((time.monotonic()-started)*1000), "timestamp":now()}
        self.run.trace.append(row)
        return row

    async def settle(self, page, action):
        # SPA navigation may retain the previous document's networkidle flag.
        # Wait for this action's requests and the actual frozen UI checkpoint.
        self.last_activity = time.monotonic()
        deadline = self.last_activity + action.timeout_ms / 1000
        activity = getattr(self,"page_activity",{}).get(page) if action.id=="pilot" else None
        pending = activity["requests"] if activity else self.inflight
        if activity:
            activity["at"]=self.last_activity
        while time.monotonic() < deadline:
            if not pending and time.monotonic() - (activity["at"] if activity else self.last_activity) >= 0.25:
                ready = True
                for locator, visible in self.ui_checkpoints.get(action.id, []):
                    if await locate(page, self.control(locator, action.actor)).is_visible() != visible:
                        ready = False
                        break
                if ready:
                    return
            await asyncio.sleep(0.04)
        # Only the exploratory snapshot reached its deadline. A settled
        # page, other actor and the formal checkpoint are never short-circuited.
        if activity and getattr(self, 'browser_traffic', None) and BrowserTraffic.repeating(activity, time.monotonic()):
            raise RepeatedBrowserDenial("repeated_unapproved_request")
        # A missing/extra row is a business observation. An unfinished HTTP
        # transaction is inconclusive. Never repeat a write to settle a view.
        if pending:
            raise TimeoutError("页面仍有未完成请求，无法核实操作结果")

    def resolve(self, text, actor):
        if not self.bindings:
            return text
        return materialize(text, self.run.trace, self.current_contract, actor)

    def control(self, locator, actor):
        if locator.by in {"row_button", "row_cell"}:
            return locator.model_copy(update={"value": self.resolve(locator.value, actor)})
        return locator

    async def _act(self, a: Action):
        from .oracle import same
        if a.kind == "http_request":
            scope = {}
            if a.value == "operator-json/v1":
                if (not self.bindings or a.actor != "anonymous" or a.method != "GET"
                        or a.json_body is not None or a.retries or a.locator or a.depends_on
                        or (a.url != "." and not re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*", a.url))):
                    raise PolicyError("书面 JSON 判据只允许匿名、无参数、单次读取")
                scope["written_json"] = True
            if a.value == OPENAPI_DESCRIPTION:
                if a.retries or a.locator or "{{" in a.url:
                    raise PolicyError("规范检查不允许重试、替换或额外操作")
                scope["description"] = True
            if isinstance(a.value,dict) and "collection_write" in a.value:
                if "creation" in a.value:
                    if not isinstance(a.value["creation"],str) or not re.fullmatch("[0-9a-f]{64}",a.value["creation"]):
                        raise ValueError("创建契约指纹不完整")
                    scope["creation"]=a.value["creation"]
                scoped = "marker_query" in a.value
                if (not self.bindings or a.method not in (("POST","PUT") if scope else ("POST",)) or not a.json_body
                    or set(a.value) != {"collection_write", *scope} | ({"marker_query"} if scoped else set())
                    or type(a.value["collection_write"]) is not int
                    or a.value["collection_write"] not in {1,2}):
                    raise ValueError("集合写入必须来自冻结用例")
                # A failed or partial baseline is not permission to submit.
                prior=[e for e in self.run.evidence if e.contract_id==self.current_contract
                    and e.source_type=="response" and e.provenance.get("row_count")]
                url=self.policy.validate(self.resolve(a.url,a.actor))
                prior_rows=[row for row in self.run.trace if row["contract_id"]==self.current_contract]
                if scoped:
                    # A declared search is evidence only for its own result set.
                    # Require the exact same unique marker and empty scope at this
                    # origin. Never forward the filter to the mutating request.
                    key=a.value["marker_query"]
                    field=next(iter(a.json_body))
                    marker=a.json_body[field]
                    if (not scope or self.target.namespace_header or a.actor!="member" or
                        len(prior)!=1 or len(prior_rows)!=1 or len(a.json_body)!=1
                        or field not in ("name","title","subject","label")
                        or not isinstance(key,str) or not re.fullmatch("[a-zA-Z][a-zA-Z0-9_-]{0,48}",key)
                        or not isinstance(marker,str) or not re.fullmatch("qa-[0-9a-f]{16}",marker)
                        or not re.fullmatch(r"/api/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+",urlsplit(url).path)
                        or urlsplit(url).query or urlsplit(url).fragment
                        or prior_rows[0]["action"]["actor"]!=a.actor
                        or prior_rows[0]["action"]["url"]!=a.url+"?"+key+"="+marker
                        or (prior_rows[0].get("observed_value") or {}).get("body")!=[]
                        or prior_rows[0]["observed_value"].get("partial_collection")
                        or prior[0].provenance["row_count"]["field"]!=field):
                        raise ValueError("检索限定未确认，冻结计划不允许写入")
                    from .collection_scope import verify_totals
                    verify_totals(prior_rows[0]["observed_value"].get("list_totals",{}),0)
                    url=url+"?"+key+"="+marker
                prior_ids={row["evidence_id"] for row in prior_rows if row["ok"]
                    and row["action"]["kind"]=="http_request" and row["action"]["method"]=="GET"
                    and row["observed_value"].get("url")==url and row["observed_value"].get("status")==200}
                if (not prior or len(prior)!=a.value["collection_write"]
                    or len(prior_rows)!=len(prior) or len(prior_ids)!=len(prior)
                    or {e.provenance.get("receipt") for e in prior}!=prior_ids
                    or not all(e.content_hash==digest(e.model_dump(exclude={"content_hash"}))
                         and e.provenance.get("resolved_url")==url
                         and e.provenance.get("status")==200 for e in prior)
                    or len({e.provenance["row_count"]["field"] for e in prior})!=1
                    or len({e.provenance.get("actor") for e in prior})!=len(prior)
                    or not any(e.provenance.get("actor")==a.actor for e in prior) or
                    not all(e.provenance.get("ok") and type(e.observed_value) is int and e.observed_value==0
                    and e.provenance["row_count"]["marker"]==a.json_body.get(e.provenance["row_count"]["field"]) for e in prior)):
                    raise ValueError("写入前未证实测试记录不存在")
            result = await self.request(a.actor, a.method, self.resolve(a.url, a.actor), a.json_body, **scope)
            if a.value == "operator-json/v1" and (
                result["status"] >= 500 or result["status"] in {408, 425, 429} or (
                    200 <= result["status"] < 300
                    and result.get("representation") not in {"json", "other_json"}
                )
            ):
                self.evidence("http_response", result, a.id)
                raise ValueError("响应不可用于书面 JSON 核验，保留原始响应")
            if scope.get("description") and result["body"]["state"] == "unsupported":
                self.evidence("http_response", result, a.id)
                raise ValueError("规范包含未支持的 YAML 表达或无可核对的 HTTP 操作")
            if self.bindings and a.id != self.response_terminal and not 200 <= result["status"] < 300:
                self.evidence("http_response", result, a.id)
                raise ValueError("目录操作未成功，HTTP " + str(result["status"]))
            return result
        if a.kind in {"assert_status", "assert_json", "compare_state"}:
            if not isinstance(a.value, dict):
                raise ValueError("Assertion tool parameters must be a JSON object")
            if a.kind == "compare_state":
                def measured(name):
                    return next(e.comparison_value() for e in reversed(self.run.evidence) if e.contract_id == self.current_contract and e.provenance.get("probe_id") == name and e.provenance.get("ok"))
                left, right = measured(a.value["left_probe"]), measured(a.value["right_probe"])
                return {"left":left,"right":right,"equal":same(left,right)}
            row = next(x for x in reversed(self.run.trace) if x["contract_id"] == self.current_contract and x["action"]["id"] == a.value["action_id"] and x["ok"])
            observed = next(e.comparison_value() for e in self.run.evidence if e.evidence_id == row["evidence_id"])
            actual = observed["status"] if a.kind == "assert_status" else json_pointer(observed["body"], a.value.get("pointer", ""))
            return {"actual":actual,"expected":a.value["expected"],"matches":same(actual,a.value["expected"])}
        page = await self.page(a.actor)
        if a.kind == "navigate":
            dest = self.policy.validate(self.resolve(a.url,a.actor))
            response = await page.goto(dest, wait_until="domcontentloaded", timeout=a.timeout_ms)
            if a.value=="exact_page" and self.bindings:
                await self.settle(page,a)
            if a.value=="exact_page" and (not response or response.status!=200 or page.url!=dest):
                raise ValueError("目标页面不可用或已重定向")
            if getattr(self,"server_forms",False) and (not response or response.status not in (200,403) or page.url != dest):
                raise ValueError("表单页面不可用")
            if self.bindings and "{{" in a.url and page.url != dest:
                raise ValueError("交接地址发生重定向")
            return {"url":page.url,"status":response.status if response else None}
        if a.kind == "reload":
            previous=page.url
            response = await page.reload(wait_until="domcontentloaded", timeout=a.timeout_ms)
            if a.value=="fresh_read" or isinstance(a.value,dict) and "query" in a.value:
                if self.bindings:
                    await self.settle(page,a)
                if not response or response.status!=200 or page.url!=previous:
                    raise ValueError("回读页面重定向或未就绪")
                if isinstance(a.value,dict):
                    from urllib.parse import parse_qs
                    if "listing" in a.value and (urlsplit(page.url).path != a.value["listing"] or urlsplit(page.url).fragment):
                        raise ValueError("检索离开约定列表")
                    if parse_qs(urlsplit(page.url).query, keep_blank_values=True).get(a.value["query"])!=[a.value["expected"]]:
                        raise ValueError("未确认唯一提交的检索参数")
            if getattr(self,"server_forms",False) and (not response or response.status!=200):
                raise ValueError("重读对象失败")
            if self.bindings and a.value == "share_id":
                key = urlsplit(self.policy.validate(page.url)).path.rstrip("/").split("/")[-1]
                if not response or response.status != 200 or not re.fullmatch(r"[\w-]+",key):
                    raise ValueError("未取得业务对象标识")
                return {"url":page.url,"status":response.status,"body":{"id":key}}
            return {"url":page.url,"status":response.status if response else None}
        bound = self.control(a.locator, a.actor)
        locator = locate(page, bound)
        if a.kind == "click":
            form=a.value.get("form") if isinstance(a.value,dict) else None
            if form:
                info=await locator.evaluate("""e=>({method:e.form.method,path:e.form.action,label:(e.innerText||e.value||'').trim(),override:e.hasAttribute('formaction')||e.hasAttribute('formmethod')})""")
                if info!=dict(method=form["method"],path=self.policy.validate(form["path"]),label=form["label"],override=False):
                    raise ValueError("表单与已冻结的提交对象不匹配")
                self.form_guard=(form["method"].upper(),info["path"])
            activation="click"
            if form and form["method"]=="get":
                self.allow_mutations=False
                if (a.value.get("activation")=="visible-submit-or-enter"
                        and not await locator.is_visible()):
                    from .projects import MANAGED_ORIGINS
                    if not self.bindings or self.policy.base_origin not in MANAGED_ORIGINS or bound.by!="css" or bound.value!=form["submit"]:
                        raise ValueError("未确认属于当前任务的检索表单")
                    entry=page.locator(form["edit"])
                    if (await entry.count()!=1 or not await entry.is_visible() or not await entry.is_editable()
                        or not await locator.is_enabled()
                        or not await entry.evaluate("""(field,button)=>field.tagName==='INPUT' &&
                                ['text','search'].includes(field.type) && field.form && field.form===button.form &&
                                button.type==='submit' && !button.disabled && !(button.name||button.formTarget) &&
                                !field.form.target && !field.form.querySelector('[formaction],[formmethod]') &&
                                [...field.form.elements].filter(e=>e.type==='submit').length===1""",
                                await locator.element_handle())):
                        raise ValueError("无法确认键盘提交与冻结表单一致")
                    activation="enter"
                    await entry.press("Enter",timeout=a.timeout_ms)
            if activation=="click":
                await locator.click(timeout=a.timeout_ms)
            if form and form["method"]=="post" and not self.form_sent:
                raise ValueError("表单写入没有请求回执，禁止重试")
            if self.submission:
                response=await self.submission.response()
                if not response or not 200<=response.status<400 or response.status in (307,308):
                    raise ValueError("未确认表单请求成功，不重复写入")
            if self.bindings:
                await self.settle(page,a)
                return {"action_completed": True, "locator": bound.model_dump(),**({"activation":activation} if form else {})}
        elif a.kind == "fill":
            if getattr(self,"guarded_form",False):
                self.allow_mutations=False
            await locator.fill(str(a.value), timeout=a.timeout_ms)
        elif a.kind == "select":
            await locator.select_option(str(a.value), timeout=a.timeout_ms)
        elif a.kind in {"wait_for", "assert_visible"}:
            await locator.wait_for(state="visible", timeout=a.timeout_ms)
        elif a.kind == "assert_text":
            return {"text":await locator.inner_text(timeout=a.timeout_ms)}
        return {"action_completed":True}

    async def probe(self, probe: Probe, **context):
        try:
            if probe.source_type == "response":
                if not self.bindings:
                    raise ValueError("响应检查只适用于已批准的多步用例")
                row = self.run.trace[-1]
                action = row["action"]
                if not (row["ok"] and row["contract_id"] == self.current_contract and action["id"] == self.current_action and action["kind"] == "http_request" and action["actor"] == probe.actor):
                    raise ValueError("没有匹配的同用例 HTTP 响应")
                receipt = next(e for e in self.run.evidence if e.evidence_id == row["evidence_id"])
                if receipt.content_hash != digest(receipt.model_dump(exclude={"content_hash"})):
                    raise ValueError("响应原件校验失败")
                result = receipt.observed_value
                context.update(receipt=receipt.evidence_id, resolved_url=result["url"], status=result["status"])
                if probe.row_count:
                    context["row_count"]=probe.row_count.model_dump()
                    context["actor"]=probe.actor
                    if action["method"]!="GET" or result["status"]!=200:
                        raise ValueError("未取得完整集合，无法核对记录")
                    value=count_rows(result,probe)
                elif probe.pointer != "/status" and not 200 <= result["status"] < 300:
                    value = {"HTTP": result["status"]}
                else:
                    try:
                        value = json_pointer(result,probe.pointer)
                    except ValueError:
                        value = {"missing":probe.pointer}
                    if action.get("value") == "operator-json/v1":
                        context.update(actor=probe.actor)
                        if isinstance(value, str) and "[REDACTED]" in value:
                            raise ValueError("响应字段已脱敏或截断")
                    if value == "[REDACTED]" or isinstance(value,str) and len(value)>=16000:
                        raise ValueError("响应字段已脱敏或截断")
            elif probe.source_type.startswith("http_"):
                result = await self.request(probe.actor, "GET", self.resolve(probe.url, probe.actor))
                if self.bindings:
                    context.update(resolved_url=result["url"], status=result["status"], actor=probe.actor, response_digest=digest(result["body"]))
                    if probe.source_type == "http_json" and not 200 <= result["status"] < 300:
                        raise ValueError("回读未成功，不能用错误响应证明业务状态")
                if result['status']>=500:
                    raise RuntimeError('Target dependency is unavailable: HTTP '+str(result['status']))
                value = result["status"] if probe.source_type == "http_status" else json_pointer(result["body"], probe.pointer)
            else:
                page = await self.page(probe.actor)
                if not self.bindings:
                    await page.wait_for_load_state("networkidle", timeout=4000)
                bound = self.control(probe.locator, probe.actor)
                locator = locate(page, bound)
                if self.bindings:
                    context.update(locator=bound.model_dump(),actor=probe.actor,page_url=page.url)
                value = await locator.is_visible() if probe.source_type == "dom_visible" else await locator.evaluate(
                    "e => ['INPUT','SELECT','TEXTAREA'].includes(e.tagName) ? e.value : e.innerText", timeout=4000
                )
            return self.evidence(probe.source_type, value, self.current_action, probe_id=probe.id, phase=probe.phase, **context)
        except Exception as exc:
            return self.evidence(probe.source_type, None, self.current_action, ok=False, error={"type":type(exc).__name__,"message":self.redact(str(exc))[:400]}, probe_id=probe.id, phase=probe.phase, **context)

    async def _stop_polling(self, page):
        try:
            if not self._closing and not page.is_closed() and not self.allow_mutations:
                await page.close(run_before_unload=False)
        except Exception:
            # The page may already have been disposed by the client reset.
            return

    async def sync_identity(self):
        # Only a guarded client can hand off its own renewed login. Pending
        # credentials stay in the browser process until a read needs them.
        request = self._session_candidate
        self._session_candidate = None
        if not request or not self.identity_guard or "member" not in self._renewed:
            return
        from ..acceptanything import session_continuity
        await session_continuity.adopt(self, request, self._renewed["member"])

    async def _adopt_renewal(self, actor, context, records, request):
        from http.cookies import SimpleCookie
        from .sessions import rotate_browser_session

        try:
            async with asyncio.timeout(2):
                response = await request.response()
                if not response or response.status != 200 or response.url != request.url:
                    return
                changed = set()
                for header in await response.header_values("set-cookie"):
                    parsed = SimpleCookie()
                    parsed.load(header)
                    for name, morsel in parsed.items():
                        if morsel["httponly"] and morsel.value:
                            changed.add((name, morsel.value))
                if changed:
                    rotate_browser_session(self.target, actor, records, await context.cookies(), changed)
        except Exception:
            # Leave the old session untouched if the delivery or binding is unknown.
            return

    async def close(self):
        self._closing = True
        for evidence in self.run.evidence:
            evidence.clear_private()
        for client in self.clients.values():
            await client.aclose()
        if self.browser:
            try:
                await self.sync_identity()
                for actor, (context, records, request) in self._renewed.items():
                    await self._adopt_renewal(actor, context, records, request)
            finally:
                self._renewed.clear()
                await self.browser.close()
        if self.driver:
            await self.driver.stop()
