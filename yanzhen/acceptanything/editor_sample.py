"""One optional observation of a new, privately saved plain-text sample.

The browser is offline. It holds no session. Only this module's relay can make
bounded requests with the current, registered member's temporary cookies.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from contextlib import asynccontextmanager, nullcontext
from typing import Literal
from urllib.parse import parse_qsl, urlencode

import httpx
from pydantic import Field

from ..verifyagent import sessions
from ..verifyagent.planning import ModelClient
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import Strict, digest
from ..verifyagent.security import TargetPolicy
from . import editor_contract as grammar
from . import editor_surface as ui
from .child_flow import read_receipt
from .editor_surface import Refused, insist
from .form_profile import observe as observe_form


class EditorDecision(Strict):
    choice: int = Field(ge=0, le=1, strict=True)
    focus: Literal["retention", "identity", "private_indicator", "stop"]


def lease(job, row):
    """Only a still-owned deployment with this job's unchanged synthetic identity."""
    try:
        job.check_lease()
        state = job.state
        plan = state["plan"]
        sb = job.sandbox
        env = plan["automation"]["environment"]
        jar = sb.sessions["member"]
        insist(
            job.auto is True
            and state["editor_report"] is row
            and sb.prefix == "yz-job-" + state["id"]
            and sb.net == sb.prefix + "-internal"
            and sb.target_id == job.target.id
            and len(set(sb.networks)) == len(sb.networks) == 2
            and all(grammar.EDITOR_HASH.fullmatch(k) for k in sb.networks)
            and sb.info["environment"] == "isolated"
            and sb.info["snapshot"] == env["snapshot"]
            and sb.services == {x["name"]: x["container"] for x in env["services"]}
            and sb.origin in MANAGED_ORIGINS
            and sb.origin + "/" == job.target.base_url
            and job.target.model_dump() == plan["target"]
            and state["approval"]["approved"] is True
            and state["approval"]["replay"] is False
            and digest(plan)
            == state["approval"]["digest"]
            == state["digest"]
            == row["parent"]
            and plan["editor_sample"]
            and digest(plan["editor_sample"])
            == digest(grammar.editor_policy(plan, state["request"]))
            and sb.registration_subject == env["onboarding"]["synthetic_subject"]
            and set(sb.sessions) == {"member"}
            and isinstance(jar, sessions.BrowserSession)
            and jar.records
            and not jar.bearer
            and not jar.storage_binding
            and sessions.BrowserSession.capture(jar.records) == jar
            and sessions.browser_cookies(job.target, "member") == list(jar.records)
            and not sessions.api_headers(job.target, "member")
            and digest(grammar.editor_entry(state)) == digest(row["entry"])
            and state["pilot"]["digest"] == row["pilot"],
            "not_ready",
        )
    except Exception as exc:
        raise Refused("not_ready") from exc


def exact_body(raw, expected):
    """No files (even empty fields), added fields, repeated keys or alternate encodings."""
    if not isinstance(raw, bytes) or not expected or len(raw) > 4096:
        return False
    try:
        text = raw.decode("ascii")
        pairs = parse_qsl(
            text, keep_blank_values=True, strict_parsing=True, errors="strict"
        )
        return (
            len(pairs) == len(expected)
            and dict(pairs) == expected
            and urlencode(pairs) == text
        )
    except ValueError:
        return False


# No request URL, header, cookie or page text enters the record. The caller can
# reproduce the decision and recompute observations from the bounded facts.
ASSET = re.compile(
    r"/(?:assets|static|dist|build)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+)*[.](css|m?js|woff2?|ttf)"
)
RESOURCES = {
    "stylesheet": ({"css"}, {"text/css"}),
    "script": ({"js", "mjs"}, {"text/javascript", "application/javascript"}),
    "font": (
        {"woff", "woff2", "ttf"},
        {"font/woff", "font/woff2", "font/ttf", "application/font-woff"},
    ),
}


class Relay:
    def __init__(self, job, row, save, client, path, writer):
        self.job, self.row, self.save, self.client = job, row, save, client
        self.origin = job.sandbox.origin
        self.policy = TargetPolicy(job.target, allowed="")
        self.url = self.origin + path
        self.writer = writer
        self.error = None
        self.loaded = False
        self.assets_open = True
        self.authorized_body = None
        self.location = None
        self.post_done = asyncio.Event()
        self.in_flight = 0
        self.context_id = secrets.token_hex(32)
        self.document = None
        self.page = None

    def deny(self):
        self.row["denied"]["requests"] += 1
        self.error = "blocked"
        self.authorized_body = None

    async def socket(self, route):
        self.deny()
        await route.close()

    def validate(self):
        if self.error:
            raise Refused(self.error)
        lease(self.job, self.row)
        insist(
            self.page.url == self.url and len(self.page.context.pages) == 1,
            "page_changed",
        )

    async def send(self, url, body=None, asset=False):
        insist(
            self.policy.validate(url) == url and url.startswith(self.origin + "/"),
            "blocked",
        )
        headers = {"Cache-Control": "no-store", "Accept-Encoding": "identity"}
        if body is not None:
            headers.update(
                {
                    "Origin": self.origin,
                    "Referer": self.url,
                    "Content-Type": "application/x-www-form-urlencoded",
                }
            )
        # Some session middleware refreshes cookies even on static routes.
        # Give each asset its own anonymous, disposable cookie jar. Never let
        # Response A affect a concurrent asset, the form POST or a readback.
        if asset:
            insist(body is None, "blocked")
        transport = (
            httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=10)
            if asset
            else nullcontext(self.client)
        )
        async with (
            transport as client,
            client.stream(
                "POST" if body is not None else "GET",
                url,
                headers=headers,
                content=body,
            ) as response,
        ):
            if body is not None:
                self.row["write"]["status"] = response.status_code
                self.save()
                locations = response.headers.get_list("location")
                insist(
                    response.status_code in (302, 303) and len(locations) == 1,
                    "redirect",
                )
                path = locations[0].removeprefix(self.origin)
                record = grammar.editor_record_path(
                    self.row["entry"], self.job.sandbox.registration_subject, path
                )
                insist(record, "redirect")
                self.location = path
                self.row.update(location=record, reads=[])
                self.save()
                return
            if asset:
                insist(response.status_code == 200, "blocked")
            content = bytearray()
            async for part in response.aiter_bytes():
                content.extend(part)
                insist(len(content) <= (16 if asset else 4) * 1024 * 1024, "browser")
            media = (
                response.headers.get("content-type", "").split(";")[0].strip().lower()
            )
            return (
                response.status_code,
                media,
                bytes(content),
                response.headers.get("content-security-policy"),
            )

    async def route(self, route):
        req = route.request
        self.in_flight += 1
        candidate = False
        try:
            if req.method == "GET" and req.resource_type in ("image", "media"):
                self.row["denied"]["media"] += 1
                await route.abort()
                return
            insist(
                not self.error
                and req.frame == self.page.main_frame
                and not req.redirected_from,
                "blocked",
            )
            if req.method == "POST":
                candidate = True
                expected, self.authorized_body = self.authorized_body, None
                raw = req.post_data_buffer
                insist(
                    self.writer
                    and expected
                    and self.loaded
                    and self.in_flight == 1
                    and "write" not in self.row
                    and req.resource_type == "document"
                    and req.is_navigation_request()
                    and req.url == self.url
                    and req.headers.get("content-type")
                    == "application/x-www-form-urlencoded"
                    and exact_body(raw, expected),
                    "blocked",
                )
                self.validate()
                prep = self.row["prepared"]
                marks = grammar.editor_marks(prep["seed"])
                self.row["write"] = {
                    "method": "POST",
                    "actor": "member",
                    "path": self.row["entry"]["path"],
                    "payload_checked": True,
                    "scope": "private",
                    "uploads": False,
                    "attempts": 1,
                    "binding": digest(
                        [self.row["parent"], prep, marks[:2], self.row["shape"]]
                    ),
                    "status": None,
                }
                # Save the single-use dispatch before sending; an ambiguous result is never retried.
                self.save()
                self.validate()
                await self.send(self.url, raw)
                # Do not forward the HTTP redirect to a live scripting context.
                await route.abort()
                return
            insist(req.method == "GET" and not req.post_data_buffer, "blocked")
            asset = req.resource_type in RESOURCES
            if asset:
                match = ASSET.fullmatch(req.url.removeprefix(self.origin))
                insist(
                    self.assets_open
                    and self.loaded
                    and req.url.startswith(self.origin + "/")
                    and match
                    and match[1] in RESOURCES[req.resource_type][0],
                    "blocked",
                )
            else:
                insist(
                    not self.loaded
                    and req.resource_type == "document"
                    and req.is_navigation_request()
                    and req.url == self.url,
                    "blocked",
                )
                self.loaded = True
            # The lease was checked before opening this context. Check every document
            # and mutation again. No browser-supplied headers or cookies are relayed.
            if not asset:
                lease(self.job, self.row)
            else:
                self.job.check_lease()
            code, media, body, csp = await self.send(req.url, asset=asset)
            if asset:
                insist(media in RESOURCES[req.resource_type][1], "blocked")
            else:
                self.document = (code, hashlib.sha256(body).hexdigest())
                # A response can be an error page, a redirect, or not HTML at all.
                # Keep the HTTP evidence without loading it or inventing DOM counts.
                if not self.writer and (code != 200 or media != "text/html"):
                    failed = {
                        "number": len(self.row["reads"]) + 1,
                        "actor": "member",
                        "status": code,
                        "html": media == "text/html",
                        "context": self.context_id,
                        "source_sha256": self.document[1],
                        "location": self.row["location"]["binding"],
                    }
                    failed["binding"] = digest(
                        [
                            self.row["write"],
                            self.row["location"],
                            self.row["prepared"]["contract"],
                            failed,
                        ]
                    )
                    self.row["read_error"] = failed
                    self.save()
                insist(
                    code == 200 and media == "text/html",
                    "page_changed" if self.writer else "readback",
                )
            headers = {"cache-control": "no-store", "x-dns-prefetch-control": "off"}
            if csp:
                headers["content-security-policy"] = csp
            await route.fulfill(
                status=code, content_type=media, headers=headers, body=body
            )
        except Exception as exc:  # noqa: BLE001 - always close the intercepted request
            if isinstance(exc, Refused):
                if exc.reason == "blocked":
                    self.deny()
                else:
                    self.error = exc.reason
            else:
                self.error = "submit" if candidate else "browser"
            await route.abort()
        finally:
            if candidate:
                self.post_done.set()
            self.in_flight -= 1


@asynccontextmanager
async def page_session(browser, job, row, save, path, writer=False):
    lease(job, row)
    async with httpx.AsyncClient(
        cookies=sessions.cookies(job.target, "member"),
        trust_env=False,
        follow_redirects=False,
        timeout=10,
    ) as client:
        context = await browser.new_context(
            offline=True,
            service_workers="block",
            accept_downloads=False,
            java_script_enabled=writer,
            viewport={"width": 1320, "height": 900},
        )
        relay = Relay(job, row, save, client, path, writer)
        try:
            await context.route("**/*", relay.route)
            await context.route_web_socket("**/*", relay.socket)
            relay.page = await context.new_page()
            relay.page.set_default_timeout(4000)
            relay.page.on("popup", lambda _: relay.deny())
            relay.page.on("download", lambda _: relay.deny())
            relay.page.on("filechooser", lambda _: relay.deny())
            try:
                await relay.page.goto(relay.url, wait_until="load", timeout=18000)
            except Exception:
                if relay.error:
                    raise Refused(relay.error) from None
                raise
            relay.validate()
            yield relay
            if relay.error:
                raise Refused(relay.error)
        finally:
            await context.close()


async def decide(row, model, save):
    prompt = grammar.editor_prompt(row["shape"])
    row.update(state="planning", input_digest=digest(prompt))
    save()
    try:
        answer = await model.complete(grammar.EDITOR_TASK, prompt, EditorDecision)
        choice = EditorDecision.model_validate(answer.model_dump()).model_dump()
        (call,) = model.calls
        receipt = read_receipt(call["underlying_call"]["call_record"])
        selected = grammar.editor_choice(call, receipt, choice, row["input_digest"])
        insist(
            row["input_digest"]
            == digest(grammar.editor_prompt(row["shape"]))
            == digest(prompt),
            "plan",
        )
        row["decision"] = choice
    except Exception as exc:
        raise Refused("plan") from exc
    finally:
        row["usage"] = model.usage()
        for call in model.calls:
            leaf = call.get("underlying_call") or {}
            if ref := leaf.get("call_record"):
                try:
                    receipt = read_receipt(ref)
                    # Preserve a structurally valid response even when the selected
                    # combination is inconsistent. A redacted error must not turn a
                    # completed model call into a missing response in the export.
                    try:
                        safe = EditorDecision.model_validate(
                            receipt["unvalidated_model_candidate"]
                        ).model_dump()
                    except (KeyError, ValueError, TypeError):
                        safe = None
                    if (
                        safe is not None
                        and receipt.get("source") == "model_candidate"
                        and digest(receipt.get("metadata")) == digest(leaf)
                        and (
                            "answer_digest" not in leaf
                            or leaf["answer_digest"] == digest(safe)
                        )
                    ):
                        receipt = {
                            "metadata": leaf,
                            "source": "model_candidate",
                            "unvalidated_model_candidate": safe,
                        }
                    else:
                        receipt = {
                            "metadata": leaf,
                            "source": "no_candidate",
                            "unvalidated_model_candidate": None,
                        }
                    row["receipts"].append(receipt)
                except (OSError, KeyError, ValueError, AttributeError, TypeError):
                    pass
        save()
    insist(selected, "stopped")


async def write(browser, job, row, model, save):
    entry = row["entry"]
    subject = job.sandbox.registration_subject
    seed = secrets.token_hex(32)
    marks = grammar.editor_marks(seed)
    async with page_session(browser, job, row, save, entry["path"], True) as relay:
        page = relay.page
        await page.locator(ui.FORM).locator(ui.TEXT).first.wait_for(state="visible")
        view = job.state["pilot"]["steps"][entry["step"] - 1]["before"]
        insist(await observe_form(page, view) == view["form_profile"], "page_changed")
        shape, values, code = await ui.prepare(page, entry, subject, marks)
        relay.assets_open = False
        relay.validate()
        insist(not relay.in_flight, "blocked")
        row["shape"] = shape
        await decide(row, model, save)
        relay.validate()
        button, expected = await ui.fill(
            page, entry, subject, marks, shape, values, code
        )
        relay.validate()
        insist(not relay.in_flight, "blocked")
        row.update(
            state="executing",
            prepared={
                "seed": seed,
                "pre_counts": [0, 0, 0],
                "title_visible": True,
                "body_visible": True,
                "private_visible": True,
                "empty_file": True,
                "contract": digest(
                    [entry, shape, row["input_digest"], row["decision"], marks]
                ),
            },
        )
        save()
        relay.authorized_body = expected
        try:
            await button.click(no_wait_after=True)
            await asyncio.wait_for(relay.post_done.wait(), timeout=15)
        except Exception:  # noqa: BLE001 - uncertain dispatch must not be repeated
            raise Refused(relay.error or "submit") from None
        finally:
            relay.authorized_body = None
        if relay.error:
            raise Refused(relay.error)
        insist(relay.location and row.get("location"), "submit")
        return relay.location


async def read(browser, job, row, save, path):
    prep = row["prepared"]
    marks = grammar.editor_marks(prep["seed"])
    subject = job.sandbox.registration_subject
    expected = grammar.editor_record_path(row["entry"], subject, path)
    insist(digest(row["location"]) == digest(expected), "readback")
    async with page_session(browser, job, row, save, path) as relay:
        data = await relay.page.evaluate(ui.READ, marks)
        relay.validate()
        code, source = relay.document
        evidence = {
            "number": len(row["reads"]) + 1,
            "actor": "member",
            "status": code,
            "counts": data["counts"],
            "subject": ui.subject(data["users"], subject),
            "private": data["privacy"],
            "title": data["title"],
            "body": data["content"],
            "location": expected["binding"],
            "context": relay.context_id,
            "source_sha256": source,
        }
        links = data.get("navigation")
        if (
            job.state["plan"]["editor_sample"]["version"] == 2
            and expected["scope"] == "own"
            and evidence["subject"]
            and evidence["title"]
            and links == [path, path]
            and all(
                grammar.editor_record_path(row["entry"], subject, item) == expected
                for item in links
            )
        ):
            evidence["navigation"] = grammar.editor_navigation(
                expected, subject, marks[0]
            )
        evidence["binding"] = digest(
            [row["write"], expected, prep["contract"], evidence]
        )
        row["reads"].append(evidence)
        save()


async def run(job, save):
    from playwright.async_api import async_playwright

    state = job.state
    if "editor_report" in state:
        return
    entry = grammar.editor_entry(state)
    if not entry:
        return
    model = getattr(job, "native_actions", None) or ModelClient("openjiuwen", max_calls=1)
    row = state["editor_report"] = {
        "parent": state["digest"],
        "basis": "observation",
        "state": "preparing",
        "entry": entry,
        "pilot": state["pilot"]["digest"],
        "usage": model.usage(),
        "receipts": [],
        "denied": {"media": 0, "requests": 0},
    }
    save()
    try:
        lease(job, row)
        async with async_playwright() as driver:
            browser = await driver.chromium.launch(
                headless=True,
                args=[
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--disable-background-networking",
                    "--no-proxy-server",
                ],
            )
            try:
                path = await write(browser, job, row, model, save)
                for _ in range(2):
                    await read(browser, job, row, save, path)
                insist(grammar.editor_verdict(row) == "observed", "readback")
            finally:
                await browser.close()
    except Refused as exc:
        row["reason"] = exc.reason
    except Exception:  # noqa: BLE001 - never copy browser exceptions into the report
        row["reason"] = "browser"
    finally:
        if row["denied"]["requests"]:
            row["reason"] = "blocked"
        if "reason" not in row and grammar.editor_verdict(row) != "observed":
            row["reason"] = "browser"
        if "reason" in row:
            job.gap(
                "private_editor", grammar.EDITOR_GAPS[row["reason"]], kind="coverage"
            )
        row["state"] = grammar.editor_verdict(row)
        row["digest"] = digest(row)
        save()
