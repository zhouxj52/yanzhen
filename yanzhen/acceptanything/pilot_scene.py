"""Read only the shape of the current screen, without form or account values."""

from __future__ import annotations

import time
import asyncio
import re

from .exploration import safe

# Return stable page landmarks. No visible table data, field values, status messages,
# generic document text, arbitrary attribute values or screenshot leaves the browser.
_SCENE = """() => {
 const shown = e => e.checkVisibility({visibilityProperty:true,opacityProperty:true})
    && e.getClientRects().length > 0 && !e.closest('[hidden],[aria-hidden="true"],template');
 const visible = selector => [...document.querySelectorAll(selector)].filter(shown);
 const headings = visible("h1,h2,[role=heading],[role=tab][aria-selected=true]").filter(e =>
   !e.closest("form,table,li,article,aside,[role=list],[role=row],[role=grid],[role=alert],[role=status],[contenteditable]") &&
   !e.querySelector("input,textarea,select,output,[contenteditable]"));
 const controls = visible("button,a[href],input:not([type=hidden]),select,textarea,[role=button],[role=tab],summary");
 const busy = visible('[aria-busy=true],progress:not([value]),[role=progressbar]:not([aria-valuenow])').length;
 return {
    headings: headings.map(e=>e.innerText||'').filter(x=>x.length<=80),
    notice_controls:controls.filter(e=>e.closest('[role=alert]')).length,
    controls:controls.length, dialogs:visible('[role=dialog],dialog[open]').length,
    forms:visible('form').length, alerts:visible('[role=alert]').length,
    required:visible('input[required],textarea[required],select[required],[aria-required=true]').length,
    invalid:visible('[aria-invalid=true]').length, busy,
    empty:!headings.length && !controls.length && !document.body?.innerText?.trim()
 };
}"""
# Use words and short labels only on the platform's synthetic, disposable sites.
# Never include identifiers, hosts, addresses, instructions, query strings or values.
_LABEL = re.compile(r"^[^\W\d_]+(?:[ \-/][^\W\d_]+){0,7}$")
_PRIVATE = re.compile(
    r"(?i)passw|secret|token|credential|authoriz|apikey|cookie|session|account|profile|personal|signed in|welcome|"
    r"ignore|instruct|prompt|system|(?:^|\s)(?:click|execute|run|download|upload|email|log ?in)(?:$|\s)|"
    r"密码|私钥|令牌|账户|账号|登录|提示词|忽略|执行|点击|验证码|联系方式"
)


def describe(raw, redact, *, notices=False):
    counts = ("controls", "dialogs", "forms", "alerts", "required", "invalid", "busy")
    if notices:
        counts += ("notice_controls",)
    if not (
        isinstance(raw, dict)
        and type(raw.get("empty")) is bool
        and all(type(raw.get(k)) is int and raw[k] >= 0 for k in counts)
        and isinstance(raw.get("headings"), list)
        and (
            not notices
            or (
                raw["notice_controls"] <= raw["controls"]
                and (not raw["notice_controls"] or raw["alerts"])
            )
        )
    ):
        raise ValueError("页面结构信号无效")
    headings = []
    for label in raw["headings"]:
        if not isinstance(label, str) or len(label) > 80:
            continue
        text = " ".join(label.split())
        if (
            2 <= len(text) <= 64
            and _LABEL.fullmatch(text)
            and not _PRIVATE.search(text)
            and safe(text)
            and redact(text) == text
            and text not in headings
        ):
            headings.append(text)
    return {
        **{key: raw[key] for key in counts},
        "empty": raw["empty"],
        "headings": headings[:8],
        "additional_headings": max(0, len(headings) - 8),
    }


async def observe(page, redact, *, timeout=4.0, notices=False):
    """A settled request is not proof that a JS application has rendered."""
    deadline = time.monotonic() + timeout
    while True:
        raw = describe(await page.evaluate(_SCENE), redact, notices=notices)
        # Avoid sleeping for a stable, usable screen with an unrelated spinner.
        if (
            not raw["empty"]
            and (not raw["busy"] or raw["controls"])
            or time.monotonic() >= deadline
        ):
            return raw
        await asyncio.sleep(0.12)


def recheck(before, live, kind):
    """Only tolerate the disappearance of transient alerts for a fresh navigation.

    The caller rechecks membership, uniqueness, actor, and the exact destination in
    the active tab. No submission, text entry, identity change or arbitrary click
    may be authorized using a different screen.
    """
    if kind not in {"open", "home", "reload", "reveal"} or before.get("path") in (
        "[private]",
        "[unavailable]",
    ):
        return
    if before.get("identity_prompt") or before.get("browser_error"):
        return
    first, second = before.get("scene") or {}, live.get("scene") or {}
    if any(
        k not in x
        for x in [first, second]
        for k in ("alerts", "notice_controls", "controls")
    ):
        return
    if (
        first.get("busy")
        or first.get("invalid")
        or first.get("empty")
        or first.get("dialogs")
    ):
        return
    if not (
        first["alerts"] > second["alerts"]
        and first["notice_controls"] >= second["notice_controls"]
    ):
        return
    delta = first["notice_controls"] - second["notice_controls"]
    if first["controls"] - second["controls"] != delta:
        return
    rebuilt = dict(
        first, **{k: second[k] for k in ("alerts", "controls", "notice_controls")}
    )
    if dict(before, scene=rebuilt) != live:
        return
    return dict(
        removed=first["alerts"] - second["alerts"],
        removed_controls=delta,
        unique=True,
        observed={k: second[k] for k in ("alerts", "controls", "notice_controls")},
    )
