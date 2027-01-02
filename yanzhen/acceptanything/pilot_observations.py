"""Read only the relative order and time of this run's synthetic records."""

from __future__ import annotations
import datetime
import re
from ..verifyagent.pointers import json_pointer


def rows(response, pointer, field, markers, counts):
    """Called after the full-collection, field and count checks."""
    index = {v: k for k, v in markers.items() if counts.get(k) == 1}
    if not index or response.get("partial_collection"):
        return []
    result = []
    for position, item in enumerate(json_pointer(response, pointer), 1):
        key = index.get(item.get(field))
        if not key:
            continue
        times = {}
        for prop, raw in item.items():
            if not re.fullmatch(
                r"(?i)(?:created?|updated?|modified|published|posted|added)(?:_?(?:time|date|at|ts))?",
                prop,
            ):
                continue
            try:
                if type(raw) is str and re.fullmatch(
                    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)",
                    raw,
                ):
                    dt = datetime.datetime.fromisoformat(raw)
                elif type(raw) is int and 1_000_000_000 <= raw < 10_000_000_000:
                    dt = datetime.datetime.fromtimestamp(raw, datetime.UTC)
                else:
                    continue
            except (TypeError, OverflowError, ValueError, OSError):
                continue
            times[prop] = dt.astimezone(datetime.UTC).isoformat()
        result.append(dict(slot=key, position=position, times=times))
    return result


async def rendered(page, markers, selector, counts):
    """No HTML, page text, URLs, storage or user attributes leave the browser."""
    result = {}
    for key, marker in markers.items():
        if counts.get(key) != 1:
            continue
        item = page.locator(selector(marker))
        try:
            fact = await item.evaluate(
                """e => {
              const tag = e.tagName.toLowerCase()
              return {element: ['p','span','a','li','td','h1','h2','h3'].includes(tag)?tag:'other',
                in_list: !!e.closest('li,tr,[role=listitem],[role=row]'),
                emphasis: !!e.closest('strong,em,b,i'), code: !!e.closest('code,pre')}
            }""",
                timeout=1200,
            )
        except Exception as error:
            if type(error).__module__.startswith("playwright."):
                continue
            raise
        result[key] = fact
    return result


# Only the host creates identifiers. A template is a format, never a string
# supplied by a model. No remote markup, links or embedded resources.
FORMATS = {
    "plain": "{}",
    "strong": "**{}**",
    "inline_code": "`{}`",
    "heading": "## {}",
    "list_item": "- {}",
}


def sample(marker, form="plain"):
    if not re.fullmatch("qa-[0-9a-f]{16}", marker) or form not in FORMATS:
        raise ValueError("未绑定的测试内容")
    return FORMATS[form].format(marker)


def selector(base, marker, form):
    if form == "plain":
        return base(marker)
    sample(marker, form)
    # The inline node may be the minimal text match, not its paragraph.
    return base(marker).replace(
        "li,td,h1,h2,h3,p,a,span,", "li,td,h1,h2,h3,p,a,span,strong,b,em,code,"
    )


def count(response, probe, form):
    from ..verifyagent.pointers import count_rows

    # Validate the plain identifier through the standard schema first, then
    # compare against the exact bytes of the host-created inert template.
    if form != "plain":
        value = sample(probe.row_count.marker, form)
        probe = probe.model_copy(
            update={"row_count": probe.row_count.model_copy(update={"marker": value})}
        )
    return count_rows(response, probe)


def repeated(steps, actor, action):
    """Only suppress unchanged reads. A write can affect any role."""
    if action.get("kind") != "read_api":
        return False
    last = None
    for step in reversed(steps):
        cmd = step.get("action") or {}
        if cmd.get("kind") in ("create", "create_api", "enter") or step.get(
            "write_unconfirmed"
        ):
            break
        if (
            step.get("actor") != actor
            or cmd != action
            or step.get("status") != "executed"
        ):
            continue
        observation = (
            step.get("http"),
            step.get("api_counts"),
            step.get("result_view"),
            step.get("payload_digest"),
        )
        if last is not None:
            return last == observation and bool(observation[-1])
        last = observation
    return False


def waiting(stage, error):
    if isinstance(error, TimeoutError) or type(error).__name__ == "TimeoutError":
        return {
            "navigation": "navigation_timeout",
            "settle": "requests_unsettled",
            "scene": "render_timeout",
            "bindings": "controls_timeout",
        }.get(stage, "TimeoutError")
    return type(error).__name__
