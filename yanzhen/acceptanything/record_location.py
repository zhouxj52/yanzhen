"""Follow an opaque record number only from an accepted, same-collection redirect.

Do not guess identifiers or add write privileges. Two clean browser reads by
the original writer must each see the exact unique heading before another
actor can be offered a read. This attests identity, not business correctness.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from urllib.parse import urljoin, urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest

FORM = frozenset({"structured_form", "blank_form"})
NEW = re.compile(r"/(?:new|create|add)$", re.IGNORECASE)


def eligible(action, path):
    from . import catalog_read

    if not (
        action.get("kind") == "create"
        and action.get("source") in FORM
        and isinstance(path, str)
        and re.fullmatch(r"(?:/[a-zA-Z][\w-]*)+/[1-9][0-9]*/?", path)
        and catalog_read.link_allowed(path)
    ):
        return False
    parent = path.rstrip("/").rpartition("/")[0]
    return NEW.sub("", action["path"].rstrip("/")) == parent and action["path"].rstrip(
        "/"
    ) != path.rstrip("/")


def redirect(client, action, response):
    if client.policy.base_origin not in MANAGED_ORIGINS or response.status not in (
        302,
        303,
    ):
        return
    location = response.headers.get("location")
    if not location or re.search(r"[\x00-\x20\\?#%]|(?:^|/)\.\.?(?:/|$)", location):
        return
    try:
        original = client.policy.validate(action["path"])
        if response.url != original:
            return
        destination = client.policy.validate(urljoin(original, location))
        path = urlsplit(destination).path
        if (
            destination == client.policy.validate(path)
            and client.redact(path) == path
            and eligible(action, path)
        ):
            return path
    except ValueError:
        return


def candidate(row):
    action = row.get("action") or {}
    after = row.get("after") or {}
    path = after.get("path", "")
    return bool(
        row.get("status") == "executed"
        and row.get("http") in (302, 303)
        and eligible(action, path)
        and row.get("redirect_path") == path
        and (row.get("form_proof") or {}).get("payload_checked") is True
        and after.get("counts", {}).get(action["slot"], 0) > 0
        and not after.get("identity_prompt")
        and re.fullmatch(r"qa-[0-9a-f]{16}", row.get("marker", ""))
    )


def confirmed(row):
    reads = row.get("location_reads") or []
    if not candidate(row) or len(reads) != 2:
        return False
    marker = digest(row["marker"])
    control = row.get("location_control")
    if (
        not isinstance(control, str)
        or not re.fullmatch(r"[a-f0-9]{64}", control)
        or control == marker
    ):
        return False
    return all(
        obs.get("outcome") == "same"
        and obs.get("status") == 200
        and obs.get("actor") == row["actor"]
        and obs.get("path") == row["redirect_path"]
        and obs.get("view") == "created"
        and obs.get("observations") == [marker]
        and digest(obs.get("matches")) == digest([1, 0])
        for obs in reads
    )


async def witness(explorer, row, page):
    from . import catalog_read

    if (
        not candidate(row)
        or explorer.tool.policy.base_origin not in MANAGED_ORIGINS
        or explorer.target.namespace_header
    ):
        return
    path = row["redirect_path"]
    if page.url != explorer.tool.policy.validate(path):
        return
    # Disjoint, unsubmitted marker. No identifier is derived from a URL.
    control = digest("qa-" + secrets.token_hex(8))
    marker = digest(row["marker"])
    if marker == control:
        return
    row["location_control"] = control
    reads = row["location_reads"] = []
    action = {"baseline": {"records": [{"title": marker}, {"title": control}]}}
    actor = row["actor"]
    for _ in range(2):
        explorer.lease()
        try:
            async with asyncio.timeout(16):
                obs = await catalog_read.read(explorer, action, actor, "created", path)
        except Exception as exc:  # noqa: BLE001 - A failed extra read cannot erase a submitted form.
            obs = {
                "actor": actor,
                "view": "created",
                "path": path,
                "outcome": "unavailable",
                "error": type(exc).__name__,
            }
        reads.append(obs)
        explorer.save()
        if obs["outcome"] != "same":
            break
    explorer.lease()
