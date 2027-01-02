"""Keep a test member's existing identity across independent browser and API clients."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlsplit

import httpx

from ..verifyagent import sessions
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.response_json import response_json
from . import rpc_observation


def guard(plan, lease):
    """Use a version-bound, previously observed identity. A guessed route is ineligible."""
    scope = plan.get("automation", {})
    environment = scope.get("environment", {})
    snapshot = environment.get("snapshot")
    if (
        not snapshot
        or plan.get("project", {}).get("source_sha256") != snapshot
        or plan.get("ui_context_version") != 1
        or not plan.get("ui_session_start")
        or plan["ui_session_start"] != rpc_observation.session_bootstrap(scope)
    ):
        return None
    bindings = {
        (item["identity"], item["before"])
        for path, item in scope.get("personal_reads", {}).items()
        if path in plan.get("ui_read_transport", {})
        and rpc_observation.verified_scope(scope, path, item.get("alias", ""))
    }
    if len({v for _, v in bindings}) != 1:
        return None
    return (*min(bindings), lease)


async def adopt(tool, request, startup):
    """A renewed test login must identify the same member without help from cookies.

    No credential, response content or new identity is recorded in the run.
    If verification fails the previous binding stays untouched.
    """
    from .followup import identity

    try:
        target = tool.target
        endpoint, expected, lease = tool.identity_guard
        origin = tool.policy.base_origin
        _, records, initial = startup
        old = sessions.bound_member(target)
        if (
            old is None
            or not old.bearer
            or old.storage_binding
            or list(old.records) != records
            or not tool.bindings
            or origin not in MANAGED_ORIGINS
            or urlsplit(origin).hostname != "127.0.0.1"
            or target.base_url != origin + "/"
            or not tool.session_start
            or tool.session_start[0]
            != dict(rpc_observation.handshake(initial, origin) or {}, actor="member")
            or not tool.ui_reads
            or not rpc_observation.permit(request, origin, tool.ui_reads[0], "member")
            or request.frame != initial.frame
            or tool.policy.validate(endpoint) != origin + endpoint
        ):
            return False
        auth = request.headers.get("authorization", "")
        if auth == old.bearer or not re.fullmatch(r"Bearer [a-zA-Z0-9_.~-]+", auth):
            return False
        async with asyncio.timeout(6):
            lease()
            for source in (initial, request):
                response = await source.response()
                if not response or response.status != 200 or response.url != source.url:
                    return False
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, timeout=4
            ) as client:
                async with client.stream(
                    "GET",
                    origin + endpoint,
                    headers={
                        "Authorization": auth,
                        "Cache-Control": "no-cache",
                        "Accept": "application/json",
                    },
                ) as result:
                    if result.status_code != 200:
                        return False
                    buf = bytearray()
                    async for piece in result.aiter_bytes():
                        buf.extend(piece)
                        if len(buf) > 131072:
                            return False
                    if identity(response_json(buf)) != expected:
                        return False
            lease()
            if not sessions.advance_member(target, old, auth):
                return False
            tool.redact.values.update((auth, auth[7:]))
            return True
    except Exception:
        # A closing browser, an unavailable identity or a revoked lease
        # cannot authorize any new operation. Normal API guards still apply.
        return False
