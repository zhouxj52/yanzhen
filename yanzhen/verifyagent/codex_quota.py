"""Admission control for the local Codex provider, never a prompt retry queue.

Only an explicit terminal quota refusal opens the circuit. A client-side timeout,
stream retry, malformed answer or HTTP transport error cannot trigger it. Check
capacity via the authenticated app server before the next *new* turn, caching
negative results briefly so a reset, account change or top-up can take effect.
"""

from __future__ import annotations

import asyncio
import threading
import time


def exhausted(result, now):
    if not isinstance(result, dict):
        return None
    buckets = result.get("rateLimitsByLimitId")
    limits = (
        buckets.get("codex") if isinstance(buckets, dict) else None
    ) or result.get("rateLimits")
    if not isinstance(limits, dict) or limits.get("limitId") not in (None, "codex"):
        return None
    resets = []
    for name in ("primary", "secondary"):
        window = limits.get(name)
        if isinstance(window, dict):
            used = window.get("usedPercent")
            end = window.get("resetsAt")
            if (
                type(used) in (int, float)
                and used >= 100
                and type(end) is int
                and now < end
            ):
                resets.append(end)
    return max(resets, default=None)


class Circuit:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending = False
        self._probe = None
        self._until = 0.0
        self._reset = None

    def reject(self):
        with self._lock:
            self._pending = True
            self._until = max(self._until, time.monotonic() + 60)
            self._probe = None

    def admit(self, entry, err):
        with self._lock:
            if not self._pending:
                return
            wait = self._until - time.monotonic()
            if wait <= 0 and self._probe is None:
                return
            entry.update(
                request_sent=False,
                outcome="not_sent",
                quota=dict(
                    status="cooldown" if wait > 0 else "checking",
                    recheck_seconds=max(1, int(wait + 1)),
                    resets_at=self._reset,
                ),
            )
            raise err("模型额度暂不可用，本次请求未发送")

    async def check(self, entry, rpc, err):
        self.admit(entry, err)
        with self._lock:
            if not self._pending:
                return
            token = object()
            owner = self._probe is None and self._until <= time.monotonic()
            if owner:
                self._probe = token
        if not owner:
            self.admit(entry, err)
            return
        try:
            async with asyncio.timeout(15):
                result = await rpc("account/rateLimits/read", {})
            reset = exhausted(result, time.time())
            with self._lock:
                if self._probe is token:
                    self._probe = None
                    self._reset = reset
                    self._pending = bool(reset)
                    if reset:
                        self._until = time.monotonic() + min(
                            300, max(1, reset - time.time())
                        )
                    else:
                        entry["quota"] = {"status": "rechecked"}
        except BaseException:
            with self._lock:
                if self._probe is token:
                    self._probe = None
                    self._until = time.monotonic() + 60
            raise
        self.admit(entry, err)


circuit = Circuit()
