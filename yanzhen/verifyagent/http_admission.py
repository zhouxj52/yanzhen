"""Persist explicit Retry-After instructions for a shared acceptance workspace.

Only future, independently requested work can use a cleared slot. This module
does not queue a retry, rotate identities, or select another provider.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from datetime import timezone
from email.utils import parsedate_to_datetime

from filelock import FileLock

from .. import store


def retry_seconds(raw, stamp):
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    raw = raw.strip()
    if re.fullmatch(r"[0-9]{1,12}", raw):
        return int(raw)
    try:
        date = parsedate_to_datetime(raw)
        if date.tzinfo is None:
            return None
        return max(0, math.ceil(date.astimezone(timezone.utc).timestamp() - stamp))
    except (ValueError, OverflowError, TypeError, OSError):
        return None


def location(entry):
    key = (entry["provider"], entry["requested_model"])
    # The cache represents a server-wide instruction, not a user identity.
    # Neither the file nor the key depends on a credential.
    key = hashlib.sha256(json.dumps(key).encode()).hexdigest()
    return store.ARTIFACTS / "verifyagent" / "cooldowns" / (key + ".json")


def deadline(file):
    if not file.exists():
        return 0
    value = json.loads(file.read_text(encoding="utf8"))["until"]
    if type(value) is not int or value < 0:
        raise ValueError("模型限流时间无法核对，本次请求未发送")
    return value


def admit(entry):
    file = location(entry)
    if not file.exists():
        return
    with FileLock(str(file) + ".lock", timeout=2):
        end = deadline(file)
        current = time.time()
        if end > current:
            entry["cooldown"] = {"until": end, "remaining": math.ceil(end - current)}
            raise ValueError("尚在上游指定的等待期，本次请求未发送")
        # Expired instances cannot clear a concurrently extended deadline.
        file.unlink(missing_ok=True)


def observe(entry, response):
    if response.status_code != 429:
        return
    stamp = time.time()
    seconds = retry_seconds(response.headers.get("retry-after"), stamp)
    if seconds is None:
        return
    entry["retry_after_seconds"] = seconds
    if seconds == 0:
        return
    end = math.ceil(stamp + seconds)
    file = location(entry)
    file.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(str(file) + ".lock", timeout=2):
        store.write_json(file, {"until": max(end, deadline(file))})
    entry["retry_not_before"] = end
