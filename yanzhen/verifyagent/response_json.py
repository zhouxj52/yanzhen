"""One interpretation of an API reply for planning, execution and comparisons."""

from __future__ import annotations

import json
import math


class AmbiguousResponse(ValueError):
    """The response has no unambiguous, lossless representation in the journal."""


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise AmbiguousResponse("响应包含重复的 JSON 字段")
    return row


def _number(raw):
    value = float(raw)
    if (
        not math.isfinite(value)
        or value == 0
        and any(c in "123456789" for c in raw.lower().partition("e")[0])
    ):
        raise AmbiguousResponse("响应包含无效或越界的 JSON 数字")
    return value


def response_json(raw):
    try:
        value = json.loads(
            raw, object_pairs_hook=_unique, parse_float=_number, parse_constant=_number
        )
        # The journal uses UTF-8. An escaped, isolated surrogate cannot be saved.
        stack = [value]
        while stack:
            part = stack.pop()
            if isinstance(part, str):
                part.encode("utf-8")
            elif isinstance(part, list):
                stack.extend(part)
            elif isinstance(part, dict):
                stack.extend(part)
                stack.extend(part.values())
        return value
    except (json.JSONDecodeError, AmbiguousResponse):
        raise
    except (ValueError, OverflowError, RecursionError) as exc:
        raise AmbiguousResponse("响应无法完整还原为 JSON") from exc


def http_payload(raw, content_type):
    media = content_type.split(";", 1)[0].strip().lower()
    declared = media == "application/json" or media.endswith("+json")
    try:
        payload = response_json(bytes(raw).decode("utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        if declared and raw:
            raise AmbiguousResponse("声明的 JSON 响应无法解析") from exc
        return {"text": raw.decode("utf-8", errors="replace")}, "text"
    return payload, "json" if media == "application/json" else "other_json"
