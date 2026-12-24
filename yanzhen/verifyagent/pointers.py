"""Strict RFC 6901 evaluation, shared by probes and observation tools."""

from __future__ import annotations

import re


def json_pointer(value, pointer: str):
    if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
        raise ValueError("JSON Pointer must be empty or start with /")
    if re.search(r"~(?![01])", pointer):
        raise ValueError("JSON Pointer contains an invalid escape")
    for token in pointer.split("/")[1:] if pointer else []:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict):
            if token not in value:
                raise ValueError("JSON Pointer object field does not exist")
            value = value[token]
        elif isinstance(value, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                raise ValueError(
                    "JSON Pointer array index must be unsigned without leading zeros"
                )
            # Check length before int(): reject huge indices without large-int work.
            if (
                not value
                or len(token) > len(str(len(value) - 1))
                or int(token) >= len(value)
            ):
                raise ValueError("JSON Pointer array index is out of bounds")
            value = value[int(token)]
        else:
            raise ValueError("JSON Pointer cannot descend into a scalar value")
    return value


def count_rows(source, probe):
    """Never let a partial page, a redaction or an absent field prove nonexistence."""
    envelope = source.get("body")
    entries = json_pointer(source, probe.pointer)
    if not isinstance(entries, list) or source.get("partial_collection"):
        raise ValueError("缺少完整的集合响应")
    if isinstance(envelope, dict):
        for name, value in envelope.items():
            key = name.replace("_", "").lower()
            if key in {
                "next",
                "nextlink",
                "nextpagetoken",
                "nextcursor",
                "nextpage",
                "hasmore",
                "hasnext",
                "hasnextpage",
            } and value not in (None, False, ""):
                raise ValueError("结果存在后续分页")
            if key in {"total", "count", "totalcount", "totalitems"} and (
                type(value) is not int or value != len(entries)
            ):
                raise ValueError("集合记录数量与响应不符")
            if key in {"meta", "links", "pagination", "pageinfo"} and value:
                raise ValueError("嵌套分页尚未核实")
    key = probe.row_count.field
    if any(
        not isinstance(row, dict)
        or not isinstance(row.get(key), str)
        or row[key] == "[REDACTED]"
        or len(row[key]) >= 16000
        for row in entries
    ):
        raise ValueError("集合行缺少可核验字段")
    return sum(item[key] == probe.row_count.marker for item in entries)
