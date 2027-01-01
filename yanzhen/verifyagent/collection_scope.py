"""Retain only structural pagination evidence, never raw cursors, links or cookies."""

from __future__ import annotations

import re

TOTALS = {
    "x-pagination-result-count",
    "x-total-count",
    "x-wp-total",
    "x-total",
    "x-total-items",
}
PAGES = {"x-pagination-total-pages", "x-total-pages", "x-wp-totalpages"}
AMBIGUOUS = {
    "link",
    "content-range",
    "x-next-page",
    "x-prev-page",
    "x-previous-page",
    "x-page",
    "x-per-page",
    "x-page-size",
    "x-pagination",
    "x-offset",
    "x-limit",
    "x-page-count",
}


def pagination(headers):
    """A truncated or contradictory HTTP success cannot certify an empty collection."""
    info = {}
    for name, value in headers.items():
        key = name.lower()
        if key in TOTALS | PAGES:
            if key in info or not re.fullmatch(r"0|[1-9][0-9]{0,18}", str(value)):
                raise ValueError("集合计数响应头没有唯一数值")
            info[key] = int(value)
        elif (
            key in AMBIGUOUS
            or key.startswith("x-pagination-")
            or re.search(
                r"(?:^|-)(?:cursor|has-more|truncated|continuation|page-token)(?:-|$)",
                key,
            )
        ):
            raise ValueError("响应头包含分页信号")
    return info


def verify_totals(headers, size):
    if not isinstance(headers, dict) or not set(headers) <= TOTALS | PAGES:
        raise ValueError("集合范围记录不符")
    if (
        len(headers.keys() & {"x-pagination-result-count", "x-pagination-total-pages"})
        == 1
    ):
        raise ValueError("分页计数或页数缺失")
    for key, value in headers.items():
        if type(value) is not int or (
            value != size
            if key in TOTALS
            else value != 1 and not (value == 0 and size == 0)
        ):
            raise ValueError("分页范围与列表长度不一致")
    return [value for key, value in headers.items() if key in TOTALS]


def envelope_totals(envelope, size):
    if not isinstance(envelope, dict):
        return
    totals = {"total", "count", "totalcount", "totalitems", "totalrecords"}
    keys = set()
    for name, value in envelope.items():
        key = name.replace("_", "").replace("-", "").lower()
        if key in keys:
            raise ValueError("重复的集合字段")
        keys.add(key)
        if key in {
            "next",
            "nextlink",
            "nextpagetoken",
            "nextcursor",
            "nextpage",
            "hasmore",
            "hasnext",
            "hasnextpage",
            "previous",
            "previouspage",
            "prev",
            "prevpage",
            "previouscursor",
            "cursor",
            "hasprevious",
            "truncated",
            "istruncated",
            "continuationtoken",
        }:
            if not (value is False or value is None or value == ""):
                raise ValueError("存在分页或截断信号")
        if key in {"meta", "links", "pagination", "pageinfo", "paging"} and value:
            raise ValueError("嵌套分页尚未核实")
        if key in totals and (type(value) is not int or value != size):
            raise ValueError("集合记录数量与响应不符")
        if key in {
            "offset",
            "page",
            "pagenumber",
            "currentpage",
            "totalpages",
            "pagecount",
        }:
            if type(value) is not int or (
                value != 0
                if key == "offset"
                else value != 1
                and not (key in {"totalpages", "pagecount"} and not size and value == 0)
            ):
                raise ValueError("不是唯一列表页")
        if key in {"limit", "perpage", "pagesize"} and (
            type(value) is not int or value < size or value <= 0
        ):
            raise ValueError("分页大小与列表不一致")
    if keys & {
        "page",
        "pagenumber",
        "currentpage",
        "limit",
        "perpage",
        "pagesize",
        "offset",
    } and not (keys & (totals | {"totalpages", "pagecount"})):
        raise ValueError("单页缺少总量依据")
