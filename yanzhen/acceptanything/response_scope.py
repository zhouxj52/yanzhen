"""Reject absence claims from a partial page. Retain only structural evidence."""

from __future__ import annotations
from ..verifyagent.collection_scope import pagination, verify_totals

from .formats import require


def whole_collection(raw, headers=None, *, envelope=False):
    data = raw
    wrappers = []
    names = []
    if envelope and isinstance(data, dict) and "data" in data:
        wrappers.append(data)
        names.append("data")
        data = data["data"]
    if isinstance(data, dict) and "results" in data:
        wrappers.append(data)
        names.append("results")
        data = data["results"]
    require(
        isinstance(data, list) and all(isinstance(i, dict) for i in data),
        "未取得可核对的对象列表",
    )
    size = len(data)
    totals = []
    for item in wrappers:
        require(
            set(item)
            <= {
                "data",
                "results",
                "count",
                "total",
                "next",
                "previous",
                "page",
                "per_page",
                "limit",
                "has_more",
                "offset",
                "next_cursor",
                "total_pages",
            }
            and ("data" in item) != ("results" in item),
            "集合包装层存在未经解释的分页信息",
        )
        for key in ("count", "total"):
            if key in item:
                require(
                    type(item[key]) is int and item[key] == size, "记录数与总数不一致"
                )
                totals.append(size)
        for key in ("next", "previous", "next_cursor"):
            require(item.get(key) is None or item.get(key) == "", "存在分页游标")
        require(item.get("has_more", False) is False, "存在后续分页")
        for key, value in (("offset", 0), ("page", 1), ("total_pages", 1)):
            if key in item:
                require(type(item[key]) is int and item[key] == value, "不是唯一列表页")
        if any(
            key in item for key in ("results", "limit", "per_page", "page", "offset")
        ):
            require("count" in item or "total" in item, "没有集合总数")
    http_totals = verify_totals(pagination(headers or {}), size)
    return data, dict(
        shape=names, totals=totals, http_totals=http_totals, partial=False
    )
