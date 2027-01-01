"""Use a documented filter to sample one marker without claiming an entire collection.

A partial page never authorizes a write. Two independently generated fresh
queries must produce individually complete empty results first. At execution
the baseline is run again for the actual marker before creating anything.
"""

from __future__ import annotations

import re
import secrets

from ..verifyagent.collection_scope import verify_totals
from ..verifyagent.schema import digest
from .exploration import safe
from .query_contract import query_doc, query_word


# BEGIN FILTER SCOPE
def filter_endpoint(base, option, value):
    if (
        not re.fullmatch(r"/api/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+", base)
        or type(option) is not dict
        or set(option) != {"name", "quote", "pointer"}
        or not query_word(option["name"], option["quote"])
        or not re.fullmatch(
            r"/paths/(?:~1[A-Za-z0-9_-]+)+/get/parameters/(?:0|[1-9][0-9]*)",
            option["pointer"],
        )
        or not base.endswith(option["pointer"].split("/")[2].replace("~1", "/"))
        or not re.fullmatch("qa-[0-9a-f]{16}", value)
    ):
        raise ValueError("无法绑定到已声明的检索字段、路径或标记")
    return base + "?" + option["name"] + "=" + value


def filter_field(item):
    if (
        not item.get("read_text")
        or item.get("pointer") != "/body"
        or not item.get("source", "").endswith(".json")
        or item.get("created") != 201
        or not re.fullmatch("[0-9a-f]{64}", item.get("declaration", ""))
        or not re.fullmatch(r"/api/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+", item["path"])
        or len(item.get("options", {})) != 1
    ):
        return
    field = next(iter(item["options"]))
    if field in {"title", "name", "subject", "label"} and not item["options"][field]:
        return field


def scoped_get(case, base, marker):
    if "read_scope" not in case:
        return base
    return filter_endpoint(base, case["read_scope"]["parameter"], marker)


def filtered_pair(trial, opt):
    param = trial["parameter"]
    field = filter_field(opt)
    samples = trial["checks"]
    markers = set()
    if (
        not field
        or trial.get("kind") != "marker_filter"
        or set(trial) != {"kind", "parameter", "checks"}
        or not re.search(r"(?i)\b" + re.escape(field) + r"s?\b", param["quote"])
        or type(samples) is not list
        or len(samples) != 2
    ):
        return False
    for row in samples:
        if (
            set(row) != {"path", "marker", "status", "body", "totals", "length"}
            or row["path"] != filter_endpoint(opt["path"], param, row["marker"])
            or row["marker"] in markers
            or type(row["status"]) is not int
            or row["status"] != 200
            or type(row["length"]) is not int
            or row["length"] != 0
            or row["body"] != digest([])
            or type(row["totals"]) is not dict
        ):
            return False
        pg = row["totals"]
        if (
            not set(pg)
            <= {
                "x-pagination-total-pages",
                "x-pagination-result-count",
                "x-total-count",
                "x-total",
                "x-total-items",
                "x-wp-total",
                "x-total-pages",
                "x-wp-totalpages",
            }
            or len(set(pg) & {"x-pagination-total-pages", "x-pagination-result-count"})
            == 1
            or any(
                type(n) is not int
                or n
                not in (
                    {0, 1}
                    if k
                    in {"x-pagination-total-pages", "x-total-pages", "x-wp-totalpages"}
                    else {0}
                )
                for k, n in pg.items()
            )
        ):
            return False
        markers.add(row["marker"])
    return True


def sample_scope(doc, trial):
    return {
        "kind": "marker_filter",
        "parameter": trial["parameter"],
        "source_sha256": doc["version"],
        "probes": digest(trial),
    }


# END FILTER SCOPE


async def recovery(scope, tool, actor, item, probe):
    """Only a scoped observation on an isolated, first-party service."""
    field = filter_field(item)
    if not field or actor != "member":
        return
    choices = [
        x
        for x in query_doc(scope.root.resolve(), item)
        if safe(x["name"])
        and safe(x["quote"])
        and re.search(r"(?i)\b" + re.escape(field) + r"s?\b", x["quote"])
    ]
    if len(choices) != 1:
        return
    trial = probe["filter_trial"] = {
        "kind": "marker_filter",
        "parameter": choices[0],
        "checks": [],
    }
    for _ in range(2):
        marker = "qa-" + secrets.token_hex(8)
        path = filter_endpoint(item["path"], choices[0], marker)
        tool.network_budget = max(tool.network_budget, 1)
        result = await tool.request(actor, "GET", path)
        entry = {
            "path": path,
            "marker": marker,
            "status": result["status"],
            "body": digest(result["body"]),
        }
        trial["checks"].append(entry)
        if (
            result["status"] != 200
            or result["url"] != tool.policy.base_origin + path
            or result.get("partial_collection")
            or result["body"] != []
        ):
            return
        totals = result.get("list_totals", {})
        verify_totals(totals, 0)
        entry.update(length=0, totals=totals)
    if filtered_pair(trial, item):
        return sample_scope(item, trial)
