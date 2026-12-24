"""Conservative route ledger computed from sealed observations. Never execute route regexes."""

import re
from collections import Counter, defaultdict
from urllib.parse import parse_qs, urlsplit


def signature(path):
    path = path.strip("/").replace("/^", "/").strip("^$")
    path = re.sub(r"\(\?P<\w+>[^()]+\)", "{}", path)
    return re.sub(r"<(?:\w+:)?\w+>", "{}", path)


def reason(path):
    if re.search(
        r"(^|/)(delete|flush|logout|cancel|refund|reset|remove|unsubscribe|destroy)(/|$)",
        path,
    ):
        return "缺少可回滚的副作用边界"
    if re.search(
        r"(^|/)(payment|checkout|shipping|orders?|invoices?|vouchers?|offers?)(/|$)",
        path,
    ):
        return "缺少已验证的交易前置状态及业务判据"
    if "{}" in signature(path) or any(c in path for c in "()[]"):
        return "动态参数未关联到已验证的业务对象"
    if path.startswith("admin/"):
        return "管理入口未绑定独立业务规则"
    if re.search(r"/(add|create|update|edit|new|import)/?$", path):
        return "尚无可验证的表单提交与读回组合"
    return "未建立独立判据与可执行流程的对应关系"


def review(state):
    discovery = state.get("automation", {}).get("discovery", {})
    inv = discovery.get("inventory", {})
    kinds = {r["id"]: r["kind"] for r in discovery.get("cases", [])}
    results = {r["contract_id"]: r["verdict"] for r in state.get("results", [])}
    actions = {t["action"]["id"]: t for t in state.get("actions", []) if t["ok"]}
    seen = defaultdict(list)

    def add(url, step, evidence):
        if not url or step not in actions:
            return
        parts = urlsplit(url)
        route = parse_qs(parts.query).get("rest_route", [parts.path])[0].strip("/")
        cid = actions[step]["contract_id"]
        if cid not in results:
            return
        seen[route].append((cid, evidence))

    for key, row in actions.items():
        if row["action"]["kind"] in ("navigate", "reload", "http_request"):
            add((row.get("observed_value") or {}).get("url"), key, row["evidence_id"])
    for r in state.get("network", []):
        if r.get("method") == "POST":
            add(r["url"], r["action"], r["id"])
    lanes = {}
    for group, paths in [
        ("framework", inv.get("routes", [])),
        ("rest", inv.get("rest_routes", [])),
    ]:
        rows = []
        literals = {q.strip("/") for q in paths}
        for p in dict.fromkeys(paths):
            sig = signature(p)
            matches = []
            if "{}" in sig:
                regex = re.escape(sig).replace(r"\{\}", r"[\w.-]+")
                matches = [
                    x
                    for x in seen
                    if re.fullmatch(regex, x) and x not in literals
                ]
                # Structural matches can be ambiguous, keep them outside the exact totals.
            pairs = seen.get(p.strip("/"), [])
            ids = sorted({c for c, _ in pairs})
            label = (
                (
                    "业务流程涉及"
                    if any(kinds.get(c) == "model-flow" for c in ids)
                    else "仅访问或会话检查"
                )
                if pairs
                else ("动态路径候选，未确认映射" if matches else reason(p))
            )
            rows.append(
                {
                    "path": p,
                    "reason": label,
                    "cases": {i: results[i] for i in ids},
                    "evidence": sorted({e for _, e in pairs}),
                    "candidates": matches,
                }
            )
        if rows:
            lanes[group] = {
                "summary": dict(Counter(r["reason"] for r in rows)),
                "rows": rows,
            }
    return lanes
