"""Versioned, outcome-independent inventory. Never infer a requirement from a response."""

from __future__ import annotations

import re
from collections import Counter

from ..verifyagent.oracle import evaluate
from ..verifyagent.schema import Evidence, digest
from ..verifyagent.security import Redactor
from . import written_json
from .discovery import SECRET, request

NORM = re.compile(
    r"(?i)\b(must|shall|required to|mustn't|should not|never|cannot|no longer|only accessible)\b|必须|不得|不允许|禁止|应当|仅限|不再支持"
)
FORMAL = re.compile(
    r"(?i)(?:^|/)(prd|spec|requirements?|acceptance)(?:/|\.(?:md|rst|adoc|mdx)$)"
)
ROUTE = re.compile(r"\bGET\s+(/[\w./-]*)")
STATUS = re.compile(
    r"(?i)(?:\bHTTP(?:/\d\.\d)?|status(?: code)?|returns?|responds? with|状态码|返回)\s*[:=为]?\s*([2-5]\d\d)\b"
)


def external(text):
    result = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if SECRET.search(line) or Redactor()(line) != line:
            raise ValueError("验收要求包含敏感配置或过长行，请拆分并脱敏")
        key, sep, value = line.partition("] ")
        key = key[1:] if sep and re.fullmatch(r"\[[A-Za-z][\w.-]*", key) else ""
        uid = "user-" + (key or digest(" ".join(line.split()))[:20])
        if any(i["id"] == uid for i in result) or not (value if key else line).strip():
            raise ValueError("独立要求标识重复或为空")
        result.append(
            dict(
                id=uid,
                origin="operator",
                version=digest(line),
                text=line,
                required=True,
                line=n,
                cases=[],
            )
        )
    return result


def normative_clause(text):
    # A compatibility note can mention withdrawn behaviour. Keep the passage,
    # but require an explicit obligation to include it in required totals.
    if re.search(r"(?i)\bno longer\b", text):
        return bool(re.search(r"(?i)\b(must|shall|cannot|never)\b", text))
    return True


def register(scope, items):
    """Candidates and obligations remain even when no operation can be compiled."""
    scope.obligation_ids = set()
    items = [dict(i, cases=[]) for i in items]
    scope.report["obligations"] = items
    for path, doc in scope.docs.items():
        for n, text in enumerate(doc.splitlines(), 1):
            if text.strip() and (
                len(text) > 1200 or SECRET.search(text) or Redactor()(text) != text
            ):
                scope.report.setdefault("omitted", []).append(
                    dict(path=path, line=n, reason="无法安全读取原文")
                )
                if FORMAL.search(path) and NORM.search(text):
                    items.append(
                        dict(
                            id="withheld-" + digest([path, n])[:20],
                            origin="withheld",
                            path=path,
                            line=n,
                            text="原文未公开",
                            version=digest("原文未公开"),
                            source_version=digest(text),
                            required=True,
                            cases=[],
                            missing=["原文需复核"],
                        )
                    )
    from .features import register_features

    register_features(scope)
    for path, n, text in scope.refs:
        if path.lower().endswith(".feature"):
            continue
        if not (
            NORM.search(text)
            or FORMAL.search(path)
            or ROUTE.search(text)
            or re.match(r"(?i)^(?:页面标题|heading)\s+/", text)
        ):
            continue
        if not any(c.isalnum() for c in text) or (
            text.lstrip().startswith(("# ", "## ", "~~~")) and not NORM.search(text)
        ):
            continue
        if len(text) > 1200 or SECRET.search(text) or Redactor()(text) != text:
            continue
        uid = "doc-" + digest([path, " ".join(text.split())])[:20]
        if uid in scope.obligation_ids:
            continue
        scope.obligation_ids.add(uid)
        items.append(
            dict(
                id=uid,
                origin="repository",
                version=digest(text),
                text=text,
                path=path,
                line=n,
                required=bool(
                    FORMAL.search(path)
                    and NORM.search(text)
                    and normative_clause(text)
                    and not re.search(
                        r"(?i)^\s*(?:\.\. |>|#|[-*]?\s*versionchanged)|^\s*(?:no longer|previously|formerly|prior to)\b",
                        text,
                    )
                ),
                cases=[],
            )
        )


def attach(scope):
    items = scope.report["obligations"]
    byid = {i["id"]: i for i in items}
    positions = {}
    for i in items:
        if i.get("path"):
            positions.setdefault((i["path"], i["line"]), []).append(i)
    for row in scope.report["cases"]:
        links = []
        for ref in row["basis"]:
            for line in range(ref["line"], ref["end"] + 1):
                links.extend(positions.get((ref["path"], line), []))
        if row.get("obligation"):
            links.append(byid[row["obligation"]])
        if row.get("filter_trial"):
            links.append(byid[row["filter_trial"]["source"]])
        if not links or (
            row["kind"] in {"library", "console"} and not row.get("obligation")
        ):
            ref = row["basis"][0]
            uid = "ref-" + digest([ref["path"], ref["quote"]])[:20]
            if uid not in byid:
                byid[uid] = dict(
                    id=uid,
                    origin="example",
                    path=ref["path"],
                    line=ref["line"],
                    version=digest(ref["quote"]),
                    text=ref["quote"],
                    required=False,
                    cases=[],
                )
                items.append(byid[uid])
            links.append(byid[uid])
        row["links"] = sorted({i["id"] for i in links})
        for uid in row["links"]:
            byid[uid]["cases"].append(row["id"])


def quoted_get(text):
    """Deliberately narrow literal contract. No extra clauses promoted by lexical overlap."""
    text = re.sub(r"^\[[\w.-]+\] ", "", text.strip())
    matches = list(
        re.finditer(
            r"(?:^|\s*(?:;|；)\s*)GET\s+(/[\w./-]*)\s+(?:(?:must |shall )?(?:return[s]?|responds? with|status)|应返回|返回)\s*(?:HTTP\s*)?([2-5]\d\d)(?=\s*(?:;|；|[.。]?$))",
            text,
            re.I,
        )
    )
    end = 0
    for m in matches:
        if text[end : m.start()].strip() or "//" in m[1] or ".." in m[1]:
            return []
        end = m.end()
    if text[end:].strip().strip("。."):
        return []
    return [(m[1], int(m[2])) for m in matches]


def authority(row, probe, rule):
    kind = row["kind"]
    loc = probe.locator.value if probe.locator else ""
    if re.search(r"(?:^|,\s*)(?:body|html|\*):has", loc):
        return "weak"
    if kind in {"library", "console"} and probe.pointer in (
        "/body/value",
        "/body/exit",
    ):
        return "example"
    if kind == "literal-get" and probe.pointer == "/status" and not row.get("conflict"):
        return row["origin"]
    if (
        kind == "literal-heading"
        and not row.get("conflict")
        and probe.source_type == "dom_visible"
        and probe.locator.by == "role"
        and probe.locator.role == "heading"
    ):
        return row["origin"]
    if kind == "model-flow" and "https://" in row["assumption"]:
        return "external"
    if kind in {"staff-view", "admin-list"}:
        return "role-assumption"
    return "assumption"


def witnessed(coverage, k, result, case):
    checks = [x for row in coverage for x in row["checks"] if x["contract_id"] == k]
    if not checks or not case.get("assertions"):
        return False
    ids = {a["id"] for a in case["assertions"]}
    return (
        {x["predicate_id"] for x in checks} == ids
        and all(
            x["verdict"] in ("pass", "fail")
            and not x["ambiguous"]
            and x["evidence"]
            and not x["operation_gaps"]
            for x in checks
        )
        and ("fail" if any(x["verdict"] == "fail" for x in checks) else "pass")
        == result["verdict"]
    )


def countercheck(rule, probe, cid, wrong):
    def trial(value):
        witness = Evidence(
            run_id="observation-control",
            contract_id=cid,
            action_id=probe.after_action_id or "end",
            source_type=probe.source_type,
            observed_value=value,
            provenance={
                "ok": True,
                "actor": probe.actor,
                "value_fidelity": "exact",
                "simulation": True,
            },
        ).seal()
        return evaluate(rule, {probe.id: witness})["verdict"]

    positive = trial(rule.expected)
    negative = trial(wrong)
    return dict(
        id=cid + "-" + rule.id,
        method="observation-control",
        positive=positive,
        negative=negative,
        perturbed=wrong,
        distinguishes=positive == "pass" and negative == "fail",
    )


def locate_target(probe):
    if getattr(probe, "row_count", None):
        return dict(
            url=probe.url, pointer=probe.pointer, row_count=probe.row_count.model_dump()
        )
    return (
        probe.locator.model_dump()
        if probe.locator
        else dict(url=probe.url, pointer=probe.pointer)
    )


def qualify(bundle, scope):
    records = {row["id"]: row for row in scope.report["cases"]}
    items = {i["id"]: i for i in scope.report["obligations"]}
    # Older contracts need no action catalog. A written field has authority
    # only when one complete scenario can be matched to its original steps.
    design = (getattr(bundle, "discovery", None) or {}).get("design") or {}
    planned = {}
    for scenario in design.get("scenarios") or ():
        key = (scenario.get("contract") or {}).get("id")
        if key in records and records[key]["kind"] == written_json.KIND:
            planned[key] = None if key in planned else scenario.get("actions")
    for c in bundle.contracts:
        row = records[c.id]
        probes = {p.id: p for p in c.probes}
        rules = []
        if any(
            i.get("conflict") and i["id"] in row["links"]
            for i in scope.report["obligations"]
        ):
            row["conflict"] = True
        direct_field = row["kind"] == written_json.KIND and written_json.matches(
            row, items.get(row.get("obligation")), c, planned.get(c.id) or []
        )
        for r in c.postconditions:
            p = probes[r.left]
            level = (
                "conflict"
                if row.get("conflict")
                else "operator"
                if direct_field
                else authority(row, p, r)
            )
            # Exercise the actual predicate with a positive and a perturbed value.
            v = r.expected
            wrong = (
                not v
                if type(v) is bool
                else v + 1
                if type(v) in (int, float)
                else [None]
                if v == []
                else str(v) + "-control"
            )
            control = countercheck(r, p, c.id, wrong)
            if not control["distinguishes"]:
                level = "weak"
            r.source.basis = (
                "direct"
                if level in {"operator", "repository", "example"}
                else "assumption"
            )
            rules.append(
                dict(
                    id=r.id,
                    authority=level,
                    basis=r.source.basis,
                    actor=p.actor,
                    target=locate_target(p),
                    after=p.after_action_id or row["steps"][-1],
                    expected=v,
                    phase=p.phase,
                    ref=row.get("obligation") or row["links"][0],
                    control=control,
                )
            )
        row["assertions"] = rules
        row["counterexample"] = dict(
            id="negative-" + c.id,
            executed=False,
            reason="模型描述未编译为独立业务动作。断言扰动只验证比较器。",
            object_control=rules[-4 if row.get("filter_trial") else -1]["id"]
            if row.get("control_kind") in {"create", "row_count"} and rules
            else None,
        )
        if row.get("control_kind") == "linked-views":
            row["counterexample"].update(
                reason="异组记录作为反向对照，须核对实际页面证据和刷新结果。",
                contrast_assertions=[q["id"] for q in rules if q["expected"] is False],
            )
        if row.get("filter_trial"):
            row["counterexample"].update(
                submitted_control=dict(
                    kind="submitted-filter-v1", assertions=[x["id"] for x in rules[-3:]]
                )
            )
        if any(x["authority"] == "weak" for x in rules):
            scope.report["limits"].append(c.id + " 判据无法排除目标区域外的同名对象")


def reconcile(inventory, results, integrity, coverage=None):
    results = {r["contract_id"]: r for r in results}
    cases = {r["id"]: r for r in inventory["cases"]}
    rows = []
    for item in inventory["obligations"]:
        ids = item["cases"]
        statuses = []
        for k in ids:
            c = cases[k]
            r = results.get(k)
            if c.get("obligation") != item["id"] and item["origin"] != "example":
                continue
            if not integrity or not r or r["verdict"] not in ("pass", "fail"):
                statuses.append("blocked")
            elif coverage is not None and not witnessed(coverage, k, r, c):
                statuses.append("blocked")
            elif not c.get("assertions") or any(
                x["basis"] != "direct" for x in c["assertions"]
            ):
                statuses.append("review")
            else:
                statuses.append(r["verdict"])
        if item.get("conflict"):
            status = "conflict"
        elif "fail" in statuses:
            status = "fail"
        elif item.get("missing") or not statuses:
            status = "unmapped"
        else:
            status = next(
                v for v in ("fail", "blocked", "review", "pass") if v in statuses
            )
        rows.append(
            dict(id=item["id"], status=status, required=item["required"], cases=ids)
        )
    required = [i for i in rows if i["required"]]
    return dict(
        rows=rows,
        required=len(required),
        counts=dict(Counter(i["status"] for i in required)),
        candidates=len(rows) - len(required),
        complete=bool(required)
        and all(i["status"] in {"pass", "fail"} for i in required),
    )


def share_reference(scope, noun):
    """Structural prefilter only. Join wrapped lines and reject contradictory grants."""
    entity = re.compile(r"\b" + re.escape(noun.rstrip("s")) + r"s?\b", re.I)
    found = None
    for path, doc in scope.docs.items():
        for block in re.finditer(r"(?m)^[^\n]+(?:\n(?!\s*$)[^\n]+)*", doc):
            raw = block.group()
            if not entity.search(raw) or SECRET.search(raw) or len(raw) > 4000:
                continue
            txt = " ".join(raw.lower().split())
            if re.search(
                r"(?:prohibit|no longer|not support|must not|never|disable|cannot|forbid|不支持|不再|禁止|不得|取消公开)",
                txt,
            ) and re.search("link|public|公开|链接", txt):
                scope.report.setdefault("conflicts", []).append(
                    dict(path=path, resource=noun, reason="公开授权存在否定或冲突")
                )
                return None
            if all(
                re.search(pattern, txt)
                for pattern in (
                    "owner|所有者",
                    "public|everyone|anyone|公开",
                    "private|restrict|私有",
                    "link|url|链接",
                )
            ):
                start = doc.count("\n", 0, block.start()) + 1
                found = found or (path, start, txt, start + raw.count("\n"))
    return found


def scoped_member(href):
    if not re.fullmatch(r"/[\w/-]+", href):
        raise ValueError("对象链接不明确")
    # Demand an editable line item in a primary form; a recommendation alone cannot match.
    return (
        ":is(main,[role=main],form[method=post i]) "
        ":is(tr,[role=row],li,fieldset,article):has(input[type=number],input[name$=quantity])"
        f':has(a[href="{href}"]:visible):not(aside *):not(nav *):visible'
    )


def literal_requirements(report):
    """Resolve contradictory written expectations before drafting or binding.

    Heading and response code are separate properties of a path. Retain
    conflicting items in the acceptance ledger without treating a live
    response as a way to decide which expectation was intended.
    """
    from .exploration import heading

    targets = {}
    titles = {}
    fields = {}
    goals = []
    for i in report["obligations"]:
        if i["origin"] == "feature" and i.get("read"):
            target = i["read"]
            targets.setdefault(target["path"], {}).setdefault(
                target["status"], []
            ).append(i)
            continue
        if i["origin"] not in ("operator", "repository"):
            continue
        if literal := written_json.parse(i):
            path, status, pointer, expected = literal
            targets.setdefault(path, {}).setdefault(status, []).append(i)
            by_path = fields.setdefault(pointer, {}).setdefault(path, {})
            by_path.setdefault(digest(expected), []).append(i)
            continue
        if goal := heading(i["text"]):
            path, title = goal
            goals.append((i, goal))
            titles.setdefault(path, {}).setdefault(title, []).append(i)
        for path, status in quoted_get(i["text"]):
            targets.setdefault(path, {}).setdefault(status, []).append(i)
    recorded = {
        (r.get("property"), r.get("path"), tuple(r.get("items", [])))
        for r in report.get("conflicts", [])
    }
    for field, label, table in (
        ("status", "GET 状态码", targets),
        ("heading", "页面标题", titles),
        *(("json:" + key, "JSON " + key, table) for key, table in fields.items()),
    ):
        for path, options in table.items():
            if len(options) < 2:
                continue
            ids = {}
            for group in options.values():
                for item in group:
                    item["conflict"] = True
                    ids[item["id"]] = None
            if (field, path, tuple(ids)) not in recorded:
                report.setdefault("conflicts", []).append(
                    dict(
                        property=field,
                        path=path,
                        items=list(ids),
                        reason=f"{path} 的{label}有多个相互矛盾的预期",
                    )
                )
    return targets, goals


def literals(scope, available=True):
    from .exploration import path_ok

    targets, _ = literal_requirements(scope.report)
    for path, options in targets.items():
        for status, items in options.items():
            for item in items:
                if (
                    not available
                    or not path_ok(path)
                    or status >= 500
                    or re.search(
                        r"(?i)/([\w-]*[-_])?(?:logout|destroy|activate|confirm|clear|drop|buy|submit|pay|execute|delete|remove|reset)(?:[-_/]|$)",
                        path,
                    )
                ):
                    item.setdefault("missing", []).append(path)
                    continue
                refs = [(item.get("path", "@requirements"), item["line"], item["text"])]
                if item["origin"] == "feature":
                    refs = [(*refs[0], item["line"] + item["text"].count("\n"))]
                if item["origin"] == "operator":
                    refs = [(*refs[0], item["version"], "operator")]
                before = len(scope.report["cases"])
                label, action = request("read", "GET", path if path != "/" else ".")
                checks = [
                    (dict(source_type="response", pointer="/status"), status, None)
                ]
                goal = f"核对 GET {path} 的 HTTP 状态码 {status}"
                kind = "literal-get"
                if literal := written_json.parse(item):
                    _, _, pointer, value = literal
                    action["value"] = written_json.PROTOCOL
                    kind = written_json.KIND
                    goal += f" 及同一响应的 JSON 字段 {pointer}"
                    checks.append(
                        (
                            dict(source_type="response", pointer="/body" + pointer),
                            value,
                            None,
                        )
                    )
                scope.add(refs, goal, [(label, action)], checks, kind=kind)
                if len(scope.report["cases"]) > before:
                    scope.report["cases"][-1].update(
                        obligation=item["id"],
                        origin="repository"
                        if item["origin"] == "feature"
                        else item["origin"],
                        conflict=bool(item.get("conflict")),
                    )
                else:
                    item.setdefault("missing", []).append(path)


def project_decision(decision, acceptance, confirmed):
    if acceptance["counts"].get("fail"):
        return "reject"
    if not confirmed or not acceptance["complete"]:
        return "inconclusive"
    return decision
