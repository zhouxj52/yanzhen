"""Reconcile observed HTTP replies against the *pre-execution* product description.

Only the supported, declared JSON shape is in scope. No inference from a live
sample, no remote reference resolution, and no extra request. The normalized
rules can be replayed from a portable archive without a JSON Schema package.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from urllib.parse import urlsplit

from ..verifyagent.schema import digest

# BEGIN RESPONSE RULES
RC_TYPES = {"string", "integer", "number", "object", "array", "boolean", "null"}
RC_SAFE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
RC_PRIVATE = re.compile(
    "password|token|secret|authorization|cookie|api.?key", re.IGNORECASE
)
RC_FATAL = (
    KeyError,
    ValueError,
    OSError,
    TypeError,
    AttributeError,
    IndexError,
    RecursionError,
    OverflowError,
)


def rc_expect(test):
    if not test:
        raise ValueError("接口声明缺失或有歧义")


def rc_unique(pairs):
    rc_expect(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def rc_follow(doc, node, *, response=False):
    """Resolve a single internal chain. Never pass raw refs to a validator."""
    keys = []
    while isinstance(node, dict):
        if "allOf" in node and not response:
            rc_expect(
                set(node) <= {"allOf", "description", "title", "example", "summary"}
                and type(node["allOf"]) is list
                and len(node["allOf"]) == 1
            )
            node = node["allOf"][0]
            continue
        if "$ref" not in node:
            break
        key = node["$ref"]
        group = "responses" if response else "schemas"
        base = "#/definitions/" if "swagger" in doc else "#/components/" + group + "/"
        rc_expect(
            set(node) <= {"$ref", "description", "summary"}
            and isinstance(key, str)
            and key.startswith(base)
            and key not in keys
            and re.fullmatch(r"[\w.-]+", key[len(base) :])
        )
        keys.append(key)
        node = (doc["definitions"] if "swagger" in doc else doc["components"][group])[
            key[len(base) :]
        ]
    rc_expect(type(node) is dict)
    return node, keys


def rc_shape(doc, node, seen=(), budget=None):
    # Reference graphs can duplicate whole trees. Bound expansion by the
    # declaration size rather than a fixed project, item or field limit.
    if budget is None:
        budget = [len(json.dumps(doc, ensure_ascii=False))]
    rc_expect(budget[0] > 0)
    budget[0] -= 1
    obj, chain = rc_follow(doc, node)
    rc_expect(not set(chain).intersection(seen))
    seen = (*seen, *chain)
    rc_expect(
        not set(obj).intersection(
            {
                "oneOf",
                "allOf",
                "anyOf",
                "if",
                "not",
                "discriminator",
                "$dynamicRef",
                "$id",
                "$schema",
                "$anchor",
                "$recursiveRef",
                "$dynamicAnchor",
            }
        )
    )
    typ = obj["type"]
    v31 = doc.get("openapi", "").startswith("3.1.")
    if not isinstance(typ, list):
        typ = [typ]
    else:
        rc_expect(v31)
    rc_expect(bool(typ) and len(typ) == len(set(typ)) and set(typ) <= RC_TYPES)
    allow = obj.get("nullable", False)
    rc_expect(
        type(allow) is bool
        and not obj.get("x-nullable")
        and (
            not allow or doc.get("openapi", "").startswith("3.0.") and "null" not in typ
        )
    )
    rc_expect("null" not in typ or v31)
    if allow:
        typ = [*typ, "null"]
    budget[0] -= len(obj.get("properties", {})) + len(obj.get("required", []))
    rc_expect(budget[0] >= 0)
    result = {"type": sorted(typ)}
    skipped = 0
    if "object" in typ:
        props = obj.get("properties", {})
        required = obj.get("required", [])
        rc_expect(
            type(props) is dict
            and type(required) is list
            and len(required) == len(set(required))
        )
        known = []
        rules = {}
        for key in sorted(set(props) | set(required)):
            if (
                not isinstance(key, str)
                or not RC_SAFE.fullmatch(key)
                or RC_PRIVATE.search(key)
            ):
                skipped += 1
                continue
            try:
                sub, _ = rc_follow(doc, props[key])
                rc_expect(not sub.get("writeOnly"))
            except RC_FATAL:
                skipped += 1
                continue
            if key in required:
                known.append(key)
            try:
                rule, gap = rc_shape(doc, props[key], seen, budget)
                rules[key] = rule
                skipped += gap
            except RC_FATAL:
                skipped += 1
        result.update(properties=rules, required=known)
    if "array" in typ:
        try:
            rc_expect("prefixItems" not in obj)
            result["items"], gap = rc_shape(doc, obj["items"], seen, budget)
            skipped += gap
        except RC_FATAL:
            skipped += 1
    if "string" in typ:
        for attr in ("minLength", "maxLength"):
            if attr in obj:
                v = obj[attr]
                rc_expect(type(v) is int and v >= 0)
                result[attr] = v
        rc_expect(
            result.get("minLength", 0)
            <= result.get("maxLength", result.get("minLength", 0))
        )
    return result, skipped


def rc_path(parsed, row):
    old = parsed.get("swagger") == "2.0" and "openapi" not in parsed
    if old:
        prefix = parsed.get("basePath", "/").rstrip("/")
    else:
        rc_expect(
            "swagger" not in parsed
            and re.fullmatch(r"3\.[01]\.[0-9]+", parsed["openapi"])
            and "jsonSchemaDialect" not in parsed
        )
        prefixes = {
            urlsplit(v["url"]).path.rstrip("/")
            for v in parsed.get("servers", [{"url": "/"}])
        }
        rc_expect(len(prefixes) == 1)
        prefix = prefixes.pop()
    path = row["path"].removeprefix(prefix)
    rc_expect(prefix + path == row["path"] and path.startswith("/"))
    spec = parsed["paths"][path]
    rc_expect(not {"servers", "$ref"}.intersection(spec))
    return path, spec


def rc_rules(parsed, row):
    path, spec = rc_path(parsed, row)
    groups = {}
    for method, code in (("GET", 200), (row.get("write", "POST"), row["created"])):
        rc_expect(
            method in ("GET", "POST", "PUT")
            and method not in groups
            and type(code) is int
            and code in (200, 201)
        )
        op = spec[method.lower()]
        rc_expect(not op.get("servers") and "$ref" not in op)
        response, refs = rc_follow(parsed, op["responses"][str(code)], response=True)
        if "swagger" in parsed:
            rc_expect(
                op.get("produces", parsed.get("produces")) == ["application/json"]
                and not refs
            )
            schema = response["schema"]
        else:
            schema = response["content"]["application/json"]["schema"]
        shape, skipped = rc_shape(parsed, schema)
        pointer = (
            "/paths/"
            + path.replace("~", "~0").replace("/", "~1")
            + "/"
            + method.lower()
            + "/responses/"
            + str(code)
        )
        groups[method] = {
            "status": code,
            "pointer": pointer,
            "shape": shape,
            "omitted": skipped,
        }
    return groups


def rc_basis(root, row, cache):
    source = row["source"]
    rc_expect(source.lower().endswith(".json"))
    key = (source, row["version"])
    if key not in cache:
        f = (root / source).resolve(strict=True)
        rc_expect(f.is_relative_to(root) and f.is_file())
        raw = f.read_bytes()
        rc_expect(hashlib.sha256(raw).hexdigest() == row["version"])
        cache[key] = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=rc_unique)
    parsed = cache[key]
    if "declaration" in row:
        rc_expect(digest(parsed) == row["declaration"])
    return rc_rules(parsed, row)


def rc_policy(p, root):
    discovery = p.get("automation", {}).get("discovery", {})
    sources = discovery.get("collections", {}).get("candidates", [])
    cache = {}
    checks = []
    for c in discovery.get("cases", []):
        if c["kind"] != "collection-flow" or c["id"] not in p["scenarios"]:
            continue
        opt = sources[c["resource"] - 1]
        row = {
            "case": c["id"],
            "path": opt["path"],
            "source": opt["source"],
            "version": opt["version"],
        }
        try:
            row["rules"] = rc_basis(root, opt, cache)
        except RC_FATAL:
            row["reason"] = (
                "format"
                if not opt["source"].lower().endswith(".json")
                else "unresolved"
            )
        checks.append(row)
    if checks:
        return {"version": 1, "scope": "documented_response_sample", "checks": checks}


def rc_kind(value):
    if type(value) is float:
        rc_expect(math.isfinite(value))
        return "integer" if value.is_integer() else "number"
    return {
        type(None): "null",
        bool: "boolean",
        int: "integer",
        str: "string",
        dict: "object",
        list: "array",
    }[type(value)]


def rc_compare(schema, value, position, stats):
    if isinstance(value, str) and ("[REDACTED]" in value or len(value) >= 16000):
        stats["withheld"] += 1
        return
    kind = rc_kind(value)
    types = schema["type"]

    def record(keyword, expected, ok, got):
        stats["checked"] += 1
        if not ok:
            stats["differences"].append(
                {
                    "path": position,
                    "keyword": keyword,
                    "expected": expected,
                    "actual": got,
                }
            )

    exact = kind in types or kind == "integer" and "number" in types
    record("type", types, exact, kind)
    if not exact:
        return
    if kind == "object":
        for k in schema["required"]:
            record("required", k, k in value, "missing")
        for k, rule in schema["properties"].items():
            if k in value:
                rc_compare(rule, value[k], position + "/" + k, stats)
    if kind == "array" and "items" in schema:
        for i, v in enumerate(value):
            rc_compare(schema["items"], v, position + "/" + str(i), stats)
    if kind == "string":
        if "minLength" in schema:
            record(
                "minLength",
                schema["minLength"],
                len(value) >= schema["minLength"],
                len(value),
            )
        if "maxLength" in schema:
            record(
                "maxLength",
                schema["maxLength"],
                len(value) <= schema["maxLength"],
                len(value),
            )


def rc_event(rule, act, event, validator=None):
    sample = {
        "step": act["id"],
        "method": act["method"],
        "checked": 0,
        "withheld": 0,
        "differences": [],
        "state": "incomplete",
    }
    if not event:
        return sample
    sample["evidence"] = event["evidence_id"]
    rc_expect(digest(event["action"]) == digest(act) and sample["evidence"])
    if event["ok"] is not True:
        return sample
    obs = event["observed_value"]
    rc_expect(obs["method"] == act["method"] and type(obs["status"]) is int)
    sample.update(status=obs["status"], checked=1)
    if obs["status"] != rule["status"]:
        sample["differences"].append(
            {
                "path": "/status",
                "keyword": "status",
                "expected": rule["status"],
                "actual": obs["status"],
            }
        )
    elif obs.get("representation") != "json" or obs.get("partial_collection"):
        sample["reason"] = (
            "representation" if obs.get("representation") != "json" else "pagination"
        )
        return sample
    else:
        rc_compare(rule["shape"], obs["body"], "/body", sample)
        if not sample["withheld"] and validator:
            rc_expect(
                validator(rule["shape"], obs["body"]) == (not sample["differences"])
            )
    sample["state"] = (
        "difference"
        if sample["differences"]
        else "partial"
        if sample["withheld"] or rule["omitted"]
        else "matched"
    )
    return sample


def rc_report(s, p, validator=None):
    groups = []
    for item in p["responses"]["checks"]:
        cid = item["case"]
        rows = []
        group = {"case": cid, "events": rows, "state": "unsupported"}
        groups.append(group)
        if not item.get("rules"):
            continue
        actions = p["scenarios"][cid]["actions"]
        events = [a for a in s.get("actions", []) if a["contract_id"] == cid]
        actual = {r["action"]["id"]: r for r in events}
        rc_expect(
            len(actual) == len(events)
            and set(actual) <= {a["id"] for a in actions}
            and len(actions) >= 4
        )
        for a in actions:
            try:
                event = rc_event(
                    item["rules"][a["method"]], a, actual.get(a["id"]), validator
                )
            except RC_FATAL:
                event = {
                    "step": a["id"],
                    "method": a["method"],
                    "checked": 0,
                    "withheld": 0,
                    "differences": [],
                    "state": "incomplete",
                    "reason": "validation",
                }
            rows.append(event)
        group["state"] = next(
            k
            for k in ("difference", "incomplete", "partial", "matched")
            if any(e["state"] == k for e in rows)
        )
    return {"parent": digest(p), "samples": groups, "chain": digest(groups)}


def rc_facts(report, parent):
    if (
        not report
        or report.get("parent") != parent
        or report.get("chain") != digest(report.get("samples"))
    ):
        return []
    return [
        {
            "kind": "api_response",
            "case": c["case"],
            "state": c["state"],
            "scope": "sampled_status_fields_only",
            "differing_steps": [x["step"] for x in c["events"] if x["differences"]],
        }
        for c in report["samples"]
    ]


# END RESPONSE RULES


def reconcile(s, p):
    from jsonschema import Draft202012Validator

    validators = {}

    def validate(schema, value):
        key = digest(schema)
        if key not in validators:
            Draft202012Validator.check_schema(schema)
            validators[key] = Draft202012Validator(schema)
        return validators[key].is_valid(value)

    return rc_report(s, p, validate)
