"""Compile typed creation capabilities from an isolated service's runtime contracts.

An operation is only a binding. Its presence never supplies a test expectation.
References are scoped to one verified root and to fresh, read-back values.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import Field, StrictInt

from ..verifyagent.schema import Strict, digest
from . import role_contract as rc
from .formats import require

VERSION = "dependent-creation/3"
LABEL = re.compile(r"[A-Za-z_]\w*\.[A-Za-z_]\w*")
SEGMENT = re.compile(r"[A-Za-z][a-zA-Z0-9_-]*")
INTEGER = re.compile(r"<int:[a-zA-Z_]\w*>")
EFFECTS = re.compile(
    r"(?i)(?:assign|approve|grant|workflow|sync|notify|send|invoice|dispatch|execute|"
    r"subscribe|withdraw|refund|shipment|charge|web[-_]?hook|remote|credential|client[-_]?secret|"
    r"cache|filesystem|url|websocket|permission|(?:^|[._/-])(?:users?|admins?|roles?|groups?|teams?|staff|login)(?:[._/-]|$))"
)


class Continuation(Strict):
    # Never accept a raw path, ID, form, credential or imperative program.
    goal: StrictInt
    operation: StrictInt
    actor: Literal["creator", "participant", "stop"]
    purpose: str = Field(min_length=3, max_length=480)
    evidence: str = Field(min_length=2, max_length=480)
    next_requirement: str = Field(min_length=2, max_length=480)


def safe_name(label):
    return bool(
        isinstance(label, str)
        and rc.safe(label)
        and not rc.UNSUITABLE.search(label)
        and not EFFECTS.search(label)
    )


def descriptor(variant):
    if not isinstance(variant, dict) or set(variant) != {"entity", "fields"}:
        return
    kind, fields = variant["entity"], variant["fields"]
    if not (safe_name(kind) and LABEL.fullmatch(kind) and isinstance(fields, dict)):
        return
    needed, refs, markers = [], {}, []
    for name, spec in sorted(fields.items()):
        if not (
            isinstance(spec, dict)
            and type(spec.get("required")) is bool
            and rc.IDENT.fullmatch(name)
        ):
            return
        if not safe_name(name):
            if spec["required"]:
                return
            continue
        if spec["kind"] in ("CharField", "SlugField") and rc.TEXT.fullmatch(name):
            lo, hi = spec.get("minimum"), spec.get("maximum")
            if (lo is None or type(lo) is int and 0 <= lo <= 18) and (
                hi is None or type(hi) is int and hi >= 18
            ):
                markers.append(name)
                if spec["required"]:
                    needed.append(name)
                continue
        if spec["required"]:
            target = spec.get("relation")
            if not (
                spec["kind"] == "PrimaryKeyRelatedField"
                and safe_name(target)
                and LABEL.fullmatch(target)
                and target != kind
            ):
                return
            refs[name] = target
    # No arbitrary writes to the parent and no markerless singleton/state toggles.
    # A join must include a pair of distinct, newly created objects.
    if (
        len(set(refs.values())) != len(refs)
        or not markers
        and len(set(refs.values())) < 2
    ):
        return
    return dict(entity=kind, markers=needed or markers[:1], references=refs)


def operations(contract, paths, catalog):
    """Only follow exact, declared parent collection / integer detail pairs."""
    base = contract["path"].strip("/")
    paths = {v for v in paths if isinstance(v, str)}
    known = {v.rstrip("/") for v in paths}
    by_collection = {}
    for v in sorted(paths):
        stem, _, slot = v.rstrip("/").rpartition("/")
        if INTEGER.fullmatch(slot):
            by_collection.setdefault(stem, []).append(v)
    lookup = {}
    for pattern, variants in sorted(catalog.items()):
        if not (
            isinstance(pattern, str)
            and pattern.startswith(base + "/")
            and pattern in paths
            and isinstance(variants, list)
            and len(variants) == 1
        ):
            continue
        relative = pattern[len(base) + 1 :].strip("/").split("/")
        if (
            len(relative) < 2
            or len(relative) % 2
            or not all(
                (INTEGER if i % 2 == 0 else SEGMENT).fullmatch(v)
                for i, v in enumerate(relative)
            )
        ):
            continue
        if (base + "/" + relative[0]).rstrip("/") not in known:
            continue
        segment_path = "/" + INTEGER.sub("1", pattern)
        if not safe_name(segment_path) or not rc.path_ok(segment_path):
            continue
        details = by_collection.get(pattern.rstrip("/"), [])
        if len(details) != 1:
            continue
        try:
            schema = descriptor(variants[0])
        except (KeyError, ValueError, TypeError):
            continue
        if not schema:
            continue
        lookup[pattern] = dict(
            collection=pattern, detail=details[0], parents=[], **schema
        )
    approved = []
    registered = {}
    for pattern, item in sorted(lookup.items(), key=lambda v: (v[0].count("/"), v[0])):
        parts = pattern.rstrip("/").split("/")
        for i, part in enumerate(parts):
            if not INTEGER.fullmatch(part):
                continue
            stem = "/".join(parts[:i])
            if stem == base:
                if ("/" + stem + "/{id}").rstrip("/") != contract["detail"].rstrip("/"):
                    break
                continue
            parents = registered.get((stem, stem + "/" + part), [])
            if len(parents) != 1:
                break
            item["parents"].append(parents[0]["collection"])
        else:
            approved.append(item)
            registered.setdefault(
                (pattern.rstrip("/"), item["detail"].rstrip("/")), []
            ).append(item)
    # A path declared through a parent but referencing the wrong resource class
    # must not be satisfiable by an unrelated ID with the same integer value.
    return approved


def prepare(job):
    s = job.state["automation"]
    journal = s.get("transfers") or {}
    paths = (job.sandbox.info.get("state") or {}).get("paths", [])
    catalog = getattr(job.sandbox, "catalog", {}) or {}
    if not journal.get("cases") or not job.scope.report.get("blueprints"):
        return
    roots = []
    for case in journal["cases"]:
        contract = case["contract"]
        ops = operations(contract, paths, catalog)
        if ops:
            roots.append(
                dict(contract=digest(contract), operations=ops, paired_samples=1)
            )
    if roots:
        s["continuation"] = dict(
            protocol=VERSION,
            roots=roots,
            effect="disposable_create_read",
            cleanup="dispose-job",
        )


def intents(discovery):
    sources = {
        b["id"]: b
        for b in discovery.get("obligations", [])
        if b.get("origin") != "withheld" and not b.get("conflict")
    }
    for row in discovery.get("blueprints", []):
        refs = row["refs"]
        if not refs or not all(key in sources for key in refs):
            continue
        f = row["flow"]
        brief = dict(
            title=f["title"],
            expected=f["expected"],
            roles=f["roles"],
            needs=f["preconditions"],
            counterexample=f["counterexample"],
        )
        if not all(rc.safe(str(v)) for v in brief.values()):
            continue
        yield dict(id=row["id"], refs=refs, **brief)


def inventory(rows, sample="target"):
    # Only a successful fresh read can make an object available to the next operation.
    return {
        r["operation"]["collection"]: r
        for r in rows
        if r.get("readback") is True
        and r["operation"]["sample"] == sample
        and (sample != "second" or r.get("initial") == "retained")
    }


def blocked_writes(rows):
    taken = set()
    for row in rows:
        if "operation" not in row:
            continue
        path = row["operation"]["collection"], row["operation"]["sample"]
        actor = row["selection"]["actor"]
        taken.add((path, actor))
        if any(
            v["method"] == "POST"
            and v.get("status") not in (400, 401, 403, 404, 405, 422)
            for v in row["events"]
        ):
            # An inconclusive write poisons the capability for every actor on this root.
            taken.update({(path, "creator"), (path, "participant")})
    return taken


def bindings(op, made):
    if any(k not in made for k in op["parents"]):
        return
    result = {}
    for field, type_name in op["references"].items():
        matches = [
            path
            for path, obj in made.items()
            if obj["operation"]["entity"] == type_name
        ]
        if len(matches) != 1:
            return
        result[field] = matches[0]
    return result


def controls(rows):
    return {
        r["operation"]["collection"]: r
        for r in rows
        if r.get("readback") is True and r["operation"]["sample"] == "control"
    }


def menu(root, rows):
    made, used, pairs = inventory(rows), blocked_writes(rows), controls(rows)
    available = []
    for op in root["operations"]:
        key = op["collection"]
        references = bindings(op, made)
        if references is None:
            continue
        linked = set(op["parents"]) | set(references.values())
        parent = op["parents"][-1] if op["parents"] else None
        for sample in ("target", "control"):
            if sample == "control" and not (
                key in made
                and made[key]["operation"]["markers"]
                and any(
                    v["parents"] and v["parents"][-1] == key for v in root["operations"]
                )
                and not any(
                    key in (r.get("operation") or {}).get("parents", [])
                    and r.get("readback")
                    for r in rows
                )
            ):
                continue
            eligible = [
                actor
                for actor in ("creator", "participant")
                if ((key, sample), actor) not in used
                and all(actor in made[k]["readers"] for k in linked)
                and (sample == "target" or actor in made[key]["readers"])
                and (parent not in pairs or actor in pairs[parent]["readers"])
            ]
            if eligible:
                available.append(
                    dict(
                        **op,
                        actors=eligible,
                        bind=references,
                        sample=sample,
                        comparator=parent if parent in pairs else None,
                    )
                )
    if root.get("paired_samples") == 1:
        # A second positive example must never reuse the untouched control or
        # silently borrow the first example's dependencies. Both are write-once.
        other = inventory(rows, "second")
        for op in root["operations"]:
            key = op["collection"]
            first = made.get(key)
            if not first or first.get("paired") in ("difference", "incomplete"):
                continue
            if not op["markers"] and not op["parents"] and not op["references"]:
                continue
            refs = bindings(op, other)
            if refs is None or refs != first["operation"]["bind"]:
                continue
            links = set(op["parents"]) | set(refs.values())
            parent = op["parents"][-1] if op["parents"] else None
            eligible = [
                who
                for who in ("creator", "participant")
                if ((key, "second"), who) not in used
                and who in first["readers"]
                and (key not in pairs or who in pairs[key]["readers"])
                and all(who in other[k]["readers"] for k in links)
                and (parent not in pairs or who in pairs[parent]["readers"])
            ]
            if eligible:
                available.append(
                    dict(
                        **op,
                        actors=eligible,
                        bind=refs,
                        sample="second",
                        comparator=parent if parent in pairs else None,
                    )
                )
    return available


def fill(template, values):
    ids = iter(values)
    require(
        all(rc.ident(i) for i in values)
        and len(INTEGER.findall(template)) == len(values),
        "未绑定全部父对象",
    )
    path = "/" + INTEGER.sub(lambda _: str(next(ids)), template)
    require(rc.path_ok(path) and safe_name(path), "操作越出原范围")
    return path


def materialize(op, parent_id, made, marker):
    values = [parent_id, *[made[k]["object_id"] for k in op["parents"]]]
    form = {k: marker for k in op["markers"]}
    for key, path in op["bind"].items():
        form[key] = made[path]["object_id"]
    require(
        form
        and re.fullmatch(r"qa[0-9a-f]{16}", marker)
        and all(rc.ident(i) for i in values)
        and all(rc.ident(form[k]) for k in op["bind"]),
        "表单未绑定",
    )
    return fill(op["collection"], values), values, form
