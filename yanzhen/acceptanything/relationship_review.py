"""Explain paired, dependent writes from one draft, without changing its verdict.

The generic unit is a relation to two or more objects. An id only means
something in its original collection. The same local id in another collection
or parent is not evidence of aliasing.
"""

from ..verifyagent.schema import digest
from . import continuation
from .observed_objects import objects


def references(row):
    op = row["operation"]
    return sorted(set(op["parents"]) | set(op["bind"].values()))


def group(flow, root, index, witnesses, visits, actors):
    """Walk only the two dependency trees of one relation, never the whole run."""
    rounds = flow["rounds"]
    last = rounds[index]
    goal = last["goal"]
    queue = [index]
    pairs = {}
    while queue:
        j = queue.pop()
        second = rounds[j]
        previous = second["previous"]
        matches = [
            (i, r) for i, r in enumerate(rounds[:j]) if r["call"] == previous["call"]
        ]
        if len(matches) != 1:
            return
        i, first = matches[0]
        key = second["operation"]["collection"]
        if key in pairs:
            if pairs[key] != (i, j):
                return
            continue
        if not (
            first["operation"]["sample"] == "target"
            and second["operation"]["sample"] == "second"
            and second["initial"] == continuation.initial_state(second) == "retained"
            and first["operation"]["collection"] == key
            and first["operation"]["parents"] == second["operation"]["parents"]
            and first["operation"]["bind"] == second["operation"]["bind"]
            and first["goal"] == second["goal"] == goal
            and first["chain"] == previous["chain"]
            and first["object_id"] == previous["object_id"]
            and first["form_sha256"] == previous["fields_sha256"]
            and first["selection"]["actor"] == second["selection"]["actor"]
            and first["form_sha256"] != second["form_sha256"]
            and (first["path"], first["object_id"])
            != (second["path"], second["object_id"])
        ):
            return
        pairs[key] = i, j
        for ref in references(second):
            candidates = [
                n
                for n, r in enumerate(rounds[:j])
                if r.get("readback")
                and r["operation"]["sample"] == "second"
                and r["operation"]["collection"] == ref
            ]
            if len(candidates) != 1:
                return
            queue.extend(candidates)

    # A relation written by the same actor who made all its inputs is a
    # different experiment. Require the dependency hand-off for both samples.
    principals = {
        rounds[n]["selection"]["actor"] for i, j in pairs.values() for n in (i, j)
    }
    if principals != {"creator", "participant"}:
        return
    common = set(actors)
    discrepancy = unavailable = False
    outcome = []
    for key, numbers in sorted(pairs.items(), key=lambda entry: entry[1]):
        cells = []
        for n in numbers:
            row = rounds[n]
            fact = continuation.observed(row)
            obj = witnesses[(root, n + 1)]
            if not (
                row["state"] == "observed"
                and row["cross_role"]
                and row["contrast"]
                and fact["cross_role"]
                and fact["contrast"]
                and row["paired"] in ("unchanged_ids", "not_prepared")
                and obj.trace == row["chain"]
                and obj.object_id == row["object_id"]
            ):
                return
            seen = set()
            calls = []
            for step in visits.get((root, n + 1), []):
                actor = step["actor"]
                receipt = step["object_receipt"]
                if not (
                    step.get("authorization")
                    and step["action"] == obj.choice()
                    and all(
                        digest(receipt.get(k)) == digest(v)
                        for k, v in obj.receipt(actor).items()
                    )
                    and step["http"] == receipt["status"]
                    and step["after"].get("same_object") is receipt["same"]
                ):
                    return
                if actor not in actors:
                    discrepancy |= (
                        receipt["same"]
                        or receipt.get("received_id") is not None
                        or receipt.get("fields_sha256") is not None
                    )
                    unavailable |= receipt["status"] not in (401, 403)
                    continue
                same = (
                    receipt["status"] == 200
                    and receipt["fields_sha256"] == receipt["expected_sha256"]
                    and type(receipt["received_id"]) is int
                    and receipt["received_id"] == obj.object_id
                )
                if receipt["same"] is not same:
                    return
                if not same:
                    discrepancy |= (
                        receipt["status"] == 200
                        and receipt.get("received_id") is not None
                    )
                    unavailable = True
                elif step.get("goal") == goal:
                    seen.add(actor)
                    calls.append(step["call"])
            common.intersection_update(seen)
            cells.append(
                dict(
                    step=n + 1,
                    call=row["call"],
                    sample=obj.sample,
                    actor=row["selection"]["actor"],
                    object_id=obj.object_id,
                    text=row["selection"].get("sample_text", ""),
                    revisits=calls,
                )
            )
        outcome.append(dict(collection=key, cells=cells))
    return dict(
        goal=goal,
        root=root,
        relation=index + 1,
        records=outcome,
        readers=sorted(common),
        state="difference"
        if discrepancy
        else "matched"
        if common and not unavailable
        else "incomplete",
    )


def project(s):
    """Optional read-only view over a sealed job. Never grant permissions here."""
    execution = s.get("scenario_execution") or {}
    if execution.get("protocol") != "dependent-creation/4" or not s.get("sha256"):
        return []
    plan = s["plan"]
    if (
        s.get("workflow_state") != "COMPLETED"
        or execution["parent"] != s["digest"]
        or digest(plan) != s["digest"]
        or s["approval"].get("approved") is not True
        or s["approval"].get("digest") != s["digest"]
    ):
        return []
    evidence = {
        (x.root, x.step): x
        for x in objects(s)
        if x.step and x.sample in ("target", "second")
    }
    visits = {}
    for step in (s.get("pilot") or {}).get("steps", []):
        act = step.get("action") or {}
        if (
            step.get("status") == "executed"
            and act.get("kind") == "revisit"
            and act.get("sample") in ("target", "second")
        ):
            visits.setdefault((act["root"], act["step"]), []).append(step)
    rows = []
    for root, item in enumerate(plan["automation"]["transfers"]["cases"], 1):
        contract = item["contract"]
        flows = [f for f in execution["flows"] if f["contract"] == digest(contract)]
        if len(flows) != 1:
            continue
        flow = flows[0]
        for n, step in enumerate(flow["rounds"]):
            if (
                step.get("initial") == "retained"
                and step.get("state") == "observed"
                and len(references(step)) >= 2
            ):
                try:
                    obj = group(
                        flow,
                        root,
                        n,
                        evidence,
                        visits,
                        [contract["writer"], contract["reader"]],
                    )
                except (ValueError, KeyError, TypeError, IndexError):
                    continue
                if obj:
                    rows.append(obj)
    return rows
