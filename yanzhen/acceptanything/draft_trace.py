"""Per-draft evidence index. No case verdict or product claim is inferred here."""

from collections import Counter

from ..verifyagent.schema import digest
from .business_plan import batch_diagnoses
from .row_readback import list_confirmed


# BEGIN DRAFT TRACE
def draft_evidence(s, p):
    """Join explicit goal ids only. Scope, progress and evidence are orthogonal."""
    a = p["automation"]
    d = a.get("discovery", {})
    parent = digest(p)
    pilot = s.get("pilot") or {}
    rows = {}
    for draft in d.get("blueprints", []):
        ident = draft["id"]
        if ident in rows:
            raise ValueError("重复的草案标识")
        rows[ident] = {
            "id": ident,
            "batch": None,
            "calls": [],
            "actions": [],
            "blocked": [],
            "pages": [],
            "readbacks": [],
            "stop": None,
            "evidence": [],
        }
    for idx, batch in enumerate(pilot.get("batches", []), 1):
        for goal in batch["goals"]:
            if goal in rows:
                if rows[goal]["batch"] is not None:
                    raise ValueError("同一草案重复入批")
                rows[goal]["batch"] = {"number": idx, "stop": batch.get("stop")}

    def local(step, number):
        group = step.get("batch") or []
        if type(number) is int and 1 <= number <= len(group):
            return rows.get(group[number - 1])
        return None

    for step in pilot.get("steps", []):
        call = step["call"]
        if step["status"] == "stop":
            closure = step.get("closure") or {}
            if closure.get("scope") == "goal":
                owner = local(step, closure["number"])
                if owner:
                    owner["stop"] = {
                        "channel": "goal",
                        "call": call,
                        "reason": step["stop_detail"]["category"],
                    }
        for i, defer in enumerate(step.get("deferred", [])):
            owner = local(step, defer["goal"])
            if owner:
                owner["stop"] = {
                    "channel": "defer",
                    "call": call,
                    "reason": defer["state"],
                    "index": i,
                }
        row = rows.get(step.get("goal"))
        if not row:
            continue
        row["calls"].append(call)
        if step["status"] == "blocked":
            row["blocked"].append(call)
            if step.get("restricted_view"):
                row["pages"].append(call)
        if step["status"] != "executed":
            continue
        kind = step["action"]["kind"]
        if kind in (
            "create",
            "create_api",
            "search",
            "enter",
            "read_api",
            "compare_pages",
            "compare_json",
            "compare_content",
        ):
            row["actions"].append(call)
        sample = (step.get("after") or {}).get("sample") or {}
        if (
            (step.get("record_read") or {}).get("state") == "observed"
            or (step.get("object_receipt") or {}).get("same") is True
            or list_confirmed(step)
            or (step.get("table_probe") or {}).get("state") == "returned"
            or (
                sample.get("state") == "same"
                and sample.get("checks")
                and all(x.get("outcome") == "same" for x in sample["checks"])
            )
            or (
                len(step.get("location_reads") or []) == 2
                and all(
                    r.get("outcome") == "same"
                    and r.get("status") == 200
                    and r.get("matches") == [1, 0]
                    for r in step["location_reads"]
                )
            )
        ):
            row["readbacks"].append(call)

    def attach(goal, channel, source, acted, readback):
        if goal in rows:
            rows[goal]["evidence"].append(
                {
                    "channel": channel,
                    "source": source,
                    "acted": bool(acted),
                    "readback": bool(readback),
                }
            )

    groups = {}
    for group in s.get("coverage", []):
        for check in group.get("checks", []):
            groups.setdefault(check["contract_id"], []).append(check)
    for case in d.get("cases", []):
        if case.get("kind") != "linked-views" or not case.get("view_draft"):
            continue
        checks = groups.get(case["id"], [])
        targets = {x["id"] for x in case["assertions"]}
        seen = {
            x["predicate_id"]
            for x in checks
            if x.get("evidence")
            and not x.get("ambiguous")
            and not x.get("operation_gaps")
            and x.get("verdict") in ("pass", "fail")
        }
        complete = (
            targets
            and targets == seen
            and len(targets) == len(checks) == len(case["assertions"])
        )
        attach(
            case["view_draft"],
            "linked_views",
            case["id"],
            any(x.get("evidence") for x in checks),
            complete,
        )
    for ix, (item, r) in enumerate(
        zip(
            (a.get("visibility") or {}).get("cases", []),
            s.get("visibility_results", []),
        )
    ):
        c = item["contract"]
        if (
            r.get("parent") == parent
            and r.get("contract") == digest(c)
            and r.get("chain") == digest(r.get("events"))
        ):
            attach(
                c["draft"],
                "visibility",
                ix,
                any(x.get("status") and x["phase"] == "create" for x in r["events"]),
                r["state"] == "verified",
            )
    role = (a.get("role_collection") or {}).get("contract")
    r = s.get("role_collection_result")
    if (
        r
        and role
        and r["parent"] == parent
        and r["contract"] == digest(role)
        and r.get("chain") == digest(r.get("events"))
    ):
        for goal in dict.fromkeys((role["domain"], role["roles"])):
            attach(
                goal,
                "role_collection",
                role["path"],
                any(
                    x["kind"] == "create" and x.get("sent") is True for x in r["events"]
                ),
                r["state"] == "consistent",
            )
    pref = a.get("browser_preference") or {}
    run = s.get("preference_result")
    if (
        run
        and run.get("parent") == parent
        and run.get("contract") == digest(pref.get("contract"))
        and run.get("chain") == digest(run.get("sessions"))
    ):
        idx = pref["selection"]["choice"]
        option = pref["options"][idx - 1]
        attach(
            option["draft"],
            "browser_preference",
            idx,
            any(
                x.get("phase") == "enable"
                for trial in run["sessions"]
                for x in trial["events"]
            ),
            run["verdict"] == "consistent",
        )
    for flow in (s.get("scenario_execution") or {}).get("flows", []):
        for turn in flow.get("rounds", []):
            if turn.get("operation"):
                attach(
                    turn.get("goal"),
                    "scenario",
                    turn["call"],
                    any(
                        e.get("status") and e.get("phase") == "create"
                        for e in turn.get("events", [])
                    ),
                    turn["state"] == "observed" and turn.get("readback"),
                )

    reviews = (
        batch_diagnoses(s.get("business_plan"), pilot)
        if (p.get("pilot") or {}).get("pathway_version") == 1
        else {}
    )
    for row in rows.values():
        if (
            row["id"] in reviews
            and not row["stop"]
            and not row["actions"]
            and not row["evidence"]
        ):
            row["stop"] = reviews[row["id"]]
        stop = row["stop"]
        batch = row["batch"]
        lane = (a.get("preparation", {}).get("environment") or {}).get("state")
        if stop and stop["reason"] != "observed":
            reason = stop["reason"]
            attribution = (
                "retrospective" if stop.get("channel") == "review" else "model"
            )
        elif (
            (p.get("pilot") or {}).get("pathway_version") == 1
            and batch
            and not row["calls"]
            and not row["evidence"]
            and batch["stop"] == "model_stop"
        ):
            reason = "not_reached"
            attribution = "execution"
        elif batch and batch["stop"] in (
            "time_budget",
            "model_unknown",
            "requests_exhausted",
            "interrupted",
            "no_progress",
        ):
            reason = batch["stop"]
            attribution = "batch"
        elif row["blocked"]:
            reason = (
                "restricted_navigation"
                if len(row["blocked"]) == len(row["pages"])
                else "operation_blocked"
            )
            attribution = "execution"
        elif batch:
            reason = "no_goal_reason" if not stop else "model_observed"
            attribution = "batch" if not stop else "model"
        elif lane and lane != "ready":
            reason = "environment"
            attribution = "setup"
        elif not p.get("pilot"):
            reason = "no_protocol"
            attribution = "platform"
        else:
            reason = "not_dispatched"
            attribution = "execution"
        if row["readbacks"] or any(e["readback"] for e in row["evidence"]):
            progress = "readback"
        elif row["actions"] or any(e["acted"] for e in row["evidence"]):
            progress = "attempt"
        elif row["pages"]:
            progress = "limited_view"
        elif row["calls"] or any(row["evidence"]):
            progress = "preparation"
        else:
            progress = "design"
        row.update(progress=progress, context=reason, attribution=attribution)
    return {
        "version": 1,
        "parent": parent,
        "scope": "draft_observations_only",
        "rows": list(rows.values()),
        "counts": dict(Counter(r["progress"] for r in rows.values())),
        "without_attempt": dict(
            Counter(
                r["context"]
                for r in rows.values()
                if r["progress"] not in ("readback", "attempt")
            )
        ),
    }


# END DRAFT TRACE
