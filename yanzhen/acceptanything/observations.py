"""Reconcile earlier observations for the next model decision.

Expose facts already on the approved job. This projection adds no target,
identity or write privileges. Never include body values or client credentials.
"""

from ..verifyagent.schema import digest


def surface_facts(report):
    facts = []
    if not report or report.get("digest") != digest(
        {k: v for k, v in report.items() if k != "digest"}
    ):
        return facts
    for row in report.get("trials", []):
        for turn in row["rounds"]:
            if turn.get("state") == "recorded":
                facts.append(
                    {
                        "kind": "screen_readback",
                        "case": row["case"],
                        "field": row["field"],
                        "records": row["size"],
                        "path": turn["selected"]["path"],
                        "result": row["state"],
                        "observations": [
                            {
                                "actor": x["actor"],
                                "state": x["state"],
                                "counts": [p.get("hits") for p in x["pages"]],
                            }
                            for x in turn["reads"]
                        ],
                    }
                )
    return facts


def child_facts(report, parent):
    facts = []
    if not report or report.get("parent") != parent or report.get("digest") != digest(
        {k: v for k, v in report.items() if k != "digest"}
    ):
        return facts
    for turn in report.get("turns", []):
        if turn.get("state") in ("owner_only", "not_in_peer_responses", "also_in_peer_responses"):
            facts.append({
                "kind": "related_record",
                "case": turn["origin"]["case"],
                "parent_id": turn["origin"]["parent"],
                "record_id": next(e["sample"]["rows"][0]["id"]
                                  for e in turn["events"] if e["phase"] == "insert"),
                "result": turn["state"],
                "observations": [
                    {key: event[key] for key in ("actor", "phase", "observation")}
                    for event in turn["events"]
                ],
            })
    return facts


def scoped(state):
    plan = state["plan"]
    auth = plan.get("automation", {})
    parent = digest(plan)
    facts = surface_facts(state.get("surface_report"))
    facts.extend(child_facts(state.get("child_report"), parent))
    from .collaboration_contract import share_facts
    facts.extend(share_facts(state.get("share_report"), parent))
    from .query_contract import query_facts
    facts.extend(query_facts(state.get("query_result"), parent))
    from .response_contract import rc_facts
    facts.extend(rc_facts(state.get("response_review"), parent))
    from .account_observation import account_sources
    facts.extend(account_sources(state,plan))
    sample = state.get("preference_result")
    kind = auth.get("browser_preference", {})
    if sample and sample.get("parent")==parent and sample.get("contract")==digest(kind.get("contract")) and sample.get("chain")==digest(sample.get("sessions")):
        entry = kind["options"][kind["selection"]["choice"]-1]
        facts.append(dict(kind="browser_preference", goal=entry["draft"], entry=entry["entry"],
                          actor="anonymous",state=sample["verdict"],scope="two_local_records",
                          events=[len(x["events"])for x in sample["sessions"]]))
    checks = (auth.get("visibility") or {}).get("cases", [])
    for case, trial in zip(checks, state.get("visibility_results", []), strict=False):
        from .visibility import summarize

        contract = case["contract"]
        events = trial["events"]
        if (
            trial.get("parent") == parent
            and trial.get("contract") == digest(contract)
            and trial.get("chain") == digest(events)
            and trial["state"] == summarize(contract, events) == "verified"
        ):
            facts.append(
                {
                    "kind": "public_view",
                    "goal": contract["draft"],
                    "collection": contract["path"],
                    "writer": contract["writer"],
                    "reader": contract["reader"],
                    "view": contract["view"],
                    "hits": [list(x["hits"]) for x in events[-2:]],
                }
            )
    return facts


def records(steps):
    """Server-side values survive context rotation without becoming visible data."""
    rows = []
    for r in steps:
        if r.get("status") != "executed":
            continue
        if table := r.get("table_probe"):
            witness = r.get("submitted_fields") or {}
            rows.append(
                {
                    "kind": "table",
                    "call": r["call"],
                    "goal": r["goal"],
                    "slot": table["slot"],
                    "actor": r["actor"],
                    "server": table["state"],
                    "comparison": table.get("fields"),
                    "names": [x["field"] for x in witness.get("fields", [])],
                    "minutes": witness.get("clock", {}).get("minutes"),
                    "visible": r["after"]["counts"].get(table["slot"]),
                }
            )
        if observation := r.get("record_read"):
            rows.append(
                {
                    "kind": "read",
                    "call": r["call"],
                    "goal": r["goal"],
                    "slot": observation["slot"],
                    "actor": r["actor"],
                    "status": observation["status"],
                    "state": observation["state"],
                    "visible": observation["matches"],
                }
            )
    return rows
