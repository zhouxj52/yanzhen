"""Reconcile earlier observations for the next model decision.

Expose facts already on the approved job. This projection adds no target,
identity or write privileges. Never include body values or client credentials.
"""

from ..verifyagent.schema import digest


def scoped(state):
    plan = state["plan"]
    auth = plan.get("automation", {})
    parent = digest(plan)
    facts = []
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
