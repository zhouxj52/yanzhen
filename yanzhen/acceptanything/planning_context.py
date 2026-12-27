"""Lossless local references for model planning and non-authoritative browser feedback."""

from ..verifyagent.schema import digest


def references(group, history):
    """Drop only opaque hashes. Full steps, qualifications and counterexamples stay visible."""
    goal_refs = {}
    names = {}
    rows = {}
    for number, item in enumerate(group, 1):
        names[item["id"]] = number
        for key in item["refs"]:
            goal_refs.setdefault(key, len(goal_refs) + 1)
        rows[str(number)] = dict(
            {k: v for k, v in item.items() if k not in ("id", "refs")},
            refs=[goal_refs[r] for r in item["refs"]],
        )
    turns = [
        {k: (names[v] if k == "goal" else v) for k, v in r.items()} for r in history
    ]
    return rows, turns, digest([group, list(goal_refs)])


def blocked_view(row, after, denials):
    """Return evidence of a real page change, never proof of an action or effect."""
    action = row.get("action") or {}
    if (
        not denials
        or action.get("kind") != "open"
        or action.get("source") == "created_record"
        or row.get("http") != 200
        or after.get("identity_prompt")
        or after.get("browser_error")
        or row["actor"] != after.get("actor")
        or not after.get("scene")
        or after["scene"]["empty"]
        or after.get("path") in (None, "[private]", row["before"].get("path"))
        or action["path"] != after["path"]
        or not all(
            r["reason"] == "background_write"
            and r["actor"] == row["actor"]
            and r["resource"] in {"fetch", "xhr"}
            for r in denials
        )
    ):
        return None
    return dict(
        path=after["path"],
        actor=row["actor"],
        scene=after["scene"],
        denied=denials,
        kind="navigation_only",
        document=200,
    )


def stalled(known, stale, key, row, visited):
    """A denied secondary request on an unseen, populated page is still a new observation.
    A loop, a repeated denial, or a non-navigation failure cannot reset the guard.
    """
    observation = row.get("restricted_view")
    novel = False
    if observation:
        target = (observation["actor"], observation["path"])
        novel = target not in visited
        visited.add(target)
    failed = row["status"] == "blocked" and not novel
    return stale + 1 if key in known or failed else 0


def navigation_log(rows, actor):
    """Visible planning outcomes for this identity only; no action or verdict is inferred."""
    facts = []
    for row in rows:
        if row.get("actor") != actor or row.get("mode") == "collection":
            continue
        offered = [item for item in row["options"] if item["kind"] != "open"]
        filtered = sum(
            item["reason"] == "no_matching_intent" for item in row.get("filtered", [])
        )
        fact = {
            "path": row["path"],
            "status": row.get("status"),
            "forms": len(offered),
            "unmatched": filtered,
            "links": len(row["options"]) - len(offered),
            "bound": sum(bool(x.get("case")) for x in row.get("decisions", [])),
        }
        if row.get("error"):
            fact["interrupted"] = True
        if row.get("denied"):
            fact["denied"] = row["denied"]
        if row.get("arrived_from"):
            fact["from_path"] = row["arrived_from"]
        facts.append(fact)
    return facts
