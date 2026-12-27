"""Compare selected reference labels and duration on one witnessed record.

Raw dropdown contents live only in the browser executor. A positive readback is
scoped to these fields. HTML returned by the server need not have been visible.
"""

from __future__ import annotations

import re

from ..verifyagent.schema import digest
from .formats import require

DURATION = re.compile(r"(?i)(?:elapsed|duration|time_spent)")
FIRST = re.compile(r"(?i)(?:begin|start|from)[_-]?time|time[_-]?(?:begin|start|from)")
LAST = re.compile(
    r"(?i)(?:stop|end|finish|to)[_-]?time|time[_-]?(?:stop|end|finish|to)"
)
CLOCK = re.compile(r"(?i)([0-9]|[01][0-9]|2[0-3]):([0-5][0-9])(?:[ \u202f]?([ap]m))?")
RANGE = re.compile(r"(?:[0-9]|[0-9]{2}):[0-5][0-9](?::00)?")
MINUTES = 17


def leaf(key):
    return key.rstrip("[]").split("[")[-1]


def clock(value):
    t = CLOCK.fullmatch(value)
    if not t:
        return None
    hours = int(t[1])
    if t[3]:
        if not 1 <= hours <= 12:
            return None
        hours = hours % 12 + (12 if t[3].lower() == "pm" else 0)
    return hours * 60 + int(t[2])


def minutes(value):
    if not RANGE.fullmatch(value):
        return None
    parts = value.split(":")
    return int(parts[0]) * 60 + int(parts[1])


def interval(raw):
    fields = raw["inputs"]

    def identify(pattern):
        rows = [r for r in fields if pattern.fullmatch(leaf(r["name"]))]
        if (
            len(rows) == 1
            and rows[0]["type"] in ("text", "time")
            and not rows[0]["name"].endswith("[]")
        ):
            return rows[0]

    start, duration, end = [identify(p) for p in (FIRST, DURATION, LAST)]
    if not (
        start
        and duration
        and end
        and start["defaulted"]
        and start["valid"]
        and duration["type"] == "text"
        and duration.get("duration_hint")
        and not end["value"]
        and not duration["value"]
        and not end["required"]
        and not duration["required"]
    ):
        return None
    base = clock(start["value"])
    if base is None or base + MINUTES >= 24 * 60:
        return None
    return {
        "start": start["name"],
        "field": duration["name"],
        "end": end["name"],
        "minutes": MINUTES,
    }


def normalize(initial, final, span):
    """Require the widget to compute exactly the end implied by the duration."""
    if not span or span != interval(initial) or not final or not final["valid"]:
        return None
    before = {row["name"]: row for row in initial["inputs"]}
    after = {row["name"]: row for row in final["inputs"]}
    if list(before) != list(after) or len(before) != len(final["inputs"]):
        return None
    a, b, c = [after[k] for k in (span["start"], span["field"], span["end"])]
    start, end = clock(a["value"]), clock(c["value"])
    if not (
        a["value"] == before[a["name"]]["value"]
        and all(x["valid"] for x in [a, b, c])
        and minutes(b["value"]) == MINUTES
        and start is not None
        and end == start + MINUTES
    ):
        return None
    inputs = []
    for row in final["inputs"]:
        if row["name"] in (span["field"], span["end"]):
            original = before[row["name"]]
            if any(
                original[k] != row[k]
                for k in ("type", "required", "min", "max", "duration_hint")
            ):
                return None
            row = original
        inputs.append(row)
    return (
        {**final, "inputs": inputs},
        {r["name"]: r["value"] for r in [b, c]},
        {"start": start, "minutes": minutes(b["value"]), "end": end},
    )


def title(value):
    return " ".join(value.split())


def label_hashes(raw, choices):
    """Select an unambiguous label and a different label from the same control."""
    result = []
    for name, chosen in choices:
        control = next(r for r in raw["inputs"] if r["name"] == name)
        options = control["options"]
        texts = [title(t) for t in control.get("labels", ())]
        if not (
            len(texts) == len(options)
            and len(texts) >= 2
            and options[0] == chosen
            and texts[0]
            and texts[1]
            and texts.count(texts[0]) == texts.count(texts[1]) == 1
        ):
            return None
        result.append(
            {"field": leaf(name), "value": digest(texts[0]), "other": digest(texts[1])}
        )
    return result


def attest(initial, final, choices, values):
    fields = label_hashes(initial, choices)
    if fields is None:
        return
    for name, chosen in choices:
        row = next(r for r in final["inputs"] if r["name"] == name)
        evidence = next(r for r in fields if r["field"] == leaf(name))
        labels = [title(t) for t in row["labels"]]
        require(
            row["value"] == chosen
            and digest(labels[row["options"].index(chosen)]) == evidence["value"]
            and sum(digest(t) == evidence["value"] for t in labels) == 1,
            "所选项显示名称已发生变化",
        )
    return dict(fields=fields, **({"clock": values} if values else {}))


def column(cell, name):
    labels = {name.lower()}
    if name == "duration":
        labels.update(("elapsed", "time_spent"))
    for raw in [
        *cell.get("class", []),
        cell.get("data-field", ""),
        cell.get("data-column", ""),
    ]:
        tag = re.sub(r"^col(?:umn)?[-_]", "", raw.lower())
        if tag in labels:
            return True
    return False


def extract(rows, marker, submitted):
    target = [
        row for row in rows if any(td.get_text(strip=True) == marker for td in row)
    ]
    if len(target) != 1:
        return None
    record = target[0]
    used = set()
    fields = []
    for condition in submitted["fields"]:
        indexes = [
            i for i, cell in enumerate(record) if column(cell, condition["field"])
        ]
        if len(indexes) != 1 or indexes[0] in used:
            return None
        used.add(indexes[0])
        cell = record[indexes[0]]
        text = title(cell.get_text())
        if not text or text == marker:
            return None
        fields.append({"field": condition["field"], "value": digest(text)})
    stamp = {}
    if "clock" in submitted:
        indexes = [i for i, cell in enumerate(record) if column(cell, "duration")]
        if len(indexes) != 1 or indexes[0] in used:
            return None
        value = minutes(title(record[indexes[0]].get_text()))
        if value is None:
            return None
        stamp["minutes"] = value
    return dict(fields=fields, **stamp)


def classify(table, submitted):
    reads = [r.get("projection") for r in table["observations"]]
    if table["state"] != "returned" or len(reads) != 2 or not all(reads):
        return "unverified"
    if reads[0] != reads[1]:
        return "unstable"
    expected = [{"field": r["field"], "value": r["value"]} for r in submitted["fields"]]
    if reads[0]["fields"] != expected or reads[0].get("minutes") != submitted.get(
        "clock", {}
    ).get("minutes"):
        return "difference"
    return "matched"
