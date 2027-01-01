"""A real no-match search over the same object, within the reader's observed list."""

import re
import secrets

from .basis import object_term
from .web_discovery import nav, op, visible


def observe(row, listing, base, html):
    """A reader's controls cannot be borrowed from the writer."""
    from .interactive import candidates
    from ..verifyagent.schema import digest

    options = [
        o
        for o in candidates(html, base)
        if o["kind"] == "search"
        and o["method"] == "get"
        and o["path"] == listing
        and not o["extra"]
    ]
    if len(options) == 1:
        row.setdefault("filters", {})[listing] = dict(
            control=options[0], body=digest(html)
        )
    else:
        row.get("filters", {}).pop(listing, None)


def matches(item, listing, field):
    # Merely mentioning a search bar gives no authority to assert result membership.
    from .interactive import SEARCH, NEG, DENY
    from .basis import non_business

    name = listing.rstrip("/").split("/")[-1].casefold()
    if (
        not name
        or item.get("conflict")
        or item.get("origin") == "withheld"
        or non_business(item)
    ):
        return False
    text = item["text"]
    if (
        NEG.search(text)
        or DENY.search(text)
        or re.search(
            r"(?i)\b(?:doesn't|without|unsupported|excludes?|formerly|previously|unless|can't|except)\b|不含|无法|不允许|排除",
            text,
        )
    ):
        return False
    obj = object_term(name)
    key = object_term(field.casefold())
    for clause in re.split(r"[。！？\n;；!?]|(?<=\.)\s", text):
        if not SEARCH.search(clause):
            continue
        if re.search(
            r"(?i)\b(?:search|find|filter|query)\s+(?:(?:for|the|these|a|an|all|your|saved|new|shared|my)\s+)*"
            + obj
            + r"\s+(?:by|using|with|on|for)\s+(?:(?:their|its|the|a|exact|matching|full)\s+)*"
            + key,
            clause,
        ) or re.search(
            r"(?i)(?:按|根据)\s*"
            + re.escape(field)
            + r"\s*(?:搜索|筛选|查找|查询)\s*"
            + re.escape(name)
            + r"(?![\w-])",
            clause,
        ):
            return True
    return False


def proposals(report, listing, opts, items, references):
    rows = {}
    for row in report["form_discovery"]:
        record = row.get("filters", {}).get(listing)
        who = row["actor"]
        if not record:
            continue
        if not any(
            x["path"] == listing and x["status"] == 200 and x["body"] == record["body"]
            for x in row["visited"]
        ):
            continue
        for n, opt in enumerate(opts, 1):
            if who != opt["actor"] and who not in references:
                continue
            refs = [
                i
                for i, item in enumerate(items, 1)
                if matches(item, listing, opt["field"])
            ]
            if refs:
                rows.setdefault(who, {})[str(n)] = dict(
                    control=record["control"], requirements=refs
                )
    return rows


def extend(steps, checks, reader, listing, marker, selector, control):
    # Both searches are real GET submissions. Read the row after each reload,
    # then return to the unfiltered list to rule out disappearance/deletion.
    miss = "zz" + secrets.token_hex(12)
    rule = {k: control[k] for k in ("method", "path", "label", "edit", "submit")}
    for name, value, expected in (
        ("matching", marker, True),
        ("different", miss, False),
    ):
        steps.extend(
            [
                op(reader, name + "_term", "fill", control["edit"], value),
                op(
                    reader,
                    name + "_lookup",
                    "click",
                    control["submit"],
                    dict(form=rule, activation="visible-submit-or-enter"),
                ),
                (
                    "重载检索结果",
                    dict(
                        kind="reload",
                        actor=reader,
                        id=name,
                        value=dict(
                            query=control["field"], expected=value, listing=listing
                        ),
                    ),
                ),
            ]
        )
        checks.append((visible(reader, selector)[0], expected, name))
        if expected:
            steps.append(nav(reader, listing, "reset_query"))
            steps[-1][1]["value"] = "exact_page"
    steps.append(nav(reader, listing, "unfiltered"))
    steps[-1][1]["value"] = "exact_page"
    checks.append(visible(reader, selector))
    return dict(
        kind="submitted-filter-v1",
        actor=reader,
        listing=listing,
        control=control,
        match=marker,
        miss=miss,
    )
