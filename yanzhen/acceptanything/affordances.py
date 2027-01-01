"""Partition only identical UI decisions. Keep every observed candidate and its reason."""

from __future__ import annotations

from ..verifyagent.schema import digest
import re

_ENTRY = re.compile(r"(?i)/(?:create|add|new|insert)/?$")
_NEG = re.compile(
    r"(?i)\b(?:already|instead of|unless|if|existing|never|only if|cannot|must not|do not|without|updated?)\b|已存在|若|不得|替换|更新"
)


def form_subject(option, path):
    route = option.get("listing") or _ENTRY.sub("", path)
    return route or "/"


def compatible(option, item, path):
    """Keep unrelated create statements from authorizing a visible write control."""
    from .forms import evidence_matches
    from .interactive import create_basis, PERSIST, SEARCH

    text = item["text"]
    if option["kind"] == "create":
        listing = form_subject(option, path)
        if not create_basis(text) or _NEG.search(text):
            return False
        if not option.get("listing") and (
            not PERSIST.search(text) or _ENTRY.search(path)
        ):
            # No independent route on which the submitted object can be read.
            return False
        if listing == "/":
            # Inline forms on the home page can still name the collection via
            # their observed submission URL. Bind it to the requested object.
            endpoint = _ENTRY.sub("", option.get("path", ""))
            if endpoint.strip("/"):
                return evidence_matches(dict(option, listing=endpoint), item)
            # Otherwise require an explicit field/title in the source.
            if not re.search(r"\b" + re.escape(option["field"]) + r"\b", text, re.I):
                return False
            return bool(
                re.search(r"(?i)\b(?:create|add|save|publish)\b|创建|新增|保存", text)
            )
        return evidence_matches(dict(option, listing=listing), item)
    if option["kind"] == "search":
        if not SEARCH.search(text):
            return False
        # A URL parameter alone is an observation, not evidence of filtering.
        # Its semantics cannot be inferred from another unrelated collection.
        return bool(
            re.search(
                r"(?i)(?<![\w-])" + re.escape(option["field"]) + r"(?![\w-])", text
            )
            or re.search(r"(?i)\bsearch(?:es|ing)?\b|搜索|查询", text)
        )
    return option["kind"] == "open"


def plan_choices(options, path, actor, items, seen, visited, resolved, represented):
    """Collapse the same navigation per actor without limiting inventory size.

    Keep standalone pages and novel links, let a model choose where to go.
    Previously offered sibling links are revisited at a choice point after
    a dead end, instead of requesting the same navigation on each child.
    """
    result, rejected, here = [], [], set()
    first_visit = (actor, path) not in represented
    current = {}
    destinations = set()
    for raw in options:
        route = raw["path"]
        key = (actor, route)
        identity = digest(raw)
        reason = None
        if identity in here:
            reason = "duplicate_control"
        elif raw["kind"] == "open" and key in visited:
            reason = "visited"
        elif raw["kind"] == "open" and key in resolved:
            reason = "collection_considered"
        elif raw["kind"] == "open" and key in seen and seen[key] != path:
            reason = "same_navigation"
        elif raw["kind"] != "open" and not any(
            compatible(raw, item, path) for item in items
        ):
            reason = "no_matching_intent"
        elif raw["kind"] == "open" and route in destinations:
            reason = "same_destination"
        if reason:
            rejected.append(dict(option=raw, reason=reason))
        else:
            current[identity] = raw
            if raw["kind"] == "open":
                destinations.add(route)
            result.append(raw)
        here.add(identity)
    if first_visit:
        represented.add((actor, path))
        for opt in current.values():
            if opt["kind"] == "open":
                seen.setdefault((actor, opt["path"]), path)
    return result, rejected
