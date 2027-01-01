"""Discover related collection pages and blank creation forms in isolated sessions."""

import re
from urllib.parse import urljoin

import httpx

from ..verifyagent.schema import digest
from ..verifyagent.sessions import cookies
from .exploration import path_ok, safe
from .basis import resource_relevance


def blanks(fields):
    from .interactive import DENY

    values = []
    for tag in fields:
        name = tag.get("name", "")
        typ = tag.get("type", "text").lower() if tag.name == "input" else tag.name
        if (
            typ in ("password", "email", "image")
            or DENY.search(name)
            or tag.has_attr("form")
        ):
            return
        if typ in ("radio", "checkbox") and tag.has_attr("checked"):
            return
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}", name) or typ not in (
            "text",
            "search",
            "url",
            "textarea",
            "date",
            "time",
            "number",
        ):
            if tag.has_attr("required"):
                return
            continue
        if tag.get("value") or tag.get_text(strip=True) or tag.has_attr("pattern"):
            if tag.has_attr("required"):
                return
            continue
        if typ == "text" and re.search(r"(?i)^(url|link|website|uri)$", name):
            typ = "url"
        if name in {v["name"] for v in values}:
            return
        values.append(
            dict(tag=tag.name, name=name, type=typ, required=tag.has_attr("required"))
        )
    if not values:
        return
    prefer = [x for x in values if x["type"] in ("text", "textarea", "search")]
    if not prefer:
        return

    def rank(x):
        return (
            not re.search(
                r"(?i)(?:^|_)(?:title|name|first_name|subject|label)$", x["name"]
            ),
            not x["required"],
            x["type"] == "textarea",
        )

    primary = min(prefer, key=rank)
    return primary, [x for x in values if x["required"] and x != primary]


def sample(kind, marker):
    return {
        "url": "https://" + marker + ".invalid/",
        "date": "2020-01-02",
        "time": "12:30",
        "number": "1",
        "text": marker + "-extra",
        "textarea": marker + "-detail",
    }.get(kind, marker)


async def collections(scope, target, actors):
    """Only follow same-origin GET links observed in a role's actual landing page."""
    from .interactive import DENY, candidates

    report = scope.report
    journal = report["form_discovery"] = []
    offered = []
    for actor in actors:
        entry = dict(actor=actor, visited=[], forms=[], links=[])
        journal.append(entry)
        try:
            async with httpx.AsyncClient(
                base_url=target.base_url,
                trust_env=False,
                timeout=6,
                cookies=cookies(target, actor),
                follow_redirects=False,
            ) as client:

                async def visit(path):
                    seen = set()
                    while path_ok(path) and not DENY.search(path) and path not in seen:
                        seen.add(path)
                        r = await client.get(path)
                        entry["visited"].append(
                            dict(path=path, status=r.status_code, body=digest(r.text))
                        )
                        if r.is_redirect:
                            path = r.headers.get("location", "")
                            continue
                        if r.status_code == 200 and "text/html" in r.headers.get(
                            "content-type", ""
                        ):
                            return path, r.text
                        break
                    return None, None

                current, html = await visit("/")
                if not current:
                    continue
                from .filter_flow import observe

                links = {
                    x["path"]
                    for x in candidates(html, urljoin(target.base_url, current))
                    if x["kind"] == "open"
                }
                links.add(current)
                entry["links"] = sorted(links)

                def parent(path):
                    return re.sub(
                        r"/(?:create|new|add|insert)/?$", "", path, flags=re.IGNORECASE
                    ).rstrip("/")

                parents = {}
                for link in links:
                    parents.setdefault(link.rstrip("/"), []).append(link)
                pairs = [
                    (listing, path)
                    for path in links
                    if parent(path) != path.rstrip("/")
                    for listing in parents.get(parent(path), ())
                ]
                for listing, path in sorted(pairs):
                    try:
                        loaded, body = await visit(path)
                        if loaded != path:
                            continue
                        if listing != current:
                            arrived, listing_body = await visit(listing)
                            if arrived != listing:
                                continue
                        else:
                            listing_body = html
                        observe(
                            entry,
                            listing,
                            urljoin(target.base_url, listing),
                            listing_body,
                        )
                        for o in candidates(body, urljoin(target.base_url, path)):
                            if o["kind"] != "create":
                                continue
                            if o["path"].rstrip("/") not in {
                                path.rstrip("/"),
                                listing.rstrip("/"),
                            }:
                                continue
                            option = dict(o, listing=listing, entry=path, actor=actor)
                            entry["forms"].append(option)
                            offered.append(option)
                    except (ValueError, httpx.HTTPError) as exc:
                        entry.setdefault("errors", []).append(type(exc).__name__)
        except (ValueError, httpx.HTTPError) as exc:
            entry["error"] = type(exc).__name__
    return offered


def evidence_matches(option, item):
    # A broad model-selected category does not grant arbitrary write authority.
    key = option["listing"].strip("/").split("/")[-1].casefold()
    text = item["text"].casefold()
    if re.search(
        r"(?i)\b(?:if|unless|already|instead of|existing|replaces?|updated?)\b|若|已存在|替换|更新",
        text,
    ):
        return False
    if not key or re.search(
        r"(?i)\b(?:options\s+for|example\s+describes|available\s+filters|redirects?|webhooks?|no longer)\b",
        text,
    ):
        return False
    return bool(
        resource_relevance(item, option["listing"])
        or (
            item.get("origin") == "operation"
            and re.search(r"\bget\b", text)
            and re.search(r"\bpost\b", text)
            and re.search(r"(?<![\w-])/" + re.escape(key) + r"/?(?![\w-])", text)
        )
    )


def api_groups(scope):
    """Method lists in a guide can explicitly cover several named collections."""
    for path, doc in scope.docs.items():
        if not safe(path) or path.lower().endswith(".feature"):
            continue
        for match in re.finditer(
            r"(?im)^(?=[^\n]*(?:endpoint|resource|operation|接口))[^\n]*\bGET\b[^\n]*(?:\n[^\n]+)?\s*:\s*\n((?:[-*] [^\n]+\n?)+)",
            doc,
        ):
            if not re.search(r"\bPOST\b", match[0]):
                continue
            text = match[0].rstrip()
            if len(text) > 1400 or not safe(text):
                continue
            line = doc.count("\n", 0, match.start()) + 1
            scope.report["obligations"].append(
                dict(
                    id="group-" + digest([path, line, text])[:20],
                    path=path,
                    text=text,
                    version=digest(text),
                    line=line,
                    origin="operation",
                    required=False,
                    cases=[],
                )
            )


def permission(scope, role, listing):
    """Ground a positive read permission in one clause. Do not infer global visibility."""
    entity = listing.strip("/").split("/")[-1]
    if not entity or not safe(role) or len(role) < 3:
        return
    label = r"[ _-]+".join(re.escape(v) for v in re.split("[ _-]+", role))
    for path, doc in scope.docs.items():
        if not safe(path) or path.lower().endswith(".feature"):
            continue
        for match in re.finditer(
            r"(?im)^[^\n]*\b"
            + label
            + r"\b\s+(?:can|may|is allowed to)\s*:?\s*(?:[-*]\s+)?(?:read|see|view|list)\b([^.;\n]+)",
            doc,
        ):
            text = match[0]
            tail = doc[match.end() :].split("\n", 1)[0]
            if re.search(
                r"(?i)\b(?:except|unless|only|limits?|must not|restricted|provided|when|if|not|their|own)\b",
                tail,
            ):
                continue
            if not re.search(
                r"(?i)\b" + re.escape(entity) + r"\b", match[1]
            ) or not safe(text):
                continue
            if re.search(
                r"(?i)\b(own|only|not|never|if|unless|without|assigned|their|except|denied|cannot|limited|when)\b",
                text,
            ):
                continue
            line = doc.count("\n", 0, match.start()) + 1
            return dict(
                path=path, line=line, end=line + text.count("\n"), text=text, role=role
            )


async def readers(scope, target, listing, groups):
    refs = {}
    for row in scope.report["form_discovery"]:
        actor = row["actor"]
        if (
            actor not in groups
            or actor not in target.identities
            or listing not in row["links"]
        ):
            continue
        ref = permission(scope, groups[actor]["label"], listing)
        if not ref:
            continue
        try:
            async with httpx.AsyncClient(
                base_url=target.base_url,
                trust_env=False,
                timeout=7,
                cookies=cookies(target, actor),
                follow_redirects=False,
            ) as client:
                r = await client.get(listing)
                row["visited"].append(
                    dict(path=listing, status=r.status_code, body=digest(r.text))
                )
                if r.status_code == 200 and "text/html" in r.headers.get(
                    "content-type", ""
                ):
                    from .filter_flow import observe

                    observe(row, listing, urljoin(target.base_url, listing), r.text)
                    refs[actor] = ref
        except httpx.HTTPError as e:
            row.setdefault("errors", []).append(type(e).__name__)
    return refs
