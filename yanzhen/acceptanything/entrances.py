"""Pageable hints from literal deployment routes. No verdict or write authority."""

import re

from ..verifyagent.schema import digest
from .exploration import path_ok, safe
from .interactive import DENY

UNSAFE = re.compile(
    r"(?i)debug|secret|key|login|session|account|profile|signup|sign-in|"
    r"download|callback|private|config|setting|redirect|notify|dispatch|"
    r"activate|enable|disable|approve|revoke|publish|update|commit|refresh|"
    r"test[-_]?mail|e?mail(?:s|ing)?|erase|archive|change|write|edit|create|save|switch|setlang|autocomplete|"
    r"(^|/)(?:api|static|media|assets|users?|roles?|permissions?|add|new|run|sync|start|stop|jsi18n)(/|$)|"
    r"[\w-]{24}|\d{6}|(?:^|/)_"
)
PAGE_SIZE = 10


def literal(raw, actor):
    if not isinstance(raw, str) or not raw or len(raw) > 159:
        return None
    path = raw if raw.startswith("/") else "/" + raw
    if path == "/" or not path_ok(path) or UNSAFE.search(path):
        return None
    check = path
    if actor == "admin":
        check = re.sub(r"(?i)(?<=/)(?:[\w]+-)?admin(?=/|$)", "", path)
    if DENY.search(check) or not safe(path):
        return None
    return path


def terms(text):
    return {x.casefold() for x in re.findall(r"[^\W_]{3,}", text)}


SAMPLE_EXCLUDED = re.compile(
    r"(?i)admin|redirect|impersonat|authoriz|account|profile|auth|secret|session|logout|login|"
    r"create|edit|delete|reset|clear|confirm|access|upload|download|publish|submit(?:/|$)|"
    r"inv[i]t|password|passcode|token|keys?|payment|invoice|coupon|billing|callback|credit|"
    r"config|preference|security|setting|user|role|permission|private|members?|e?mail|message|"
    r"import|export|draft|preview|test[-_]?|deploy|debug|init(?:/|$)|connect|run(?:/|$)|"
    r"grant|refund|checkout|transfer|billing|transaction|orders?|change|switch|activate|archive|"
    r"copy|clon|submit(?:/|$)|enroll|register|remov|delet|execute|cancel|block|purge|enable|"
    r"approve|reject|sign[-_]?(?:in|out)|subscribe|join|leave|assign|start|stop|revoke|secur|save|"
    r"webhook|manage[-_]?keys|request|send|batch|captcha|task[-_]?run|"
    r"(?:^|/)(?:api|static|media|assets|add|new|sync|start|stop|actions?|commands?|hooks?|toggles?|rebuilds?|launch|log|logs|jobs|me|self|set)(?:/|$)"
)
SAMPLE_READER = re.compile(
    r"(?:[a-z][a-z0-9_-]{1,20}s|home|index|overview|view|calendar|schedule|history|"
    r"dashboard|summary|list|detail|activity|catalog|feed|timeline|directory|gallery|board|"
    r"featured|archive-list|report|search|info|statistics|status|faq|about|map|agenda|library|changelog)"
)


def sample_routes(env, inventory):
    """Resolve one named slot only from a new, uniquely witnessed read-only sample."""
    known = {}
    for row in env.get("recovery", []):
        if row.get("state") != "seeded" or not row.get("landing"):
            continue
        n = (row.get("selection") or {}).get("choice")
        options = row.get("options", [])
        if type(n) is not int or not 1 <= n <= len(options):
            continue
        opt = options[n - 1]
        if opt.get("kind") != "declared_sample":
            continue
        first, last = row.get("before_table", {}), row.get("after_table", {})
        slug = last.get("slug", "")
        entity = last.get("model", "").split(".")[-1]
        page = row["landing"]
        path = page.get("path", "")
        if not (
            first.get("count") == 0
            and last.get("count") == 1
            and first.get("model") == last.get("model")
            and re.fullmatch(r"[a-z][a-z0-9]{1,38}", entity)
            and entity in {opt["entity"], opt["entity"].removesuffix("s")}
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,22}", slug)
            and path in (env.get("state") or {}).get("sample_entries", [])
            and page.get("status") == 200
            and slug in path.strip("/").split("/")
            and path in row.get("after_home", {}).get("paths", [])
            and path not in row.get("before_home", {}).get("paths", [])
            and row.get("result", {}).get("exit_code") == 0
            and row.get("observed", {}).get("snapshot") == env.get("snapshot")
            and env.get("snapshot")
            and env.get("environment") == "isolated"
        ):
            continue
        item = (slug, row["call"], digest([last, page]))
        known.setdefault(entity, []).append(item)
    if not known:
        return []
    routes = inventory.get("routes") or []
    declared = set((env.get("state") or {}).get("paths", []))
    static = {
        path.strip("/") for path in routes if isinstance(path, str) and "<" not in path
    }
    outputs, counts = [], {}
    for index, template in enumerate(routes):
        if (
            not isinstance(template, str)
            or template not in declared
            or len(template) > 159
        ):
            continue
        match = re.fullmatch(
            r"/?((?:[a-z][a-z0-9_-]{0,22}/)*)<(?:slug|str):([a-z][a-z0-9]{1,38})>((?:/[a-z][a-z0-9_-]{0,22})*/?)",
            template,
        )
        if not match:
            continue
        head, name, tail = match.groups()
        options = known.get(name, [])
        if len(options) != 1:
            continue
        slug, call, witness = options[0]
        path = "/" + head + slug + tail
        # Refuse ambiguous overlaps, including identical static landing pages.
        key = path.strip("/")
        counts[key] = counts.get(key, 0) + 1
        if (
            key in static
            or len(path) > 159
            or SAMPLE_EXCLUDED.search(path)
            or re.search(r"\d{6}|(?:^|/)[^/]*--", path)
            or any(
                not SAMPLE_READER.fullmatch(part) for part in tail.split("/") if part
            )
        ):
            continue
        outputs.append(
            {
                "route": index,
                "path": path,
                "parameter": name,
                "call": call,
                "witness": witness,
            }
        )
    return [item for item in outputs if counts[item["path"].strip("/")] == 1]


def bind_samples(report, env):
    inventory = report.get("inventory") or {}
    resolved = sample_routes(env, inventory)
    if resolved:
        inventory["bindings"] = resolved


class Directory:
    def __init__(self, discovery, redact, *, allow_samples=False):
        self.samples = (
            {
                row["route"]: row
                for row in discovery.get("inventory", {}).get("bindings", [])
            }
            if allow_samples
            else {}
        )
        self.routes = discovery.get("inventory", {}).get("routes", [])
        self.sources = {
            x["id"]: x.get("text", "") for x in discovery.get("obligations", [])
        }
        self.redact = redact
        self.focus([])

    def focus(self, group):
        self.by_goal = {
            i: terms(
                " ".join([g["title"], *(self.sources.get(k, "") for k in g["refs"])])
            )
            for i, g in enumerate(group, 1)
        }
        self.words = set().union(*self.by_goal.values())
        self.position = {}
        self.cache = {}

    def related(self, menu):
        """Offer lexical clues only, never grant or select a control by matching text."""
        matches = {}
        for index, action in enumerate(menu, 1):
            observed = terms(
                " ".join(action.get(k, "") for k in ("path", "label", "field", "name"))
            )
            for goal, words in self.by_goal.items():
                if observed & words:
                    matches.setdefault(str(goal), []).append(index)
        return matches

    def rank(self, actor):
        if actor not in self.cache:
            eligible = {}
            for index, raw in enumerate(self.routes):
                binding = self.samples.get(index)
                path = literal(binding["path"] if binding else raw, actor)
                if path and self.redact(path) == path:
                    eligible.setdefault(path, index)

            def key(path):
                return (
                    -len(terms(path) & self.words),
                    path.strip("/").count("/"),
                    eligible[path],
                )

            self.cache[actor] = [
                dict(
                    kind="open",
                    source="inventory",
                    route=eligible[x],
                    path=x,
                    label=x,
                    **(
                        {"sample_route": self.samples[eligible[x]]}
                        if eligible[x] in self.samples
                        else {}
                    ),
                )
                for x in sorted(eligible, key=key)
            ]
        return self.cache[actor]

    def menu(self, actor, excluded):
        ranked = self.rank(actor)
        start = self.position.get(actor, 0)
        stop = min(start + PAGE_SIZE, len(ranked))
        result = [r for r in ranked[start:stop] if r["path"] not in excluded]
        if stop < len(ranked):
            result.append(
                {
                    "kind": "catalog",
                    "offset": stop,
                    "total": len(ranked),
                    "label": f"浏览其他入口（{stop + 1}–{min(stop + PAGE_SIZE, len(ranked))} / {len(ranked)}）",
                }
            )
        return result
