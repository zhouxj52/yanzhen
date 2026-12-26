"""Pageable hints from literal deployment routes. No verdict or write authority."""

import re
from .exploration import path_ok, safe
from .interactive import DENY

UNSAFE = re.compile(
    r"(?i)debug|secret|key|login|session|account|profile|signup|sign-in|"
    r"download|callback|private|config|setting|redirect|notify|dispatch|"
    r"activate|enable|disable|approve|revoke|publish|update|commit|refresh|"
    r"erase|archive|change|write|edit|create|save|switch|setlang|autocomplete|"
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


class Directory:
    def __init__(self, discovery, redact):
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
                path = literal(raw, actor)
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
                    kind="open", source="inventory", route=eligible[x], path=x, label=x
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
                dict(
                    kind="catalog",
                    offset=stop,
                    total=len(ranked),
                    label=f"浏览其他入口（{stop + 1}–{min(stop + PAGE_SIZE, len(ranked))} / {len(ranked)}）",
                )
            )
        return result
