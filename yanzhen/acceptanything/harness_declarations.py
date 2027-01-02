"""Recover authored, unassigned API requirements without inventing an example.

The public signature index can corroborate a named entry point, never an
expectation. A resulting packet is an opportunity to design a test only.
"""

from __future__ import annotations

import ast
import keyword
import re
from collections import Counter, defaultdict
from functools import cache

from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor
from . import harness_context as context
from . import harness_coverage as coverage
from . import harness_reading as reading
from . import harness_requirements as requirements
from . import harness_signatures as signatures

_DRAFT = re.compile(
    r"(?im)^\s*[*_]*(?:status|状态)[*_]*\s*[:：]\s*[*_]*(?:draft|proposed|withdrawn|"
    r"rejected|superseded|草稿|提议|草案|已撤销)"
)
_NON_BEHAVIOR = re.compile(
    r"(?i)^(?:\s*[-*+|>]\s*|\s*\x60?\w+\x60?\s*(?:\([^)]*\))?\s*[:：])|"
    r"\b(?:fields?|parameters?|arguments?|attributes?|default value|optional|"
    r"implementers?|examples?|draft|proposed|external services?|remote services?)\b|"
    r"字段|参数|属性|默认值|可选|示例|样例|外部服务|远程服务|设计稿|草稿|"
    r"\b(?:remote|internet|endpoint|webhook|cloud server|credentials?|http|network|llm)\b|"
    r"网络请求|联网|外部接口|远程|云服务|大模型"
)
_BEHAVIOR = re.compile(
    r"(?i)\b(?:returns?|raises?|throws?|rejects?|preserves?|retains?|saves?|"
    r"updates?|removes?|deletes?|stores?|resets?|yields?|retrieves?|replaces?|"
    r"keeps?|sorts?|ignores?|creates?|appends?|merges?|writes?|reads?)\b|"
    r"返回|拒绝|抛出|保留|维持|保存|更新|移除|删除|存储|重置|取回|获取|替换|"
    r"排序|忽略|创建|追加|合并|写入|读取"
)
_SUBHEAD = re.compile(
    r"(?i)^(?:returns?|raises?|exceptions?|errors?|behavior|description|"
    r"返回值?|抛出|异常|行为|描述|说明)[:：]?$"
)
_SIGNATURE = re.compile(r"(?:await |async for … in )?([\w.]+)\(.*\)$")
_QUALIFIED = re.compile(r"(?<![\w.])([a-zA-Z]\w*(?:\.[a-zA-Z]\w*)+)(?!\w)", re.ASCII)


def _statement(text):
    plain = re.sub(r"\x60[^\x60]*\x60", " ", text)
    if (
        not _BEHAVIOR.search(plain)
        or _NON_BEHAVIOR.search(text)
        or re.search(r"(?:^\s*[\w.]+\s*=|;|\x60{3}|\|)", text)
        or not re.search(r"[a-zA-Z]+\s+\x60?[a-zA-Z]+|[\u4e00-\u9fff]{3,}", text)
        or requirements._GUIDANCE.search(text)
        or context._UNSAFE.search(text)
        or coverage.external(text)
    ):
        return False
    # A bare call or a Python statement with a string argument is not prose.
    try:
        ast.parse(text.strip())
    except SyntaxError:
        return True
    except (ValueError, RecursionError, OverflowError):
        pass
    return False


def _public(name, roots):
    parts = name.split(".")
    return (
        len(parts) > 1
        and parts[0] in roots
        and all(
            x.isidentifier() and not x.startswith("_") and not keyword.iskeyword(x)
            for x in parts
        )
    )


def _anchor(heads, text, roots):
    """Resolve qualified names from a clause or its containing API hierarchy."""
    module = owner = api = None
    anchor = []
    for idx, (_, pos, title) in enumerate(heads):
        if _SUBHEAD.fullmatch(title):
            continue
        if _NON_BEHAVIOR.search(title) or requirements._GUIDANCE.search(title):
            return None
        m = requirements._HEADING.fullmatch(title)
        if not m:
            module = owner = api = None
            anchor = []
            continue
        kind, name = m.groups()
        qualified = _public(name, roots)
        if kind in ("module", "package", "模块") or (
            not kind
            and (qualified or name in roots)
            and idx + 1 < len(heads)
            and not _SUBHEAD.fullmatch(heads[idx + 1][2])
            and name.split(".")[-1][0].islower()
            and "(" not in title
        ):
            module = name if qualified or name in roots else None
            owner = api = None
            anchor = [pos]
            continue
        if qualified:
            full = name
            module = None
            anchor = []
        elif (
            owner
            and kind not in ("class", "类", "function", "函数", "def")
            and "." not in name
        ):
            full = f"{owner}.{name}"
        elif module and (kind or "(" in title):
            full = f"{module}.{name}"
        else:
            module = owner = api = None
            anchor = []
            continue
        if not _public(full, roots):
            return None
        anchor.append(pos)
        api = full
        owner = (
            full
            if kind in ("class", "类") or full.split(".")[-1][0].isupper()
            else None
        )
    named = set(_QUALIFIED.findall(text))
    mentioned = set(requirements._REFERENCE.findall(text))
    if len(named) > 1 or len(mentioned) > 1:
        return None
    if named:
        name = next(iter(named))
        if _public(name, roots):
            if api and name != api and not (owner and name.startswith(owner + ".")):
                return None
            api = name
        elif not api or not api.endswith("." + name):
            return None
    if not api or any(
        name != api and not api.endswith("." + name) for name in mentioned
    ):
        return None
    return api, anchor


def _import_hint(api, lookup):
    """Require a single matching callable. Bare properties are not methods."""
    parts = api.split(".")
    matches = []
    for cut in (1, 2):
        if len(parts) <= cut:
            continue
        module = ".".join(parts[:-cut])
        name = parts[-cut]
        line = f"from {module} import {name}"
        rows = lookup(line)
        target = ".".join(parts[-cut:])
        found = [r for r in rows if (m := _SIGNATURE.fullmatch(r)) and m[1] == target]
        if line in rows and found:
            if len(found) != 1:
                return None
            matches.append((module, line))
    return matches[0] if len(matches) == 1 else None


def attach(groups, docs, obligations, roots, root, focus):
    """Append independent declaration packets. Existing groups stay unchanged."""
    roots = set(roots)
    seen = {x for g in groups for d in g["documents"] for x in d["obligations"]}
    used = {
        (d["path"], int(n)) for g in groups for d in g["documents"] for n in d["lines"]
    }
    withheld = {
        (x.get("path"), x.get("line"))
        for x in obligations
        if x.get("origin") == "withheld"
    }
    by_file = defaultdict(list)
    skips = Counter()
    ids = Counter(o.get("id") for o in obligations)
    coords = Counter((o.get("path"), o.get("line")) for o in obligations)
    for item in obligations:
        uid = item.get("id")
        path, n = item.get("path"), item.get("line")
        if uid in seen or (path, n) in used:
            continue
        if (
            not uid
            or ids[uid] != 1
            or type(n) is not int
            or coords[path, n] != 1
            or item.get("origin", "repository") != "repository"
            or path not in docs
            or not reading._safe(path)
            or not path.lower().endswith(
                (".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc")
            )
        ):
            skips["unavailable"] += 1
            continue
        by_file[path].append(item)

    @cache
    def lookup(line):
        return signatures.lookup(root, line, sorted(roots))

    start = len(groups)
    links = defaultdict(lambda: defaultdict(list))
    receipts = []
    current = {}
    redact = Redactor()
    for path, items in sorted(by_file.items()):
        body = docs[path]
        if requirements._EXCLUDE_PATH.search(path) or _DRAFT.search(body):
            skips["draft"] += len(items)
            continue
        prose, headings, _ = reading._body(body, redact)
        titles = dict(requirements._titles(prose, headings))
        # A redacted heading is still a section boundary. Do not carry the
        # previous visible API name across it, including into sub-sections.
        visible = set(headings)
        hidden_depth = None
        broken = {}
        for k, line in enumerate(body.splitlines(), 1):
            if heading := context._TITLE.match(line):
                depth = len(heading[1])
                if hidden_depth is not None and depth <= hidden_depth:
                    hidden_depth = None
                if k not in visible:
                    hidden_depth = min(depth, hidden_depth or depth)
            if hidden_depth is not None:
                broken[k] = True
        for item in sorted(items, key=lambda x: x["line"]):
            n, uid = item["line"], item["id"]
            text = prose.get(n)
            if (
                not text
                or n not in titles
                or text != item.get("text")
                or "version" in item
                and item["version"] != digest(text)
            ):
                skips["not_current_prose"] += 1
                continue
            heads = titles[n]
            if (
                not _statement(text)
                or any((path, pos) in withheld for _, pos, _ in heads)
                or broken.get(n, False)
            ):
                skips["not_independent"] += 1
                continue
            bound = _anchor(heads, text, roots)
            if not bound:
                skips["unqualified"] += 1
                continue
            api, positions = bound
            hint = _import_hint(api, lookup)
            if not hint:
                skips["no_unique_signature"] += 1
                continue
            topic, code = hint
            excerpt = {k: prose[k] for k in [*positions, n]}
            if any(
                not reading._safe(v)
                or context._UNSAFE.search(v.lstrip("# "))
                or coverage.external(v)
                for v in [code, *excerpt.values()]
            ):
                skips["restricted"] += 1
                continue
            links[path][n].append(uid)
            additions = [(path, excerpt, [code])]
            index = current.get(topic)
            if index is None or not reading._extend(groups[index], additions, links):
                group = {
                    "topic": topic,
                    "focus": reading.tools.clean(focus),
                    "documents": [],
                }
                if not reading._extend(group, additions, links):
                    skips["context_overflow"] += 1
                    continue
                index = current[topic] = len(groups)
                groups.append(group)
            receipts.append(
                {
                    "page": index,
                    "path": path,
                    "line": n,
                    "id": uid,
                    "call": api,
                    "entry": code,
                }
            )
    return {
        "added": len(receipts),
        "added_pages": len(groups) - start,
        "links": receipts,
        "skipped": dict(skips),
    }
