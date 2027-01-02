"""Connect authored clauses to matching public SDK calls in frozen usage.

A link is a reading aid only. Neither the acceptance criterion nor its status is
derived from a program. No files are opened and no target is imported.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import NamedTuple

from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor
from . import harness_reading as reading
from . import harness_retrieval as retrieval

_NAME = r"[a-zA-Z][a-zA-Z0-9_]*"
_SYMBOL = rf"{_NAME}(?:\.{_NAME})*"
_REFERENCE = re.compile(rf"(?<![a-zA-Z0-9_.])({_SYMBOL})(?=\()")
_HEADING = re.compile(
    rf"^(?:(?:async|static|classmethod|staticmethod)\s+)*(?:(class|function|method|def|module|package|类|模块|方法|函数)\s+)?({_SYMBOL})(?:\s*\(.*)?$"
)
_GUIDANCE = re.compile(
    r"(?i)\b(?:proposed|deprecated|planned|draft|todo|recommend(?:ed)?|suggest(?:ed)?|"
    r"best practice|workaround|implementation note|you (?:must|should)|developer[s]? must|"
    r"developers? should|please|must implement|should implement|future release)\b|"
    r"草案|待实现|建议|推荐|计划中|已废弃|已弃用|拟议|请先|开发者应|开发人员|自行实现|不得照抄|操作指南|操作步骤"
)
_EXCLUDE_PATH = re.compile(
    r"(?i)(?:^|[/_.-])(?:drafts?|templates?|proposals?|designs?|roadmaps?|changelogs?|草案|模板|设计稿|提案)(?:[/_.-]|$)"
)
_REQUIREMENT = re.compile(
    r"(?i)\b(?:must|shall|cannot|never|required|forbidden|only|always|rejects?|returns?|"
    r"raises?|throws?|preserves?|saves?|writes?|creates?|retains?|defaults?|invalid)\b|"
    r"必须|应当|不得|不允许|不可|不能|禁止|无效|应返回|返回|仅限|抛出|失败|拒绝|保留|默认|保存"
)


class _Example(NamedTuple):
    page: int
    path: str
    code: str
    calls: int


def _catalog(packets, roots):
    """Unused imports, signatures and static declarations are insufficient."""
    index = defaultdict(list)
    symbols = defaultdict(set)
    modules = set()
    cache = {}
    for position, page in enumerate(packets):
        for doc in page["documents"]:
            path = doc["path"]
            if not reading._safe(path) or _EXCLUDE_PATH.search(path):
                continue
            for code in doc["examples"]:
                if code not in cache:
                    cache[code] = retrieval._profile(code, roots)
                profile = cache[code]
                if not profile:
                    continue
                # Even an import-only mention can make an unqualified name
                # ambiguous. A link itself still requires a real invocation.
                for name in profile.imports:
                    module = name.rpartition(".")[0]
                    modules.add(module)
                    symbols[name.split(".")[-1]].add(name)
                for call in set(profile.calls):
                    # Require an actual invocation on the imported object or
                    # its receiver, never a parameter field or an unused import.
                    if not any(
                        call == base or call.startswith(base + ".")
                        for base in profile.active
                    ):
                        continue
                    ref = _Example(position, path, code, len(profile.calls))
                    index[call].append(ref)

    return index, symbols, modules


def _titles(prose, headings):
    """Track only ancestors. Sibling APIs must not share owners or methods."""
    heads = set(headings)
    current = []
    for i, line in prose.items():
        if i in heads:
            s = line.strip()
            level = len(s) - len(s.lstrip("#"))
            current = [h for h in current if h[0] < level]
            text = s[level:].strip().replace("`", "").strip("* ")
            current.append((level, i, text))
        else:
            yield i, tuple(current)


def _resolve(text, heads, context, index, symbols, modules, roots):
    """Resolve by positive anchors. Ambiguous or unknown scope is not a match."""
    module = None
    owner = None
    api = None
    for _, _, heading in heads:
        match = _HEADING.fullmatch(heading)
        if not match:
            continue
        kind, name = match.groups()
        if name in modules or kind in ("module", "package", "模块"):
            module = name
            owner = api = None
            continue
        if name.split(".")[0] in roots and "." in name:
            resolved = name
        elif owner and kind not in ("class", "类"):
            if name.lower() in {
                "parameters",
                "returns",
                "exceptions",
                "usage",
                "examples",
                "arguments",
                "description",
                "notes",
                "errors",
            }:
                continue
            resolved = owner + "." + name
        elif module:
            resolved = module + "." + name
        elif kind or "(" in heading or "." in name:
            if "." in name:
                first = name.split(".")[0]
                options = {s for s in index if s.endswith("." + name)}
                if len(symbols.get(first, ())) > 1:
                    return None
            else:
                options = symbols.get(name, ())
            if len(options) != 1:
                return None
            resolved = next(iter(options))
        else:
            continue
        if kind in ("class", "类"):
            owner = resolved
        api = resolved

    # A bare method name may refer to many classes, even if the examples
    # happen to show only one. Never infer its owner from global uniqueness.
    scopes = {
        m
        for m in modules
        if re.search(r"(?<![.\w])" + re.escape(m) + r"(?!\.\w|\w)", context, re.ASCII)
    }
    if module:
        scopes.add(module)
    named = set(re.findall(rf"`({_SYMBOL})`", context))
    types = {
        c
        for t in named
        for c in symbols.get(t, ())
        if len(symbols[t]) == 1 and t[0].isupper()
    }
    calls = _REFERENCE.findall(text)
    if not calls and api is not None:
        return api if api in index else None
    if not calls:
        calls = [
            n
            for n in re.findall(rf"`({_SYMBOL})`", text)
            if n.split(".")[0] in roots
            and n not in modules
            or n in symbols
            and len(scopes) == 1
        ]
    refs = set()
    for name in calls:
        if name.split(".")[0] in roots and "." in name:
            options = {name}
        elif owner and name.startswith(owner.split(".")[-1] + "."):
            options = {owner + "." + name.split(".", 1)[1]}
        elif owner and name == owner.split(".")[-1]:
            options = {owner}
        elif owner and "." not in name:
            options = {owner + "." + name}
        elif api and api.endswith("." + name):
            options = {api}
        elif len(scopes) == 1:
            options = {next(iter(scopes)) + "." + name}
        elif scopes:
            return None
        elif "." in name:
            if len(symbols.get(name.split(".")[0], ())) > 1:
                return None
            options = {k for k in index if k.endswith("." + name)}
        else:
            options = set(symbols.get(name, ()))
            options.update(k + "." + name for k in types if k + "." + name in index)
        if len(options) != 1 or not options.issubset(index):
            return None
        refs.update(options)
    if len(refs) != 1 or api is not None and api != owner and api not in refs:
        return None
    return next(iter(refs))


def _place(page, path, context, uid, example=None):
    # Preserve previously linked obligations verbatim. Context lines are for
    # understanding only; neither neighbours nor the usage become claims.
    documents = {d["path"]: d for d in page["documents"]}
    old = documents.get(path, {"lines": {}, "examples": [], "obligations": []})
    article = {int(k): v for k, v in old["lines"].items()}
    if any(i in article and article[i] != text for i, text in context.items()):
        return False
    article.update(context)
    changed = reading._doc(path, article, old["examples"], {})
    changed["obligations"] = [*old["obligations"], uid]
    documents[path] = changed
    if example:
        src = documents.get(example.path, reading._doc(example.path, {}, [], {}))
        if example.code not in src["examples"]:
            documents[example.path] = {
                **src,
                "examples": [*src["examples"], example.code],
            }
    merged = {**page, "documents": list(documents.values())}
    if reading._size_json(merged) > reading._PAGE:
        return False
    page.update(merged)
    return True


def attach(packets, docs, obligations, roots):
    """Enrich queued material in place, preserving real paths and one-based lines."""
    roots = set(roots)
    archived = {
        uid for p in packets for d in p["documents"] for uid in d["obligations"]
    }
    remaining = defaultdict(list)
    skipped = Counter()
    for obligation in obligations:
        uid = obligation.get("id")
        if not uid or uid in archived:
            continue
        path = obligation.get("path")
        if (
            obligation.get("origin", "repository") != "repository"
            or path not in docs
            or not reading._safe(path)
        ):
            skipped["unavailable"] += 1
            continue
        remaining[path].append(obligation)
        archived.add(uid)
    count = len(packets)
    index, symbols, modules = _catalog(packets, roots)
    receipts = []
    extra = {}
    redact = Redactor()
    for path, items in sorted(remaining.items()):
        if _EXCLUDE_PATH.search(path) or re.search(
            r"(?im)^\s*(?:\*\*)?(?:status|状态)(?:\*\*)?\s*[:：]\s*(?:\*\*)?(?:draft|proposed|withdrawn|rejected|superseded|草案|草稿|提议|已撤销)",
            docs[path],
        ):
            skipped["draft_or_template"] += len(items)
            continue
        prose, headings, _ = reading._body(docs[path], redact)
        titles = dict(_titles(prose, headings))
        for item in items:
            uid, n = item["id"], item.get("line")
            if (
                type(n) is not int
                or n not in titles
                or item.get("text") != prose[n]
                or ("version" in item and item["version"] != digest(prose[n]))
            ):
                skipped["not_current_prose"] += 1
                continue
            text = prose[n]
            heads = titles[n]
            if (
                not _REQUIREMENT.search(text)
                or _GUIDANCE.search(text)
                or any(_GUIDANCE.search(t) for _, _, t in heads)
            ):
                skipped["not_contract"] += 1
                continue
            context = {n: text}
            for step in (-1, 1):
                pos = n + step
                while titles.get(pos) == heads and not _GUIDANCE.search(prose[pos]):
                    if _REQUIREMENT.search(prose[pos]) and any(
                        _REFERENCE.search(x) for x in (text, prose[pos])
                    ):
                        break
                    context[pos] = prose[pos]
                    pos += step

            call = _resolve(
                text, heads, "\n".join(context.values()), index, symbols, modules, roots
            )
            if (
                text.rstrip().endswith((":", "："))
                and not re.match(r"^[*+-] ", text.strip())
                or not call
            ):
                skipped["no_unambiguous_usage"] += 1
                continue
            # Keep the parent row of a wrapped list item, even across blank
            # lines, so type restrictions stay bound to the right argument.
            if text.startswith("  "):
                parent = next(
                    (
                        i
                        for i in reversed(prose)
                        if i < n
                        and titles.get(i) == heads
                        and re.match(r"^[*+-] ", prose[i])
                    ),
                    None,
                )
                if parent and not _GUIDANCE.search(prose[parent]):
                    context[parent] = prose[parent]
            for _, i, _ in heads:
                context[i] = prose[i]
            candidates = sorted(
                index[call],
                key=lambda e: (e.path != path, e.calls, len(e.code), e.page),
            )
            target = None
            for example in candidates:
                page = packets[example.page]
                if _place(page, path, context, uid):
                    target = example.page
                    break
            if target is None:
                example = candidates[0]
                base = packets[example.page]
                topic = base["topic"]
                if topic not in extra or not _place(
                    packets[extra[topic]], path, context, uid, example
                ):
                    page = {
                        "topic": topic,
                        "focus": base.get("focus", ""),
                        "documents": [],
                    }
                    if not _place(page, path, context, uid, example):
                        skipped["context_overflow"] += 1
                        continue
                    extra[topic] = len(packets)
                    packets.append(page)
                target = extra[topic]
            receipts.append(
                {
                    "id": uid,
                    "page": target,
                    "path": path,
                    "line": n,
                    "call": call,
                    "usage_path": example.path,
                    "usage": digest(example.code),
                }
            )
    return {
        "added": len(receipts),
        "added_pages": len(packets) - count,
        "links": receipts,
        "skipped": dict(skipped),
    }
