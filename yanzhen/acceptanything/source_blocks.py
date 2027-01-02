"""Index original paragraph spans once. Never render markup or execute directives."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from markdown_it import MarkdownIt


def index(path, lines):
    spans = {}
    if PurePosixPath(path).suffix.lower() in {".md", ".markdown", ".mdx"}:
        parser = MarkdownIt("commonmark").enable("table")
        for token in parser.parse("\n".join(lines)):
            if token.type == "paragraph_open" and token.map:
                low, high = token.map
                for n in range(low + 1, high + 1):
                    spans[n] = (low + 1, high)
        return spans
    # Plain text/RST: keep continuation lines, never evaluate include/raw roles.
    start = None
    literal = False
    for n, text in enumerate([*lines, ""], 1):
        if text and not text[0].isspace():
            literal = False
        markup = re.match(r"^\s*(?:\.\.\s|>>>|[=~^*-]{3,}\s*$|\x60{3}|\|)", text)
        entry = re.match(r"^\s*(?:[-*+] |\d+[.)] |:[^:]+: )", text)
        if not text.strip() or markup or entry or literal:
            if start is not None:
                for pos in range(start, n):
                    spans[pos] = (start, n - 1)
            start = None
        if markup or literal or not text.strip():
            literal |= bool(text.strip().startswith(".. "))
            continue
        if start is None:
            start = n
        if text.endswith("::"):
            literal = True
    return spans


def expand(path, n, lines, spans, withheld, clean, sha):
    first, last = spans.get(n, (n, n))
    if any((path, i) in withheld for i in range(first, last + 1)):
        return None
    raw = "\n".join(lines[first - 1 : last])
    if not raw.strip() or clean(raw) != raw or "\0" in raw:
        return None
    return {"path": path, "line": first, "end": last, "quote": raw, "sha256": sha}


def enrich(refs, cache, indexes, withheld, clean, secret):
    """Do not admit fragments from a paragraph whose remainder was withheld."""
    complete = {}
    for path, n in refs:
        sha, lines = cache[path]
        if path not in indexes:
            spans = index(path, lines)
            headings = {}
            last = None
            for i, text in enumerate(lines, 1):
                if re.match(r"^#{1,6}\s+", text):
                    last = None
                    match = re.fullmatch(
                        r"#{1,6}\s+`?([A-Z][a-zA-Z0-9_]*[a-z][a-zA-Z0-9_]*)`?\s*", text
                    )
                    if match and not secret.search(text) and clean(text) == text:
                        last = (i, match[1])
                if last is not None:
                    headings[i] = last
            indexes[path] = spans, headings
        spans, headings = indexes[path]
        row = expand(path, n, lines, spans, withheld, clean, sha)
        if row is None or secret.search(row["quote"]):
            continue
        key = (path, row["line"])
        if key in complete:
            continue
        if n in headings:
            i, label = headings[n]
            if (
                (path, i) not in withheld
                and i < row["line"]
                and re.search(r"[a-z][A-Z]|[A-Z]{2}", label)
            ):
                row.update(section=label, section_line=i, section_quote=lines[i - 1])
        complete[key] = row
    return complete
