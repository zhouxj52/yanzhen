"""Position-preserving Markdown units for opt-in reading and literal contracts."""

import re


def hidden_lines(text):
    """Ignore code samples and HTML comments when deriving new obligations."""
    hidden = set()
    fence = None
    comment = False
    for number, line in enumerate(text.splitlines(), 1):
        if fence:
            hidden.add(number)
            if re.fullmatch(r"\s*" + fence[0] + "{" + str(len(fence)) + r",}\s*", line):
                fence = None
        elif comment or "<!--" in line:
            hidden.add(number)
            comment = "-->" not in line or line.rfind("<!--") > line.rfind("-->")
        elif opening := re.match(r"^\s*(\x60{3,}|~{3,})", line):
            hidden.add(number)
            fence = opening[1]
    return hidden


def paragraphs(doc, hidden):
    cursor, offset = 0, 1
    title = ""
    for match in re.finditer(r"(?m)^[^\n]+(?:\n(?!\s*$)[^\n]+)*", doc):
        raw = match[0]
        offset += doc.count("\n", cursor, match.start())
        cursor = match.start()
        if raw.startswith("#") and offset not in hidden:
            title = raw.splitlines()[0][:120]
        yield offset, title, raw


_FEATURES = re.compile(
    r"(?i)#{1,6}[ \t]+(?:(?:(?:key|main|product|core) )?(?:features?|capabilities|functionality)"
    r"|(?:主要|核心|产品)?功能(?:列表|特性|介绍|概览)?|产品特性)[:：]?[ \t]*"
)
_ITEM = re.compile(r"^([-*+]|\d+[.)])[ \t]+(?!\[[ xX]\])\S")


def feature_items(offset, title, raw):
    """Split sibling bullets only. Keep qualifiers and nested items with their parent."""
    if not _FEATURES.fullmatch(title):
        return
    lines = raw.splitlines()
    first = int(lines[0] == title)
    starts = []
    for n, line in enumerate(lines[first:], first):
        if _ITEM.match(line):
            starts.append(n)
        elif not starts or not line.startswith((" ", "\t")):
            return
    if len(starts) < 2:
        return
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        yield offset + start, "\n".join(lines[start:end])
