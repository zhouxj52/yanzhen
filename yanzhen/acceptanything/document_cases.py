"""Recognise authored case sections as evidence candidates, regardless of directory."""

import re

from .basis import technical

_HEADING = re.compile(r"(?m)^#{1,6}[ \t]+([^\n]+)$")
_SCENARIOS = re.compile(
    r"(?i)\b(?:scenarios?|test[ -]cases?|acceptance (?:criteria|tests?)|expected results?)\b"
    r"|测试用例|业务场景|预期结果|验收条件"
)
_CONDITION = re.compile(
    r"(?im)(?:^\s*[-*+]\s+|\b(?:given|preconditions?|when|provided that|steps?)\b|前置|假如|当.+时)"
)
_OUTCOME = re.compile(
    r"(?im)^(?:[-*+]\s+)?(?:then\b|expect(?:ed|ation)\b|result\s*[:：]|预期|结果|则)"
    r"|\b(?:grant(?:ed|s)|den(?:ied|ies)|is (?:not )?(?:allowed|visible|rejected)|"
    r"must (?:not )?(?:see|receive|be able)|should (?:not )?(?:see|receive|be able))\b"
    r"|(?:允许|可见|被拒绝|不可访问|应当|无法查看)"
)
_PRIVATE = re.compile(
    r"(?i)password|passwd|secret|credential|access[ _-]?token|密钥|密码|私钥|^\s*(?:```|~~~)",
    re.M,
)


def sections(text, safe):
    """Keep each condition with its own expected outcome and exact line offsets."""
    headings = list(_HEADING.finditer(text))
    if not headings or not _SCENARIOS.search(text):
        return
    cursor, line = 0, 1
    for index, heading in enumerate(headings):
        line += text.count("\n", cursor, heading.start())
        cursor = heading.start()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        section = text[cursor:end].rstrip()
        body = section.partition("\n")[2]
        if (
            not _CONDITION.search(body)
            or not _OUTCOME.search(body)
            or technical(body)
            or _PRIVATE.search(section)
            or not safe(section)
        ):
            continue
        if len(section) > 6000 or any(len(row) > 1500 for row in section.splitlines()):
            # Fall through to normal paragraph packing for long sections.
            continue
        yield dict(line=line, heading=heading[1], text=section)
