"""Compile a complete, explicit operator GET + JSON assertion, never a response example."""

from __future__ import annotations

import json
import re

from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor

KIND = "literal-json"
PROTOCOL = "operator-json/v1"

# Require a whole obligation. In particular, do not drop qualifiers, other
# clauses, identity requirements, extra comparisons, or unapproved actions.
_LINE = re.compile(
    r"(?:\[[A-Za-z][\w.-]*\] )?GET[ \t]+(?P<path>/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*)[ \t]+"
    r"(?:(?:must |shall )?(?:returns?|responds? with)|应返回|返回)"
    r"[ \t]*(?:HTTP[ \t]*)?(?P<status>2[0-9]{2})[ \t]+"
    r"(?:and|且)[ \t]+JSON[ \t]+(?P<pointer>(?:/(?:[A-Za-z_][A-Za-z0-9_-]*|0|[1-9][0-9]*))+)"
    r'[ \t]+(?:equals|等于|=)[ \t]+(?P<value>true|false|-?(?:0|[1-9][0-9]*)|"[^"\\\x00-\x1f]*")[。.]?'
)


def parse(item):
    if item.get("origin") != "operator" or item.get("required") is not True:
        return None
    # Refuse partial quotations. Scope.clean_line renders 340 characters and
    # escapes sentence boundaries in the requirement shown to a reviewer.
    text = item["text"].strip()
    if len(re.sub(r"[。！？；]|[.!?;](?=\s|$)", "000000", text)) > 340 or "{{" in text:
        return None
    m = _LINE.fullmatch(text)
    if not m or int(m["status"]) in {204, 205, 206}:
        return None
    if re.search(
        r"(?i)password|token|secret|authorization|cookie|api.?key", m["pointer"]
    ):
        return None
    try:
        value = json.loads(m["value"])
    except ValueError:
        return None
    if isinstance(value, str) and ("[REDACTED]" in value or Redactor()(value) != value):
        return None
    return m["path"], int(m["status"]), m["pointer"], value


def matches(case, item, contract, actions):
    """Grant direct authority only to a complete, unchanged pair on the intended request."""
    literal = parse(item) if item else None
    if not literal or len(actions) != 1 or case["links"] != [item["id"]]:
        return False
    path, status, pointer, expected = literal
    ref = {
        "path": "@requirements",
        "line": item["line"],
        "end": item["line"],
        "quote": item["text"],
        "origin": "operator",
        "sha256": digest(item["text"]),
    }
    action = actions[0]
    if not (
        case["basis"] == [ref]
        and item["version"] == ref["sha256"]
        and case["steps"] == [action["id"]]
        and action["kind"] == "http_request"
        and action["url"] == (path[1:] or ".")
        and action["value"] == PROTOCOL
        and action["method"] == "GET"
        and action["actor"] == "anonymous"
        and action["json_body"] is None
        and action["locator"] is None
        and not action["depends_on"]
        and not action["retries"]
        and not contract.preconditions
        and not contract.invariants
        and len(contract.probes) == len(contract.postconditions) == 2
    ):
        return False
    return all(
        probe.source_type == "response"
        and probe.actor == "anonymous"
        and probe.phase == "after"
        and not probe.row_count
        and not probe.locator
        and not probe.url
        and not probe.after_action
        and not probe.after_action_id
        and probe.pointer == key
        and rule.left == rule.id == probe.id
        and rule.right_probe is None
        and rule.source.quote == case["requirement"]
        and rule.op == ("number_eq" if type(value) is int else "eq")
        and digest(value) == digest(rule.expected)
        for probe, rule, (key, value) in zip(
            contract.probes,
            contract.postconditions,
            [("/status", status), ("/body" + pointer, expected)],
        )
    )
