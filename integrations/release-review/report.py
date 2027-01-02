"""Compare two JUnit reports against an explicit release checklist."""
import asyncio
import json
from collections import Counter
from pathlib import Path
from sys import argv

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from jsonschema import ValidationError, validate
from openjiuwen.core.foundation.tool.base import Tool, ToolCard
from openjiuwen.core.foundation.tool.schema import ToolOutput

LABEL = {"type": "string", "pattern": r"\S", "maxLength": 300}
CASE = {"type": "array", "prefixItems": [LABEL, LABEL, LABEL], "items": False, "minItems": 3}
INPUT = {
    "type": "object",
    "properties": {
        "baseline": {"type": "string", "maxLength": 4000000},
        "candidate": {"type": "string", "maxLength": 4000000},
        "requirements": {
            "type": "array", "maxItems": 500,
            "items": {
                "type": "object", "properties": {
                    "id": LABEL, "cases": {"type": "array", "items": CASE, "uniqueItems": True},
                }, "required": ["id", "cases"], "additionalProperties": False,
            },
        },
        "defects": {
            "type": "array", "maxItems": 500,
            "items": {
                "type": "object", "properties": {"id": LABEL, "case": CASE},
                "required": ["id", "case"], "additionalProperties": False,
            },
        },
    },
    "required": ["baseline", "candidate", "requirements"],
    "additionalProperties": False,
}


def status(case):
    markers = [child.tag for child in case if child.tag in ("failure", "error", "skipped")]
    if len(markers) > 1 or any(child.tag.startswith(("flaky", "rerun")) for child in case):
        raise ValueError("用例有多重结果或重试记录，请分轮提供")
    result = {"failure": "failed", "error": "error", "skipped": "skipped"}.get(
        markers[0] if markers else None, "passed"
    )
    for field in ("status", "result"):
        tag = case.get(field, "").lower()
        if tag == "failure":
            tag = "failed"
        if tag == "success":
            tag = "passed"
        if tag not in ("", "run", "completed", result):
            raise ValueError("用例状态与结果不一致或存在未执行项")
    return result


def read_report(xml):
    root = ElementTree.fromstring(xml, forbid_dtd=True)
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError("需要 JUnit XML")
    if any(node.tag.startswith("{") for node in root.iter()):
        raise ValueError("暂不支持 XML 命名空间")
    rows = {}
    for suite in root.iter():
        if suite.tag not in ("testsuites", "testsuite"):
            continue
        if int(suite.get("disabled", "0")):
            raise ValueError("报告包含禁用用例，请单独核对")
        for case in suite.findall("testcase"):
            key = (suite.get("name"), case.get("classname"), case.get("name"))
            if not all(v and v.strip() and len(v) <= 300 for v in key):
                raise ValueError("用例需要套件名、类名和用例名")
            if key in rows:
                raise ValueError("用例标识重复，请分轮提供报告")
            rows[key] = status(case)
        parts = list(suite.iter("testcase"))
        for field, count in (
            ("tests", len(parts)), ("failures", sum(x.find("failure") is not None for x in parts)),
            ("errors", sum(x.find("error") is not None for x in parts)),
            ("skipped", sum(x.find("skipped") is not None for x in parts)),
        ):
            if field in suite.attrib and int(suite.get(field)) != count:
                raise ValueError("JUnit 汇总不符 " + field)
    if not rows or len(rows) != len(list(root.iter("testcase"))):
        raise ValueError("报告为空或存在未归属用例")
    return rows


def change(before, after):
    if before is None:
        return "added"
    if after is None:
        return "missing"
    if before == after:
        return "unchanged"
    if before == "passed" and after == "failed":
        return "regression"
    if before == "failed" and after == "passed":
        return "recovered"
    return "changed"


def compare(inputs):
    validate(inputs, INPUT)
    before = read_report(inputs["baseline"])
    after = read_report(inputs["candidate"])
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        delta = change(old, new)
        if delta != "unchanged" or new != "passed":
            changes.append({"case": key, "baseline": old, "candidate": new, "change": delta})
    requirements = []
    for item in inputs["requirements"]:
        cases = item["cases"]
        states = [after.get(tuple(case), "missing") for case in cases]
        if not states:
            result = "unmapped"
        elif "failed" in states:
            result = "failed"
        elif all(s == "passed" for s in states):
            result = "passed"
        else:
            result = "unverified"
        requirements.append({"id": item["id"], "result": result, "cases": cases, "states": states})
    defects = []
    for item in inputs.get("defects", []):
        key = tuple(item["case"])
        defects.append({**item, "baseline": before.get(key), "candidate": after.get(key)})
    for records in (requirements, defects):
        if len(records) != len({r["id"] for r in records}):
            raise ValueError("需求或缺陷编号重复")
    return {
        "baseline": dict(Counter(before.values())),
        "candidate": dict(Counter(after.values())),
        "changes": changes,
        "requirements": requirements,
        "defects": defects,
        "unmapped_cases": sorted(after.keys() - {
            tuple(case) for item in inputs["requirements"] for case in item["cases"]
        }),
        "decision": "manual_review",
    }


class ReleaseReport(Tool):
    def __init__(self):
        super().__init__(ToolCard(
            id="yz_release_report", name="yz_release_report",
            description="核对两轮 JUnit XML、需求映射和缺陷关联，列出差异与待核实项。",
            input_params=INPUT, parallel_safe=True,
        ))

    async def invoke(self, inputs, **kwargs):
        try:
            return ToolOutput(success=True, data=await asyncio.to_thread(compare, inputs))
        except ValidationError:
            return ToolOutput(success=False, data={"error": "检查报告、需求和缺陷映射的输入格式"})
        except (ValueError, ElementTree.ParseError, DefusedXmlException, LookupError) as exc:
            return ToolOutput(success=False, data={"error": str(exc)[:160]})

    async def stream(self, inputs, **kwargs):
        yield await self.invoke(inputs, **kwargs)


if __name__ == "__main__":
    print(json.dumps(compare(json.loads(Path(argv[1]).read_text())), ensure_ascii=False, indent=2))
