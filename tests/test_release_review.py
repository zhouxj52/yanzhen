import asyncio
import json
import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "integrations/release-review"


def test_release_report():
    pytest.importorskip("openjiuwen")
    compare = runpy.run_path(str(ROOT / "report.py"))["compare"]
    sample = json.loads((ROOT / "example.json").read_text())
    report = compare(sample)
    assert {item["change"] for item in report["changes"]} == {
        "regression", "recovered", "added", "missing"
    }
    assert [item["result"] for item in report["requirements"]] == [
        "failed", "unverified", "unmapped", "unverified"
    ]
    assert report["decision"] == "manual_review"
    for xml in (
        sample["candidate"].replace('name="refund"', 'name="coupon"'),
        sample["candidate"].replace("skipped", "rerunFailure"),
        sample["candidate"].replace('name="checkout"', 'name="checkout" tests="2"'),
    ):
        with pytest.raises(ValueError):
            compare(dict(sample, candidate=xml))


def test_release_group_excludes_stale_opinion(tmp_path):
    pytest.importorskip("openjiuwen")
    from openjiuwen.agent_teams.workflow.engine.backends.base import AgentBackend, AgentResult

    build = runpy.run_path(str(ROOT / "package.py"))["build"]
    icon = tmp_path / "icon.png"
    icon.write_bytes(b"test")
    build(tmp_path, icon)
    team = tmp_path / "yanzhen-release-team"
    assess = runpy.run_path(str(team / "team.py"))["assess"]
    sample = json.loads((ROOT / "example.json").read_text())
    report = runpy.run_path(str(team / "report.py"))["compare"](sample)

    class Backend(AgentBackend):
        async def run(self, prompt, opts, schema_json, *, call_key=None):
            task = json.loads(prompt.splitlines()[-1])
            role = task["role"]
            if role == "coverage":
                checks = task["evidence"]["requirements"][0]["checks"]
                assert [(c["case"][-1], c["status"]) for c in checks] == [
                    ("refund", "failed"), ("coupon", "passed")
                ]
            if role == "defects":
                assert set(task["evidence"]) == {"defects"}
                task["digest"] = "stale"
            return AgentResult(structured={
                "role": role, "digest": task["digest"], "findings": "待核对"
            })

    result = asyncio.run(assess(report, Backend()))
    assert result["review"]["missing"] == ["defects"]
    assert set(result["review"]["opinions"]) == {"coverage", "regression"}
    assert result["review"]["decision"] == "manual_review"
