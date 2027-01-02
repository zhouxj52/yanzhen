"""Run the distributed Skill outside the repository without third-party imports."""

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest


@pytest.fixture
def installed(tmp_path):
    skill = Path(__file__).resolve().parents[1] / "skills" / "yanzhen-acceptance-review"
    target = tmp_path / "独立技能 目录" / skill.name
    shutil.copytree(
        skill, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    return target


def invoke(installed, *args, invalid=False):
    # Neither the active directory nor the ordinary interpreter import path can
    # be relied on by the distributed script. Run with no site-packages.
    result = subprocess.run(
        [sys.executable, "-I", "-S", installed / "scripts/review.py", *args],
        check=False,
        cwd=installed.parent.parent,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == (2 if invalid else 0), result
    if invalid:
        assert not result.stdout, result
        error = json.loads(result.stderr)
        assert error["verification"] == "invalid"
        return error["error"]
    assert not result.stderr, result
    return json.loads(result.stdout)


def write_cancelled(path, *, decision="inconclusive", extra=False, **data):
    state = {
        "id": "0" * 32,
        "status": "cancelled",
        "decision": decision,
        "integrity": False,
    }
    state.update(data)
    raw = json.dumps(state).encode()
    manifest = {
        "format_version": "fusion-v1",
        "id": state["id"],
        "digest": None,
        "files": {
            "workflow.json": {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw),
            }
        },
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("manifest.json", json.dumps(manifest))
        package.writestr("workflow.json", raw)
        if extra:
            package.writestr("undeclared.txt", "unexpected")


def test_skill_self_test_from_unrelated_directory(installed):
    assert invoke(installed, "--self-test") == {
        "self_test": "passed",
        "source_pair": ["fail", "pass"],
        "synthetic_cancelled_fusion": "inconclusive",
        "rehashed_false_verdict": "rejected",
    }


def test_skill_source_report_pair_and_independent_digests(installed):
    before = installed / "assets/fixture-before.json"
    after = installed / "assets/fixture-after.json"
    digest = hashlib.sha256(before.read_bytes()).hexdigest()
    review = invoke(
        installed,
        before,
        "--retest",
        after,
        "--expect-sha256",
        digest.upper(),
        "--expect-retest-sha256",
        hashlib.sha256(after.read_bytes()).hexdigest(),
    )
    assert review["verification"] == "consistent"
    assert review["format"] == "source-v2"
    assert review["inputs"]["initial"] == {
        "sha256": digest,
        "expected_digest_checked": True,
    }
    assert review["inputs"]["retest"]["expected_digest_checked"]
    initial, retest = review["initial"], review["retest"]
    assert initial["native_pytest"] == retest["native_pytest"] == "pass"
    assert initial["decision"] == "fail" and retest["decision"] == "pass"
    assert initial["http"]["status_matches"] and not initial["http"]["body_matches"]
    assert retest["http"]["body_matches"] and retest["challenge"]["state"] == "detected"
    assert review["comparison"]["original_id"] == initial["id"]
    assert initial["contract_digest"] == retest["contract_digest"]
    assert "SHA-256" in invoke(
        installed,
        before,
        "--retest",
        after,
        "--expect-retest-sha256",
        digest,
        invalid=True,
    )
    assert "does not reference" in invoke(
        installed, before, "--retest", before, invalid=True
    )


def test_skill_rejects_forged_report_even_after_rehash(installed, tmp_path):
    before = installed / "assets/fixture-before.json"
    data = json.loads(before.read_text(encoding="utf-8"))
    data["report"].update(decision="pass", business="pass")
    raw = json.dumps(
        data["report"], ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    data["report_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    assert "Business verdict contradicts" in invoke(installed, changed, invalid=True)


def test_skill_cancelled_zip_is_consistent_but_never_releasable(installed, tmp_path):
    archive = tmp_path / "导出结果.bin"
    write_cancelled(archive)
    review = invoke(installed, archive)
    assert review["format"] == "fusion-v1"
    assert review["verification"] == "consistent"
    assert review["initial"]["status"] == "cancelled"
    assert review["initial"]["decision"] == "inconclusive"
    assert review["initial"]["verified"] is False
    assert review["inputs"]["initial"]["snapshot_checked"] is False
    assert review["inputs"]["initial"]["expected_digest_checked"] is False
    assert "初验与复验" in invoke(installed, archive, "--retest", archive, invalid=True)
    assert "快照" in invoke(installed, archive, "--source", tmp_path, invalid=True)
    write_cancelled(archive, decision="allow")
    assert "中断状态" in invoke(installed, archive, invalid=True)
    write_cancelled(archive, extra=True)
    assert "归档清单" in invoke(installed, archive, invalid=True)


def test_skill_rejects_mixed_and_malformed_inputs(installed, tmp_path):
    before = installed / "assets/fixture-before.json"
    archive = tmp_path / "other.json"
    write_cancelled(archive)
    assert "格式不同" in invoke(installed, before, "--retest", archive, invalid=True)
    assert "缺少复验" in invoke(
        installed, archive, "--retest-source", tmp_path, invalid=True
    )
    assert "不支持快照" in invoke(installed, before, "--source", tmp_path, invalid=True)
    assert "自检" in invoke(installed, before, "--self-test", invalid=True)
    assert "普通文件" in invoke(installed, tmp_path, invalid=True)
    archive.write_bytes(b"PK\x03\x04invalid")
    assert "归档结构" in invoke(installed, archive, invalid=True)
    archive.write_text('{"format_version":2,"format_version":3}', encoding="utf-8")
    assert "duplicate" in invoke(installed, archive, invalid=True)


async def _read_with_sdk(folder):
    from openjiuwen.core.runner.runner import Runner
    from openjiuwen.core.single_agent.skills.skill_manager import SkillManager
    from openjiuwen.core.sys_operation import (
        LocalWorkConfig,
        OperationMode,
        SysOperationCard,
    )
    from openjiuwen.harness.tools.skills.skill_tool import SkillTool

    await Runner.start()
    try:
        card = SysOperationCard(mode=OperationMode.LOCAL, work_config=LocalWorkConfig())
        Runner.resource_mgr.add_sys_operation(card)
        manager = SkillManager(card.id)
        await manager.register(folder)
        assert manager.get_names() == [folder.name]
        tool = SkillTool(
            operation=Runner.resource_mgr.get_sys_operation(card.id),
            get_skills=manager.get_all,
        )
        for name in ("SKILL.md", "references/usage.md"):
            result = await tool.invoke(
                {"skill_name": folder.name, "relative_file_path": name}
            )
            assert result.success, name
            assert result.data["skill_content"] == (folder / name).read_text(
                encoding="utf-8"
            )
    finally:
        await Runner.stop()


def test_openjiuwen_discovers_and_reads_standalone_skill(installed):
    # Runner owns singleton resources. Avoid disturbing the application's test process.
    pytest.importorskip("openjiuwen")
    result = subprocess.run(
        [sys.executable, Path(__file__).resolve(), installed],
        cwd=installed.parent.parent,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, (result.stdout[-1500:], result.stderr[-1500:])


if __name__ == "__main__":
    import asyncio

    asyncio.run(_read_with_sdk(Path(sys.argv[1])))


@pytest.mark.parametrize(
    "extra",
    [
        dict(project_decision="allow"),
        dict(acceptance={"required": 1, "counts": {"pass": 1}}),
        dict(pilot={"steps": [{}]}),
    ],
)
def test_unplanned_job_cannot_claim_business_results(installed, tmp_path, extra):
    archive = tmp_path / "no-plan.zip"
    write_cancelled(archive, **extra)
    assert "中断" in invoke(installed, archive, invalid=True)


def test_unplanned_job_redacts_raw_gaps(installed, tmp_path):
    archive = tmp_path / "interrupted.zip"
    write_cancelled(
        archive, gaps=[{"kind": "context-not-for-export", "reason": "private-note"}]
    )
    result = invoke(installed, archive)
    assert result["initial"]["gap_count"] == 1
    assert "context-not-for-export" not in str(result) and "private-note" not in str(
        result
    )


def test_frozen_record_reports_missing_evidence_without_a_verdict(installed, tmp_path):
    archive = tmp_path / "incomplete.zip"
    plan = {"input": {}, "policy": "a" * 64}
    encoded = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(encoded).hexdigest()
    state = {
        "id": "a" * 32,
        "input": {},
        "plan": plan,
        "digest": digest,
        "approval": {"approved": True, "digest": digest},
    }
    data = json.dumps(state).encode()
    manifest = {
        "format_version": "fusion-v1",
        "id": state["id"],
        "digest": digest,
        "files": {
            "workflow.json": {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        },
    }
    with zipfile.ZipFile(archive, "w") as package:
        package.writestr("manifest.json", json.dumps(manifest))
        package.writestr("workflow.json", data)
    error = invoke(installed, archive, invalid=True)
    assert "缺少必要文件" in error and "policy.rego" in error and "record.json" in error
