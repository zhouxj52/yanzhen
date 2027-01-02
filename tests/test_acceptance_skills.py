"""Offline contract tests for extracted Skills. No repository runs or model calls."""

import asyncio
import hashlib
import http.client
import io
import json
import runpy
import shutil
import subprocess
import sys
import types
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "skills"
CLIENT = ROOT / "yanzhen-business-acceptance/scripts/acceptance.py"
SWARM = ROOT / "yanzhen-acceptance-swarm/scripts"
JOB = "a" * 32


def fixture_archive(**changes):
    state = {
        "id": JOB,
        "status": "blocked",
        "decision": "inconclusive",
        "project_decision": "inconclusive",
        "integrity": False,
    }
    state.update(changes)
    data = json.dumps(state).encode()
    manifest = {
        "format_version": "fusion-v1",
        "id": JOB,
        "digest": None,
        "files": {
            "workflow.json": {
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        },
    }
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.writestr("workflow.json", data)
        z.writestr("manifest.json", json.dumps(manifest))
    return state, stream.getvalue()


def mock_http(monkeypatch, responses):
    calls = []

    class Connection:
        def __init__(self, host, port, timeout):
            assert (host, port) == ("127.0.0.1", 8767)

        def request(self, method, path, body, headers):
            calls.append((method, path, json.loads(body) if body else None))

        def close(self):
            pass

        def getresponse(self):
            code, data, digest = responses.pop(0)
            response = io.BytesIO(data)
            response.status = code
            response.getheader = lambda key: (
                digest if key == "X-Content-SHA256" else None
            )
            return response

    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    return calls


def cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", [str(CLIENT), *map(str, args)])
    return runpy.run_path(str(CLIENT))["main"]()


def test_submission_requires_authorization_no_retry(monkeypatch, tmp_path):
    # The sole POST is intercepted before it reaches a socket.
    calls = mock_http(monkeypatch, [(502, b"", None)])
    repo = "https://gitlab.com/team/group/project"
    brief = tmp_path / "basis.txt"
    brief.write_text("[goal] 订单编号必须唯一", encoding="utf-8")
    assert cli(monkeypatch, "submit", repo) == 1
    assert cli(monkeypatch, "submit", repo, "--scope-confirmed", "--authorized") == 1
    assert cli(monkeypatch, "submit", repo + "?token=test", "--authorized") == 1
    assert not calls
    assert (
        cli(
            monkeypatch,
            "submit",
            repo,
            "--commit",
            "e" * 40,
            "--brief-file",
            brief,
            "--scope-confirmed",
            "--authorized",
        )
        == 1
    )
    assert calls == [
        (
            "POST",
            "/api/fusion/jobs",
            {
                "repository": repo,
                "ref_kind": "commit",
                "ref": "e" * 40,
                "mode": "cloud",
                "authorized": True,
                "brief": brief.read_text(encoding="utf-8"),
                "scope_confirmed": True,
            },
        )
    ]


@pytest.mark.parametrize(
    "fault", ["none", "digest", "header", "job", "existing", "decision"]
)
def test_download_binds_archive_before_publishing(monkeypatch, tmp_path, fault):
    state, data = fixture_archive()
    output = tmp_path / "run.zip"
    digest = hashlib.sha256(data).hexdigest()
    state.update(sha256=digest)
    if fault == "existing":
        output.write_bytes(b"previous")
    if fault == "job":
        state["id"] = "b" * 32
    if fault == "decision":
        state["project_decision"] = "allow"
    calls = mock_http(
        monkeypatch,
        [
            (200, json.dumps(state).encode(), None),
            (
                200,
                data + b"x" if fault == "digest" else data,
                None if fault == "header" else digest,
            ),
        ],
    )
    assert cli(monkeypatch, "download", JOB, output) == int(fault != "none")
    assert not [p for p in tmp_path.iterdir() if p != output]
    assert calls[0][:2] == ("GET", "/api/fusion/jobs/" + JOB)
    if fault == "none":
        assert output.read_bytes() == data
    elif fault == "existing":
        assert output.read_bytes() == b"previous"
    else:
        assert not output.exists()


def test_standalone_reconciliation_of_interrupted_job(tmp_path):
    for skill in (CLIENT.parents[1], SWARM.parent, ROOT / "yanzhen-acceptance-review"):
        shutil.copytree(skill, tmp_path / skill.name)
    archive = tmp_path / "input.zip"
    archive.write_bytes(
        fixture_archive(
            gaps=[{"kind": "danger_key"}],
            stages=[{"name": "danger_key", "status": "danger_key"}],
        )[1]
    )
    cmd = [
        sys.executable,
        "-I",
        "-S",
        str(SWARM.relative_to(ROOT) / "reconcile.py"),
        archive,
    ]
    result = subprocess.run(cmd, cwd=tmp_path, capture_output=True, check=True)
    receipt = json.loads(result.stdout)
    assert receipt["verification"] == "consistent"
    assert receipt["plan_checked"] is False
    assert "danger_key" not in result.stdout.decode()
    assert "counts" not in receipt
    assert not receipt["verified"] and receipt["project_decision"] == "inconclusive"
    assert (
        subprocess.run(
            [*cmd, "--sha256", "e" * 64], cwd=tmp_path, capture_output=True, check=False
        ).returncode
        == 1
    )
    for altered in (
        {"decision": "allow"},
        {"project_decision": "allow"},
        {"acceptance": {"required": 1, "counts": {"danger_key": 1}}},
    ):
        archive.write_bytes(fixture_archive(**altered)[1])
        result = subprocess.run(cmd, cwd=tmp_path, capture_output=True, check=False)
        assert result.returncode == 1 and not result.stdout
        assert b"danger_key" not in result.stderr


def test_scoped_observations_keep_each_fact_separate_and_no_hidden_text(monkeypatch):
    project = runpy.run_path(str(SWARM / "reconcile.py"))["observations"]
    result = project(
        {
            "scoped_observations": {
                "journey_repairs": 13,
                "journey_executions": 19,
                "sdk_observed": 2,
                "detail_pair_1": "consistent",
                "detail_pair_2": "insufficient",
                "detail_pair_3": "consistent",
                "pairs": "inconclusive",
                "server_table_4": "returned",
                "record_fields_4": "matched",
                "role_recheck_5": "control_missing",
                "role_collection": "needs_review",
                "collection_flow_7": "consistent",
                "linked_views_8": "difference",
                "continuation_2_17": "observed",
                "prior_record_2_17": "retained",
                "relationship_1_6": "matched",
                "untrusted_value": "untrusted_value",
                "member_read_2": "verified",
            }
        }
    )
    assert result == {
        "journey": {"repairs": 13, "executions": 19},
        "sdk": {"observed": 2},
        "detail_pair": {"consistent": 2, "insufficient": 1},
        "server_table": {"returned": 1},
        "record_fields": {"matched": 1},
        "role_recheck": {"control_missing": 1},
        "role_collection": {"needs_review": 1},
        "collection_flow": {"consistent": 1},
        "linked_views": {"difference": 1},
        "continuation": {"observed": 1},
        "prior_record": {"retained": 1},
        "relationship": {"matched": 1},
        "other": {"other": 1},
        "member_read": {"verified": 1},
    }
    assert project({}) == {}
    host = types.ModuleType("swarmflow")
    host.agent = host.log = host.parallel = host.phase = None
    monkeypatch.setitem(sys.modules, "swarmflow", host)
    validate = runpy.run_path(str(SWARM / "workflow.py"))["valid_receipt"]
    verdict = validate(dict(checked_receipt(), scoped_observations=result))
    assert verdict["scoped_observations"] == result
    for counters in ({"repairs": -1}, {"unknown": 1}, {"requests": True}):
        receipt = dict(checked_receipt(), scoped_observations={"journey": counters})
        assert validate(receipt) == {}


def checked_receipt():
    return {
        "id": JOB,
        "sha256": "f" * 64,
        "manifest_checked": True,
        "plan_checked": True,
        "snapshot_checked": False,
        "expected_digest_checked": True,
        "pending_review": False,
        "native": {"passed": 1},
        "verification": "consistent",
        "decision": "allow",
        "project_decision": "allow",
        "status": "completed",
        "verified": True,
        "required": 1,
        "counts": {"pass": 1},
        "complete": True,
        "scope_confirmed": True,
        "blocked_checks": 0,
        "gaps": {},
    }


@pytest.mark.parametrize(
    "variant",
    [
        "agree",
        "missing",
        "mismatch",
        "disagree",
        "blocked",
        "unconfirmed",
        "gap",
        "reject",
        "pending",
        "failed",
        "error",
        "skipped",
        "unknown",
    ],
)
def test_swarmflow_advice_cannot_bypass_gate(monkeypatch, variant):
    # Simulate only the documented host callbacks, never model behavior.
    receipt = checked_receipt()
    if variant in ("failed", "error", "skipped", "unknown"):
        receipt["native"][variant] = 1
    if variant == "pending":
        receipt["pending_review"] = True
    if variant == "blocked":
        receipt["status"] = "blocked"
    if variant == "unconfirmed":
        receipt["scope_confirmed"] = False
    if variant == "gap":
        receipt["gaps"] = {"environment": 1}
    if variant == "reject":
        receipt["project_decision"] = "reject"
    labels = []
    host = types.ModuleType("swarmflow")
    host.log = host.phase = lambda text: None

    async def agent(prompt, label, phase, schema):
        labels.append(label)
        row = {
            "id": JOB,
            "sha256": receipt["sha256"],
            "verdict": "allow",
            "reason": "核对结果",
        }
        if label == "执行证据":
            if variant == "missing":
                return None
            if variant == "mismatch":
                row["id"] = "b" * 32
            if variant == "disagree":
                row["verdict"] = "reject"
        return json.dumps(row)

    async def parallel(calls):
        return await asyncio.gather(*(fn() for fn in calls))

    host.agent = agent
    host.parallel = parallel
    monkeypatch.setitem(sys.modules, "swarmflow", host)
    run = runpy.run_path(str(SWARM / "workflow.py"))["run"]
    result = asyncio.run(run(json.dumps(receipt)))
    assert sorted(labels) == sorted(["业务覆盖", "执行证据"])
    assert result["advisory_only"] is True
    assert result["recommendation"] == {"agree": "allow", "reject": "reject"}.get(
        variant, "inconclusive"
    )
    if variant in ("missing", "mismatch"):
        assert result["review"] == "incomplete"


def test_archive_dynamic_labels_and_invalid_counts():
    summary = runpy.run_path(str(CLIENT))["summary"]
    state = {
        "id": JOB,
        "status": "blocked",
        "decision": "untrusted_value",
        "project_decision": "untrusted_value",
        "acceptance": {"counts": {"untrusted_value": 4, "new": 3, "pass": 1}},
        "native": [{"report": {"tests": [{"status": "untrusted_value"}]}}],
        "stages": [{"name": "untrusted_value", "status": "untrusted_value"}],
        "gaps": [{"kind": "untrusted_value"}],
    }
    result = summary(state)
    assert "untrusted_value" not in json.dumps(result)
    assert result["decision"] == result["project_decision"] == "inconclusive"
    assert result["counts"] == {"other": 7, "pass": 1}
    assert result["native"] == result["gaps"] == {"other": 1}
    for value in (-1, True, 1.5, "2", ["untrusted_value"]):
        state["acceptance"]["counts"] = {"pass": value}
        with pytest.raises(ValueError):
            summary(state)


def test_strict_openjiuwen_workflow_no_free_text_from_receipt(tmp_path):
    runner = pytest.importorskip("openjiuwen.agent_teams.workflow.engine.runner")
    from openjiuwen.agent_teams.workflow.engine.backends.base import (
        AgentBackend,
        AgentResult,
    )

    class InspectPrompts(AgentBackend):
        def __init__(self):
            super().__init__()
            self.prompts = []

        async def run(self, prompt, opts, schema_json, *, call_key=None):
            self.prompts.append(prompt)
            return AgentResult(
                structured={
                    "id": JOB,
                    "sha256": "f" * 64,
                    "verdict": "allow",
                    "reason": "受控回调",
                }
            )

    async def execute():
        bad_inputs = [
            {"plan_checked": False},
            {"status": "interrupted"},
            {"status": "untrusted_value"},
            {"decision": "untrusted_value"},
            {"project_decision": "untrusted_value"},
            {"id": "x" * 32},
            {"sha256": "z" * 64},
            {"required": True},
            {"required": "untrusted_value"},
            {"blocked_checks": -1},
            {"counts": {"pass": True}},
            {"gaps": {"basis": "untrusted_value"}},
            {"native": {"passed": -1}},
            {"native": []},
            {"scoped_observations": []},
            {"scoped_observations": {"untrusted_value": {"matched": 1}}},
            {"scoped_observations": {"record_fields": {"matched": True}}},
            {"scoped_observations": {"member_read": {"verified": -1}}},
            *[
                {field: 1}
                for field in (
                    "manifest_checked",
                    "plan_checked",
                    "verified",
                    "scope_confirmed",
                    "complete",
                    "pending_review",
                    "snapshot_checked",
                    "expected_digest_checked",
                )
            ],
        ]
        cases = [
            *[(v, 0) for v in bad_inputs],
            ({"counts": {"pass": 1, "untrusted_value": 0}}, 2),
            ({"native": {"passed": 1, "untrusted_value": 1}}, 2),
            ({"gaps": {"untrusted_value": 2}}, 2),
            (
                {
                    "scoped_observations": {"server_table": {"untrusted_value": 1}},
                    "status": "blocked",
                },
                2,
            ),
        ]
        for i, (override, expected_calls) in enumerate(cases):
            backend = InspectPrompts()
            receipt = checked_receipt() | override
            result = await runner.run_workflow(
                str(SWARM / "workflow.py"),
                args=receipt,
                backend=backend,
                journal_path=str(tmp_path / f"journal-{i}.json"),
                strict=True,
            )
            assert result["recommendation"] == "inconclusive", override
            assert len(backend.prompts) == expected_calls, override
            if expected_calls:
                prompts = " ".join(backend.prompts)
                assert "untrusted_value" not in prompts and "other" in prompts
            else:
                assert result["review"] == "incomplete"

    asyncio.run(execute())
