import asyncio

import pytest

from yanzhen import store
from yanzhen.verifyagent import source_flow, source_runner
from yanzhen.verifyagent.projects import folder, save_project
from yanzhen.verifyagent.schema import digest


def prepare_review(request):
    async def build():
        service = source_flow.SourceRuns()
        try:
            return await service.prepare(request)
        finally:
            await service.close()
    pytest.importorskip("openjiuwen")
    return asyncio.run(build())


def new_plan(monkeypatch, body="ready", parent=None):
    project = save_project(
        {"app.py":b"from flask import Flask\napp=Flask(__name__)\n"},
        "zip", {},
    )
    monkeypatch.setattr(source_runner, "image_id", lambda: "sha256:" + "a" * 64)
    request = source_flow.PlanInput(
        project=project["id"], entry="app:app", parent=parent,
        contract={"requirement":"检查交付状态接口", "path":"/status", "status":200, "body":body},
    )
    return project, request


def test_job_claim_survives_worker_restart(monkeypatch):
    _, request = new_plan(monkeypatch)
    saved = prepare_review(request)
    identifier = saved["plan"]["id"]
    starts = []

    async def run_once(plan, *, armed):
        starts.append(plan["digest"])
        await asyncio.sleep(0)

    async def check():
        monkeypatch.setattr(source_flow, "execute", run_once)
        runs = source_flow.SourceRuns()
        assert runs.start(saved)["state"] == "running"
        assert runs.start(saved)["state"] == "running"
        await runs.close()
        # Execution had no durable result. Creating a new service must not start it again.
        restarted = source_flow.SourceRuns()
        assert restarted.start(saved)["state"] == "interrupted"
        assert starts == [saved["digest"]]

    asyncio.run(check())


def test_snapshot_change_after_review_blocks_copy(tmp_path, monkeypatch):
    project, request = new_plan(monkeypatch)
    saved = prepare_review(request)
    (folder(project["id"])/"source"/"app.py").write_bytes(b"# no longer the reviewed snapshot")
    with pytest.raises(ValueError, match="源码已变化"):
        source_flow.copy_snapshot(saved["plan"], tmp_path/"staged")


def test_retest_rejects_modified_contract_and_report_detects_new_hash(monkeypatch):
    _, request = new_plan(monkeypatch)
    saved = prepare_review(request)
    identifier = saved["plan"]["id"]
    directory = source_flow.record_dir(identifier)
    original = {"state":"completed", "plan_digest":saved["digest"], "business":"blocked", "decision":"blocked",
                "workflow_state":"COMPLETED", "workflow_review":{"confirmation_digest":saved["digest"], "resumed":True}}
    store.write_json(directory/"claimed"/"confirmation.json", {"digest":saved["digest"]})
    store.write_json(directory/"report.json", {"report":original, "digest":digest(original)})
    _, edited = new_plan(monkeypatch, body="changed", parent=identifier)
    with pytest.raises(ValueError, match="沿用原契约"):
        asyncio.run(source_flow.prepare(edited))
    store.write_json(directory/"report.json", {"report":{**original, "decision":"pass"}, "digest":digest(original)})
    with pytest.raises(ValueError, match="报告摘要"):
        source_flow.verified_report(identifier)


def test_mutation_changes_only_confirmed_routes_literal(tmp_path):
    path = tmp_path/"app.py"
    original = (
        'from flask import Flask\napp = Flask(__name__)\n'
        '@app.get("/other")\ndef other():\n    return "验真"\n\n'
        '@app.get("/status")\ndef status():\n    return "验真"  # only replace the literal\n'
    )
    path.write_text(original, encoding="utf-8", newline="\n")
    contract = {"path":"/status", "status":200, "body":"验真"}
    change = source_runner.mutate(tmp_path, "app:app", contract)
    expected = original.replace('return "验真"  #', "return " + ascii("验真 [counterexample]") + "  #")
    assert path.read_text(encoding="utf-8") == expected
    assert source_runner.challenge_state(
        {"status":500, "body_sha256":change["mutant_body_sha256"]}, contract, change,
    ) == "inconclusive"


def test_openjiuwen_restores_pending_review_and_branches_on_changed_source(monkeypatch):
    project, request = new_plan(monkeypatch)
    # Closing the preparation service releases the SDK's in-memory checkpoint.
    saved = prepare_review(request)
    identifier = saved["plan"]["id"]
    assert saved["review"]["state"] == "INPUT_REQUIRED"
    assert source_flow.verified_report(identifier)["state"] == "awaiting_confirmation"
    assert not (source_flow.record_dir(identifier)/"claimed").exists()
    (folder(project["id"])/"source"/"app.py").write_bytes(b"# changed since manual review")
    called = []
    monkeypatch.setattr(source_runner, "native", lambda *_: called.append("pytest"))
    monkeypatch.setattr(source_runner, "observe", lambda *_: called.append("business"))

    async def resume():
        service = source_flow.SourceRuns()
        assert service.start(saved)["state"] == "running"
        await service.close()
        return service.report(identifier)

    report = asyncio.run(resume())
    assert report["state"] == report["decision"] == "blocked", report
    assert report["workflow_state"] == "COMPLETED"
    assert report["workflow_review"]["checkpoint_recreated"] is True
    assert [e["stage"] for e in report["events"]] == ["confirm", "prepare", "report"]
    assert called == []
