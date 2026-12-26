"""Cross-lane ordering, failed tool feedback, selection binding and stale receipts."""

import asyncio
import copy
import runpy
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import blueprints, exploration, recovery, workflow
from yanzhen.verifyagent import projects, planning
from yanzhen.verifyagent.schema import digest


def review():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


@pytest.mark.parametrize("interrupt", [True, False])
def test_design_works_while_waiting_for_host(tmp_path, monkeypatch, interrupt):
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    monkeypatch.setattr(workflow, "save", lambda s: None)
    monkeypatch.setattr(projects, "folder", lambda _: tmp_path)
    (tmp_path / "source").mkdir()
    (tmp_path / "source" / "README.md").write_text(
        "A reader can find a published record."
    )
    job = workflow.Job(
        workflow.Submission(
            repository="https://github.com/owner/repository", authorized=True
        ),
        None,
    )
    monkeypatch.setattr(
        workflow.native,
        "intake",
        lambda *args: dict(
            id="a" * 32, files=1, source_sha256="d" * 64, provenance={}, runners={}
        ),
    )
    planned = asyncio.Event()
    seen = []

    async def hold():
        await asyncio.wait_for(planned.wait(), 2)
        seen.append("lease")

    async def interpret(scope, client, save, **kwargs):
        assert kwargs == {"previous": {}}
        seen.append("read")
        client.calls.append({"task": "interpret_requirements"})
        scope.report["reading"] = [{"state": "read"}]

    async def plan(scope, client, save):
        client.calls.append({"task": "business_outline"})
        scope.report["blueprints"] = [{"id": "draft"}]
        seen.append("draft")
        planned.set()

    async def broken(sb, client, thread, save):
        assert not client.calls
        sb.info["recovery"] = [{"call": 1}]
        client.calls.append({"task": "restore_environment"})
        sb.origin = "http://127.0.0.1:44123"
        projects.MANAGED_ORIGINS.add(sb.origin)
        sb.info["ready"] = {"status": 200}
        if interrupt:
            client.calls[-1].update(outcome="unknown", status="error")
            asyncio.current_task().get_loop().call_soon(root.cancel)
            await asyncio.sleep(60)
        raise ValueError("missing provider")

    monkeypatch.setattr(job, "acquire_host", hold)
    monkeypatch.setattr(exploration, "interpret", interpret)
    monkeypatch.setattr(blueprints, "plan", plan)
    monkeypatch.setattr(recovery, "restore", broken)
    root = None

    async def intake():
        nonlocal root
        root = asyncio.current_task()
        await job.intake()

    try:
        if interrupt:
            with pytest.raises(asyncio.CancelledError):
                asyncio.run(intake())
            assert job.state["model"]["calls"][2]["outcome"] == "unknown"
            assert job.state["automation"]["environment"]["recovery"][0]["call"] == 3
            assert (
                job.state["automation"]["preparation"]["environment"]["state"]
                == "interrupted"
            )
            assert "environment_model" not in job.state
            return
        asyncio.run(intake())
        assert job.sandbox.origin not in projects.MANAGED_ORIGINS
        asyncio.run(job.design())
        a = job.state["automation"]
        assert seen == ["read", "draft", "lease"]
        assert a["environment"]["recovery"][0]["call"] == 3
        assert a["preparation"]["requirements"]["state"] == "completed"
        assert a["preparation"]["environment"]["state"] == "blocked"
        assert a["discovery"]["blueprints"] and not job.bundle
        assert any("1 条测试草案" in item["reason"] for item in job.state["gaps"])
        assert job.state["project_decision"] == "inconclusive"
        assert "environment_model" not in job.state
    finally:
        job.sandbox.close()


def test_separate_clients_merge_in_reference_order():
    main = planning.ModelClient("openjiuwen", max_calls=3)
    env = planning.ModelClient("openjiuwen", max_calls=2)
    main.calls = [dict(task="a"), dict(task="b")]
    env.calls = [dict(task="assemble_environment"), dict(task="restore_environment")]
    info = {"assembly": {"call": 1}, "recovery": [{"call": 2}]}
    workflow.join_deployment_calls(main, env, info)
    assert info == {"assembly": {"call": 3}, "recovery": [{"call": 4}]}
    assert main.max_calls == 5
    assert main.calls[2]["task"] == "assemble_environment"


def test_inspect_then_replan_from_new_candidates(tmp_path, monkeypatch):
    snapshot = "a" * 64

    def fail():
        raise ValueError("no service")

    sb = NS(
        root=tmp_path,
        info={"snapshot": snapshot, "services": []},
        services={},
        networks=[],
        primary=None,
        prepare=fail,
        liveness=lambda: [],
        diagnostics=lambda: [],
    )
    (tmp_path / "go.mod").write_text("module test")
    executed = []
    receipts = []
    model = NS(calls=[], max_calls=0)

    async def decide(task, request, schema):
        if not model.calls:
            n = next(k for k, v in request["options"].items() if v["kind"] == "inspect")
        else:
            assert (
                request["observed"]["inspections"][0]["facts"]["file_counts"]["go.mod"]
                == 1
            )
            assert len(request["options"]) == 1
            n = "1"
        leaf = dict(
            index=len(model.calls),
            status="completed",
            request_sent=True,
            input_digest=digest(request),
        )
        value = schema(choice=int(n), purpose="根据现场检查下一步")
        model.calls.append(
            dict(
                task=task,
                runtime={"framework": "openjiuwen"},
                underlying_call=leaf,
                input_digest=digest(request),
                status="completed",
            )
        )
        receipts.append(
            dict(metadata=leaf, unvalidated_model_candidate=value.model_dump())
        )
        return value

    def retry(sb, option):
        executed.append(option["kind"])
        if len(executed) == 1:
            raise ValueError("first deploy failed")
        sb.info["ready"] = {"status": 200}
        sb.info["recovered"] = dict(kind=option["kind"], parity="unverified")

    async def thread(fn, *args):
        return fn(*args)

    model.complete = decide
    monkeypatch.setattr(recovery, "retry", retry)
    monkeypatch.setattr(
        recovery,
        "alternatives",
        lambda sb: [{"kind": "first"}] + ([{"kind": "second"}] if executed else []),
    )
    asyncio.run(recovery.restore(sb, model, thread, lambda: None))
    assert executed == ["first", "second"]
    assert [r["state"] for r in sb.info["recovery"]] == ["observed", "blocked", "ready"]
    state = dict(model=dict(calls=model.calls), design_review=receipts)
    plan = dict(
        project=dict(source_sha256=snapshot),
        automation=dict(environment=sb.info, preparation={}),
    )
    verify = review()["verify_recovery"]
    verify(state, plan)
    unknown = copy.deepcopy(state)
    unknown["model"]["calls"][0]["underlying_call"]["outcome"] = "unknown"
    with pytest.raises(ValueError):
        verify(unknown, plan)
    swap = copy.deepcopy(plan)
    row = swap["automation"]["environment"]["recovery"][-1]
    row["options"][0]["kind"] = "unseen"
    row["binding"] = digest([row["observed"], row["options"]])
    row["input_digest"] = digest(
        {
            "instruction": row["instruction"],
            "observed": row["observed"],
            "options": {"1": row["options"][0]},
        }
    )
    swap["automation"]["environment"]["recovered"]["kind"] = "unseen"
    with pytest.raises(ValueError, match="模型请求"):
        verify(state, swap)
    for attr in ("selected", "result", "observed"):
        changed = copy.deepcopy(plan)
        history = changed["automation"]["environment"]["recovery"]
        if attr == "selected":
            history[0]["options"][1]["topic"] = "processes"
        elif attr == "result":
            history[0]["result"]["facts"]["file_counts"]["go.mod"] = 2
        else:
            row = history[-1]
            row["observed"]["inspections"] = []
            row["binding"] = digest([row["observed"], row["options"]])
        with pytest.raises(ValueError):
            verify(state, changed)


def test_scenarios_under_development_docs_keep_conditions_and_outcomes(tmp_path):
    from yanzhen.acceptanything import discovery, obligations

    path = tmp_path / "engineering/docs/user-flows.md"
    path.parent.mkdir(parents=True)
    path.write_text(
        "# Acceptance scenarios\n\n"
        "## Trial A\n\n- Given a pending request\n\nThen the item is visible.\n\n"
        "## Trial B\n\n- Given a withdrawn request\n\nThen access is denied.\n"
    )
    scope = discovery.Scope(tmp_path)
    obligations.register(scope, [])
    groups = list(exploration.blocks(scope))
    assert len(groups) == 2
    assert [row["line"] for row in groups] == [3, 9]
    for item in groups:
        assert "Given" in item["text"] and "Then" in item["text"]
        assert (
            path.read_text().splitlines()[item["line"] - 1]
            == item["text"].splitlines()[0]
        )
    assert not any(x["required"] for x in scope.report["obligations"])


@pytest.mark.parametrize(
    "raw",
    [
        "# Cases\n- runner enabled\nExpected test result",
        "# Test scenario\n- uses a password\nThen access is denied.",
        "# Acceptance tests\n- use the pre-commit hook\nExpected success",
        "# User scenarios\n- user follows a link",
        "# User scenarios\n- visit the app\n```js\nThen results are visible.\n```",
    ],
)
def test_ambiguous_or_private_sections_are_not_promoted(raw):
    from yanzhen.acceptanything.document_cases import sections

    assert not list(sections(raw, exploration.safe))


def test_cancellation_wins_over_late_worker_failure():
    from threading import Event

    async def run():
        entered = asyncio.Event()
        release = Event()
        loop = asyncio.get_running_loop()

        def work():
            loop.call_soon_threadsafe(entered.set)
            release.wait(5)
            raise RuntimeError("worker failed after shutdown")

        waiter = asyncio.create_task(workflow.Job.thread(None, work))
        await entered.wait()
        waiter.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await waiter

    asyncio.run(run())


def test_recovery_does_not_reuse_previous_database_or_identity():
    old = dict(storage_profile={"backend": "postgresql"}, site_binding={"variable": "HOST"},
               identity_seed={"user": "synthetic"}, temporary_directories=["/tmp/cache"])
    sb = NS(info={**old, "dependencies": ["tool"]}, services={}, networks=["isolated"],
            sessions={"admin": "retired"}, origin=None)
    recovery.reset(sb)
    assert sb.info == {"retired_deployments": [old], "services": [], "dependencies": ["tool"]}
    assert not sb.sessions


def test_bad_optional_manifest_preserves_other_tools(tmp_path, monkeypatch):
    from yanzhen.acceptanything import environments, source_wheels

    sb = NS(root=tmp_path, info={"attempts": [{}], "dependencies": []},
            project={}, primary=None, ui=None, networks=[])
    monkeypatch.setattr(environments, "django_root", lambda root: root)

    def missing(root, records, runtime=True):
        if runtime:
            raise ValueError("unparseable")
        return [dict(kind="source_wheel", manifest="available")]

    monkeypatch.setattr(source_wheels, "missing", missing)
    monkeypatch.setattr(recovery, "staged_nodes", lambda _: [{"kind": "staged_node"}])
    assert [r["kind"] for r in recovery.alternatives(sb)] == ["source_wheel", "staged_node"]
    assert sb.info["discovery_errors"] == ["runtime_lock: ValueError"]


@pytest.mark.parametrize("restart", [True, False])
def test_preplan_cancellation_is_reviewable(monkeypatch, tmp_path, restart):
    from yanzhen.acceptanything.api import Fusion

    monkeypatch.setattr(workflow.store, "ARTIFACTS", tmp_path)
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    job = workflow.Job(workflow.Submission(repository="https://github.com/owner/repository", authorized=True), None)
    name = "d" * 32 + ".json"
    leaf = {"call_record": name, "status": "error", "outcome": "unknown"}
    receipt = {"metadata": leaf, "source": "no_candidate"}
    workflow.store.write_json(tmp_path / "verifyagent/model-calls" / name, receipt)
    job.state.update(stages=[{"name": "intake", "status": "running"}],
                     model={"calls": [{"underlying_call": leaf}]})
    workflow.save(job.state)

    async def interrupt():
        raise asyncio.CancelledError

    if restart:
        Fusion(None).recover()
    else:
        job.execute = interrupt
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(job.work())
    state = workflow.load(job.identifier, True)
    assert state["stages"][0]["status"] == state["status"] == "interrupted"
    assert state["design_review"] == [receipt]
    path = job.directory / "evidence.zip"
    assert review()["review"](path)["verified"] is False
    path.write_bytes(b"damaged")
    with pytest.raises(ValueError):
        workflow.load(job.identifier, True)


def test_unknown_recovery_still_requires_a_matching_leaf():
    unavailable = review()["unavailable_deployment"]
    leaf = dict(status="error", request_sent=True, outcome="unknown", call_record="a.json")
    call = dict(status="error", error_type="ModelUnavailable", underlying_call=leaf)
    row = dict(state="unavailable", error="ModelUnavailable")
    unavailable(call, row, [{"metadata": leaf}])
    for records in ([], [{"metadata": leaf}] * 2, [{"metadata": {**leaf, "request_sent": False}}]):
        with pytest.raises(ValueError):
            unavailable(call, row, records)
    with pytest.raises(ValueError):
        unavailable({**call, "status": "completed"}, row, [{"metadata": leaf}])
