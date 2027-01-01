"""Offline protocol and negative tests. No hosted inference or external Git."""

import asyncio
from copy import deepcopy
from importlib.util import find_spec
import os
import shutil
import json
import zipfile

import pytest
from yanzhen.acceptanything import bridge, gates, remote, workflow, native
from yanzhen.acceptanything.api import Fusion
from yanzhen.acceptanything.design import Proposal
from yanzhen.acceptanything.formats import junit
from yanzhen.verifyagent.openbmb import extract

URL = "http://127.0.0.1:8771/app/healthy/"


def context():
    obs = {
        "elements": [
            {
                "tag": "input",
                "locator": {"by": "label", "value": "联系人"},
                "private": "omit",
            },
            {
                "tag": "button",
                "locator": {"by": "role", "role": "button", "value": "提交"},
            },
            {
                "tag": "div",
                "role": "status",
                "locator": {"by": "testid", "value": "message"},
            },
            {"tag": "div", "locator": {"by": "testid", "value": "name"}},
        ],
        "text": "never send page dump",
    }
    ctx = Proposal.context(
        "输入张三，提交后提示已登记，刷新后联系人和接口读数仍为张三。", obs
    )
    assert "omit" not in str(ctx) and "page dump" not in str(ctx)
    ctx["api"] = [
        {"body": {"paths": {"name": "api/contact", "invoice": "api/invoice"}}}
    ]
    return ctx


def case():
    return dict(
        title="联系人登记",
        counterexample="回执成功但联系人丢失",
        steps=[
            dict(kind="fill", control="C1", value="张三"),
            dict(kind="click", control="C2"),
            dict(kind="reload"),
        ],
        checks=[
            dict(
                source="dom_text", control="C3", expected="已登记", requirement="req-1"
            ),
            dict(source="dom_text", control="C4", expected="张三", requirement="req-1"),
            dict(
                source="http_json",
                url="api/contact",
                pointer="/name",
                expected="张三",
                requirement="req-1",
            ),
        ],
    )


def test_closed_plan_binds_checkpoint_and_deduplicates():
    item = case()
    item["checks"].append(deepcopy(item["checks"][-1]))
    scenario = Proposal(cases=[item]).compile(context()).scenarios[0]
    probes = scenario.contract.probes
    assert len(probes) == 3
    assert probes[0].after_action_id == "s2" and probes[0].phase == "checkpoint"
    assert (
        probes[1].phase == probes[2].phase == "after" and probes[2].pointer == "/name"
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["steps"].insert(2, dict(kind="click", control="C2")),
        lambda c: c["steps"][1].update(control="C3"),
        lambda c: c["steps"][0].update(control="C99"),
        lambda c: c["checks"][0].update(expected="不存在"),
        lambda c: c["checks"][0].update(after=3),
        lambda c: c["checks"][1].update(requirement="req-10"),
        lambda c: c["checks"][2].update(pointer=""),
        lambda c: c["checks"][2].update(method="POST"),
        lambda c: c["checks"].pop(),
        lambda c: c["steps"].pop(),
        lambda c: c.update(shell="never"),
    ],
)
def test_invalid_proposal_is_not_executable(change):
    item = case()
    change(item)
    with pytest.raises(ValueError):
        Proposal(cases=[item]).compile(context())


def test_openbmb_requires_final_event():
    assert extract("complete", json.dumps(["```json\n{}\n```"])) == "{}"
    for kind, data in [
        ("error", "[]"),
        ("complete", '["Error: overloaded"]'),
        ("complete", "[1]"),
        ("generating", '["{}"]'),
    ]:
        with pytest.raises(ValueError):
            extract(kind, data)


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b",
        "https://user@github.com/a/b",
        "https://github.com/a/b/tree/main",
        "https://gitlab.com/a/b?branch=y",
    ],
)
def test_invalid_repo_rejected(url):
    with pytest.raises(ValueError):
        remote.address(url)


def test_ref_selection():
    assert remote.address("https://gitlab.com/a/b/c.git")["provider"] == "gitlab"
    assert remote.reference("branch", "feature/v2") == "feature/v2"
    assert remote.reference("commit", "A" * 40) == "a" * 40
    for kind, ref in [("branch", "--help"), ("branch", "a/.."), ("commit", "1234567")]:
        with pytest.raises(ValueError):
            remote.reference(kind, ref)


def test_junit_rejects_empty_and_bad_counts():
    for raw in [
        b"<testsuite/>",
        b'<testsuite tests="2"><testcase name="x"/></testsuite>',
    ]:
        with pytest.raises(ValueError):
            junit(raw)
    assert (
        junit(b'<testsuite><testcase name="x"><error/></testcase></testsuite>')[
            "tests"
        ][0]["status"]
        == "error"
    )


@pytest.fixture
def job(monkeypatch):
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8771")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    sub = workflow.Submission(
        mode="sample",
        url=URL,
        requirements=workflow.SAVE_REQUIREMENT,
        value="张三",
        authorized=True,
        isolated=True,
    )
    return workflow.Job(sub, None)


def test_restart_does_not_autoresume(job):
    Fusion(None).recover()
    assert workflow.load(job.identifier)["status"] == "interrupted"


def test_stale_approval_and_duplicate_approval(job):
    job.state.update(status="review", digest="a" * 64)
    receipt = workflow.Approval(digest="b" * 64, reviewer="甲", approved=True)
    with pytest.raises(ValueError):
        job.approve(receipt)
    receipt.digest = "a" * 64
    with pytest.raises(ValueError):
        job.approve(receipt.model_copy(update={"replay": True}))
    job.approve(receipt)
    with pytest.raises(ValueError):
        job.approve(receipt)


def test_unanswered_question_keeps_executable_scope_but_blocks_release(
    job, monkeypatch
):
    sample, _ = workflow.sample_plan(job.req, job.target)
    scenario = Proposal(cases=[case()], questions=["需要导出哪种格式？"]).compile(
        context()
    )
    sample.discovery = {"design": scenario.model_dump(mode="json")}
    sample.contracts = [scenario.scenarios[0].contract]
    sample.requirements = context()["requirements"]["req-1"]
    sample.clarification_questions = scenario.clarification_questions

    async def fake(*args, **kw):
        return sample

    monkeypatch.setattr(workflow, "draft", fake)
    job.req.mode = "cloud"
    asyncio.run(job.design())
    job.prepare_review()
    assert job.state["gaps"][0]["kind"] == "clarification"
    assert job.state["plan"]["open_questions"] == ["需要导出哪种格式？"]
    job.receipt = dict(
        approved=True, digest=job.state["digest"], reviewer="case-review"
    )
    asyncio.run(job.confirm())
    assert job.bundle.frozen and job.bundle.contracts


@pytest.mark.skipif(not find_spec("openjiuwen"), reason="requires optional SDK")
def test_actual_openjiuwen_pause_and_refusal(job):
    async def run():
        task = asyncio.create_task(job.work())
        for _ in range(300):
            if task.done() or job.state["status"] == "review":
                break
            await asyncio.sleep(0.05)
        assert job.state["workflow_state"] == "INPUT_REQUIRED"
        job.approve(
            workflow.Approval(
                digest=job.state["digest"], reviewer="审阅", approved=False
            )
        )
        await asyncio.wait_for(task, 5)
        assert job.state["status"] == "cancelled"
        assert not job.state.get("run_id")

    asyncio.run(run())


def test_broken_archive_rejected(tmp_path):
    p = tmp_path / "bad.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(
            "manifest.json",
            json.dumps(dict(files={"a": dict(size=1, sha256=bridge.sha(b"a"))})),
        )
        z.writestr("a", b"b")
    with pytest.raises(ValueError, match="哈希"):
        bridge.read_archive(p)


@pytest.mark.parametrize(
    "failed,complete,ready,expected",
    [
        (0, True, True, "allow"),
        (1, True, True, "reject"),
        (0, False, True, "inconclusive"),
        (0, True, False, "inconclusive"),
    ],
)
def test_real_opa_requires_complete_scope(tmp_path, failed, complete, ready, expected):
    binary = shutil.which(os.getenv("YZ_OPA_BIN", "opa"))
    if not binary:
        pytest.skip("requires opa")
    tasks = [
        dict(
            id="web-test",
            state="completed",
            report=dict(complete=complete, metrics={"tests.failed": failed}),
        )
    ]
    rules = gates.evaluate(
        [dict(id="all", kind="metric", tasks=["web-test"], metric="tests.failed")],
        tasks,
    )
    assert (
        gates.opa_decide(
            dict(
                tasks=tasks,
                rules=rules,
                integrity=True,
                recipe_complete=ready,
                contract_ready=ready,
            ),
            tmp_path,
            binary,
        )
        == expected
    )


def test_local_stack_detection_and_unavailable_image(monkeypatch, tmp_path):
    monkeypatch.setenv("YZ_PROJECT_ALLOWED_ROOTS", str(tmp_path))
    proj = tmp_path / "project"
    proj.mkdir()
    (proj / "package.json").write_text('{"scripts":{"build":"test"}}')
    (proj / "example.test.js").write_text("ok")
    (proj / "test_first.py").write_text("def test_first(): pass")
    (proj / ".env").write_text("EXCLUDED")

    class Missing:
        stdout = b""

    monkeypatch.setattr(native, "docker", lambda *args, **kw: Missing())
    data = native.intake(str(proj), "branch", "", tmp_path)
    assert data["files"] == 3 and set(data["runners"]) == {
        "pytest",
        "node",
        "npm-build",
    }
    with pytest.raises(ValueError, match="缺少隔离镜像"):
        native.execute(data, "node")


@pytest.mark.parametrize("route", ["api/invoice", "api/undeclared", "/api/contact"])
def test_reads_must_be_grounded(route):
    item = case()
    item["checks"][-1]["url"] = route
    with pytest.raises(ValueError):
        Proposal(cases=[item]).compile(context())
