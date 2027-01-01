"""Regression tests for mixed repositories and cross-step evidence. All data is synthetic."""

import asyncio
from types import SimpleNamespace

import httpx
import pytest

from yanzhen.acceptanything import native, remote
from yanzhen.acceptanything.journey import (
    Catalog,
    JourneyPlan,
    compile_journeys,
    design_journeys,
)
from yanzhen.verifyagent.bindings import materialize
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.openbmb import connect
from yanzhen.verifyagent.oracle import number_equal, same
from yanzhen.verifyagent.schema import Action, Probe, Run, Target
from yanzhen.verifyagent.security import TargetPolicy


@pytest.fixture
def target(monkeypatch):
    origin = "http://127.0.0.1:8891"
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", origin)
    return Target(
        name="review", base_url=origin + "/", environment="test", authorized=True
    )


def test_mixed(tmp_path, monkeypatch):
    monkeypatch.setenv("YZ_PROJECT_ALLOWED_ROOTS", str(tmp_path))
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath=["src"]'
    )
    (root / "test_a.py").write_text(
        "import pytest\n@pytest.mark.asyncio\nasync def test_x(): pass"
    )
    for name in ("client", "nested/tools"):
        folder = root / name
        folder.mkdir(parents=True)
        (folder / "package.json").write_text('{"scripts":{"build":"tsc"}}')
    monkeypatch.setattr(
        native, "docker", lambda *a, **k: SimpleNamespace(stdout=b"", returncode=1)
    )
    data = native.intake(str(root), "branch", "", tmp_path)
    assert "Node.js / 前端" in data["stacks"]
    assert set(data["workdirs"].values()) == {"client", "nested/tools"}
    assert len(data["runners"]) == 3
    assert data["pytest_options"] == ["-p", "pytest_asyncio.plugin"]


def test_ordered_declarations():
    assert (
        native.python_manifest(
            b'[project]\ndependencies=["x"]\n[project.optional-dependencies]\ntest=["x"]'
        )
        == b"x\npytest-asyncio\npytest\n"
    )


def test_transport(monkeypatch):
    calls = []

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) < 2:
            raise remote.TransportInterrupted("connect")
        return "ok"

    monkeypatch.setattr(remote, "_git", flaky)
    monkeypatch.setattr(remote.time, "sleep", lambda t: None)
    assert remote.git(["fetch"]) == "ok" and len(calls) == 2


def test_accepted_request_timeout_no_resubmit():
    calls = []

    async def send(*a, **k):
        calls.append(1)
        raise httpx.ReadTimeout("uncertain")

    with pytest.raises(httpx.ReadTimeout):
        asyncio.run(
            connect(SimpleNamespace(request=send), "POST", "https://example.invalid")
        )
    assert len(calls) == 1


@pytest.mark.parametrize(
    "a,b,ok",
    [
        (90, 90.0, True),
        (90, 90.01, False),
        (1, True, False),
        ("90", 90, False),
        (float("inf"), float("inf"), False),
        (2**60 + 1, float(2**60), False),
    ],
)
def test_numeric(a, b, ok):
    assert number_equal(a, b) is ok
    assert not same(90, 90.0)


def trace(value):
    return [
        dict(
            contract_id="one",
            action=dict(id="new", actor="anonymous", kind="http_request"),
            ok=True,
            observed_value=dict(status=201, body={"list": [{"key": value}]}),
        )
    ]


@pytest.mark.parametrize(
    "value",
    ["..", "/url", "foo?x", "[REDACTED]", True, None, {}, ["x"], "%2f", "host:80"],
)
def test_unusable_binding(value):
    with pytest.raises(ValueError):
        materialize("docs/{{new:/list/0/key}}", trace(value), "one", "anonymous")


def test_provenance():
    path = "docs/{{new:/list/0/key}}"
    rows = trace("a-7")
    assert materialize(path, rows, "one", "anonymous") == "docs/a-7"
    for c, a in [("else", "anonymous"), ("one", "other")]:
        with pytest.raises(ValueError):
            materialize(path, rows, c, a)
    rows[0]["observed_value"]["status"] = 400
    with pytest.raises(ValueError):
        materialize(path, rows, "one", "anonymous")


def sample():
    return Catalog.model_validate(
        dict(
            operations=[
                dict(
                    label="提交",
                    action=dict(
                        id="new",
                        kind="http_request",
                        method="POST",
                        url="docs",
                        json_body={"title": "internal"},
                    ),
                ),
                dict(
                    label="确认",
                    intent="确认",
                    action=dict(
                        id="commit",
                        kind="http_request",
                        method="POST",
                        url="docs/{{new:/id}}/commit",
                        depends_on=["new"],
                    ),
                ),
            ],
            checks=[
                dict(
                    probe=dict(
                        id="count", source_type="response", pointer="/body/count"
                    ),
                    criterion="成功",
                    expected=5,
                )
            ],
        )
    )


def test_compile_and_reject_mutations(target):
    answer = JourneyPlan(
        cases=[
            dict(
                requirement="req-1",
                title="提交确认",
                steps=["new", "commit"],
                counterexample="未保存",
            )
        ]
    )
    catalog = sample()
    text = "提交并确认成功。"
    bundle = compile_journeys(text, catalog, target, answer)
    assert bundle.contracts[0].postconditions[0].op == "number_eq"
    catalog.operations[-1].action.url = "docs/{{other:/id}}/commit"
    with pytest.raises(ValueError):
        compile_journeys(text, catalog, target, answer)
    answer.cases[0].steps = ["commit"]
    with pytest.raises(ValueError):
        compile_journeys(text, catalog, target, answer)


def test_partial_plan(target, monkeypatch):
    from yanzhen.verifyagent.planning import ModelClient

    async def complete(self, task, data, schema):
        assert "internal" not in str(data)
        return schema(
            requirement=data["requirement"],
            steps=["new", "commit"],
            title="确认提交",
            counterexample="丢失提交",
        )

    monkeypatch.setattr(ModelClient, "complete", complete)
    plan = asyncio.run(
        design_journeys("缺少依据。\n提交并确认成功。", sample(), target)
    )
    assert len(plan.contracts) == 1 and plan.contracts[0].id == "req-2"
    assert plan.clarification_questions[0].startswith("req-1")


def test_http_failure_vs_tool_failure(target):
    async def run_test():
        run = Run(
            bundle_id="demo",
            target_id=target.id,
            contract_digest="abc",
            planner="manual",
        )
        tool = ToolExecutor(target, run, TargetPolicy(target))
        tool.current_contract = "one"
        tool.bindings = True
        tool.response_terminal = "fetch"

        async def request(*args):
            return {
                "url": "http://127.0.0.1:8891/docs",
                "status": 500,
                "body": {"count": 5},
                "method": "GET",
            }

        tool.request = request
        a = Action(id="fetch", kind="http_request", url="docs")
        assert (await tool.act(a))["ok"]
        p = Probe(id="field", source_type="response", pointer="/body/count")
        proof = await tool.probe(p)
        assert proof.provenance["ok"] and proof.observed_value == {"HTTP": 500}
        run.evidence[0].observed_value["status"] = 200
        assert not (await tool.probe(p)).provenance["ok"]
        assert not (await tool.act(a.model_copy(update={"id": "precondition"})))["ok"]
        await tool.close()

    asyncio.run(run_test())


def test_spa_waits_for_this_actions_requests_and_fresh_row(target, monkeypatch):
    from yanzhen.verifyagent import executor

    async def run_test():
        run = Run(
            bundle_id="demo",
            target_id=target.id,
            contract_digest="abc",
            planner="manual",
        )
        tool = ToolExecutor(target, run, TargetPolicy(target))
        tool.inflight.add("initial")
        tool.ui_checkpoints = {"click": [(SimpleNamespace(by="text"), True)]}
        action = SimpleNamespace(id="click", actor="anonymous", timeout_ms=3000)
        clock = SimpleNamespace(now=0.0)
        queried = []

        async def sleep(delta):
            clock.now += delta
            if clock.now > 0.5:
                tool.inflight.discard("initial")

        async def visible():
            queried.append(clock.now)
            return clock.now >= 0.8

        monkeypatch.setattr(
            executor, "time", SimpleNamespace(monotonic=lambda: clock.now)
        )
        monkeypatch.setattr(executor, "asyncio", SimpleNamespace(sleep=sleep))
        monkeypatch.setattr(
            executor, "locate", lambda *_: SimpleNamespace(is_visible=visible)
        )
        await tool.settle(None, action)
        assert 0.5 < queried[0] < 0.8 <= queried[-1]
        tool.inflight.add("stalled")
        with pytest.raises(TimeoutError):
            await tool.settle(None, action)
        await tool.close()

    asyncio.run(run_test())


def test_interrupted_archive_cannot_claim_release(tmp_path):
    import hashlib
    import json
    import runpy
    import zipfile
    from pathlib import Path

    review = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )["review"]
    path = tmp_path / "export.zip"
    for decision in ("inconclusive", "allow", "reject"):
        data = json.dumps(
            dict(id="task", status="blocked", decision=decision, integrity=False)
        ).encode()
        manifest = dict(
            format_version="fusion-v1",
            id="task",
            digest=None,
            files={
                "workflow.json": dict(
                    size=len(data), sha256=hashlib.sha256(data).hexdigest()
                )
            },
        )
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("manifest.json", json.dumps(manifest))
            z.writestr("workflow.json", data)
        if decision == "inconclusive":
            result = review(path)
            assert not result["verified"] and result["decision"] == "inconclusive"
        else:
            with pytest.raises(ValueError, match="中断状态"):
                review(path)
