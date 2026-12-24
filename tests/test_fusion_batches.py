"""No project-specific data, no model or network access for these boundary tests."""

import asyncio
from copy import deepcopy
import importlib.util
from pathlib import Path

import pytest
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.environments import django_deps
from yanzhen.acceptanything.journey import design_journeys
from yanzhen.acceptanything.native import checked_junit
from yanzhen.acceptanything.web_discovery import shared, local_path, Controls
from yanzhen.verifyagent.planning import ModelClient
from yanzhen.verifyagent.schema import Target, RunInput
from yanzhen.verifyagent import sessions, projects


def instance():
    return Target(
        name="临时隔离部署",
        base_url="http://127.0.0.1:8891/",
        environment="test",
        authorized=True,
        identities={"reader": {}, "writer": {}},
    )


def test_unbounded_plan_does_not_drop_middle_or_tail(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text(
        "Read the list of resources using the documented list endpoint."
    )
    scope = Scope(tmp_path)
    for i in range(205):
        scope.add(
            [scope.refs[0]],
            f"读取集合 {i} 后校验响应",
            [("读取", dict(id="get", kind="http_request", url=f"items/{i}"))],
            [(dict(source_type="response", pointer="/status"), 200, None)],
        )
    text, cat = scope.finish()
    assert len(text) > 16000
    planned = []

    async def generate(self, task, data, schema):
        cid = data["requirement"]
        if cid == "req-87":
            raise ValueError("invalid")
        assert len(data["operations"]) == 1
        return schema(
            title="验证读取",
            requirement=cid,
            steps=[data["operations"][0]["id"]],
            counterexample="请求失败",
        )

    monkeypatch.setattr(ModelClient, "complete", generate)
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8891")
    b = asyncio.run(
        design_journeys(
            text,
            cat,
            instance(),
            progress=lambda rows, total, usage: planned.append(len(rows)),
        )
    )
    ledger = b.discovery["batches"]
    assert len(b.contracts) == 204 and planned[-1] == 26
    assert [s for row in ledger for s in row["requirements"]] == [
        f"req-{i}" for i in range(1, 206)
    ]
    assert [s for row in ledger for s in row["unplanned"]] == ["req-87"]
    assert [s for row in ledger for s in row["planned"]] == [c.id for c in b.contracts]
    assert b.clarification_questions and b.contracts[-1].id == "req-205"
    RunInput(
        bundle_id=b.id,
        planner="manual",
        manual_actions_by_contract={
            str(i): [r.action] for i, r in enumerate(cat.operations)
        },
    )
    spec = importlib.util.spec_from_file_location(
        "review_fusion",
        Path(__file__).resolve().parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py",
    )
    review = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(review)
    plan = dict(
        batches=deepcopy(ledger),
        scenarios={c["contract"]["id"]: c for c in b.discovery["design"]["scenarios"]},
        target=dict(identities={}),
        automation=dict(environment={}),
    )
    frozen = b.model_dump()
    review.verify_batches(scope.report["cases"], plan, frozen)
    plan["batches"][4]["planned"].pop()
    with pytest.raises(ValueError):
        review.verify_batches(scope.report["cases"], plan, frozen)


def test_isolated_sessions_are_per_job_and_expire(monkeypatch):
    target = instance()
    monkeypatch.setattr(projects, "MANAGED_ORIGINS", {target.base_url.rstrip("/")})
    sessions.bind(target, {"reader": ["sessionid", "a"], "writer": {"sessionid": "b"}})
    try:
        assert sessions.cookies(target, "reader") == {"sessionid": "a"}
        assert sessions.cookies(target, "writer") == {"sessionid": "b"}
        assert not sessions.cookies(target, "anonymous")
        assert "sessionid" not in target.model_dump_json()
        with pytest.raises(ValueError):
            sessions.cookies(instance(), "reader")
        with pytest.raises(ValueError):
            sessions.cookies(
                target.model_copy(update={"base_url": "http://127.0.0.1:8892/"}),
                "writer",
            )
    finally:
        sessions.expire(target.id)
    with pytest.raises(ValueError):
        sessions.cookies(target, "reader")


def test_cross_role_requires_both_grants_and_same_space(tmp_path):
    async def page(actor, path):
        if path == "/":
            return '<a href="/spaces/demo/">Shared</a>'
        return '<button data-target="#create-task-modal">Create</button>'

    state = dict(
        roles=["owner", "reader", "writer", "manager"],
        space=dict(
            title="Shared",
            roles=dict(reader="Viewer", writer="Editor", manager="Manager"),
        ),
    )
    for words, expected in [
        ("Editors can:\n* create tasks", 0),
        (
            "Editors can:\n* create tasks\nViewers can:\n* view tasks\nManagers have the same permissions as Editors.\nManagers cannot create tasks.",
            1,
        ),
        (
            "Editors can:\n* create tasks\nViewers can:\n* view tasks\nManagers have the same permissions as Editors.",
            2,
        ),
        ("Editors can:\n* create tasks\n\nViewers can:\n* view tasks", 1),
    ]:
        (tmp_path / "README.md").write_text(words)
        scope = Scope(tmp_path)
        asyncio.run(shared(scope, state, page))
        assert len(scope.report["cases"]) == expected
    _, catalog = scope.finish()
    assert [
        op.action.actor for op in catalog.operations if op.action.kind == "navigate"
    ] == ["writer", "reader"]
    assert [probe.probe.actor for probe in catalog.checks] == ["writer", "reader"]
    assert (
        catalog.checks[0].probe.locator.value == catalog.checks[1].probe.locator.value
    )


@pytest.mark.parametrize(
    "bad",
    [
        "//example.org/",
        "/logout/",
        "/delete/",
        "/reset/",
        "/foo?op=delete",
        "../escape",
        "/folder/%2e%2e/",
    ],
)
def test_discovery_never_follows_unbound_links(bad):
    assert not local_path(bad)
    assert not Controls(f'<a href="{bad}">open</a>').links


def test_subtest_aggregate_retains_environment_errors():
    xml = b'<testsuite name="pytest" tests="6"><testcase name="one"/><testcase name="two"><error/></testcase><testcase name="three"><skipped/></testcase></testsuite>'
    tail = b"1 passed, 1 skipped, 1 error, 3 subtests passed in 3s"
    out = checked_junit(xml, b'{"passed":3}', tail, 1)
    assert [t["status"] for t in out["tests"]] == ["passed", "error", "skipped"]
    with pytest.raises(ValueError):
        checked_junit(xml, b'{"passed":3}', tail, 0)
    with pytest.raises(ValueError):
        checked_junit(xml, b'{"passed":3}', tail.replace(b"1 error", b"2 errors"), 1)


def test_dependency_references_stay_inside_snapshot(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r ../../outside.txt\n")
    with pytest.raises(ValueError):
        django_deps(tmp_path)
    (tmp_path / "requirements.txt").write_text(
        "library @ https://example.org/package.zip"
    )
    with pytest.raises(ValueError):
        django_deps(tmp_path)


def test_redirect_to_login_cannot_satisfy_staff_access(monkeypatch):
    import httpx
    from yanzhen.verifyagent.executor import ToolExecutor
    from yanzhen.verifyagent.security import TargetPolicy
    from yanzhen.verifyagent.schema import Run

    t = instance()
    monkeypatch.setattr(projects, "MANAGED_ORIGINS", {t.base_url.rstrip("/")})
    sessions.bind(
        t, {"writer": ["sid", "writer-cookie"], "reader": ["sid", "reader-cookie"]}
    )

    async def check():
        tool = ToolExecutor(
            t,
            Run(bundle_id="a", target_id=t.id, contract_digest="x", planner="manual"),
            TargetPolicy(t),
        )
        tool.bindings = True

        def respond(r):
            return (
                httpx.Response(302, headers={"location": "/login/"})
                if r.url.path != "/login/"
                else httpx.Response(200)
            )

        tool.clients["reader"] = httpx.AsyncClient(
            transport=httpx.MockTransport(respond)
        )
        try:
            res = await tool.request("reader", "GET", "management/records/")
            assert res["status"] == 302
        finally:
            await tool.close()

    try:
        asyncio.run(check())
    finally:
        sessions.expire(t.id)


def test_documented_access_needs_a_positive_grant(tmp_path):
    from yanzhen.acceptanything.web_discovery import role_area

    for words, ok in [
        ("Staff have access to all pages in the management area.", True),
        ("Staff can access every page in the management area.", True),
        ("Staff do not have access to all pages in the management area.", False),
        (
            "Only staff with permission have access to all pages in the management area.",
            False,
        ),
    ]:
        (tmp_path / "README.md").write_text(
            words + "\nhttp://localhost:8080/management/"
        )
        assert bool(role_area(Scope(tmp_path))) == ok


def test_case_timeout_cannot_abort_other_batches(tmp_path, monkeypatch):
    from yanzhen import store
    from yanzhen.acceptanything.journey import compile_journeys, JourneyPlan
    from yanzhen.verifyagent import engine, repository
    from yanzhen.verifyagent.schema import Run
    from yanzhen.verifyagent.executor import ToolExecutor

    target = instance().model_copy(update={"identities": {}})
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", target.base_url)
    (tmp_path / "README.md").write_text(
        "Service must accept new jobs and acknowledge creation."
    )
    scope = Scope(tmp_path)
    for i in range(3):
        scope.add(
            [scope.refs[0]],
            f"提交任务 {i}",
            [
                (
                    "提交",
                    dict(
                        id="write", kind="http_request", url=f"items/{i}", method="POST"
                    ),
                )
            ],
            [(dict(source_type="response", pointer="/status"), 201, None)],
        )
    text, cat = scope.finish()
    rows = scope.report["cases"]
    b = compile_journeys(
        text,
        cat,
        target,
        JourneyPlan(
            cases=[
                dict(
                    title=r["goal"],
                    requirement=r["id"],
                    steps=r["steps"],
                    counterexample="错误响应",
                )
                for r in rows
            ]
        ),
    )
    b.discovery["batches"] = [
        dict(number=1, planned=["req-1", "req-2"]),
        dict(number=2, planned=["req-3"]),
    ]
    b.frozen = True
    b.digest = b.calculate_digest()
    repository.save_target(target)
    repository.save_bundle(b)
    run = Run(
        bundle_id=b.id, target_id=target.id, contract_digest=b.digest, planner="manual"
    )
    store.write_json(
        repository.path("runs", run.id) / "contract.json", b.model_dump(mode="json")
    )
    sends = []

    async def send(self, actor, method, url, body):
        sends.append(url)
        if url == "items/1":
            await asyncio.sleep(2)
        return {
            "status": 201,
            "url": self.policy.validate(url),
            "body": {},
            "method": method,
        }

    async def approve(run, action):
        return True

    monkeypatch.setattr(ToolExecutor, "request", send)
    req = RunInput(
        bundle_id=b.id,
        planner="manual",
        manual_actions_by_contract={
            r["id"]: [op.action] for r, op in zip(rows, cat.operations)
        },
    )
    asyncio.run(
        engine.execute(run, req.model_copy(update={"max_seconds": 0.25}), approve)
    )
    assert run.status == "completed", run.error
    assert [r["verdict"] for r in run.results] == ["pass", "blocked", "pass"]
    assert sends == ["items/0", "items/1", "items/2"]
    assert [e["number"] for e in run.events if e["phase"] == "batch"] == [1, 2]


def test_archived_browser_block_is_not_success_or_hash_corruption():
    import runpy

    check = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )["blocked_prefix"]
    t = dict(ok=False, error={"message": "policy denied"})
    result = dict(verdict="blocked", reason="policy denied")
    args = [
        ["open"],
        ["open", "reload"],
        [t],
        result,
        {"state": "blocked"},
        "inconclusive",
    ]
    assert check(*args)
    for index, change in [
        (0, ["reload"]),
        (2, [t, dict(ok=True)]),
        (3, dict(result, verdict="pass")),
        (4, {"state": "verified"}),
        (5, "allow"),
        (5, "reject"),
    ]:
        bad = list(args)
        bad[index] = change
        with pytest.raises(ValueError):
            check(*bad)
