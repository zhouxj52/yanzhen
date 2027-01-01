import asyncio
import json
import httpx
import pytest
from playwright.sync_api import sync_playwright
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything import obligations as o, exploration as e
from yanzhen.acceptanything.examples import examples
from yanzhen.acceptanything.workflow import Submission
from yanzhen.acceptanything.journey import compile_journeys, JourneyPlan
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.acceptanything.sandbox import asgi


def prepare(tmp_path, brief, monkeypatch):
    scope = Scope(tmp_path)
    baseline = o.external(brief)
    o.register(scope, baseline)
    o.literals(scope)
    o.attach(scope)
    text, cat = scope.finish()
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8891")
    target = Target(
        name="unit",
        base_url="http://127.0.0.1:8891/",
        authorized=True,
        environment="test",
    )
    cases = scope.report["cases"]
    plan = JourneyPlan(
        cases=[
            dict(
                requirement=c["id"],
                title="检查响应",
                steps=c["steps"],
                counterexample="状态码错误",
            )
            for c in cases
        ]
    )
    b = compile_journeys(text, cat, target, plan)
    o.qualify(b, scope)
    assert not any(i["cases"] for i in baseline)
    return scope.report, [dict(contract_id=c["id"], verdict="pass") for c in cases]


def test_missing_and_composite(tmp_path, monkeypatch):
    report, results = prepare(
        tmp_path,
        "[A] GET /ok returns 200; GET /other 返回 404\n[B] GET /a must return 201\n[C] 访客不能修改数据",
        monkeypatch,
    )
    assert len(results) == 3
    s = o.reconcile(report, results, True)
    assert s["required"] == 3 and s["counts"] == {"pass": 2, "unmapped": 1}
    assert o.project_decision("allow", s, True) == "inconclusive"
    assert o.reconcile(report, [], False)["counts"] == {"blocked": 2, "unmapped": 1}
    results[1]["verdict"] = "fail"
    assert (
        o.project_decision("inconclusive", o.reconcile(report, results, True), True)
        == "reject"
    )
    assert o.reconcile(report, results, False)["counts"].get("pass", 0) == 0


def test_scope_confirmation(tmp_path, monkeypatch):
    report, results = prepare(tmp_path, "[A] GET /ok returns 200", monkeypatch)
    ledger = o.reconcile(report, results, True)
    assert o.project_decision("allow", ledger, True) == "allow"
    assert o.project_decision("allow", ledger, False) == "inconclusive"
    assert o.project_decision("reject", ledger, True) == "reject"
    assert o.project_decision("inconclusive", ledger, True) == "inconclusive"
    assert o.external("[A] a")[0]["version"] != o.external("[A] b")[0]["version"]


@pytest.mark.parametrize("text", ["[A] a\n[A] b", "[A] ", "token=abcdef", ""])
def test_intake_rejects_invalid(text):
    with pytest.raises(ValueError):
        Submission(
            repository="https://github.com/org/project",
            authorized=True,
            brief=text,
            scope_confirmed=True,
        )


def test_conflicts(tmp_path, monkeypatch):
    report, results = prepare(
        tmp_path,
        "GET /ok returns 200\nGET /ok returns 404\nGET /delete returns 200\nGET /a returns 200 and data is stored",
        monkeypatch,
    )
    assert o.reconcile(report, results, True)["counts"] == {
        "unmapped": 2,
        "conflict": 2,
    }
    assert all(c["assertions"][0]["basis"] == "assumption" for c in report["cases"])


@pytest.mark.parametrize(
    "value,expected",
    [
        ("A document is private to its owner.\nAnyone with a link can read it.", True),
        ("The document is restricted to the owner or public via URL.", True),
        ("document 所有者可以用链接公开或设为私有", True),
        (
            "A document can be private to the owner or public via link.\n\nPublic link sharing for documents is no longer supported.",
            False,
        ),
    ],
)
def test_paragraph(tmp_path, value, expected):
    (tmp_path / "README.md").write_text(value)
    assert bool(o.share_reference(Scope(tmp_path), "documents")) == expected


def test_dom_counterfactual():
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        for prefix, href, qty, expected in [
            ("main", "/entry", True, True),
            ("main", "/other", True, False),
            ("main", "/entry", False, False),
            ("aside", "/entry", True, False),
        ]:
            page.set_content(
                f'<main><{prefix}><form method="post"><li><a href="{href}">Item</a>'
                + ("<input type=number>" if qty else "")
                + f'</li></form></{prefix}></main><aside><a href="/entry">Item</a></aside>'
            )
            assert page.locator('body:has(a[href="/entry"]:visible)').is_visible()
            assert page.locator(o.scoped_member("/entry")).is_visible() == expected
        browser.close()


def test_changed_frontier():
    calls = []

    class Planner:
        max_calls = 0

        async def complete(self, name, data, t):
            observed = data["observed"]
            if observed[-1]["status"] == 404:
                assert len(data["options"]) == 1
            return t(choice=1, purpose="改道")

    async def run():
        def respond(req):
            calls.append(req.url.path)
            assert not req.headers.get("cookie") and req.method == "GET"
            html = {
                "/": '<a href="/obsolete">Old</a><a href="/guide">Guide</a><a href="//example.org/a">No</a><a href="/delete">No</a>',
                "/guide": '<a href="/new">new</a><a href="/">loop</a>',
            }
            return httpx.Response(
                404 if req.url.path == "/obsolete" else 200,
                text=html.get(req.url.path, ""),
                headers={"content-type": "text/html", "set-cookie": "id=abc"},
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            journal = dict(steps=[])
            await e.navigate(
                client,
                "http://127.0.0.1:8891",
                Planner(),
                ["target"],
                journal,
                "plan",
                lambda: None,
            )
            assert journal["stop"] == "exhausted"
            assert [s["parent"] for s in journal["steps"]] == [
                "plan",
                *[digest(s) for s in journal["steps"][:-1]],
            ]
        return journal

    asyncio.run(run())
    assert calls == ["/", "/obsolete", "/guide", "/new"]


def test_evidence_semantic(tmp_path):
    scope = Scope(tmp_path)
    o.register(scope, o.external("所有者可编辑\n所有者不可编辑"))

    class Model:
        max_calls = 0

        async def complete(self, name, data, t):
            return t(
                claims=[
                    dict(
                        source=k,
                        quote=q,
                        role="所有者",
                        entity="文档",
                        action="编辑",
                        condition="通常",
                        effect="修改",
                        polarity=p,
                        counterexample="被拒绝",
                    )
                    for k, q, p in [
                        (1, "所有者可编辑", "allow"),
                        (2, "所有者不可编辑", "deny"),
                        (1, "没有来源", "allow"),
                    ]
                ]
            )

    assert len(asyncio.run(e.interpret(scope, Model()))) == 2
    assert scope.report["reading"][0]["rejected"] == 1
    assert all(i["conflict"] for i in scope.report["obligations"])


def test_stack(tmp_path):
    (tmp_path / "entry.py").write_text("from fastapi import FastAPI\napi=FastAPI()")
    assert asgi(tmp_path, {})[0][1] == "entry:api"
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\nother=FastAPI()")
    assert not asgi(tmp_path, {})
    (tmp_path / "package.json").write_text(json.dumps({"name": "public-lib"}))
    (tmp_path / "README.md").write_text(
        "import fn from 'public-lib';\nfn('yes');\n// => true\nfn('no') // => false"
    )
    assert [r["expected"] for r in examples(tmp_path, "js")] == [True, False]


def test_block_forged_proof(tmp_path, monkeypatch):
    report, results = prepare(tmp_path, "[A] GET /a returns 200", monkeypatch)
    assert o.reconcile(report, results, True, [])["counts"] == {"blocked": 1}
    check = dict(
        contract_id="req-1",
        predicate_id="condition1_0",
        verdict="pass",
        operation_gaps=[],
        ambiguous=False,
        evidence=["witness"],
    )
    assert o.reconcile(report, results, True, [dict(checks=[check])])["counts"] == {
        "pass": 1
    }
    check["ambiguous"] = True
    assert o.reconcile(report, results, True, [dict(checks=[check])])["counts"] == {
        "blocked": 1
    }
    assert report["cases"][0]["assertions"][0]["control"]["negative"] == "fail"


def test_redirect_is_not_200(monkeypatch):
    from yanzhen.verifyagent.executor import ToolExecutor
    from yanzhen.verifyagent.security import TargetPolicy
    from yanzhen.verifyagent.schema import Run

    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8891")
    target = Target(
        name="unit",
        base_url="http://127.0.0.1:8891/",
        authorized=True,
        environment="test",
    )

    async def run():
        instance = Run(
            bundle_id="sample",
            target_id=target.id,
            contract_digest="abc",
            planner="manual",
        )
        tool = ToolExecutor(target, instance, TargetPolicy(target))
        tool.bindings = True

        def respond(req):
            assert req.url.path == "/data"
            return httpx.Response(302, headers={"location": "/login"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            tool.clients["anonymous"] = client
            assert (await tool.request("anonymous", "GET", "data"))["status"] == 302

    asyncio.run(run())


def test_heading_witness_and_conflict(tmp_path, monkeypatch):
    scope = Scope(tmp_path)
    o.register(scope, o.external('页面标题 /help 为 "文档"\nheading /help is "Help"'))
    asyncio.run(e.plan_links(scope, "http://127.0.0.1:8891", None, lambda: None))
    assert all(x["conflict"] for x in scope.report["obligations"])
    assert not scope.report["cases"]
