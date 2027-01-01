"""General cross-stack behavior tests. No target repository identity is required."""

import asyncio
from pathlib import Path
from runpy import run_path

import pytest

from yanzhen.acceptanything import (
    blueprints,
    exploration,
    interactive,
    forms,
    obligations,
    collections_api,
    workflow,
)
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.basis import resource_relevance, technical
from yanzhen.acceptanything.affordances import compatible, plan_choices
from yanzhen.acceptanything.journey import compile_journeys, Journey, JourneyPlan
from yanzhen.verifyagent.schema import Target

REVIEW = run_path(
    str(
        Path(__file__).resolve().parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
)


def scan(tmp, body):
    f = tmp / "library.feature"
    f.write_text(body)
    scope = Scope(tmp)
    obligations.register(scope, [])
    obligations.literals(scope)
    obligations.attach(scope)
    return scope


def test_gherkin_literal_http_from_author_not_live_status(tmp_path, monkeypatch):
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://localhost:8800")
    sc = scan(
        tmp_path,
        "Feature: Public catalog\n  Scenario: List records\n    Given I am a guest\n    When I GET /catalog\n    Then the response status is 200\n",
    )
    report = sc.report
    [case] = report["cases"]
    assert case["basis"][0]["line"] == 2 and case["basis"][0]["end"] == 5
    assert case["basis"][0]["quote"].endswith("status is 200")
    text, catalog = sc.finish()
    assert len(catalog.operations) == 1 and catalog.checks[0].expected == 200
    assert catalog.operations[0].action.url == "catalog"
    target = Target(
        name="验收测试",
        base_url="http://localhost:8800/",
        authorized=True,
        environment="test",
    )
    answer = JourneyPlan(
        cases=[
            Journey(
                requirement="req-1",
                title="读取公开目录",
                counterexample="返回了非文档约定的状态码",
                steps=case["steps"],
            )
        ]
    )
    bundle = compile_journeys(text, catalog, target, answer)
    obligations.qualify(bundle, sc)
    assert bundle.contracts[0].postconditions[0].source.basis == "direct"
    assert case["assertions"][0]["control"]["distinguishes"]
    assert not sc.report["obligations"][0]["required"]
    assert list(exploration.blocks(sc))[0]["text"] == case["basis"][0]["quote"]
    assert list(blueprints.inputs(report))[0]["text"] == case["basis"][0]["quote"]
    REVIEW["verify_features"](sc.report)
    sc.report["obligations"][0]["read"]["status"] = 201
    with pytest.raises(ValueError):
        REVIEW["verify_features"](sc.report)


def test_gherkin_localized_steps(tmp_path):
    sc = scan(
        tmp_path,
        "# language: zh-CN\n功能: 目录\n 场景: 匿名目录\n  假如 我是匿名用户\n  当 我发起 GET /directory\n  那么 返回 200\n",
    )
    assert len(sc.report["cases"]) == 1
    assert sc.report["obligations"][0]["read"] == dict(path="/directory", status=200)
    REVIEW["verify_features"](sc.report)


def test_gherkin_table_preserves_claims_without_fabricating_action(tmp_path):
    sc = scan(
        tmp_path,
        "Feature: Index\n Scenario Outline: Inspect <item>\n  When I GET /<item>\n  Then the status is <code>\n  Examples:\n   |item|code|\n   |notes|200|\n   |items|404|\n",
    )
    rows = sc.report["features"]["scenarios"]
    assert len(rows) == 2 and all(r["state"] == "context" for r in rows)
    assert [r["steps"][0]["text"] for r in rows] == ["I GET /notes", "I GET /items"]
    assert rows[1]["line"] == 8 and rows[1]["steps"][0]["line"] == 3
    assert not sc.operations
    REVIEW["verify_features"](sc.report)


@pytest.mark.parametrize(
    "prefix",
    [
        "  Given I am a reviewer\n",
        "  Given a shipment exists\n",
        "  Given I am not a guest\n",
        "  This feature requires the resource owner\n",
    ],
)
def test_gherkin_does_not_drop_precondition(tmp_path, prefix):
    sc = scan(
        tmp_path,
        "Feature: Index\n Scenario: Protected report\n"
        + prefix
        + "  When I GET /reports\n  Then the status is 200\n",
    )
    assert not sc.report["cases"]
    assert sc.report["features"]["scenarios"][0]["state"] == "context"


def test_gherkin_selective_attribution_and_redaction(tmp_path):
    (tmp_path / "invalid.feature").write_text("Scenario: broken\n Then missing feature")
    sc = scan(
        tmp_path,
        "Feature: Profiles\n @ignore\n Scenario: Old\n  When I GET /legacy\n  Then the status is 200\n Scenario: Credentials\n  When I send password\n  Then the response is 200\n Scenario: New\n  When I GET /news\n  Then the response is 200\n",
    )
    assert [v["state"] for v in sc.report["features"]["scenarios"]] == [
        "inactive",
        "withheld",
        "explicit",
    ]
    assert len(sc.operations) == 1
    assert "password" not in str(sc.report)
    assert "/legacy" not in str(list(exploration.blocks(sc)))
    assert any(x["state"] == "invalid" for x in sc.report["features"]["documents"])
    REVIEW["verify_features"](sc.report)


@pytest.mark.parametrize(
    "operation",
    [
        "GET /delete/item",
        "GET /profile/reset",
        "GET //other/site",
        "GET /a/../b",
        "POST /reports",
        "GET /files?q=one",
        "GET https://other/",
    ],
)
def test_gherkin_no_implicit_actions(tmp_path, operation):
    sc = scan(
        tmp_path,
        "Feature: Index\n Scenario: Protected\n  When I "
        + operation
        + "\n  Then the response status is 200\n",
    )
    assert not sc.operations


@pytest.mark.parametrize(
    "text",
    [
        "In a service, order RPCs List, Create, Delete before custom methods.",
        "Order the methods Get, Add and Save.",
        "Field ordering: create a new record before semantic changes.",
        "编码时必须遵守方法声明顺序，先创建再读取。",
    ],
)
def test_technical_descriptions_are_not_product_scenarios(tmp_path, text):
    assert technical(text)
    (tmp_path / "api.md").write_text(text)
    sc = Scope(tmp_path)
    obligations.register(sc, [])
    blueprints.declarations(sc)
    assert not list(blueprints.inputs(sc.report))
    assert not interactive.goals(sc.report)
    assert exploration.reading_priority("requirements.md", "", text) == "specified"
    assert list(blueprints.inputs({"obligations": obligations.external(text)}))


def test_customer_order_is_not_request_order(tmp_path):
    text = "Users can order products and save a new delivery address."
    assert not technical(text)
    assert exploration.reading_priority("docs/guide.md", "", text) == "behaviour"


@pytest.mark.parametrize(
    "text",
    [
        "A non-editable article will remain intact when you save a copy.",
        "When a tag changes, create a reminder for an article.",
        "If the provided URL is already an article, create a new one instead.",
        "Read the archive when you create a new account.",
        "Create a new article filter.",
        "A user cannot create an article.",
        "POST /api/articles/archive",
    ],
)
def test_unrelated_operations_not_grounded(text):
    assert not resource_relevance(dict(text=text), "/api/articles")
    assert not forms.evidence_matches(dict(listing="/articles"), dict(text=text))


def test_scoped_binding_choice(tmp_path):
    sc = Scope(tmp_path)
    items = obligations.external(
        "Create a report and read it back.\nGET /other returns 200"
    )
    obligations.register(sc, items)
    sc.report["obligations"].append(
        dict(id="ref", text="POST /api/reports", required=False, origin="repository")
    )
    found = collections_api.sources(sc, dict(path="/api/reports"))
    assert list(found) == [items[0]["id"], "ref"]
    assert (
        resource_relevance(dict(text="Create a new category."), "/api/categories") == 2
    )
    assert (
        resource_relevance(
            dict(text="GET and POST endpoints:\n- /api/entries/", origin="operation"),
            "/api/entries/",
        )
        == 3
    )
    assert not compatible(
        dict(kind="create", path="/reports/new", field="title"),
        items[0],
        "/reports/new",
    )


def test_navigation_keeps_every_role_and_new_route():
    items = obligations.external("Create a report and read it back.")

    def op(i):
        return dict(kind="open", label=f"Entry {i}", path=f"/entry/{i}")

    first = [op(i) for i in range(1000)]
    seen, represented = {}, set()

    def options(payload, path, actor, visited=set(), done=set()):
        return plan_choices(
            payload, path, actor, items, seen, visited, done, represented
        )

    rows, ignored = options(first + first, "/", "one")
    assert rows == first and len(ignored) == 1000
    rows, ignored = options(first + [op(1000)], "/child", "one")
    assert rows == [op(1000)] and {x["reason"] for x in ignored} == {"same_navigation"}
    rows, _ = options(first, "/", "two", done={("one", "/entry/1")})
    assert rows == first
    rows, _ = options(first, "/", "one", visited={("one", "/entry/1")})
    assert len(rows) == 999 and op(1) not in rows


def test_actual_host_queue_is_fifo_even_if_first_waiter_withdraws(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(workflow, "save", lambda s: None)
    arrivals = []

    async def run():
        event = asyncio.Event()

        def job(n):
            v = object.__new__(workflow.Job)
            v.host_slot = None
            v.state = {}

            async def task():
                await v.acquire_host()
                arrivals.append(n)
                if n == 0:
                    await event.wait()

            v.run_to_archive = task
            return v

        tasks = []
        for i in range(6):
            tasks.append(asyncio.create_task(job(i).work()))
            await asyncio.sleep(0.012)
        tasks[1].cancel()
        event.set()
        results = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), 5
        )
        assert isinstance(results[1], asyncio.CancelledError)
        assert [
            x
            for x in results
            if x is not None and not isinstance(x, asyncio.CancelledError)
        ] == []

    asyncio.run(run())
    assert arrivals == [0, 2, 3, 4, 5]
    assert not list(tmp_path.rglob("*.waiting"))
