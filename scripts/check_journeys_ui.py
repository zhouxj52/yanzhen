"""Browser regression for the business report. All HTTP responses are local fixtures."""

import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

WEB = Path(__file__).resolve().parents[1] / "yanzhen" / "web"
JOB = "6" * 32
URL = f"http://fixture.invalid/fusion?job={JOB}&tab="
STAMP = "2026-01-01T08:05:06Z"


def sample():
    source = {
        "path": "docs/usage.md",
        "line": 137,
        "quote": "保存订单后，重新读取应保留更新后的状态。",
    }
    other = {
        "path": "docs/format.md",
        "line": 2,
        "quote": "<img src=x onerror=alert(1)>",
    }
    rule = {"left": "订单状态", "op": "eq", "expected": "已完成", "line": 2}
    rule2 = {"left": "订单数量", "op": "eq", "expected": 1, "line": 1}
    spec = {
        "title": "确认订单后重新读取订单状态",
        "why": "验证保存结果能否在下一次查询中保留。",
        "program": "order = await confirm(1)\nread = await read_order(1)\n{'订单状态': read.status}",
        "checks": [rule, rule2],
        "sources": [source, other],
    }
    negative = {
        "kind": "negative",
        "actual": "已取消",
        "expected": "已完成",
        "verdict": "fail",
        "ok": True,
    }
    first = {
        "id": "a",
        "started": STAMP,
        "finished": STAMP,
        "receipt": "1" * 64,
        "spec": {**spec, "program": spec["program"].replace("await ", "")},
        "observed": {"error": "缺少异步等待"},
        "verdict": "blocked",
        "evaluation": {"verdict": "blocked", "controls_ok": False, "rows": []},
    }

    def attempt(success):
        verdict = "pass" if success else "fail"
        observed = "已完成" if success else "待确认"
        rows = [
            {
                "rule": rule,
                "verdict": verdict,
                "actual": observed,
                "expected": "已完成",
                "controls": [negative],
            },
            {
                "rule": rule2,
                "verdict": "pass",
                "actual": 1,
                "expected": 1,
                "controls": [
                    {
                        "kind": "negative",
                        "actual": 0,
                        "expected": 1,
                        "verdict": "fail",
                        "ok": True,
                    }
                ],
            },
        ]
        return {
            "id": "b" if success else "c",
            "started": STAMP,
            "finished": STAMP,
            "receipt": "2" * 64,
            "spec": spec if success else {**spec, "title": "提交后从另一会话读取订单"},
            "observed": {
                "value": {"订单状态": observed, "订单数量": 1},
                "calls": 2,
                "journal": {
                    "events": [{"kind": "call", "line": 2, "function": "read_order"}]
                },
            },
            "verdict": verdict,
            "evaluation": {"verdict": verdict, "controls_ok": True, "rows": rows},
        }

    turns = [
        {"action": a, "started": STAMP, "finished": STAMP, "status": "returned"}
        for a in ("plan", "repair", "review")
    ]
    passed = {
        "topic": "订单管理",
        "status": "finished",
        "verdict": "pass",
        "turns": turns,
        "attempts": [first, attempt(True)],
        "review": {"action": "accept", "reason": "重新查询的状态与需求描述一致。"},
        "diagnostics": [{"turn": 0, "reason": "等待订单读取操作完成"}],
    }
    tasks = [
        passed,
        {
            "topic": "订单管理",
            "status": "finished",
            "verdict": "fail",
            "attempts": [attempt(False)],
            "review": {"action": "accept", "reason": "第二个会话仍显示待确认。"},
        },
        {
            "topic": "支付回调",
            "status": "blocked",
            "verdict": "blocked",
            "gap": "缺少测试环境",
            "proposed": {**spec, "title": "向支付系统提交已签收的订单"},
        },
        {
            "topic": "退货单",
            "status": "plan",
            "turns": [{"action": "plan", "started": STAMP}],
        },
        {"topic": "退款入账", "status": "pending"},
        {**passed, "review": None, "attempts": [{**attempt(True), "id": "d"}]},
        {
            **passed,
            "review": {"action": "review", "reason": "需要复核"},
            "attempts": [{**attempt(True), "id": "e"}],
        },
        {**passed, "attempts": [{**first, "id": "f"}]},
    ]
    obligations = [
        {"id": "o1", "text": source["quote"]},
        {"id": "o2", "text": "保留操作历史"},
    ]
    summary = {
        "total": len(tasks),
        "pass": 4,
        "fail": 1,
        "pending": 2,
        "review": 0,
        "blocked": 1,
    }
    return {
        "id": JOB,
        "input": {"repository": "offline/fixture", "mode": "cloud"},
        "created": STAMP,
        "status": "blocked",
        "project_decision": "inconclusive",
        "decision": "inconclusive",
        "automation": {"discovery": {"obligations": obligations}},
        "plan": {"automation": {"harness": {"cases": []}}, "contracts": []},
        "acceptance": {
            "rows": [{"id": "o2", "status": "unmapped"}],
            "journeys": {"summary": summary.copy()},
        },
        "native": [],
        "stages": [{"name": "business", "status": "blocked"}],
        "gaps": [],
        "harness": {"model": "fixture", "plans": [], "trials": []},
        "journeys": {
            "version": 1,
            "tasks": tasks,
            "summary": summary,
            "reading": {
                "documents": 2,
                "packets": 1,
                "gaps": [
                    {"path": "docs/format.md", "line": 12, "reason": "needs_context"}
                ],
            },
            "links": [
                {"id": "o1", "cases": ["b", "c"], "status": "fail", "source": source}
            ],
        },
    }


def main():
    report = sample()
    errors = []
    output = os.getenv("YZ_UI_SHOTS")

    def local(route):
        url = urlsplit(route.request.url)
        if route.request.method == "GET" and url.hostname == "fixture.invalid":
            path = url.path
            if path == "/fusion":
                return route.fulfill(path=WEB / "fusion.html")
            if path.startswith("/static/"):
                asset = (WEB / path.removeprefix("/static/")).resolve()
                if asset.is_relative_to(WEB) and asset.is_file():
                    return route.fulfill(path=asset)
            if path == f"/api/fusion/jobs/{JOB}":
                return route.fulfill(json=report)
            if path == "/api/fusion/jobs":
                return route.fulfill(json=[])
            if path in ("/api/fusion/config", "/api/experience"):
                return route.fulfill(json={})
        errors.append(route.request.url)
        return route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(
            viewport={"width": 1360, "height": 934}, reduced_motion="reduce"
        )
        page.set_default_timeout(3000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.route("**/*", local)
        try:
            page.goto(URL + "journeys")
            focus = page.locator(".rp-focus")
            expect(focus.locator(".rp-badge")).to_have_text("分项相符")
            expect(page.locator(".rp-choice")).to_have_count(8)
            expect(focus).to_contain_text("验证保存结果")
            rules = focus.locator(":scope > .rp-criteria .rp-checkline")
            rules.first.locator("> summary").click()
            expect(rules.first).to_contain_text("第 137 行")
            expect(rules.first).to_contain_text("已取消")
            rules.nth(1).locator("> summary").click()
            expect(rules.nth(1)).to_contain_text("<img src=x")
            expect(focus.locator("img")).to_have_count(0)
            rules.nth(1).locator("> summary").click()
            for width in (1360, 920, 390, 320):
                page.set_viewport_size({"width": width, "height": 934})
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                ), width
                if output:
                    page.screenshot(
                        path=str(Path(output) / f"journey-fixture-{width}.png")
                    )
            page.set_viewport_size({"width": 1360, "height": 934})
            focus.locator("summary").filter(has_text="历次执行").click()
            focus.locator("summary").filter(has_text="第 1 次").click()
            expect(focus).to_contain_text("缺少异步等待")
            focus.locator("summary").filter(has_text="补查与纠错").click()
            expect(focus.get_by_text("等待订单读取操作完成", exact=False)).to_be_visible()
            page.locator(".rp-choice").first.press("ArrowDown")
            expect(focus.locator(".rp-badge")).to_have_text("差异待核")
            assert "task=2" in page.url
            page.reload()
            expect(focus).to_contain_text("第二个会话")
            page.select_option("#rp-scope", "gaps")
            expect(page.locator(".rp-choice")).to_have_count(4)
            expect(focus).to_contain_text("缺少测试环境")
            expect(focus.get_by_text("已设计，尚未执行")).to_be_visible()
            expect(focus.locator("h2")).to_have_text("向支付系统提交已签收的订单")
            expect(
                page.locator(".rp-choice").filter(has_text="分项相符")
            ).to_have_count(0)
            page.select_option("#rp-scope", "pending")
            expect(focus).to_contain_text("设计用例")
            page.get_by_role("button", name="下一项目标").click()
            expect(focus).to_contain_text("退款入账")
            page.locator("[data-tab=findings]").click()
            page.locator("[data-open-tasks=fail]").click()
            expect(focus.locator(".rp-badge")).to_have_text("差异待核")
            expect(page.locator(".rp-choice")).to_have_count(1)
            page.get_by_text("未关联用例的候选条款", exact=False).first.click()
            expect(page.get_by_text("保留操作历史", exact=True)).to_be_visible()
            page.get_by_text("未纳入业务规划的示例", exact=False).first.click()
            expect(
                page.get_by_text("docs/format.md:12　缺少上下文", exact=True)
            ).to_be_visible()
            page.get_by_text("已关联的原文", exact=False).first.click()
            page.locator("[data-cited='1']").click()
            expect(focus.locator(".rp-badge")).to_have_text("分项相符")
            assert "scope" not in page.url
            page.locator("[data-tab=evidence]").click()
            page.locator("[data-open-tasks=all]").click()
            expect(page.locator(".rp-choice")).to_have_count(8)
            report["acceptance"]["journeys"]["summary"]["pass"] = 3
            page.reload()
            expect(
                page.locator(".rp-choice").filter(has_text="分项相符")
            ).to_have_count(0)
            expect(focus.locator(".rp-badge")).to_have_text("待复核")
            report["journeys"]["tasks"][3]["status"] = "review"
            report["journeys"]["tasks"][4]["status"] = "repair"
            page.reload()
            page.select_option("#rp-scope", "pending")
            expect(focus).to_contain_text("复核结果")
            page.get_by_role("button", name="下一项目标").click()
            expect(focus).to_contain_text("修正用例")
            report["status"] = "interrupted"
            page.reload()
            expect(focus.locator(".rp-badge")).to_have_text("已中断，结果未知")
            expect(page.locator("#rp-scope option[value=pending]")).to_be_disabled()
            report["status"] = "blocked"
            report["journeys"]["tasks"] = [
                {"topic": f"目标 {i + 1}", "status": "pending"} for i in range(1200)
            ]
            page.reload()
            expect(page.locator(".rp-choice")).to_have_count(1200)
            page.locator(".rp-choice").first.press("End")
            expect(focus.locator("h2")).to_have_text("目标 1200")
            report["journeys"] = {
                "tasks": [],
                "reading": {
                    "reason": "no_grounded_public_examples",
                    "documents": 1,
                    "packets": 0,
                },
            }
            page.reload()
            expect(page.locator(".rp-body")).to_contain_text(
                "未找到有说明文字的可用示例"
            )
            page.locator("[data-tab=flow]").click()
            expect(page.locator("[data-open-tasks=all]")).to_be_visible()
            report.pop("journeys")
            page.reload()
            expect(page.locator("[data-tab=flow]")).to_be_visible()
            expect(page.locator("[data-tab=journeys]")).to_have_count(0)
            assert not errors, errors
            print("Business report UI passed. Offline fixtures only.")
        except Exception:
            print(errors, page.locator("body").inner_text()[:800])
            raise
        finally:
            browser.close()


if __name__ == "__main__":
    main()
