"""Offline regression for deduplicated candidate-clause counts."""

from urllib.parse import urlsplit

from check_journeys_ui import JOB, URL, WEB, sample
from playwright.sync_api import expect, sync_playwright


def main():
    state = sample()
    coverage = {
        "total": 28,
        "outside": 7,
        "unplanned": 6,
        "planned": 5,
        "blocked": 4,
        "review": 3,
        "pass": 1,
        "fail": 2,
    }
    ledger = state["acceptance"]["journeys"]
    ledger["coverage"] = coverage
    errors = []

    def serve(route):
        url = urlsplit(route.request.url)
        path = url.path
        if route.request.method == "GET" and url.hostname == "fixture.invalid":
            if path == "/fusion":
                return route.fulfill(path=WEB / "fusion.html")
            if path.startswith("/static/"):
                asset = (WEB / path.removeprefix("/static/")).resolve()
                if asset.is_relative_to(WEB) and asset.is_file():
                    return route.fulfill(path=asset)
            if path == f"/api/fusion/jobs/{JOB}":
                return route.fulfill(json=state)
            if path == "/api/fusion/jobs":
                return route.fulfill(json=[])
            if path in {"/api/fusion/config", "/api/experience"}:
                return route.fulfill(json={})
        errors.append(route.request.url)
        return route.abort()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(offline=True, service_workers="block")
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/*", serve)
            page.goto(URL + "journeys")
            summary = page.locator(".rp-body > details > summary").filter(
                has_text="已登记候选条款"
            )
            expect(summary).to_have_text(
                "已登记候选条款 28 条，其中 10 条已执行关联检查，18 条尚未执行"
            )
            summary.click()
            details = summary.locator("..")
            for text in (
                "关联检查相符 1 条，存在差异 2 条，待复核 3 条，未能判定 4 条",
                "已安排 5 条，已纳入规划材料但未安排 6 条，未纳入规划材料 7 条",
                "可能只验证部分条件",
            ):
                assert text in details.inner_text()
            page.set_viewport_size({"width": 320, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.select_option("#rp-scope", "fail")
            expect(summary).to_contain_text("28 条")
            for invalid in (
                None,
                {**coverage, "total": 0},
                {**coverage, "total": 29},
                {**coverage, "pass": -1, "fail": 4},
                {**coverage, "pass": "1"},
            ):
                ledger["coverage"] = invalid
                page.reload()
                expect(page.locator(".rp-journeys")).to_be_visible()
                expect(summary).to_have_count(0)
            assert not errors, errors
            print(
                "Clause counts, explanations, filters, legacy and invalid summaries passed."
            )
        finally:
            browser.close()


if __name__ == "__main__":
    main()
