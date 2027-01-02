"""Check document replay detail against local data. Pass a state.json to verify a real run offline."""

import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from check_journeys_ui import WEB, sample
from playwright.sync_api import expect, sync_playwright


def cases():
    state = sample()
    trials = []
    rows = [
        ("A", "A\nB", "transcript", "前段一致，另有输出"),
        ("A", "AB", "transcript", "第 1 行输出不同"),
        ("A\nB", "A\nC\nD", "transcript", "第 2 行输出不同"),
        ("'text'", '"text"', "transcript", "仅单双引号不同"),
        ("text", " text ", "transcript", "仅空白字符不同"),
        ("True", False, "value", "读数与预期不同"),
        ("A", {"head": "A\nB"}, "transcript_stream", "输出摘要有差异"),
        ("\nA", "\nA\n<script>1</script>", "transcript", "前段一致，另有输出"),
        ("A", "A\nB", "value", "读数与预期不同"),
        ("A", "A", "transcript", None),
    ]
    for i, (text, value, channel, label) in enumerate(rows):
        trials.append(
            {
                "case": {
                    "id": str(i),
                    "title": "Test",
                    "expected": text,
                    "source": {"path": "test.md", "line": 14, "end": 16, "quote": text},
                    "program": "example()",
                    "goal": {
                        "topic": "demo",
                        "basis": "transcript",
                        "prerequisites": [],
                    },
                },
                "state": "difference" if label else "consistent",
                "observed": {
                    "channel": channel,
                    "value": value,
                    "journal": {"complete": False, "events": []},
                },
            }
        )
    state["harness"].update(trials=trials, compiled=[t["case"]["id"] for t in trials])
    return json.dumps(state).encode(), [r[-1] for r in rows if r[-1]]


def main():
    body, expected = (
        (Path(sys.argv[1]).read_bytes(), None) if len(sys.argv) > 1 else cases()
    )
    state = json.loads(body)
    job = state["id"]
    trials = state["harness"]["trials"]
    diff = [(i, t) for i, t in enumerate(trials, 1) if t["state"] == "difference"]
    assert diff
    errors = []

    def serve(route):
        request = route.request
        url = urlsplit(request.url)
        path = url.path
        if request.method == "GET" and url.hostname == "fixture.invalid":
            if path == "/fusion":
                return route.fulfill(path=WEB / "fusion.html")
            if path.startswith("/static/"):
                asset = (WEB / path.removeprefix("/static/")).resolve()
                if asset.is_relative_to(WEB) and asset.is_file():
                    return route.fulfill(path=asset)
            if path == f"/api/fusion/jobs/{job}":
                return route.fulfill(body=body, content_type="application/json")
            if path == "/api/fusion/jobs":
                return route.fulfill(json=[])
            if path in ("/api/fusion/config", "/api/experience"):
                return route.fulfill(json={})
        errors.append(request.url)
        return route.abort()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(
                offline=True, service_workers="block", reduced_motion="reduce"
            )
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.set_default_timeout(15000)
            page.route("**/*", serve)
            page.goto(f"http://fixture.invalid/fusion?job={job}&tab=evidence")
            button = page.locator("[data-probe-filter]")
            button.click()
            expect(button).to_have_text("取消差异筛选")
            evidence = page.locator("[data-doc-diff]")
            views = evidence.evaluate_all("""nodes=>nodes.map(el=>({
                title:el.parentElement.firstElementChild.textContent,
                label:el.querySelector('strong').textContent,
                where:el.previousElementSibling.textContent,
                owner:el.querySelector('.rp-caption span')?.textContent,
                note:el.querySelector('.rp-ref')?.textContent||'',
                readings:[...el.querySelectorAll('pre')].map(p=>p.textContent)
            }))""")
            assert len(views) == len(diff)
            for (n, t), v in zip(diff, views, strict=True):
                case = t["case"]
                obs = t["observed"]
                ref = case["source"]
                assert v["title"].startswith(f"#{n}　") and "待复核" in v["title"]
                assert ref["path"] in v["where"] and str(ref["line"]) in v["where"]
                if case.get("goal", {}).get("topic"):
                    assert case["goal"]["topic"] in v["owner"]
                text, value = v["readings"]
                assert text == case["expected"]
                assert (
                    value if obs.get("channel") == "transcript" else json.loads(value)
                ) == obs["value"]
                if "末步打印" in v["note"]:
                    log = obs["journal"]
                    parts = [
                        e
                        for e in log["events"]
                        if e["kind"] == "print" and e.get("final")
                    ]
                    assert log["complete"] and parts and all(e["exact"] for e in parts)
                    assert "".join(e["text"] for e in parts) == text + "\n"
                if v["label"] == "前段一致，另有输出":
                    assert (
                        value.startswith(text + "\n")
                        and value[len(text) + 1 :] in v["note"]
                    )
            if expected:
                assert expected == [v["label"] for v in views]
            assert not evidence.locator("script,img").count()
            rows = page.locator("details:has(> [data-doc-diff])")
            rows.first.locator("> summary").click()
            expect(evidence.first).to_be_visible()
            page.set_viewport_size({"width": 375, "height": 820})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.reload()
            expect(button).to_have_text("取消差异筛选", timeout=20000)
            button.click()
            expect(button).to_have_text("只看文档差异")
            titles = page.locator(".rp-case > details > summary").all_text_contents()
            assert sum(t.startswith("#") for t in titles) == len(trials)
            assert not errors, errors
            labels = Counter(v["label"] for v in views)
            print(
                job,
                len(trials),
                len(diff),
                dict(labels),
                "print_matches",
                sum("末步打印" in v["note"] for v in views),
            )
        finally:
            browser.close()


if __name__ == "__main__":
    main()
