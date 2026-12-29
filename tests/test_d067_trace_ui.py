"""The UI must not infer test outcomes by matching text or document citations."""

from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "yanzhen" / "web"


def draft(name):
    return {
        "id": name,
        "refs": ["same"],
        "cases": [],
        "flow": {
            "title": "同名草案 <note>",
            "roles": ["甲"],
            "expected": "独立依据",
            "steps": ["一步"],
            "counterexample": "反例",
        },
    }


def test_direct_draft_links_survive_reordering_without_granting_a_pass():
    sample = {
        "automation": {
            "baseline": [],
            "discovery": {
                "draft_status": "partial",
                "obligations": [
                    {"id": "same", "path": "<unsafe>", "line": 8, "text": "引文"}
                ],
                "blueprints": [
                    draft(key)
                    for key in (
                        "none",
                        "open",
                        "record",
                        "child",
                        "public",
                        "unverified",
                        "no",
                        "no",
                    )
                ],
            },
            "visibility": {"cases": [{"contract": {"draft": "public"}}]},
        },
        "visibility_results": [
            {"state": "verified", "events": [{"phase": "create", "status": 201}]}
        ],
        "scenario_execution": {
            "flows": [
                {
                    "rounds": [
                        {
                            "goal": "child",
                            "operation": {"collection": "/one"},
                            "events": [{"phase": "create", "status": 201}],
                            "call": 3,
                            "state": "observed",
                            "readback": True,
                            "cross_role": True,
                            "path": "/one",
                        },
                        {
                            "goal": "unverified",
                            "call": 4,
                            "state": "stopped",
                            "goals": ["none"],
                        },
                    ]
                }
            ]
        },
        "pilot": {
            "steps": [
                {
                    "call": 1,
                    "goal": "open",
                    "status": "executed",
                    "action": {"kind": "open", "label": "<tag>"},
                },
                {
                    "call": 2,
                    "goal": "record",
                    "status": "executed",
                    "actor": "member",
                    "action": {"kind": "create"},
                    "http": 302,
                    "table_probe": {
                        "slot": "R1",
                        "state": "returned",
                        "fields": "matched",
                    },
                    "after": {"counts": {"R1": 0}},
                },
                {
                    "call": 3,
                    "goal": "unverified",
                    "status": "blocked",
                    "action": {"kind": "create"},
                },
                {
                    "call": 4,
                    "goal": "no",
                    "status": "executed",
                    "action": {"kind": "create"},
                },
                {
                    "call": 5,
                    "goal": "not-a-draft",
                    "status": "executed",
                    "action": {"kind": "create"},
                },
            ],
            "role_contrasts": [
                {"edge": {"goal": "none", "call": 2}, "state": "control_missing"}
            ],
        },
    }
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 390, "height": 840})
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.set_content(
                (WEB / "fusion.html").read_text().replace('src="/static/fusion.js"', "")
            )
            page.add_style_tag(path=str(WEB / "fusion.css"))
            page.add_script_tag(
                content=(WEB / "fusion.js")
                .read_text()
                .removesuffix("\n")
                .removesuffix("init();")
            )
            note=page.evaluate("""() => formNote({
                status: "executed", action:{kind:"create",slot:"R1"}, authorization:"sealed",
                form_proof:{payload_checked:true},http:200,
                after:{counts:{R1:1},form_signals:[{messages:2,flagged:1,missing:3,unavailable:1}]}
            })""")
            assert all(s in note for s in ("保存结果待复核","校验提示 2 处","异常 1 项","3 项必填","1 个必选菜单"))
            assert "已保存" not in note
            sample["pilot"]["steps"].append(
                {
                    "call": 6,
                    "status": "stop",
                    "batch": ["child", "record"],
                    "stop_detail": {"required": "无关的其他目标"},
                }
            )
            page.evaluate("""() => {
                const row = {stage:"generating", task:"autonomous_business",
                  request_id:"<bad>", model:"gpt-6.2-sol",dispatch_at:new Date().toISOString()};
                const leaf = {...row, request_sent:true, outcome:"unknown", call_id:"lost"};
                const s = {model_activity:[row], pilot:{usage:{calls:[{underlying_call:leaf}]}},
                  model_interruption:{records:[leaf],unknown:["lost"]}};
                const node = document.getElementById('root');
                node.innerHTML=modelActivity(s);
                if (node.querySelector("bad") || node.querySelectorAll(".item").length!==2)
                    throw new Error("Model dispatch duplication or unescaped ID");
            }""")
            activity = page.locator("#root")
            assert "已开始生成" in activity.inner_text()
            assert "未重发" in activity.inner_text()
            assert activity.evaluate("node => node.scrollWidth<=node.clientWidth+1")
            page.evaluate(
                """s => { current=s; document.getElementById('root').innerHTML=draftList(s,s.automation.discovery); }""",
                sample,
            )
            page.locator(".drafts > summary").click()
            data = page.locator(".drafts > button")
            assert data.count() == 8
            assert data.first.get_attribute("data-detail") == "draft:2"
            assert data.filter(has_text="有读回记录").count() == 3
            assert data.filter(has_text="有过程记录").count() == 2
            assert data.filter(has_text="暂无关联操作").count() == 3
            assert not data.filter(has_text="通过").count()
            data.first.click()
            dialog = page.locator("#panel")
            assert dialog.is_visible()
            assert "页面标记 0 次" in dialog.inner_text()
            assert "对照身份" not in dialog.inner_text()
            assert dialog.evaluate("d => d.scrollWidth <= d.clientWidth")
            assert not page.locator("unsafe, note, tag").count()
            dialog.get_by_text("<unsafe> · 8", exact=True).click()
            assert "引文" in dialog.inner_text()
            dialog.get_by_role("button", name="关闭").click()
            page.locator('[data-detail="draft:3"]').click()
            assert "跨身份读回" in dialog.inner_text()
            assert "无关的其他目标" not in dialog.inner_text()
            assert not errors
        finally:
            browser.close()
