"""A blocked entry, a rate limit and an unknown model answer must not look alike."""

from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "yanzhen" / "web"


def test_preparation_and_provider_traces_on_narrow_screen():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport=dict(width=390, height=800))
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.set_content(
                (WEB / "fusion.html").read_text().replace('src="/static/fusion.js"', "")
            )
            page.add_style_tag(path=str(WEB / "fusion.css"))
            page.add_script_tag(
                content=(WEB / "fusion.js").read_text().strip().removesuffix("init();")
            )
            page.evaluate("""() => {
                const limited={task:"restore_environment",provider:"opencode_free",
                    request_sent:true,outcome:"rejected",http_status:429,call_id:"rejected"};
                const calls=[limited, {...limited},
                    {task:"business_outline",outcome:"rejected",response_event:"complete",request_sent:true},
                    {outcome:"unknown",request_sent:true,task:"role_collection_plan",request_id:"<img>"},
                    {outcome:"not_sent",request_sent:false,cooldown:{remaining:10}}];
                const candidate = {selection:{choice:1},observed:{surfaces:{options:[
                    {choice:1,permission:"permissions[notes.view]",probes:[
                        {entry:"/notes/new",field:"title",state:"observed",denied:1}]},
                    {choice:2,permission:"<malformed>",probes:[
                        {path:"/books",state:"unavailable",reason:"列表无法确认"}]}]}}};
                const root=document.getElementById("root");
                root.innerHTML=modelActivity({model:{calls}})+card("准备",identitySurvey(candidate));
            }""")
            root = page.locator("#root")
            assert not root.locator("img,malformed").count()
            text = root.inner_text()
            for part in (
                "模型调用结果未知",
                "规划跨角色列表核对",
                "答复未通过本地校验 1 次",
                "未发送 1 次",
                "调用时处于限流期",
                "上游拒绝或未完成 1 次",
                "HTTP 429",
                "只读检查 · 1 / 2",
            ):
                assert part in text
            root.locator("details").last.locator("summary").click()
            text = root.inner_text()
            assert all(
                x in text
                for x in (
                    "已选",
                    "/notes/new",
                    "个请求被拦截",
                    "列表无法确认",
                    "<malformed>",
                )
            )
            assert not errors and root.evaluate("e=>e.scrollWidth<=e.clientWidth+1")
        finally:
            browser.close()
