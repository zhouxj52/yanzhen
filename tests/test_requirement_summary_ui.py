"""Offline application rendering, with exact result and scope counts kept separate."""

from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "yanzhen/web"


def test_requirement_summary():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(
                viewport={"width": 390, "height": 930}, offline=True
            )
            page.set_content(
                (WEB / "fusion.html").read_text().replace('src="/static/fusion.js"', "")
            )
            page.add_style_tag(path=str(WEB / "fusion.css"))
            page.add_script_tag(
                content=(WEB / "fusion.js").read_text().strip().removesuffix("init();")
            )
            values = page.evaluate("""() => {
              const counter={total:3,verified:1,failed:1,not_verified:2};
              const check={basis:"assumption",id:"one",title:"预期值",probes:[],evidence:[],verdict:"pass",operator:"eq"};
              const state={counts:counter,status:"blocked",results:[{verdict:"pass"}],decision:"inconclusive",input:{},
                project_decision:"inconclusive",automation:{},native:[],result:{coverage:{requirement_counts:counter}}};
              const partial={format:"phpunit-partial",phpunit_partial:{suites:[
                {state:"observed"},{state:"blocked"},{state:"not_declared"}]}};
              document.getElementById("root").innerHTML=card("预期与实际", compare(check,0)+checkList([check]),criterionSummary([check]));
              return {count:confirmedRequirementCount(state),
                zero:confirmedRequirementCount({counts:{verified:0,total:0}}),
                unknown:confirmedRequirementCount({counts:{verified:true,total:1}}),
                interrupted:confirmedRequirementCount({...state,status:"interrupted"}),
                summary:criterionSummary([check,{basis:"direct"},{}]),
                label:criterionSource({basis:"direct"}),missing:criterionSource({}),
                note:coverageCaveat(state,[check]),noClaim:coverageCaveat({...state,status:"running"},[check]),
                text:partialSuiteText(partial),normal:partialSuiteText({format:"junit"})};
            }""")
            assert values["count"] == "1 / 3" and values["zero"] == "尚无可核对需求"
            assert values["unknown"] == "—" and values["interrupted"] == "未完成复核"
            assert "1 条来自原文 · 1 条推断 · 1 条未标注" in values["summary"]
            assert values["label"] == "需求原文" and values["missing"] == "依据未标注"
            assert "推断" in values["note"] and values["noClaim"] == ""
            assert (
                "分套件补测 1 组，另有 1 组受阻" in values["text"]
                and values["normal"] == ""
            )
            root = page.locator("#root")
            assert (
                "推断预期" in root.inner_text() and "独立核对" not in root.inner_text()
            )
            assert root.evaluate("e=>e.scrollWidth<=e.clientWidth+1")
        finally:
            browser.close()
