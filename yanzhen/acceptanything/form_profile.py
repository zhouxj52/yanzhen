"""Passive diagnostics of a missing write option. No identifiers, values or DOM text."""

from __future__ import annotations

from ..verifyagent.schema import digest

# Work on native controls rather than sending the markup to a model. Never call
# checkValidity(), requestSubmit(), click(), input(), or focus() during inspection.
READ = r"""() => {
 const seen=e=>e.checkVisibility({visibilityProperty:true,opacityProperty:true})
   && e.getClientRects().length>0 && !e.closest('[hidden],[aria-hidden=true],template');
 const posts=[];
 for(const f of document.forms){
   if(!seen(f)||f.method!=='post'||f.querySelector('input[type=password i]'))continue;
   const all=Array.from(f.elements).filter(e=>e.form===f&&!e.matches(':disabled'));
   const controls=all.filter(e=>e.matches('input,select,textarea')
       && !['button','image','reset','submit','hidden'].includes(e.type));
   if(!controls.length)continue;
   const count=test=>controls.filter(test).length;
   const submit=all.filter(e=>e.type==='submit'&&seen(e));
   const required=e=>e.required||e.getAttribute('aria-required')==='true';
   posts.push({
     fields:controls.length,
     required:count(required),
     submit:submit.length,
     named:submit.filter(e=>!!e.name).length,
     invisible:count(e=>!seen(e)),
     populated:count(e=>['checkbox','radio'].includes(e.type)?e.checked:!!e.value),
     upload:count(e=>e.type==='file'),
     compound:count(e=>['radio','checkbox','select-multiple'].includes(e.type)),
     empty_options:count(e=>e.tagName==='SELECT'&&required(e)
       &&!Array.from(e.options).some(o=>o.value&&!o.matches(':disabled')&&!o.hidden&&!o.closest('optgroup[hidden]'))),
     formats:count(e=>e.readOnly||e.pattern||!['select-one','textarea','text','number','select-multiple','radio','checkbox','file'].includes(e.type)),
     overrides:!!(f.noValidate||(f.target&&f.target!=='_self')||
       f.querySelector('[formaction],[formmethod],[formenctype],[formtarget],[formnovalidate],[contenteditable],[dirname]')||
       all.some(e=>!f.contains(e)||e.hasAttribute('form')))
   });
 }
 return posts;
}"""


# BEGIN FORM PROFILE
PROFILE_GUIDE = (
    "form_profile 为未列出新建操作的 POST 表单结构。empty_options 表示必选菜单暂无选项。"
    "populated 为非空或勾选，compound 为多选、单选或勾选，formats 为有约束或其他输入类型，overrides 表示存在定制提交或富文本。"
    "这些只说明控件形态，不代表能改已有数据、用户无权限或产品故障。结合其他身份、入口或只读对照继续。"
)


def profile_issues(row):
    reasons = []
    if row["empty_options"]:
        reasons.append("empty_required_menu")
    if row["submit"] != 1 or row["named"]:
        reasons.append("submit_controls")
    if (
        row["upload"]
        or row["compound"]
        or row["formats"]
        or row["overrides"]
        or row["invisible"]
    ):
        reasons.append("complex_controls")
    if row["populated"]:
        reasons.append("nonblank")
    return reasons or ["no_creation_contract"]


def valid_profile(view):
    report = view.get("form_profile")
    scene = view.get("scene") or {}
    count = scene.get("forms")
    if (
        type(report) is not dict
        or set(report) != {"forms", "binding"}
        or type(report["forms"]) is not list
        or type(count) is not int
        or not 0 < len(report["forms"]) <= count
        or view.get("identity_prompt")
        or view.get("browser_error")
        or view.get("path") in (None, "[private]", "[unavailable]")
        or not view.get("actor")
    ):
        return False
    for item in report["forms"]:
        keys = {
            "fields",
            "required",
            "submit",
            "named",
            "invisible",
            "populated",
            "upload",
            "compound",
            "empty_options",
            "formats",
        }
        if (
            type(item) is not dict
            or set(item) != keys | {"reasons", "overrides"}
            or any(type(item[k]) is not int or item[k] < 0 for k in keys)
            or type(item["overrides"]) is not bool
            or not item["fields"]
            or item["named"] > item["submit"]
            or item["empty_options"] > item["required"]
            or any(item[k] > item["fields"] for k in keys - {"named", "submit"})
            or item["upload"] + max(item["compound"], item["empty_options"])
            > item["fields"]
            or item["reasons"] != profile_issues(item)
        ):
            return False
    return report["binding"] == digest(
        [view["actor"], view["path"], view.get("view_id"), count, report["forms"]]
    )


# END FORM PROFILE


async def observe(page, view):
    raw = await page.evaluate(READ)
    count = (view.get("scene") or {}).get("forms")
    if not raw or type(count) is not int or len(raw) > count:
        return
    rows = [dict(row, reasons=profile_issues(row)) for row in raw]
    report = {
        "forms": rows,
        "binding": digest(
            [view.get("actor"), view.get("path"), view.get("view_id"), count, rows]
        ),
    }
    if valid_profile(dict(view, form_profile=report)):
        return report
