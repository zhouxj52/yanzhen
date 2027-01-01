"""Explain a form's observable constraints without publishing any field value.

A matching HTTP reply, inline validation and a subsequent independent read
have different meanings. Only paired fresh readbacks can unlock another
creation at that destination. An uncertain delivery is never replayed.
"""

from __future__ import annotations

from ..verifyagent.schema import digest
from .row_readback import list_confirmed

GUIDE = (
    "now.form_signals 是可见表单的形状，不含字段值。missing 是未填必填项，"
    "unavailable 是当前没有非空选项的必选菜单数。flagged 是带错误标识的控件数，"
    "messages 是可见错误区数。未填写或页面提示均不能证明缺陷。"
    "writes 只列有 HTTP 回执的尝试，progress.submissions 中 awaiting_read 表示未独立核实，"
    "form_feedback 表示看见校验提示，echo 表示本页出现过标记，三者都不能证明已保存。"
    "fresh_read 才有两次全新会话读到同一标记的记录。先找独立读回或换入口，不得重复提交。"
)

# Never send field names, DOM identifiers, labels, selected options or validity
# messages across the browser boundary. Native constraints are read passively:
# checkValidity() would dispatch an invalid event and affect application state.
INSPECT = r"""() => {
 const seen = e => e.checkVisibility({visibilityProperty:true,opacityProperty:true})
       && e.getClientRects().length>0 && !e.closest('[hidden],[aria-hidden=true],template');
 const groups=[];
 for(const f of document.forms){
    if(!seen(f)||f.method!=='post'||f.querySelector('input[type=password i]')) continue;
    const fields=Array.from(f.elements).filter(e=>e.form===f && f.contains(e) &&
        e.matches('input:not([type=hidden i],[type=submit i],[type=image i],[type=reset i],[type=button i]),textarea,select') &&
        !e.matches(':disabled') && seen(e));
    if(!fields.length) continue;
    const required=fields.filter(e=>e.required || e.getAttribute('aria-required')==='true');
    const missing=required.filter(e=>e.validity?.valueMissing ||
      (!e.required && (e.type==='checkbox'||e.type==='radio'? !e.checked : !e.value)));
    const blocked=missing.filter(e=>e.tagName==='SELECT' && !Array.from(e.options)
      .some(o=>o.value&&!o.matches(':disabled')&&!o.hidden&&!o.closest('optgroup[hidden]')));
    const flagged=fields.filter(e=>e.matches('[aria-invalid=true],.is-invalid,.invalid,.input-error')||
          e.validity?.customError);
    const messages=Array.from(f.querySelectorAll('.errorlist,.invalid-feedback,.field-error,.form-error,[data-valmsg-for].field-validation-error'))
           .filter(e=>seen(e)&&e.innerText?.trim());
    groups.push({fields:fields.length,required:required.length,missing:missing.length,
       unavailable:blocked.length,flagged:flagged.length,messages:messages.length});
 }
 return groups;
}"""


async def observe(page):
    rows = await page.evaluate(INSPECT)
    if rows and form_signals_valid(rows):
        return rows


# BEGIN SUBMISSION FEEDBACK
def form_signals_valid(rows):
    return (
        type(rows) is list
        and bool(rows)
        and all(
            type(x) is dict
            and set(x)
            == {"fields", "required", "missing", "unavailable", "flagged", "messages"}
            and all(type(n) is int and n >= 0 for n in x.values())
            and 0 < x["fields"] >= x["required"] >= x["missing"] >= x["unavailable"]
            and x["fields"] >= x["flagged"]
            for x in rows
        )
    )


def submission_phase(row):
    action = row.get("action") or {}
    if action.get("kind") != "create" or "authorization" not in row:
        return None
    if row.get("status") != "executed":
        return "uncertain"
    form = row.get("form_proof") or {}
    before = row.get("before") or {}
    after = row.get("after") or {}
    if form.get("payload_checked") is not True or after.get("identity_prompt"):
        return "awaiting_read"
    marker = digest(row["marker"])
    reads = row.get("location_reads") or []
    if list_confirmed(row):
        return "fresh_read"
    table = row.get("table_probe") or {}
    if (
        action.get("source") == "prepared_form"
        and table.get("state") == "returned"
        and table.get("marker_sha256") == marker
        and table.get("slot") == action["slot"]
        and table.get("actor") == row["actor"]
    ):
        return "fresh_read"
    if (
        len(reads) == 2
        and row.get("redirect_path") == after["path"]
        and row.get("http") in (302, 303)
        and after["counts"].get(action["slot"], 0) > 0
        and row.get("location_control")
        and row["location_control"] != marker
        and all(
            item.get("actor") == row["actor"]
            and item.get("path") == after["path"]
            and item.get("status") == 200
            and item.get("view") == "created"
            and item.get("outcome") == "same"
            and item.get("observations") == [marker]
            and digest(item.get("matches")) == digest([1, 0])
            for item in reads
        )
    ):
        return "fresh_read"
    if after.get("path") in {before.get("path"), action["path"]} and any(
        x["flagged"] or x["messages"] for x in after.get("form_signals", [])
    ):
        return "form_feedback"
    if after["counts"].get(action["slot"], 0) > 0:
        return "echo"
    return "awaiting_read"


def form_submissions(steps):
    return [
        {
            "call": r["call"],
            "actor": r["actor"],
            "slot": r["action"]["slot"],
            "path": r["action"]["path"],
            "state": phase,
        }
        for r in steps
        if (phase := submission_phase(r)) is not None
    ]


def locked_destination(path):
    # Keep trailing slash aliases together when the browser follows a redirect.
    return path.rstrip("/") or "/"


# END SUBMISSION FEEDBACK
