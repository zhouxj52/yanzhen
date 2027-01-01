"""Submit only the marker in a verified native composer with constrained defaults.

Unchanged defaults are part of the request contract, not values that the model
can edit. Ignored optional controls must be absent at the actual POST boundary.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..verifyagent.schema import digest
from . import blank_forms as f
from . import structured_forms as sf
from .formats import require
from .surfaces import surface_safe

# BEGIN COMPOSER CONTRACT
COMPOSER_GUIDE = (
    "带 composer 的 structured_form 只在新建页填写一个唯一标记，其余字段保持表单初始状态。"
    "retained 为保留的数值、颜色或编辑器页签，blank 表示仍为空。未勾选项不会提交。"
    "只有验证默认行为或创建前置对象时才选。不能据此推断编辑、修改默认值、权限或外部流程已验证。"
    "selections 必须为空。创建后从列表或对象页重新核对，并切换到另一适用身份对照。"
)
COMPOSER_NAMES = re.compile(
    r"(?i)(?P<base>name|title|label|summary|subject|caption|heading|description|notes?|details?|abstract|body|text|content)"
    r"(?:[_-](?:[0-9]{1,2}|[a-z]{2}(?:[-_][a-z]{2})?))?"
)
COMPOSER_AMOUNT = re.compile(
    r"(?i)(?:default[-_])?(?:duration|minutes|capacity|quantity|count|length|points|position|sequence|estimate|size)"
)
COMPOSER_COLOUR = re.compile(r"(?i)(?:(?:accent|default|background)[-_])?colou?r")
COMPOSER_DATES = re.compile(
    r"(?i)(?:due|deadline|begin|end|start|until)(?:[-_](?:date|time|at))?"
)
COMPOSER_TAB = re.compile(
    r"(?i)(?:(?:markdown|editor|markup|format|view|text|content|description|body|richtext|mode|nav|tabs?|preview)"
    r"(?:[-_]|$)){1,4}(?:[0-9]{1,2})?"
)


def composer_default(field, value):
    if type(value) is not str:
        return
    if (
        COMPOSER_AMOUNT.fullmatch(field)
        and re.fullmatch("[1-9][0-9]{0,3}", value)
        and int(value) <= 1440
    ):
        return "number"
    if COMPOSER_COLOUR.fullmatch(field) and re.fullmatch(
        "#(?:[0-9A-Fa-f]{3}){1,2}", value
    ):
        return "colour"
    if COMPOSER_TAB.fullmatch(field) and value in (
        "on",
        "edit",
        "write",
        "text",
        "source",
        "markdown",
    ):
        return "tab"


def composer_valid(opt):
    if not (
        set(opt)
        == {
            "kind",
            "source",
            "method",
            "entry",
            "path",
            "label",
            "actor",
            "inputs",
            "field",
            "csrf",
            "encoding",
            "slot",
            "shape",
            "composer",
        }
        and type(opt["composer"]) is int
        and opt["composer"] == 1
        and opt["csrf"] is True
        and opt["source"] == "structured_form"
        and opt["kind"] == "create"
        and opt["method"] == "post"
        and opt["entry"] == opt["path"]
        and type(opt["actor"]) is str
        and opt["actor"]
        and opt["actor"] != "anonymous"
        and opt["encoding"]
        in ("multipart/form-data", "application/x-www-form-urlencoded")
        and re.fullmatch(
            r"(?:/[A-Za-z][A-Za-z0-9_-]*)+/(?:new|create|add)/?",
            opt["entry"],
            re.IGNORECASE,
        )
        and surface_safe(opt["path"].rstrip("/").rpartition("/")[0])
        and not re.search(
            r"(?i)unsub|order|connect|moder|recur|invite|credential|secret|session|access|attach|price|upgrade|approve|privilege|external|account|contract|member|team|review|transfer|recipient|integrat|dispatch|reserv|share|role|voucher|refund|export|purchase|transaction|grant|publish|visible|confirm|assign",
            opt["path"],
        )
        and re.fullmatch(
            r"(?i)(?:save|add|create|new)(?: (?:new )?[a-z]{2,24}){0,2}|(?:保存|新增|新建|创建)[一-龥]{0,10}",
            opt["label"],
        )
        and not re.search(
            r"(?i)pay|send|buy|publish|confirm|invite|auth|share|register|charge|grant|install|approve|subscribe|delete|remove|run|execute|start|import|export|submit|upload|download|deploy|revoke|cancel|通知|发送|发布|付款|支付|授权|删除|邀请|启用",
            opt["label"],
        )
        and re.fullmatch("R[1-9][0-9]*", opt["slot"])
        and type(opt["inputs"]) is list
        and digest({k: v for k, v in opt.items() if k not in ("shape", "slot")})
        == opt["shape"]
    ):
        return False
    primary = []
    fields = set()
    keys = {"field", "type", "required"}
    for item in opt["inputs"]:
        name, typ = item["field"], item["type"]
        if (
            type(item["required"]) is not bool
            or not re.fullmatch("[a-zA-Z][a-zA-Z0-9_-]{0,48}", name)
            or name.casefold() in fields
        ):
            return False
        fields.add(name.casefold())
        field = COMPOSER_NAMES.fullmatch(name)
        if typ == "marker":
            if (
                set(item) != keys
                or not field
                or field["base"].lower()
                not in (
                    "name",
                    "title",
                    "label",
                    "summary",
                    "subject",
                    "caption",
                    "heading",
                )
            ):
                return False
            primary.append(name)
        elif typ == "retained":
            if (
                set(item) != keys | {"format", "value"}
                or item["format"] not in ("number", "colour", "tab")
                or item["format"] != composer_default(name, item["value"])
                or (item["format"] == "tab" and item["required"])
            ):
                return False
        elif typ == "blank":
            if (
                set(item) != keys
                or item["required"]
                or not (field or COMPOSER_DATES.fullmatch(name))
            ):
                return False
        else:
            return False
    return primary == [opt["field"]]


# END COMPOSER CONTRACT

# No values in the evidence except the reviewed scalar defaults. The anti-forgery
# value is used only for ephemeral browser dispatch, never sent to the planner.
INSPECT = r"""(form,send)=>{
 const shown=e=>e.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
   !e.closest('[hidden],[aria-hidden=true],template,dialog:not([open])') && e.getClientRects().length>0;
 if(!shown(form)||form.method!=='post'||form.noValidate||form.target&&form.target!=='_self'||
    form.action!==location.href||form.querySelector('[formaction],[formmethod],[formenctype],[formtarget],[formnovalidate],[dirname],[contenteditable]'))return null;
 const controls=[],buttons=[],tabs=new Map();
 for (const e of form.elements){
   if(!form.contains(e)||e.hasAttribute('form')||e.hasAttribute('dirname')) return null;
   if(e.tagName==='FIELDSET'||e.type==='button'||e.type==='reset'||e.matches(':disabled')) continue;
   if(e.form!==form||e.readOnly||e.autocomplete?.includes('password')||!['INPUT','BUTTON','TEXTAREA'].includes(e.tagName))return null;
   if(e.type==='submit'){
     if(e.name||!shown(e))return null;
     buttons.push((e.innerText||e.value||'').trim());
     continue;
   }
   if(!e.name)return null;
   const required=e.required||e.getAttribute('aria-required')==='true';
   if(e.type==='checkbox'){
     if(required||!shown(e)||e.indeterminate||e.checked||e.defaultChecked||e.hasAttribute('checked'))return null;
     // Unchecked inputs are not successful controls. The payload guard will
     // also reject the request if this changes during submission.
     continue;
   }
   if(e.type==='radio'){
     const holder=e.closest('[role=tablist]');
     if(!holder||required||e.getAttribute('role')!=='tab'||e.defaultChecked!==e.checked||
        e.getAttribute('aria-selected')!==String(e.checked))return null;
     if(!tabs.has(e.name))tabs.set(e.name,{holder,checked:0,total:0});
     const group=tabs.get(e.name);
     if(group.holder!==holder)return null;
     group.total++;
     if(!e.checked)continue;
     group.checked++;
   } else if(e.type!=='hidden'&&!shown(e)) return null;
   if(!['text','number','hidden','radio','datetime-local','date','time','textarea','color'].includes(e.type))return null;
   const token=e.type==='hidden';
   controls.push({field:e.name,type:e.type,required,filled:!!e.value,
      value:(!token||send)?e.value:null, pristine:e.defaultValue===e.value,
      valid:e.validity.valid,pattern:!!e.pattern,min:e.minLength??-1,max:e.maxLength??-1});
 }
 if([...tabs.values()].some(g=>g.total<2||g.checked!==1))return null;
 return {controls,buttons,action:form.action,encoding:form.enctype}
}"""


def proposal(raw, start, actor, redact, *, marker=None):
    if (
        not raw
        or raw["action"] != start
        or len(raw["buttons"]) != 1
        or actor == "anonymous"
    ):
        return
    label = raw["buttons"][0]
    path = urlsplit(start).path
    if (
        not sf.destination(start, raw["action"], label)
        or redact(label) != label
        or redact(path) != path
    ):
        return
    inputs = []
    primary = token = None
    for row in raw["controls"]:
        name, typ, value = row["field"], row["type"], row["value"]
        if typ == "hidden":
            if (
                token
                or not row["filled"]
                or name not in f.HIDDEN - {"reload"}
                or row["required"]
            ):
                return
            token = name
            continue
        if redact(name) != name or not f.safe(name):
            return
        if marker and not row["valid"]:
            return
        field = COMPOSER_NAMES.fullmatch(name)
        item = {"field": name, "required": row["required"]}
        if (
            typ == "text"
            and field
            and f.TEXT.fullmatch(field["base"])
            and not primary
            and value == (marker or "")
            and not row["pattern"]
            and sf.fits(row, 19)
        ):
            if not marker and not row["pristine"]:
                return
            primary = name
            item["type"] = "marker"
        elif value:
            style = composer_default(name, value)
            if (
                not row["valid"]
                or (
                    style == "number"
                    and (not row["pristine"] or typ not in ("text", "number"))
                )
                or (style == "colour" and typ not in ("text", "color"))
                or (style == "tab" and typ != "radio")
                or not style
            ):
                return
            item.update(type="retained", value=value, format=style)
        elif (
            not row["required"]
            and row["pristine"]
            and row["valid"]
            and not row["pattern"]
            and (
                (typ in ("text", "textarea") and field)
                or (
                    typ in ("date", "time", "datetime-local")
                    and COMPOSER_DATES.fullmatch(name)
                )
            )
        ):
            item["type"] = "blank"
        else:
            return
        inputs.append(item)
    body = {
        "kind": "create",
        "source": "structured_form",
        "method": "post",
        "path": path,
        "entry": path,
        "label": label,
        "field": primary,
        "inputs": inputs,
        "encoding": raw["encoding"],
        "actor": actor,
        "csrf": bool(token),
        "composer": 1,
    }
    full = {**body, "shape": digest(body)}
    if primary and composer_valid(dict(full, slot="R1")):
        return full


async def discover(page, start, actor, redact):
    parsed = urlsplit(start)
    if (
        actor == "anonymous"
        or parsed.scheme + "://" + parsed.netloc not in f.MANAGED_ORIGINS
        or page.url != start
        or not re.fullmatch(r"(?i).*/(?:add|new|create)/?", parsed.path)
    ):
        return []
    forms = await page.locator("form").evaluate_all(
        "(fs)=>fs.map(f=>(" + INSPECT + ")(f,false))"
    )
    if sum(bool(x) for x in forms) != 1:
        return []
    for i, row in enumerate(forms):
        item = proposal(row, start, actor, redact)
        if item:
            root = f"form >> nth={i} >> "
            return [
                {
                    **item,
                    "edit": root + 'input[name="' + item["field"] + '"]:visible',
                    "submit": root + sf.BUTTON,
                    "extra": [],
                }
            ]
    return []


async def bind(page, act, actor, marker, redact, selections):
    require(
        not selections
        and actor == act["actor"]
        and re.fullmatch("qa-[a-f0-9]{16}", marker),
        "默认值不可由模型修改",
    )
    public = {
        k: v for k, v in act.items() if k not in {"slot", "edit", "submit", "extra"}
    }
    start = page.url
    require(
        await discover(page, start, actor, redact)
        == [{k: v for k, v in act.items() if k != "slot"}],
        "新建入口与页面不符",
    )
    editor = page.locator(act["edit"])
    form = editor.locator("xpath=ancestor::form[1]")
    await editor.fill(marker, timeout=3500)
    after = await form.evaluate(INSPECT, True)
    require(
        page.url == start
        and proposal(after, start, actor, redact, marker=marker) == public,
        "输入后表单、默认值或必填条件变化",
    )
    pairs = [[c["field"], c["value"]] for c in after["controls"]]
    receipt = {
        "actor": actor,
        "shape": act["shape"],
        "marker": digest(marker),
        "picks": [],
        "values": [digest(pair) for pair in pairs if pair[0] not in f.HIDDEN],
    }
    return lambda req: f.matches(req, act["encoding"], pairs), receipt
