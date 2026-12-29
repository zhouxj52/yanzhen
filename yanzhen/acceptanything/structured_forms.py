"""Compose a local creation form from fresh browser controls.

The planner can choose an ordinal from each non-sensitive menu. The browser,
not the model, supplies the actual value and an isolated synthetic marker. No
cookies, anti-forgery values, free-form text or option values enter the journal.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from pydantic import Field

from ..verifyagent.schema import Strict, digest
from . import blank_forms as f
from .formats import require
from .surfaces import surface_safe


class Selection(Strict):
    field: int = Field(ge=1, strict=True)
    option: int = Field(ge=1, strict=True)


GUIDE = (
    "structured_form 是已实测可填写的新建表单。selections 只用于这种创建，其他操作必须是空数组。"
    "按 inputs 的位置从 1 编号。select 类型可用 field 与 option 选择序号，未指定时用该项 default。"
    "不得猜选项含义。系统使用隔离的合成内容，名称为唯一标记。"
    "优先完成有明确需求和读回路径的创建，再核对同一对象和对照身份。"
)

ROUTE = re.compile(r"(?i)(?:new|add|create)(?:[-_][a-z][\w-]{0,18})?")
MENU = re.compile(
    r"(?i)(?:(?:[a-z]{2,16}[_-])?(?:categor(?:y|ies)|format|type|track|lang(?:uage)?|locale|colour|color|priority|kind|size|difficulty))(?:[_-]?id)?"
)
CONTENT = re.compile(
    r"(?i)body|text|content|note[s]?|description|abstract|details?|summary|message|caption|short_description"
)
WHOLE = re.compile(
    r"(?i)count|slot_count|duration|minutes|length|capacity|quantity|estimate|points|ordinal|position|sort_order|sequence|limit"
)
SAFE_NAME = re.compile(
    r"[A-Za-z][A-Za-z0-9_-]{0,39}(?:\[[a-zA-Z][a-zA-Z0-9_-]{0,31}\])*"
)
OTHER = re.compile(
    r"(?i)price|privat|public|cost|credit|notify|voucher|code|payment|budget|grant|team|assignee|manager|access|moder|member|purchase|attach|telephone|tracking|invite|staff|state|review|recording|login|confirm|captcha|refer|prefix|recipient|sender|privilege|approv|permissions?|recur|webhook|endpoint|author|authori|auth|activate|delete|toggle|report|share|booking|address|debug|callback|personal|dispatch"
)
BUTTON = ":is(button:not([type]),button[type=submit i],input[type=submit i]):visible"

INSPECT = r"""(form, send) => {
 const shown=e=>e.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
   !e.closest('[hidden],[aria-hidden=true],template') && e.getClientRects().length>0;
 if(!shown(form)||form.method!=='post'||form.noValidate||form.target&&form.target!=='_self'||
    form.querySelector('[formaction],[formmethod],[formenctype],[formtarget],[formnovalidate],[dirname],[contenteditable]'))return null;
 const controls=[],buttons=[];
 for(const e of form.elements) {
    if(!form.contains(e) || e.hasAttribute('form') || e.hasAttribute('dirname'))return null;
    if(e.tagName==='FIELDSET'||e.type==='button'||e.type==='reset')continue;
    if(e.matches(':disabled'))continue;
    if(e.form!==form||e.readOnly||e.pattern||e.autocomplete?.includes('password'))return null;
    if(e.type==='submit'){
        if(e.name||!shown(e))return null;
        buttons.push((e.innerText||e.value||'').trim());
        continue;
    }
    if(!e.name||e.checked||e.type==='file'||!['INPUT','SELECT','TEXTAREA'].includes(e.tagName))return null;
    const row={type:e.type,field:e.name,required:e.required,visible:shown(e),filled:!!e.value,
               min:e.minLength??-1,max:e.maxLength??-1,limits:[e.min||'',e.max||'',e.step||'']};
    if(e.type==='select-one'){
        row.options=Array.from(e.options).flatMap((o,i)=>o.matches(':disabled')||!o.value||o.hidden||
                o.closest('optgroup[hidden]')?[]:[{i,value:o.value,label:o.label,selected:o.selected}]);
    }
    if(send)row.value=e.value;
    controls.push(row);
 }
 return {encoding:form.enctype,action:form.action,controls,buttons,valid:(!send||form.checkValidity())}
}"""


def destination(start, end, label):
    page, post = map(urlsplit, (start, end))
    if (page.scheme, page.netloc) != (post.scheme, post.netloc) or any(
        p.query or p.fragment or p.username or p.password for p in (page, post)
    ):
        return False
    if (
        not f.SUBMIT.fullmatch(label)
        or not f.safe(label)
        or f.DENY.search(label)
        or f.SENSITIVE.search(label)
        or OTHER.search(label)
        or re.search(r"(?i)configur|refund|purchas|publish|export|import", label)
    ):
        return False
    paths = [page.path, post.path]
    roots = []
    for path in paths:
        head, _, last = path.rstrip("/").rpartition("/")
        base = head if ROUTE.fullmatch(last) else path
        if (
            not path.startswith("/")
            or "//" in path
            or len(path) > 159
            or not f.path_ok(path)
            or f.RESERVED.search(path)
            or f.DENY.search(path)
            or OTHER.search(path)
            or f.SENSITIVE.search(path)
            or re.search(
                "(?i)refund|logout|redirect|role|configur|payment|credential|register",
                path,
            )
            or not f.safe(path)
            or (base and base != "/" and not surface_safe(base))
        ):
            return False
        roots.append(base.rstrip("/"))
    if not (post.path == page.path or roots[0] == roots[1] and roots[0]):
        return False
    if ROUTE.fullmatch(page.path.rstrip("/").split("/")[-1]):
        return True
    # Inline composers without an explicit creation path require an unambiguous creation button.
    return bool(re.match(r"(?i)^(?:add|create|new)\b|^新增|^新建|^创建", label))


def number(limits):
    low, high, step = limits
    if any(v and not re.fullmatch("[0-9]{1,4}", v) for v in limits) or step == "0":
        return None
    lo = int(low or "0")
    value = lo or int(step or "1")
    if not 0 < value <= 1440 or high and int(high) < value:
        return None
    return str(value)


def menu(row):
    options = row["options"]
    if (
        not options
        or len({o["value"] for o in options}) != len(options)
        or any(
            not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,45}", o["value"])
            or not o["label"].strip()
            or f.DENY.search(o["label"])
            or OTHER.search(o["label"])
            for o in options
        )
    ):
        return None
    return {
        "count": len(options),
        "default": next((n for n, o in enumerate(options, 1) if o["selected"]), 1),
        "options_hash": digest([[o["i"], o["value"], o["label"]] for o in options]),
        "values": [digest([row["field"], o["value"]]) for o in options],
    }


def fits(row, size):
    return row["min"] <= size and (row["max"] < 0 or row["max"] >= size)


def proposal(row, start, actor, redact):
    if not row or len(row["buttons"]) != 1 or row["encoding"] not in f.TYPES:
        return
    label = row["buttons"][0]
    path = urlsplit(row["action"]).path
    if not destination(start, row["action"], label) or any(
        redact(t) != t for t in [label, path]
    ):
        return
    fields = row["controls"]
    if len({c["field"].lower() for c in fields}) != len(fields):
        return
    inputs = []
    primary = token = None
    for c in fields:
        name, typ = c["field"], c["type"]
        if typ == "hidden":
            if token or not c["filled"] or name not in f.HIDDEN - {"reload"}:
                return
            token = name
            continue
        if (
            not SAFE_NAME.fullmatch(name)
            or f.SENSITIVE.search(name)
            or f.BLOCK.search(name)
            or f.DENY.search(name)
            or OTHER.search(name)
            or redact(name) != name
            or not f.safe(name)
        ):
            return
        if typ in ("checkbox", "radio") and not c["required"]:
            continue
        if not c["visible"]:
            return
        leaf = name.rstrip("]").split("[")[-1]
        spec = {"field": name, "type": typ, "required": c["required"]}
        if typ == "select-one":
            options = menu(c)
            if not MENU.fullmatch(leaf) or not options:
                return
            spec.update(type="select", **options)
        elif typ in ("text", "textarea"):
            if c["filled"]:
                return
            if (
                f.TEXT.fullmatch(leaf)
                and typ == "text"
                and primary is None
                and fits(c, 19)
            ):
                primary = name
                spec["type"] = "marker"
            elif c["required"] and CONTENT.fullmatch(leaf) and fits(c, 18):
                spec["type"] = "detail"
            elif not c["required"] and (
                CONTENT.fullmatch(leaf) or f.TEXT.fullmatch(leaf)
            ):
                spec["type"] = "blank"
            else:
                return
        elif (
            typ == "number"
            and WHOLE.fullmatch(leaf)
            and not c["filled"]
            and (value := number(c["limits"]))
        ):
            spec["value"] = value
        else:
            return
        inputs.append(spec)
    if not primary or not inputs:
        return
    # Blank single-marker forms already have a stricter, established executor.
    if (
        not any(i["type"] in {"select", "number", "detail"} for i in inputs)
        and f.CREATION.search(urlsplit(start).path)
        and f.TEXT.fullmatch(primary)
    ):
        return
    result = {
        "kind": "create",
        "source": "structured_form",
        "method": "post",
        "path": path,
        "entry": urlsplit(start).path,
        "label": label,
        "field": primary,
        "inputs": inputs,
        "encoding": row["encoding"],
        "actor": actor,
        "csrf": bool(token),
    }
    return {**result, "shape": digest(result)}


async def discover(page, start, actor, redact):
    url = urlsplit(start)
    if url.scheme + "://" + url.netloc not in f.MANAGED_ORIGINS or page.url != start:
        return []
    forms = await page.locator("form").evaluate_all(
        "(forms)=>forms.map(f=>(" + INSPECT + ")(f,false))"
    )
    results = []
    for idx, row in enumerate(forms):
        item = proposal(row, start, actor, redact)
        if not item:
            continue
        if sum(1 for x in forms if x and x["action"] == row["action"]) != 1:
            continue
        root = f"form >> nth={idx} >> "
        results.append(
            {
                **item,
                "extra": [],
                "edit": root + 'input[name="' + item["field"] + '"]:visible',
                "submit": root + BUTTON,
            }
        )
    return results


def selected(action, selections):
    values = {}
    for choice in selections:
        i = choice.field
        require(
            action.get("source") == "structured_form"
            and i not in values
            and 1 <= i <= len(action["inputs"]),
            "选择未绑定当前表单或字段重复",
        )
        item = action["inputs"][i - 1]
        require(
            item["type"] == "select" and 1 <= choice.option <= item["count"],
            "可选项编号无效",
        )
        values[i] = choice.option
    return values


def synthetic(item, marker):
    return {
        "detail": "d-" + marker[3:],
        "marker": marker,
        "number": item.get("value"),
        "blank": "",
    }[item["type"]]


async def fill(page, act, actor, marker, redact, selections):
    require(
        actor == act["actor"] and re.fullmatch("qa-[a-f0-9]{16}", marker),
        "创建身份或标记不符",
    )
    form = page.locator(act["edit"]).locator("xpath=ancestor::form[1]")
    start = page.url
    raw = await form.evaluate(INSPECT, False)
    action = proposal(raw, start, actor, redact)
    require(
        action
        and action
        == {
            k: v for k, v in act.items() if k not in {"slot", "edit", "submit", "extra"}
        },
        "创建表单已变化",
    )
    choices = selected(action, selections)
    values = {}
    picks = []
    actual = {c["field"]: c for c in raw["controls"]}
    for n, item in enumerate(act["inputs"], 1):
        name = item["field"]
        control = form.locator('[name="' + name + '"]')
        require(
            await control.count() == 1 and await control.is_visible(),
            "字段未显示或不唯一",
        )
        if item["type"] == "select":
            index = choices.get(n, item["default"])
            opt = actual[name]["options"][index - 1]
            await control.select_option(index=opt["i"], timeout=3500)
            values[name] = opt["value"]
            picks.append(
                {
                    "field": n,
                    "option": index,
                    "via": "model" if n in choices else "default",
                }
            )
        else:
            value = synthetic(item, marker)
            if value:
                await control.fill(value, timeout=3500)
            values[name] = value
    fresh = await form.evaluate(INSPECT, True)
    require(
        page.url == start
        and fresh
        and fresh["valid"]
        and all(raw[k] == fresh[k] for k in ("encoding", "action", "buttons"))
        and len(fresh["controls"]) == len(raw["controls"]),
        "提交前字段或约束变化",
    )
    pairs = []
    for old, new in zip(raw["controls"], fresh["controls"], strict=True):
        name = old["field"]
        value = new["value"]
        compare = ("type", "field", "required", "visible", "min", "max", "limits")
        require(all(old[k] == new[k] for k in compare), "提交前字段或类型变化")
        if old["type"] in ("checkbox", "radio"):
            continue
        if old["type"] == "hidden":
            require(bool(value), "表单凭据已失效")
        else:
            require(value == values[name], "提交前字段不一致")
            if old["type"] == "select-one":
                updated = menu(new)
                require(
                    updated and updated["options_hash"] == menu(old)["options_hash"],
                    "提交前选项变化",
                )
        pairs.append([name, value])
    receipt = {
        "actor": actor,
        "shape": act["shape"],
        "marker": digest(marker),
        "picks": picks,
        "values": [digest([k, v]) for k, v in pairs if k in values],
    }
    # Only the short-lived guard retains the live anti-forgery field.
    return lambda req: f.matches(req, act["encoding"], pairs), receipt
