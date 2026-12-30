"""Visible-only text input and privacy controls. Hidden controls are inspected, never set."""

from __future__ import annotations

import asyncio
import re

from ..verifyagent.schema import digest
from .editor_contract import (
    EDITOR_BODY,
    EDITOR_CSRF,
    EDITOR_EMPTY,
    EDITOR_SCOPE,
    EDITOR_TTL,
    editor_contract,
    editor_title,
)

FORM = 'form[method="post" i]:visible'
TITLE = ':is(input[name="title"],input[name="subject"],input[name="heading"]):visible'
TEXT = '[contenteditable="true"][role="textbox"]:visible'
BUTTON = (
    ':is(button:not([type]),button[type="submit" i],input[type="submit" i]):visible'
)
PICK = 'button[type="button" i][aria-haspopup="menu"][aria-controls]:visible'
PRIVATE = re.compile(r"^\s*(?:private|only me|仅自己可见|私有)\s*$", re.IGNORECASE)

# Data minimization: the page supplies structural information and safe synthetic
# account tokens only. The in-memory anti-forgery token never enters a journal.
INSPECT = r"""(form, marks) => {
 const visible = el => el.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
   el.getClientRects().length && !el.closest('[inert],[hidden],[aria-hidden="true"],template,[aria-disabled=true],dialog:not([open])') &&
   el.getBoundingClientRect().width>=2 && el.getBoundingClientRect().height>=2;
 const texts = Array.from(form.querySelectorAll('[contenteditable]:not([contenteditable="false"])'));
 const title = Array.from(document.querySelectorAll('h1')).filter(visible);
 const user=Array.from(new Set(document.body.innerText.match(/\bqa[0-9a-f]{12}\b/g)||[]));
 const body=document.body.innerText;
 const hasForbidden = document.querySelector('iframe,frame,object,embed,base[target],dialog[open],meta[http-equiv="refresh" i]');
 if (hasForbidden || form.method!=='post'|| form.action!==location.href || form.target && form.target!=='_self' ||
    form.enctype!=='application/x-www-form-urlencoded'||form.noValidate||!visible(form)||
    form.querySelector('[formaction],[formmethod],[formtarget],[formnovalidate],[formenctype],[dirname],[form]')||
    texts.length!==1||title.length!==1) return {error:'ambiguous'};
 const editor=texts[0];
 if(!visible(editor)||!editor.isContentEditable||editor.getAttribute('contenteditable')!=='true'||
    editor.getAttribute('role')!=='textbox'||editor.getAttribute('aria-readonly')==='true'||
    editor.querySelector('img,video,a,button,iframe,input,textarea,script,svg,object,canvas,form'))
    return {error:'ambiguous'};
 if((editor.innerText||'').replace(/\n$/,'')!==marks[1] ||
    (editor.textContent||'')!==marks[1])return {error:'fields'};
 const fields=[], buttons=[];
 let files=0;
 for(const el of form.elements) {
    if(!form.contains(el)||el.getAttribute('form')||el.matches(':disabled')||el.readOnly||
       el.hasAttribute('dirname')||el.autocomplete?.includes('password'))return {error:'fields'};
    if(el.type==='button'&&el.tagName==='BUTTON'&&!el.name)continue;
    if(el.tagName==='FIELDSET'&&!el.name)continue;
    if(!['INPUT','SELECT','TEXTAREA','BUTTON'].includes(el.tagName))return {error:'fields'};
    if(el.type==='submit'){
       if(el.name||!visible(el))return {error:'ambiguous'};
       buttons.push((el.innerText||el.value||'').trim());
       continue;
    }
    const required=el.required||el.getAttribute('aria-required')==='true';
    if(el.type==='file'){
       if(required||el.files.length||el.value||++files>1)return {error:'fields'};
       continue;
    }
    if(el.type==='select-one'&&!el.name&&visible(el)&&!required)continue;
    if(!el.name||el.pattern||el.getAttribute('list'))return {error:'fields'};
    const k=el.name, type=el.type;
    const row={key:k, type, required, visible:!!visible(el), empty:el.value==='', same:el.value===el.defaultValue};
    if(type==='hidden'){
       if(/^(?:_?csrf(?:middlewaretoken|[-_]?token)?|authenticity_token|_token)$/i.test(k)) row.guard=el.value;
       if(/^(?:private|visibility|access|is_private)$/.test(k)) row.visibility=el.value;
    }else if(type==='select-one'){
       row.selected=el.selectedIndex;
       row.options=Array.from(el.options).map(o=>({code:o.value, label:o.label.trim(),
             enabled:!o.matches(':disabled')&&!o.hidden&&!o.closest('optgroup[hidden]')}));
    }else if(/^(?:title|subject|heading)$/.test(k)){
       row.matches=el.value===marks[0] && !el.defaultValue && (!marks[0]||!el.validationMessage);
       row.long_enough=el.minLength<=19 && (el.maxLength<0||el.maxLength>=19);
    }
    fields.push(row);
 }
 const triggers=Array.from(form.querySelectorAll('button[type=button][aria-haspopup=menu][aria-controls]')).filter(visible);
 return {fields, files, buttons, user, heading:title[0].innerText.trim(), triggers:triggers.length,
   counts:marks.slice(2).map(m=>body.split(m).length-1)};
}"""

MENU = r"""trigger => {
 const id=trigger.getAttribute('aria-controls');
 if(!/^[A-Za-z][A-Za-z0-9_-]{0,64}$/.test(id))return null;
 const regions=document.querySelectorAll('#'+CSS.escape(id));
 if(regions.length!==1||!trigger.form.contains(regions[0])||trigger.getAttribute('aria-expanded')!=='true')return null;
 const region=regions[0],menus=region.matches('[role=menu]')?[region]:[...region.querySelectorAll('[role=menu]')];
 if(menus.length!==1||region.getAttribute('aria-hidden')==='true')return null;
 const menu=menus[0], rows=[];
 if(menu.querySelector('a,input,select,textarea,[formaction],[formmethod],[form]'))return null;
 for (const el of menu.querySelectorAll('[role=menuitem],button')){
   if(el.tagName!=='BUTTON'||el.type!=='button'||el.name||el.disabled||el.getAttribute('role')!=='menuitem'||
      el.closest('[hidden],[inert],[aria-hidden=true],[aria-disabled=true]')||
      !el.checkVisibility({visibilityProperty:true,opacityProperty:true})||el.getBoundingClientRect().width<3||
      el.getBoundingClientRect().height<3)return null;
   rows.push({label:el.innerText.trim(), attrs:Object.fromEntries(
       ['private','visibility','access','is-private','value'].filter(a=>el.hasAttribute('data-'+a))
            .map(a=>[a,el.getAttribute('data-'+a)]))});
 }
 return {id, rows};
}"""

READ = r"""(marks) => {
 const visible=el=>el.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
    el.getClientRects().length && !el.closest('[hidden],[aria-hidden=true],template,dialog:not([open]),[inert]');
 const users=[...new Set(document.body.innerText.match(/\bqa[0-9a-f]{12}\b/g)||[])];
 const counts=marks.map(m=>document.body.innerText.split(m).length-1);
 const exact=(test)=>Array.from(document.querySelectorAll('body *')).filter(e=>
    !e.children.length && !e.closest('form,nav,[role=menu],[contenteditable]') &&
    visible(e) && test((e.innerText||'').trim())).length;
 const privacy=exact(t=>/^(?:private|only me|私有|仅自己可见)$/i.test(t))===1 &&
    !exact(t=>/^(?:public|unlisted|公开|不公开)$/i.test(t));
 const title=[...document.querySelectorAll('h1,h2,h3,a,article header,strong')].some(e=>
    visible(e)&&!e.closest('form,nav')&&(e.innerText||'').trim()===marks[0]);
 const content=[...document.querySelectorAll('article,pre,td,code,main,p')].some(e=>
    visible(e)&&!e.closest('form,[contenteditable]')&&(e.innerText||'').trim()===marks[1]);
 // A repeated document title is meaningful only when the single current-page
 // navigation link and the main heading both point at this exact object.
 let navigation=null;
 if(counts[0]===2&&counts[1]===1&&counts[2]===0&&title){
   const one=s=>{const nodes=document.querySelectorAll(s);return nodes.length===1?nodes[0]:null};
   const heading=one('main h1'),current=one('nav [aria-current="page"]');
   const linkOk=e=>e?.matches('a[href]')&&visible(e)&&
     !e.closest('form,[contenteditable],[role=menu]')&&!e.hasAttribute('download')&&
     e.innerText.trim()===marks[0]&&e.href===location.href;
   const links=heading?[...heading.querySelectorAll('a[href]')].filter(linkOk):[];
   if(links.length===1&&!heading.closest('nav')&&linkOk(current)&&!current.closest('main')
       &&current!==links[0]&&visible(heading)&&visible(current.closest('nav'))){
      navigation=[links[0].pathname,current.pathname];
   }
 }
 return {users,counts,privacy,title,content,navigation};
}"""


class Refused(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def insist(test, reason):
    if not test:
        raise Refused(reason)


def subject(users, expected):
    return len(users) == 1 and digest(users[0]) == expected


def classify(raw, entry, subject_hash):
    if raw.get("error"):
        raise Refused(raw["error"])
    insist(subject(raw["user"], subject_hash), "identity")
    insist(
        editor_title(raw["heading"]) == entry["caption"] and len(raw["buttons"]) == 1,
        "ambiguous",
    )
    button = raw["buttons"][0].casefold()
    subject_text = re.escape(entry["caption"])
    match = re.fullmatch(
        r"(?:create|save)(?: (?:a|an|new))?(?: (public|unlisted|private))? "
        + subject_text,
        button,
    )
    insist(match, "ambiguous")
    shape = {
        "surface": "visible_textbox",
        "empty": [],
        "expires": None,
        "csrf": False,
        "file": raw["files"] == 1,
    }
    values = {}
    scope = None
    for field in raw["fields"]:
        key = field["key"]
        kind = field["type"]
        insist(
            key not in values and re.fullmatch("[a-zA-Z_][a-zA-Z0-9_-]{0,47}", key),
            "fields",
        )
        values[key] = ""
        if EDITOR_CSRF.fullmatch(key):
            insist(
                not shape["csrf"]
                and kind == "hidden"
                and re.fullmatch("[a-zA-Z0-9_+/=.~-]{8,512}", field.get("guard", "")),
                "fields",
            )
            values[key] = field["guard"]
            shape["csrf"] = True
        elif key in EDITOR_BODY:
            insist(
                "body" not in shape and kind == "hidden" and field["empty"], "fields"
            )
            shape["body"] = key
        elif key in EDITOR_SCOPE:
            insist(not scope and kind in ("select-one", "hidden"), "privacy")
            scope = field
            shape["scope"] = key
        elif key in {"title", "subject", "heading"}:
            insist(
                "title" not in shape
                and kind == "text"
                and field["visible"]
                and field["matches"]
                and field["long_enough"],
                "fields",
            )
            shape["title"] = key
        elif key in EDITOR_EMPTY:
            insist(
                not field["required"]
                and field["empty"]
                and field["same"]
                and (
                    kind in ("text", "textarea")
                    and field["visible"]
                    or kind == "datetime-local"
                    and key in {"expire_at", "expires_at"}
                ),
                "fields",
            )
            shape["empty"].append(key)
        elif key in EDITOR_TTL:
            insist(
                kind == "select-one"
                and not shape["expires"]
                and field["visible"]
                and not field["required"]
                and field["selected"] >= 0,
                "fields",
            )
            current = field["options"][field["selected"]]
            insist(
                current["enabled"] and current["code"] in ("never", "none", ""),
                "fields",
            )
            shape["expires"] = key
            values[key] = current["code"]
        else:
            raise Refused("fields")
    insist(
        scope and shape["csrf"] and "body" in shape and "title" in shape,
        "privacy" if not scope else "fields",
    )
    shape["empty"].sort()
    if scope["type"] == "select-one":
        insist(scope["visible"] and raw["triggers"] == 0, "privacy")
        shape["privacy"] = "select"
    elif raw["triggers"] == 1:
        shape["privacy"] = "menu"
    else:
        raise Refused("privacy")
    editor_contract(shape)
    return shape, values, scope, match[1]


def private_code(options):
    labels = [r["label"].casefold() for r in options]
    codes = [r["code"] for r in options]
    insist(
        1 <= len(options) <= 4
        and len(labels) == len(set(labels)) == len(set(codes))
        and all(r["enabled"] for r in options)
        and all(
            re.fullmatch(
                r"(?:[0-9]{1,3}|private|public|unlisted|only_me|true|false|internal)", c
            )
            for c in codes
        )
        and all(
            v
            in (
                "public",
                "private",
                "unlisted",
                "internal",
                "only me",
                "私有",
                "仅自己可见",
                "公开",
                "不公开",
            )
            for v in labels
        ),
        "privacy",
    )
    matches = [n for n, label in enumerate(labels) if PRIVATE.fullmatch(label)]
    insist(len(matches) == 1, "privacy")
    idx = matches[0]
    insist(codes[idx] not in ("public", "unlisted", "false", "internal"), "privacy")
    return codes[idx]


async def choose_private(form, scope, mode):
    if mode == "select":
        code = private_code(scope["options"])
        await form.locator(f'select[name="{scope["key"]}"]:visible').select_option(
            value=code
        )
        return code
    trigger = form.locator(PICK)
    insist(
        await trigger.count() == 1
        and await trigger.get_attribute("aria-expanded") == "false",
        "privacy",
    )
    await trigger.click()
    # Transitions can leave the menu present but transparent for several
    # frames. Wait for a stable, visible menu, without clicking a second time.
    menu = None
    for _ in range(16):
        current = await trigger.evaluate(MENU)
        if current and current["rows"] and current == menu:
            break
        menu = current
        await asyncio.sleep(0.05)
    else:
        raise Refused("privacy")
    rows = []
    for row in menu["rows"]:
        attrs = row["attrs"]
        insist(
            len(attrs) == 1 and set(attrs) <= {scope["key"].replace("_", "-"), "value"},
            "privacy",
        )
        rows.append(
            {"code": next(iter(attrs.values())), "label": row["label"], "enabled": True}
        )
    code = private_code(rows)
    insist(
        scope["visibility"] in {r["code"] for r in rows}
        and scope["visibility"] != code,
        "privacy",
    )
    choice = form.locator("#" + menu["id"]).get_by_role("menuitem", name=PRIVATE)
    insist(await choice.count() == 1 and await choice.is_visible(), "privacy")
    insist(await trigger.evaluate(MENU) == menu, "privacy")
    await choice.click()
    return code


async def inspect(page, entry, subject_hash, marks, filled=False):
    forms = page.locator(FORM).filter(has=page.locator(TEXT))
    insist(await forms.count() == 1, "ambiguous")
    form = forms.first
    raw = await form.evaluate(INSPECT, [*(marks[:2] if filled else ["", ""]), *marks])
    result = classify(raw, entry, subject_hash)
    return form, result, raw["counts"]


def confirmed(scope, shape, button, code):
    if shape["privacy"] == "select":
        return (
            private_code(scope["options"]) == code
            and scope["selected"] >= 0
            and scope["options"][scope["selected"]]["code"] == code
            and button not in ("public", "unlisted")
        )
    return button == "private" and scope["visibility"] == code


async def prepare(page, entry, subject_hash, marks):
    await page.locator(FORM).locator(TEXT).first.wait_for(state="visible", timeout=4000)
    form, (shape, values, scope, _), counts = await inspect(
        page, entry, subject_hash, marks
    )
    insist(counts == [0, 0, 0], "fields")
    code = await choose_private(form, scope, shape["privacy"])
    for _ in range(8):
        form, (current, live, scope, caption), counts = await inspect(
            page, entry, subject_hash, marks
        )
        insist(current == shape and live == values and counts == [0, 0, 0], "changed")
        if confirmed(scope, shape, caption, code):
            return shape, values, code
        await asyncio.sleep(0.05)
    raise Refused("privacy")


async def fill(page, entry, subject_hash, marks, shape, values, code):
    form, (current, live, scope, caption), counts = await inspect(
        page, entry, subject_hash, marks
    )
    insist(
        current == shape
        and live == values
        and counts == [0, 0, 0]
        and confirmed(scope, shape, caption, code),
        "changed",
    )
    await form.locator(TITLE).fill(marks[0])
    editor = form.locator(TEXT)
    await editor.click()
    await editor.press_sequentially(marks[1], delay=5)
    form, (current, live, scope, caption), counts = await inspect(
        page, entry, subject_hash, marks, True
    )
    insist(
        current == shape
        and live == values
        and counts[1:] == [1, 0]
        and confirmed(scope, shape, caption, code),
        "changed",
    )
    return form.locator(BUTTON), {
        **values,
        shape["scope"]: code,
        shape["body"]: marks[1],
        shape["title"]: marks[0],
    }
