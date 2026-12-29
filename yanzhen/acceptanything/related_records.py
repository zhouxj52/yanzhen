"""Model-selectable reads and new drafts below verified, freshly created objects.

Only natural UI navigation may discover a draft. Its owner, immediate parent,
token, form and initial content are rechecked before sending the single POST.
Never open an arbitrary record number or use an ID supplied by the model.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from . import blank_forms as forms
from .formats import require
from .record_location import confirmed

ENTITY = r"[a-zA-Z][a-zA-Z0-9_-]*"
MARK = r"qa-[a-f0-9]{16}"
NESTED = re.compile(
    rf"(?P<base>/(?:{ENTITY}/)*{MARK})/(?:drafts?|new)/(?P<id>[1-9]\d*)/?"
)
CREATE = re.compile(r"(?i)/(?:create|new|add)(?:[-/][a-z][a-z_-]*)?/?$")
NAME = re.compile(r"(?i)(?:name|title|subject|heading)")
INITIAL = re.compile(
    r"(?i)(?:new|untitled)(?: [a-z]{2,24}){0,2}|(?:新建|未命名)[一-龥]{0,8}"
)
EMPTY = re.compile(r"(?i)<p>(?:<br\s*/?>)?</p>")
BODY = re.compile(r"(?i)(?:html|body|description|content|description_html|editor_html)")
META = re.compile(
    r"(?:tags|labels)\[[a-z0-9_-]+\]\[(?:name|value)\]|(?:attachment_)?link_(?:url|name)"
    r"|(?:template|tag|category)[_-]search|changelog|summary|description|notes?"
)
SUBMIT = ":is(button[type=submit i],input[type=submit i],button:not([type])):visible"
INSPECT = r"""f=>{
 const show=e=>e.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
       !e.closest('[hidden],[aria-hidden=true],template') && e.getClientRects().length>0;
 if (!show(f)||f.action!==location.href||f.method!=='post'||f.noValidate||
     f.enctype!=='application/x-www-form-urlencoded'||f.target&&f.target!=='_self'||
     f.querySelector('[formaction],[formmethod],[formtarget],[formenctype],[formnovalidate],[dirname]'))return null;
 const inputs=[],buttons=[];
 for(const e of f.elements){
   if(!f.contains(e)||e.hasAttribute('form')||e.hasAttribute('dirname')||e.type==='file')return null;
   if(e.matches(':disabled')||e.type==='button'||e.tagName==='FIELDSET')continue;
   if(e.type==='submit'){
     if(e.name)return null;
     if(show(e))buttons.push((e.innerText||e.value||'').trim());
     continue;
   }
   if(e.checked||e.readOnly||e.pattern||e.autocomplete?.includes('password'))return null;
   if(!e.name){
     if(e.required||!['checkbox','text','search','hidden','color'].includes(e.type))return null;
     continue;
   }
   inputs.push({name:e.name,type:e.type,value:e.value,visible:show(e),min:e.minLength,max:e.maxLength});
 }
 return {inputs,buttons,pairs:[...new FormData(f)]}
}"""


def object_location(row):
    action, after = row.get("action", {}), row.get("after", {})
    marker = row.get("marker")
    path = after.get("path", "")
    if not (
        row.get("status") == "executed"
        and action.get("kind") == "create"
        and action.get("source") in {"blank_form", "new_draft", "structured_form"}
        and (row.get("form_proof") or {}).get("payload_checked") is True
        and marker
        and re.fullmatch(MARK, marker)
        and re.fullmatch(r"/[a-zA-Z][\w/-]*/?", path)
        and (path.rstrip("/").split("/")[-1] == marker or confirmed(row))
        and after.get("counts", {}).get(action["slot"], 0) > 0
        and not after.get("identity_prompt")
        and not forms.RESERVED.search(path)
        and forms.path_ok(path)
        and not forms.DENY.search(path)
        and not CREATE.search(path)
        and not re.search("(?i)/(drafts?|edit|delete|create|new|add)/", path)
    ):
        return
    return dict(path=path, slot=action["slot"], actor=row["actor"], call=row["call"])


def anchors(steps):
    return {record["slot"]: record for row in steps if (record := object_location(row))}


def links(records, path, actor):
    for slot, record in records.items():
        if record["path"] != path and actor != record["actor"]:
            yield dict(
                kind="open",
                source="created_record",
                path=record["path"],
                ref=slot,
                created=record["call"],
                label="独立读回 " + slot,
            )


def lineage(steps, records, actor):
    """Most recent successful action for this actor, before the current turn."""
    for row in reversed(steps):
        if row.get("actor") != actor or row.get("action", {}).get("kind") == "switch":
            continue
        action = row.get("action") or {}
        if (
            row["status"] != "executed"
            or action.get("kind") != "open"
            or action.get("source") in {"inventory", "created_record","created_list","observed_page"}
            or not CREATE.search(action["path"])
            or row["http"] != 200
        ):
            return
        m = NESTED.fullmatch(row["after"]["path"])
        if (
            not m
            or m["base"] != row["before"]["path"].rstrip("/")
            or not action["path"].startswith(m["base"] + "/")
        ):
            return
        for anchor in records.values():
            if anchor["path"].rstrip("/") == m["base"] and anchor["actor"] == actor:
                return dict(
                    parent=anchor["slot"],
                    arrived=row["call"],
                    path=row["after"]["path"],
                )
        return


def option(raw, origin, lineage, marker=None):
    if not raw or not lineage or origin not in MANAGED_ORIGINS:
        return
    path = lineage["path"]
    m = NESTED.fullmatch(path)
    if (
        not m
        or not forms.path_ok(path)
        or forms.DENY.search(path)
        or forms.RESERVED.search(path)
        or len(raw["buttons"]) != 1
    ):
        return
    label = raw["buttons"][0]
    if (
        not forms.SUBMIT.fullmatch(label)
        or not forms.safe(label)
        or forms.DENY.search(label)
        or forms.SENSITIVE.search(label)
    ):
        return
    main, token, value_pairs, shape = None, None, [], []
    for x in raw["inputs"]:
        k, v, t = x["name"], x["value"], x["type"]
        if not k or any(pair[0] == k for pair in value_pairs):
            return
        value_pairs.append([k, v])
        form_value = v
        if t == "hidden" and k in forms.HIDDEN - {"reload"}:
            if token or not v:
                return
            token, form_value = k, "[csrf]"
        elif t == "text" and NAME.fullmatch(k) and x["visible"]:
            if (
                main
                or x["min"] > 19
                or 0 <= x["max"] < 19
                or not (v == marker if marker else not v or INITIAL.fullmatch(v))
            ):
                return
            main, form_value = k, "[title]"
        elif BODY.fullmatch(k) and t == "textarea" and (not v or EMPTY.fullmatch(v)):
            form_value = "[empty]"
        elif (
            k == "editor"
            and t == "hidden"
            and re.fullmatch(r"(?i)(?:wysiwyg|markdown|plain|html|richtext)\d*", v)
        ):
            pass
        elif (
            META.fullmatch(k)
            and t in ("text", "hidden", "search", "textarea", "url")
            and not v
        ):
            pass
        elif (
            re.fullmatch(r"(?:draft_id|attachment_link_uploaded_to|parent_draft_id)", k)
            and t == "hidden"
            and v == m["id"]
        ):
            pass
        elif k in {"template", "is_template"} and t == "hidden" and v in {"false", "0"}:
            pass
        else:
            return
        shape.append((k, t, form_value))
    if not main or not token or value_pairs != raw["pairs"]:
        return
    return dict(
        kind="create",
        source="new_draft",
        label=label,
        method="post",
        field=main,
        shape=digest([lineage, shape]),
        encoding="application/x-www-form-urlencoded",
        **lineage,
    )


async def discover(page, start, trail, redact):
    if not trail:
        return []
    url = urlsplit(start)
    origin = url.scheme + "://" + url.netloc
    if (
        url.query
        or url.fragment
        or origin not in MANAGED_ORIGINS
        or url.path != trail["path"]
        or redact(url.path) != url.path
    ):
        return []
    found = []
    for i, raw in enumerate(
        await page.locator("form").evaluate_all("fs=>fs.map(" + INSPECT + ")")
    ):
        idea = option(raw, origin, trail)
        if idea and redact(idea["label"]) == idea["label"]:
            found.append(
                dict(
                    idea,
                    edit=f'form >> nth={i} >> input[name="{idea["field"]}"]:visible',
                    submit=f"form >> nth={i} >> {SUBMIT}",
                    extra=[],
                )
            )
    return found if len(found) == 1 else []


async def bind(page, act, marker, trail):
    url = urlsplit(page.url)
    origin = url.scheme + "://" + url.netloc
    form = page.locator(act["edit"]).locator("xpath=ancestor::form[1]")
    raw = await form.evaluate(INSPECT)
    fresh = option(raw, origin, trail, marker)
    expected = {
        k: v for k, v in act.items() if k not in {"edit", "submit", "extra", "slot"}
    }
    require(
        fresh and fresh == expected and page.url == origin + act["path"],
        "新草稿来源或表单已经变动",
    )
    return lambda req: same_submission(req, raw["pairs"])


def same_submission(req, pairs):
    """Some rich editors serialize an empty line on submit. No other edits."""
    try:
        from collections import Counter

        def normalized(rows):
            return Counter(
                (k, "<p></p>" if BODY.fullmatch(k) and EMPTY.fullmatch(v) else v)
                for k, v in rows
            )

        return (
            req.is_navigation_request()
            and req.redirected_from is None
            and req.headers.get("content-type", "").split(";")[0].strip().lower()
            == "application/x-www-form-urlencoded"
            and normalized(forms.posted_fields(req.headers, req.post_data_buffer))
            == normalized(pairs)
        )
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return False


def observation(action, status, after):
    """A missing link or redirect is not proof that a permission was denied."""
    found = after["counts"].get(action["ref"], 0)
    if status in (401, 403) and not found:
        result = "refused"
    elif (
        status == 200
        and found
        and after["path"] == action["path"]
        and not after.get("identity_prompt")
    ):
        result = "observed"
    elif status == 404 and not found:
        result = "not_found"
    elif after.get("identity_prompt") and not found:
        result = "login_required"
    else:
        result = "unverified"
    return dict(
        slot=action["ref"],
        origin=action["created"],
        status=status,
        matches=found,
        state=result,
        location=after["path"],
    )
