"""Lease-local, single-marker creation and search forms.

Discovery never exports field values. Every other successful input must be a CSRF
field or empty. The transport compares the actual submission to the observed
fields before allowing the first navigation. No attachments or field overrides.
"""

from __future__ import annotations

from collections import Counter
from email.parser import BytesParser
from email import policy
import re
from urllib.parse import parse_qsl, urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from .exploration import path_ok, safe
from .interactive import DENY
from .formats import require
from .preferences import HIDDEN

# In discovery only structural data leaves the browser. During dispatch the
# CSRF field and marker live in memory solely to authorize this request.
INSPECT = r"""(f, marker) => {
 const visible = e => e.checkVisibility({visibilityProperty:true,opacityProperty:true}) &&
   !e.closest('[hidden],[aria-hidden=true],template') && e.getClientRects().length>0;
 if (!visible(f) || !f.action || f.target && f.target!=='_self' || f.noValidate ||
     f.querySelector('[formaction],[formmethod],[formenctype],[formtarget],[formnovalidate],[dirname]'))return null;
 const controls=[], pairs=[], missing=[];
 for (const el of f.elements) {
   if (['FIELDSET','OUTPUT'].includes(el.tagName) || el.matches(':disabled')) continue;
   if (!f.contains(el) || el.hasAttribute('form') || el.hasAttribute('dirname')) return null;
   const type=el.type,name=el.name;
   if(!type || typeof name !== 'string') return null;
   if (type==="button" || type==="reset") continue;
   const shown = visible(el);
   if(type.startsWith('select-') && shown && el.required && !el.value){
     missing.push({name,available:[...el.options].filter(o=>!o.matches(':disabled')&&o.value).length});
   }
   if(type==='submit'){
     controls.push({type,name,shown,label:(el.innerText||el.value||el.getAttribute('aria-label')||'').trim()});
     continue;
   }
   if(!name) {
     if(el.required || !['text','search','hidden'].includes(type)) return null;
     continue;
   }
   if(type==='file' && el.files?.length)return null;
   const blank = el.value==='' || type==='textarea' && /^<p>(<br\s*\/?>)?<\/p>$/.test(el.value);
   controls.push({type,name,required:!!el.required,shown,modified:!blank,
       restricted:!!(el.readOnly || el.pattern || el.autocomplete?.includes('password')),
       max:el.maxLength??-1,min:el.minLength??-1});
   if(marker!==null)pairs.push([name,el.value])
 }
 return {method:f.method,action:f.action,encoding:f.enctype,controls,missing,pairs}
}"""
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,62}(?:\[(?:\w{1,32})?\])*")
TEXT = re.compile(r"(?i)(?:name|title|label|summary|subject|caption|heading)")
SEARCH = re.compile(r"(?i)(?:q|s|query|term|search|text|filter|keyword)")
SENSITIVE = re.compile(
    r"(?i)url|link|role|grants?|privileg|permissions?|login|account|owner|session|auth|credential|passw|secret|api[-_]?key|(?:^|[\[-])id\]?$|identity|accept|terms|confirm|method|action|redirect|return|execute|(?<!de)script|external|invite|mail|notif|pay|publish|order|webhook|billing|connect|status|hidden|upload|register|newsletter|address|phone|sell|cart|currency|amount|admin|sudo|password|user|file|delete|erase|drop|override"
)
BLOCK = re.compile(
    r"(?i)^(?:_+|[a-z0-9]{24,})$|token|csrf|auth|secret|passw|session|privilege|address|mail|account|invite|credential|apikey|admin|key|phone|login|user|cookie"
)
SUBMIT = re.compile(
    r"(?i)^(?:save|add|create|new)(?: (?:new )?[a-z]{2,24}){0,2}$|^(?:保存|新增|新建|创建)[一-龥]{0,10}$"
)
CREATION = re.compile(r"(?i)(?:^|[/_-])(?:new|add|create)(?:$|[/_-])|新建|新增|创建")
RESERVED = re.compile(
    r"(?i)(?:^|[/_-])(?:edit|update|manage|reset|disable|enable|publish|close|write|set|change|clone|copy|start|stop|job|grant|toggle|install|import|export|sync|activate|download|billing|secret|logout|register|profile|settings|terms|admin|users?|roles?|token|session|payment|share|permissions?|auth)(?:$|[/_-])"
)
TYPES = {"application/x-www-form-urlencoded", "multipart/form-data"}


def hints(row):
    """Describe a required choice without copying its selected or offered values."""
    for item in row["missing"]:
        name = item["name"]
        if not NAME.fullmatch(name) or BLOCK.search(name):
            continue
        leaf = name.rstrip("[]").split("[")[-1]
        if (
            not re.fullmatch("[A-Za-z][a-zA-Z_-]{0,32}", leaf)
            or not safe(leaf)
            or type(item["available"]) is not int
            or item["available"] < 0
        ):
            continue
        yield dict(field=leaf, available=item["available"])


def option(row, start, marker=None):
    if not row or row["missing"] or row["encoding"] not in TYPES:
        return
    parsed = urlsplit(row["action"])
    dest = parsed.path
    page = urlsplit(start)
    if (
        parsed.scheme != page.scheme
        or parsed.netloc != page.netloc
        or parsed.query
        or parsed.fragment
        or not path_ok(dest)
        or DENY.search(dest)
        or RESERVED.search(dest)
        or not safe(dest)
        or not re.fullmatch(r"/[a-zA-Z][\w/-]*/?", dest)
    ):
        return
    fields = row["controls"]
    buttons = [x for x in fields if x["type"] == "submit"]
    inputs = [x for x in fields if x["type"] != "submit"]
    if (
        not buttons
        or any(x["name"] for x in buttons)
        or not any(x["shown"] for x in buttons)
    ):
        return
    if len(set(x["name"] for x in inputs)) != len(inputs):
        return
    for field in inputs:
        k = field["name"]
        if not NAME.fullmatch(k):
            return
    names = [
        x
        for x in inputs
        if x["shown"] and x["type"] in {"text", "search"} and not x["restricted"]
    ]
    if row["method"] == "get":
        if (
            len(inputs) != 1
            or not names
            or not SEARCH.fullmatch(names[0]["name"])
            or not re.search(r"(?i)/(?:search|find|lookup|query|filter)/?$", dest)
            or any(x["label"] and DENY.search(x["label"]) for x in buttons)
        ):
            return
        return dict(
            kind="search",
            method="get",
            source="simple_query",
            label="检索",
            field=names[0]["name"],
            path=dest,
        )
    if (
        row["method"] != "post"
        or len(buttons) != 1
        or not CREATION.search(page.path)
        or page.query
        or page.fragment
        or RESERVED.search(page.path)
        or DENY.search(page.path)
        or not path_ok(page.path)
        or not safe(page.path)
    ):
        return
    label = buttons[0]["label"]
    if (
        not SUBMIT.fullmatch(label)
        or not safe(label)
        or DENY.search(label)
        or SENSITIVE.search(label)
    ):
        return
    names = [x for x in names if TEXT.fullmatch(x["name"])]
    if len(names) != 1:
        return
    main = names[0]
    if (
        main["min"] > 19
        or 0 <= main["max"] < 19
        or main["modified"] != (marker is not None)
    ):
        return
    token = None
    for field in inputs:
        if field == main:
            continue
        k = field["name"]
        if field["type"] == "hidden" and k in HIDDEN - {"reload"}:
            if token or not field["modified"]:
                return
            token = k
        elif (
            field["required"]
            or field["type"] not in ("text", "textarea", "hidden", "file")
            or field["modified"]
            or field["restricted"]
            or SENSITIVE.search(k)
            or (k.endswith("_id") and field["type"] != "hidden")
            or DENY.search(k)
            or BLOCK.search(k)
        ):
            return
    if not token:
        return
    if marker is not None:
        pairs = row["pairs"]
        if len(pairs) != len(inputs) or dict(pairs).get(main["name"]) != marker:
            return
        if any(
            k not in (token, main["name"])
            and v
            and not re.fullmatch(r"<p>(<br\s*/?>)?</p>", v)
            for k, v in pairs
        ):
            return
    fingerprint = digest([{**c, "modified": False} if c == main else c for c in fields])
    return dict(
        kind="create",
        source="blank_form",
        label=label,
        method="post",
        field=main["name"],
        path=dest,
        shape=fingerprint,
        encoding=row["encoding"],
    )


async def discover(page, start, redact):
    if urlsplit(start).scheme + "://" + urlsplit(start).netloc not in MANAGED_ORIGINS:
        return [], []
    rows = await page.locator("form").evaluate_all(
        "(forms)=>forms.map(f=>(" + INSPECT + ")(f,null))"
    )
    actions = []
    missing = []
    for idx, row in enumerate(rows):
        if not row:
            continue
        for item in hints(row):
            if item not in missing and redact(item["field"]) == item["field"]:
                missing.append(item)
        act = option(row, start)
        if (
            not act
            or redact(act["path"]) != act["path"]
            or redact(act["label"]) != act["label"]
        ):
            continue
        if act["kind"] == "create":
            act["edit"] = f'form >> nth={idx} >> input[name="{act["field"]}"]:visible'
            act["submit"] = (
                f"form >> nth={idx} >> :is(button:not([type]),button[type=submit i],input[type=submit i]):visible"
            )
            act["extra"] = []
        actions.append(act)
    results = []
    for act in actions:
        if act["kind"] == "search" and act in results:
            continue
        if (
            act["kind"] == "create"
            and sum(v["path"] == act["path"] and v["kind"] == "create" for v in actions)
            != 1
        ):
            continue
        results.append(act)
    return results, missing


def posted_fields(headers, raw):
    """Decode only an ordinary browser encoding. Reject even a named empty file."""
    require(isinstance(raw, bytes) and raw, "表单无可核对的载荷")
    mime = headers.get("content-type", "")
    require("\n" not in mime and "\r" not in mime, "表单类型不明确")
    if mime.split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
        return parse_qsl(
            raw.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
        )
    require(
        re.fullmatch(r"multipart/form-data;\s*boundary=[-a-zA-Z0-9]+", mime),
        "非标准表单",
    )
    message = BytesParser(policy=policy.default).parsebytes(
        b"Content-Type: " + mime.encode("ascii") + b"\r\n\r\n" + raw
    )
    require(
        not message.defects
        and not message.preamble
        and not message.epilogue
        and message.is_multipart(),
        "附件结构不明",
    )
    values = []
    for part in message.iter_parts():
        require(
            not part.defects
            and part.get_content_disposition() == "form-data"
            and not part.is_multipart()
            and len(part.get_all("Content-Disposition", [])) == 1
            and all(
                k.lower() in ("content-disposition", "content-type")
                for k in part.keys()
            ),
            "表单字段含额外内容",
        )
        name = part.get_param("name", header="content-disposition")
        val = part.get_payload(decode=True)
        require(
            part.get_filename() is None or (not val and part.get_filename() == ""),
            "附件不得写入",
        )
        values.append((name, val.decode("utf8")))
    return values


def matches(request, encoding, pairs):
    try:
        return (
            request.is_navigation_request()
            and request.headers.get("content-type", "").split(";")[0].strip().lower()
            == encoding
            and Counter(posted_fields(request.headers, request.post_data_buffer))
            == Counter(map(tuple, pairs))
        )
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return False


def proof(act, actor, marker, status):
    return dict(
        status=status,
        marker_sha256=digest(marker),
        shape=act["shape"],
        actor=actor,
        path=act["path"],
        field=act["field"],
        payload_checked=True,
    )


async def bind(page, act, marker):
    locator = page.locator(act["edit"])
    form = locator.locator("xpath=ancestor::form[1]")
    raw = await form.evaluate(INSPECT, marker)
    fresh = option(raw, page.url, marker)
    expected = {
        k: v for k, v in act.items() if k not in ("edit", "submit", "extra", "slot")
    }
    require(fresh and fresh == expected, "提交前表单结构变化")
    return lambda req: matches(req, raw["encoding"], raw["pairs"])


# A component-based page can render a result tile as a link with an h4
# and nested highlighted spans. Locate the link as a whole, not a text node.
async def linked_records(page, markers):
    if not markers:
        return {}
    records = await page.locator("a[href]:visible").evaluate_all(
        r"""(links, markers)=>{
        const result={};
        for(const e of links){
          if (e.closest('nav,aside,form,dialog,button,[role=status],[role=alert],[aria-live],[aria-hidden=true],[role=navigation],[role=search]'))continue;
          let u;
          try {u=new URL(e.href)} catch {continue}
          if(u.origin!==location.origin||u.username||u.password||u.search||u.hash||
             u.pathname===location.pathname||u.pathname==='/'||!/^\/[a-zA-Z0-9_\/-]+$/.test(u.pathname)) continue;
          const headings=[...e.querySelectorAll('h1,h2,h3,h4,h5,h6,[role=heading]')]
             .filter(h=>h.checkVisibility({opacityProperty:true,visibilityProperty:true})&&h.getClientRects().length);
          if (!headings.length)continue;
          for(const [slot,marker] of Object.entries(markers)){
            if(!headings.some(h=>h.innerText.trim()===marker)) continue;
            (result[slot]??=[]).push(u.pathname);
          }
        }
        return result
        }""",
        markers,
    )
    # Never export page URLs here: only corroborate the exact marker in a
    # result heading and the equality of the associated local detail links.
    return {
        k: [
            digest(path)
            for path in paths
            if path_ok(path)
            and not DENY.search(path)
            and not RESERVED.search(path)
            and safe(path)
        ]
        for k, paths in records.items()
    }
