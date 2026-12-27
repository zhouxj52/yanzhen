"""Single new record using a freshly witnessed set of business prerequisites.

No field values leave the executor. Bind exact successful controls again at
the network boundary, including the original hidden CSRF and date defaults.
An accepted POST is an observation, never a verified requirement.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from . import blank_forms as forms
from .formats import require

FIELD = re.compile(
    "(?i)description|note|title|summary|name|label|subject|caption|comment"
)
CALENDAR = re.compile(
    r"(?i)(?:(?:begin|start|end|stop|finish|from|to)[_-]?)?(?:date|time)(?:[_-]?(?:begin|start|end|stop|finish|from|to))?"
)
STAMP = re.compile(r"(?i)[0-9]{1,4}(?:[-:./][0-9]{1,4}){1,2}(?:[ \u202f]?[ap]m)?")
ENC = "application/x-www-form-urlencoded"
OPTION = re.compile(r"[1-9][0-9]{0,18}")
SAMPLE = r"""f=>{
 if (f.target && f.target!=='_self' || f.noValidate || f.method!=='post' ||
     f.enctype!=='application/x-www-form-urlencoded' || f.action!==location.href ||
     !f.checkVisibility() || f.querySelector('[formaction],[formmethod],[formtarget],[formenctype],[formnovalidate],[dirname]'))return null;
 const inputs=[];
 for(const e of f.elements){
  if(!f.contains(e)||e.form!==f||e.hasAttribute('form')||e.matches(':disabled')||e.readOnly||e.hasAttribute('dirname'))return null;
  const {type,name,value,required}=e;
  if(!type||typeof name!=='string')return null;
  if(!name&&!required&&(['reset','button'].includes(type)||['text','search'].includes(type)&&!value))continue;
  if(type!=='hidden'&&(!e.checkVisibility({visibilityProperty:true,opacityProperty:true})||!e.getClientRects().length))return null;
  inputs.push({name,type,value,required:!!required,
    valid:!!e.validity?.valid,defaulted:value===e.defaultValue,
    label:type==='submit'?(e.innerText||value||'').trim():'',
    options:e.options?[...e.options].filter(o=>o.value&&!o.matches(':disabled')).map(o=>o.value):[],
    multiple:type==='select-multiple'&&e.selectedOptions.length>0,
    min:e.minLength??-1,max:e.maxLength??-1});
 }
 return {path:location.pathname, valid:f.matches(':valid'), inputs};
}"""


def inspect(raw, reference, marker=None):
    """Return a public record and a transient in-memory transport binding."""
    if not raw or raw["path"] != reference["form"]["path"]:
        return
    path = raw["path"]
    if (
        not re.fullmatch(r"/[a-zA-Z][\w/-]*/?", path)
        or not forms.CREATION.search(path)
        or forms.RESERVED.search(path)
        or forms.DENY.search(path)
        or not forms.safe(path)
    ):
        return
    names = set()
    refs = reference["form"]["fields"]
    required = {r["field"]: r["available"] for r in refs}
    if (
        not refs
        or len(required) != len(refs)
        or not all(type(v) is int and v > 0 for v in required.values())
    ):
        return
    pairs = []
    selections = {}
    options = {}
    primary = submit = token = None
    shape = []
    for row in raw["inputs"]:
        t, k, val = row["type"], row["name"], row["value"]
        shape.append([t, k, row["required"]])
        if t == "submit":
            if (
                submit
                or k
                or not forms.SUBMIT.fullmatch(row["label"])
                or forms.SENSITIVE.search(row["label"])
                or forms.DENY.search(row["label"])
            ):
                return
            submit = row["label"]
            continue
        if (
            not forms.NAME.fullmatch(k)
            or k in names
            or row["multiple"]
            or not re.fullmatch(
                r"[a-zA-Z_][a-zA-Z_0-9-]*(?:\[[a-zA-Z_][a-zA-Z_0-9-]*\])?(?:\[\])?", k
            )
        ):
            return
        names.add(k)
        leaf = k.rstrip("[]").split("[")[-1]
        if k.endswith("[]") and t != "select-multiple":
            return
        if t == "hidden":
            if (
                token
                or leaf not in forms.HIDDEN - {"reload"}
                or not val
                or not row["defaulted"]
            ):
                return
            token = k
        elif forms.BLOCK.search(k) or forms.SENSITIVE.search(k):
            return
        elif t == "select-one" and row["required"]:
            choices = row["options"]
            if (
                leaf not in required
                or leaf in selections
                or len(choices) != required[leaf]
                or len(set(choices)) != len(choices)
                or not all(OPTION.fullmatch(o) for o in choices)
                or val != (choices[0] if marker else "")
            ):
                return
            options[k] = digest(choices)
            selections[leaf] = [k, choices[0]]
        elif t in ("text", "textarea") and FIELD.fullmatch(leaf):
            if (
                primary
                or row["min"] > 19
                or 0 <= row["max"] < 19
                or val != (marker or "")
            ):
                return
            primary = k
        elif t in ("text", "time", "date") and val and CALENDAR.fullmatch(leaf):
            if not row["defaulted"] or not row["valid"] or not STAMP.fullmatch(val):
                return
        elif (
            not row["required"]
            and not val
            and t
            in ("text", "textarea", "date", "time", "select-one", "select-multiple")
        ):
            if t == "select-multiple":
                continue
        else:
            return
        pairs.append([k, val])
    if not (primary and submit and token and list(selections) == list(required)):
        return
    if marker and (not re.fullmatch("qa-[0-9a-f]{16}", marker) or not raw["valid"]):
        return
    public = dict(
        source="prepared_form",
        kind="create",
        path=path,
        label=submit,
        field=primary,
        method="post",
        encoding=ENC,
        preparation=reference["evidence"],
        required=refs,
        shape=digest([reference, shape, options, primary, submit]),
    )
    return public, pairs, list(selections.values())


def leased(url, reference, actor):
    addr = urlsplit(url)
    return (
        actor == "member"
        and reference
        and actor == reference["form"]["actor"]
        and addr.path == reference["form"]["path"]
        and not addr.query
        and not addr.fragment
        and addr.scheme + "://" + addr.netloc in MANAGED_ORIGINS
    )


async def discover(page, reference, actor):
    if not leased(page.url, reference, actor):
        return []
    offers = []
    for idx, f in enumerate(await page.locator("form").all()):
        pair = inspect(await f.evaluate(SAMPLE), reference)
        if not pair:
            continue
        action = pair[0]
        prefix = f"form >> nth={idx} >> "
        action.update(
            edit=prefix + f'[name="{action["field"]}"]:visible',
            submit=prefix
            + ":is(button:not([type]),button[type=submit i],input[type=submit i]):visible",
            extra=[],
        )
        offers.append(action)
    return offers if len(offers) == 1 else []


def reconcile(initial, final, choices):
    """A select widget can reorder its options or load additional dependants.
    No new choice is authorized. Match the selected ID in both live snapshots
    before reusing the originally offered list for structural validation.
    """
    if not final or len(final["inputs"]) != len(initial["inputs"]):
        return
    prepared = dict(choices)
    fields = []
    for prev, item in zip(initial["inputs"], final["inputs"], strict=True):
        name = item["name"]
        if name in prepared:
            chosen = prepared[name]
            if (
                item["type"] != "select-one"
                or prev["name"] != name
                or not item["required"]
                or not item["valid"]
                or item["value"] != chosen
                or prev["options"].count(chosen) != 1
                or item["options"].count(chosen) != 1
                or not all(OPTION.fullmatch(o) for o in item["options"])
            ):
                return
            item = {**item, "options": prev["options"]}
        fields.append(item)
    return {**final, "inputs": fields}


async def fill(page, act, reference, actor, marker):
    """Authorize only the observed ID set. Reject client substitutions and changes."""
    expected = {k: v for k, v in act.items() if k != "slot"}
    require(await discover(page, reference, actor) == [expected], "准备后的表单已变化")
    editor = page.locator(act["edit"])
    form = editor.locator("xpath=ancestor::form[1]")
    initial = await form.evaluate(SAMPLE)
    before = inspect(initial, reference)
    require(
        before
        and before[0]
        == {k: v for k, v in expected.items() if k not in {"submit", "edit", "extra"}},
        "必选记录清单有变化",
    )
    _, pairs, choices = before
    values = dict(pairs)
    values[act["field"]] = marker
    for name, value in choices:
        await form.locator(f'select[name="{name}"]').select_option(
            value=value, timeout=4000
        )
        values[name] = value
    await editor.fill(marker)
    require(leased(page.url, reference, actor), "提交入口改变")
    final = await form.evaluate(SAMPLE)
    after = inspect(reconcile(initial, final, choices), reference, marker)
    require(
        after
        and after[0] == before[0]
        and after[2] == choices
        and dict(after[1]) == values,
        "表单字段或默认值变化",
    )
    return lambda req: forms.matches(req, ENC, after[1])


def cell_counts(body, marker, control):
    """A server-rendered row proves a response occurrence, not browser visibility."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(body, "html.parser")
    rows = []
    for tr in soup.select("table > tbody > tr"):
        if tr.find_parent(
            ["template", "form", "aside", "nav", "script", "noscript", "tr", "dialog"]
        ):
            continue
        cells = [
            td.get_text(strip=True)
            for td in tr.find_all("td", recursive=False)
            if not td.select_one(
                "form, input, textarea, script, style, template, noscript, table, select, button"
            )
        ]
        if cells:
            rows.append((cells.count(marker), cells.count(control)))
    return dict(
        rows=len(rows),
        matches=sum(v[0] for v in rows),
        absent=sum(v[1] for v in rows),
        positions=digest(rows),
    )


def table_state(observations):
    if len(observations) != 2 or any(
        o.get("status") != 200 or "cells" not in o for o in observations
    ):
        return "unavailable"
    states = [o["cells"] for o in observations]
    if states[0] != states[1] or not states[0]["rows"] or states[0]["absent"]:
        return "inconclusive"
    return "returned" if states[0]["matches"] == 1 else "inconclusive"


async def table_probe(explorer, step):
    """Repeat a GET of the verified entry with isolated clients. Never re-post."""
    import asyncio
    import hashlib
    import secrets

    import httpx

    from ..verifyagent import sessions

    actor = explorer.actor
    action = step["action"]
    path = step["after"]["path"]
    record = dict(
        actor=actor,
        slot=action["slot"],
        path=path,
        observations=[],
        state="unavailable",
        marker_sha256=digest(step["marker"]),
        control="qa-" + secrets.token_hex(8),
    )
    step["table_probe"] = record
    try:
        require(
            action["source"] == "prepared_form"
            and actor == step["actor"] == "member"
            and step["form_proof"]["payload_checked"] is True
            and explorer.policy.get("session_entry") == dict(actor=actor, path=path)
            and explorer.target.base_url.rstrip("/") in MANAGED_ORIGINS
            and re.fullmatch(r"/[a-zA-Z][\w/-]*/?", path)
            and forms.path_ok(path)
            and not forms.DENY.search(path)
            and not forms.RESERVED.search(path)
            and step["marker"] != record["control"],
            "缺少干净会话入口",
        )
        url = explorer.tool.policy.validate(path)
        for _ in range(2):
            explorer.lease()
            jar = sessions.cookies(explorer.target, actor)
            require(bool(jar) and explorer.tool.network_budget > 0, "读回会话已过期")
            explorer.tool.network_budget -= 1
            async with httpx.AsyncClient(
                trust_env=False,
                timeout=10,
                follow_redirects=False,
                cookies=jar,
                headers={"Accept": "text/html", "Cache-Control": "no-cache"},
            ) as client:
                response = await client.get(url)
            item = dict(
                status=response.status_code,
                bytes=len(response.content),
                response_sha256=hashlib.sha256(response.content).hexdigest(),
            )
            record["observations"].append(item)
            if (
                response.status_code == 200
                and response.headers.get("content-type", "")
                .split(";")[0]
                .strip()
                .lower()
                == "text/html"
            ):
                item["cells"] = await asyncio.to_thread(
                    cell_counts, response.content, step["marker"], record["control"]
                )
        record["state"] = table_state(record["observations"])
    except Exception as exc:
        record["error"] = type(exc).__name__
    finally:
        record["chain"] = digest(
            [
                action,
                step["form_proof"],
                {k: v for k, v in record.items() if k != "chain"},
            ]
        )
        step["after"]["server_table"] = dict(slot=record["slot"], state=record["state"])
