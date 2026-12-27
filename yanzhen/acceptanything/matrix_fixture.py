"""Disposable group and member setup through HTML permission matrices.

Only allow a single read permission on a *new* group. No explicit grants on
members, no notifications, no uploads, no edits to existing users/groups.
"""

from __future__ import annotations

import asyncio
import re
from collections import Counter, defaultdict

from ..verifyagent.schema import digest
from . import artisan_identity, bootstrap
from . import role_fixture as base
from .fixtures import synthetic
from .formats import require
from .preferences import HIDDEN

GROUP_NAME = re.compile(r"(?:groups?|roles?)(?:\[(?:[1-9][0-9]*)?\])?")
RIGHT = re.compile(r"permissions?\[([a-z][a-z0-9_-]{1,64})\.(?:view|read)\]")
MATRIX = re.compile(r"permissions?\[[a-z][a-z0-9_.-]{1,95}\]")
NOTICE = re.compile(
    r"(?i)send_?(?:invite|invitation|welcome|email)(?:_?(?:email|mail))?"
)
ACTIVE = re.compile(r"(?i)enabled|active|activated|can_login|enable_login")
FIELD = re.compile(r"[A-Za-z_][a-zA-Z0-9_-]{0,62}(?:\[\])?")
BLOCK = re.compile(
    r"(?i)billing|reports?|integrations?|webhooks?|imports?|exports?|payments?|sso|config|passwords?|tokens?|files?|history|licences?|logs?|licenses?|keys?"
)
ENCODING = "multipart/form-data"
DOM = r"""f => ({
    action:f.action, enc:f.enctype, method:f.method,
    plain:(!f.target||f.target==='_self') &&
        !f.querySelector('[formaction],[formmethod],[formenctype],[formtarget],[formnovalidate],[dirname]') &&
        [...f.elements].every(e=>f.contains(e)&&e.form===f&&!e.hasAttribute('form')),
    controls:[...f.elements].filter(e=>e.type!=='fieldset').map((e,i)=>({
        type:e.type, name:e.name, value:e.value, checked:!!e.checked, preset:!!e.defaultChecked,
        disabled:e.matches(':disabled'), empty:e.type!=='file'||!e.files?.length,
        option:e.type==='checkbox'&&!e.name?(e.closest('label[role=option]')?.getAttribute("data-item-id")||''):'',
        visible:e.checkVisibility()&&!!e.getClientRects().length, required:!!e.required,
        title:e.type==='radio'?(e.parentElement.getAttribute('data-original-title')||e.parentElement.title||''):'',
        id:e.type==='radio'?e.id:'',
        label:e.type==='submit'?(e.innerText||e.value||'').trim():
           e.labels?.length===1?e.labels[0].innerText.trim().replace(/\s+/g,' '):'',
        choices:e.type==='select-multiple'?[...e.selectedOptions].map(o=>o.value):[],
    })),
    pairs:[...new FormData(f)].map(([k,v])=>[k,typeof v==='string'?v:v.name===''&&v.size===0?'':null])
})"""


def path_to_collection(path, group):
    match = re.fullmatch(
        r"(/(?:[A-Za-z_-]+/)*(?:"
        + ("groups?|roles?" if group else "users?|members?|accounts?")
        + r"))/(?:create|new|add)/?",
        path,
    )
    require(match and base.NAV.fullmatch(path), "缺少集合新建入口")
    return match[1]


def allows(key):
    m = RIGHT.fullmatch(key)
    return bool(m and not (base.RESTRICTED.search(m[1]) or BLOCK.search(m[1])))


def plan(raw, origin, path, group):
    dest = path_to_collection(path, group)
    require(
        raw["action"] == origin + dest
        and raw["method"] == "post"
        and raw["enc"] == ENCODING
        and raw["plain"],
        "表单目标不属于新建集合",
    )
    matrix = defaultdict(list)
    names = defaultdict(list)
    choices = {}
    edits = {}
    switches = []
    notices = []
    buttons = []
    hidden = []
    tokens = []
    groups = []
    for x in raw["controls"]:
        key, t, val = x["name"], x["type"], x["value"]
        require(x["empty"], "发现预设附件")
        if t == "submit":
            require(
                not x["disabled"]
                and not val
                and key in ("", "submit")
                and x["visible"]
                and re.fullmatch(r"(?i)save|create|保存|新建", x["label"]),
                "提交控件含义不明",
            )
            buttons.append(key)
            continue
        if not key:
            require(
                not x["required"]
                and (
                    t in {"text", "search", "button"}
                    or t == "checkbox"
                    and not x["preset"]
                    and (
                        group
                        or re.fullmatch(r"[1-9][0-9]*", x.get("option", ""))
                        and re.fullmatch("qa[0-9a-f]{12}", x.get("label", ""))
                    )
                )
                and not x["checked"],
                "无名字段未确认",
            )
            continue
        if t == "radio":
            require(MATRIX.fullmatch(key) and not x["disabled"], "权限字段格式不明确")
            matrix[key].append(x)
            continue
        if (
            not group
            and GROUP_NAME.fullmatch(key)
            and t in {"select-multiple", "checkbox"}
        ):
            require(
                not x["checked"]
                and not x["choices"]
                and not x["disabled"]
                and not x["required"],
                "成员已指定权限组",
            )
            groups.append([key, t])
            continue
        require(FIELD.fullmatch(key), "未知成员字段")
        names[key].append(t)
        if t == "checkbox":
            require(
                not x["checked"] and not x["preset"] and not x["required"],
                "存在预勾选字段",
            )
            if ACTIVE.fullmatch(key):
                require(
                    x["visible"]
                    and not x["disabled"]
                    and val == "1"
                    and re.search(
                        "(?i)can log[ -]?in|allow login|enable login|激活|允许登录",
                        x["label"],
                    ),
                    "登录开关不明确",
                )
                switches.append(key)
            if NOTICE.fullmatch(key):
                require(
                    re.search(r"(?i)welcome|invit|send|发送|邀请", x["label"]),
                    "通知开关不明确",
                )
                notices.append(key)
            continue
        require(not x["disabled"], "控件不可用")
        if t == "hidden" and key in HIDDEN - {"reload"} and val:
            tokens.append(key)
        elif t == "hidden":
            require(
                not val
                and re.fullmatch(r"(?i)username|(?:users?|members?)_to_sync", key),
                "额外隐藏字段",
            )
            hidden.append(key)
        elif t == "text" and (
            key == "name"
            or (not group and key in {"username", "first_name", "last_name"})
        ):
            require(x["visible"] and not val, "名称已预填")
            edits[key] = "name"
        elif not group and t == "password":
            require(
                not val
                and key in ("password", "password_confirmation", "password_confirm"),
                "口令输入不明确",
            )
            edits[key] = "password"
        elif not group and key == "email" and t == "email":
            require(not val and x["visible"], "邮件地址已预填")
            edits[key] = "email"
        elif (
            not group
            and key in ("redirect", "redirect_option")
            and t == "select-one"
            and val in {"back", "index", "item"}
        ):
            choices[key] = val
        else:
            require(
                not x["required"]
                and not val
                and not x["choices"]
                and t
                in (
                    "textarea",
                    "text",
                    "tel",
                    "url",
                    "date",
                    "search",
                    "select-one",
                    "select-multiple",
                    "file",
                ),
                "存在无法核对的非空字段",
            )
    require(
        len(tokens) == 1
        and len(set(buttons)) == len(buttons)
        and "" in buttons
        and matrix,
        "没有唯一的默认提交与防伪字段",
    )
    for k, ts in names.items():
        require(
            len(ts) == 1
            or (ts == ["hidden", "text"] and k == "username")
            or (ts == ["file", "file"] and k in ("avatar", "image", "photo")),
            "字段重名",
        )
    if group:
        require(
            not switches and not notices and not groups and edits == {"name": "name"},
            "新建组需要更多信息",
        )
    else:
        require(
            len(switches) == len(notices) == 1
            and {"username", "password", "email"} <= edits.keys()
            and set(edits.values()) == {"name", "password", "email"}
            and edits.get("name", edits.get("first_name")) == "name"
            and sum(v == "password" for v in edits.values()) == 2
            and not groups,
            "没有关闭邮件的空白成员表单",
        )
    permissions = []
    for key, radios in matrix.items():
        expect = {"1", "-1"} if group else {"1", "-1", "0"}
        require(
            len(radios) == len(expect)
            and {x["value"] for x in radios} == expect
            and all(x["checked"] == x["preset"] == (x["value"] == "0") for x in radios),
            "权限矩阵默认值异常",
        )
        for btn in radios:
            if btn["value"] == "0":
                require(
                    re.search(
                        r"(?i)\binherit\b|继承", btn["title"] + " " + btn["label"]
                    ),
                    "无法确认权限继承",
                )
            if (
                group
                and btn["value"] == "1"
                and allows(key)
                and re.search(
                    r"(?i)(?:grant|allow).*\b(?:read|view)\b|允许.*(?:查看|读取)",
                    btn["title"] + " " + btn["label"],
                )
                and not re.search(r"(?i)\ball\b|全部", btn["title"])
            ):
                permissions.append(key)
    expected = Counter(
        [
            (
                tokens[0],
                next(x["value"] for x in raw["controls"] if x["name"] == tokens[0]),
            )
        ]
    )
    for k, v in raw["pairs"]:
        require(
            v is not None
            and (
                v == ""
                or (not group and k in matrix and v == "0")
                or choices.get(k) == v
                or (k, v) in expected
            ),
            "表单存在额外默认载荷",
        )
    keys = [k for k, _ in raw["pairs"]]
    require(
        set(keys) <= names.keys() | matrix.keys()
        and not set(keys).intersection(switches + notices)
        and keys.count(tokens[0]) == 1
        and all(keys.count(k) == 1 + hidden.count(k) for k in edits)
        and all(keys.count(k) == (0 if group else 1) for k in matrix),
        "默认载荷与控件不一致",
    )
    return dict(
        protocol="permission_matrix",
        path=path,
        destination=dest,
        encoding=ENCODING,
        group=group,
        token=tokens[0],
        activate=next(iter(switches), None),
        notice=next(iter(notices), None),
        edits=edits,
        permissions=sorted(permissions),
        radio_count=len(matrix),
        matrix=digest(sorted(matrix)),
        return_fields=sorted(choices),
        hidden=hidden,
        base_fields=[k for k in keys if k not in matrix],
    )


async def open_form(page, origin, path, group):
    response = await page.goto(
        origin + path, wait_until="domcontentloaded", timeout=12000
    )
    await page.wait_for_load_state("networkidle", timeout=9500)
    require(
        response and response.status == 200 and page.url == origin + path,
        "新建入口失效",
    )
    forms = page.locator("form:visible").filter(
        has=page.locator("input[type=radio][name^=permission]")
    )
    require(await forms.count() == 1, "权限矩阵不唯一")
    raw = await forms.evaluate(DOM)
    return forms, raw, plan(raw, origin, path, group)


def grounding(report, claims, subject, group):
    """Bind one read capability to both a role requirement and a domain noun."""
    known = {
        r["id"]: r["text"]
        for r in report.get("obligations", [])
        if not r.get("conflict")
    }
    roles = {
        c["blueprint"]: c
        for c in claims
        if c["refs"]
        and set(c["refs"]) <= known.keys()
        and re.search(
            r"(?i)permission|access|权限|可见|授权|对照",
            c["title"] + " " + c["expected"],
        )
    }
    anchored = {}
    actions = []
    if (
        not subject
        or not group
        or subject.get("protocol") != group.get("protocol")
        or subject.get("protocol") != "permission_matrix"
    ):
        return [], []
    for key in group["permissions"]:
        m = RIGHT.fullmatch(key)
        if not m or not allows(key):
            continue
        terms = {m[1], m[1].removesuffix("s")}
        if m[1].endswith("ies"):
            terms.add(m[1][:-3] + "y")
        context = {}
        for bp in report["blueprints"]:
            flow = bp["flow"]
            refs = bp["refs"]
            if not refs or not set(refs) <= known.keys():
                continue
            evidence = [known[k] for k in refs]
            texts = [flow["title"], flow["expected"], *evidence]
            if not all(base.safe(v) for v in texts) or not any(
                re.search(r"(?i)\b" + re.escape(term) + r"\b", "\n".join(evidence))
                for term in terms
            ):
                continue
            context[bp["id"]] = dict(
                blueprint=bp["id"],
                refs=refs,
                title=flow["title"],
                expected=flow["expected"],
                basis=evidence,
            )
        if not context or not roles:
            continue
        refs = sorted(roles.keys() | context.keys())
        anchored.update(roles)
        anchored.update(context)
        actions.append(
            dict(
                kind="local_member",
                strategy="paired_read",
                form="matrix",
                method="POST",
                path=subject["path"],
                shape=digest(subject),
                group=group["path"],
                group_shape=digest(group),
                source="seed_admin",
                actors=["reader", "control"],
                invite=False,
                permission=key,
                refs=refs,
                role_goals=sorted(roles),
                domain_goals=sorted(context),
            )
        )
    return actions, list(anchored.values())


def authorize(permit, req):
    from .blank_forms import posted_fields

    # Unlike ordinary inputs these forms can include a blank shadow input
    # before the visible username. Verify the complete ordered stream.
    return (
        req.is_navigation_request()
        and req.headers.get("content-type", "").split(";")[0] == ENCODING
        and [list(item) for item in posted_fields(req.headers, req.post_data_buffer)]
        == permit["pairs"]
    )


async def post(sb, page, network, form, shape, pairs, receipt, *, business=False):
    require(page.url == sb.origin + shape["path"], "表单地址变化")
    actual = await form.evaluate(DOM)
    require(
        actual["pairs"] == pairs
        and actual["action"] == sb.origin + shape["destination"]
        and actual["method"] == "post"
        and actual["enc"] == ENCODING
        and actual["plain"]
        and all(x["empty"] for x in actual["controls"])
        and await form.evaluate("f=>f.checkValidity()"),
        "表单与核准内容不一致",
    )
    require(
        await asyncio.to_thread(
            artisan_identity._owned,
            sb,
            verified_seed=not business,
            verified_pair=business,
        ),
        "未能确认试验环境归属",
    )
    endpoint = sb.origin + shape["destination"]
    permit = dict(
        url=endpoint, frame=page.main_frame, pairs=pairs, sent=False, matrix=True
    )
    submit = form.locator(
        ":is(button[type=submit],input[type=submit],button:not([type])):visible:enabled:not([name])"
    )
    require(
        await submit.count() == 1
        and await submit.evaluate(
            r"""e=>/^(save|create|保存|新建)$/i.test((e.innerText||e.value||'').trim())&&!e.disabled&&!e.hasAttribute("onclick")"""
        ),
        "必须有明确的保存控件",
    )
    network["permit"] = permit
    try:
        async with page.expect_response(
            lambda r: r.request.method == "POST" and r.url == endpoint, timeout=14000
        ) as reply:
            await submit.click(timeout=9500)
        resp = await reply.value
        receipt.update(status=resp.status)
        require(
            permit["sent"] and resp.status in (200, 201, 302, 303),
            "成员或组没有成功响应",
        )
        await page.wait_for_load_state("domcontentloaded", timeout=7800)
    finally:
        receipt["sent"] = permit["sent"]
        network.pop("permit", None)


async def grant(sb, page, network, stamp, values, permission, receipt):
    form, raw, shape = await open_form(page, sb.origin, stamp["path"], True)
    require(
        shape == stamp
        and (
            permission is None
            or permission in stamp["permissions"]
            and allows(permission)
        ),
        "组表单或选择变化",
    )
    await form.locator('input[type=text][name="name"]:visible').fill(values["account"])
    if permission:
        control = form.locator(f'input[type=radio][name="{permission}"][value="1"]')
        require(await control.count() == 1, "只读选项不唯一")
        if await control.is_visible():
            await control.check()
        else:
            uid = await control.get_attribute("id")
            require(uid and re.fullmatch("[a-zA-Z0-9_.-]+", uid), "未找到只读标签")
            label = form.locator(f'label[for="{uid}"]:visible')
            require(
                await label.count() == 1
                and await label.evaluate(
                    "e=>e.control===document.getElementById(e.htmlFor)&&e.control?.type==='radio'"
                ),
                "未找到可见只读控件",
            )
            await label.click()
        require(await control.is_checked(), "只读权限未选中")
    pairs = [[k, values["account"] if k == "name" else v] for k, v in raw["pairs"]]
    if permission:
        index = [x["name"] for x in raw["controls"]].index(permission)
        keys = {q["name"] for q in raw["controls"][:index]}
        pairs.insert(sum(k in keys for k, v in pairs), [permission, "1"])
    receipt.update(
        marker=digest(values["account"]),
        path=shape["destination"],
        shape=digest(shape),
        choice=permission,
        fields=[k for k, v in pairs],
    )
    await post(sb, page, network, form, shape, pairs, receipt)


def check_member(raw, after, shape, values, ref):
    """Only permit generated values and a single verified group assignment."""
    expected = []
    edited = set()
    for k, v in reversed(raw["pairs"]):
        if k in shape["edits"] and k not in edited:
            edited.add(k)
            v = values[shape["edits"][k]]
        expected.append([k, v])
    expected.reverse()
    added = [item for item in after["pairs"] if GROUP_NAME.fullmatch(item[0])]
    require(
        len(added) == 1 and added[0][1] == ref and re.fullmatch(r"[1-9][0-9]*", ref),
        "新组未绑定到成员",
    )
    key = added[0][0]
    pairs = after["pairs"]
    require(
        [v for k, v in pairs if k == shape["activate"]] == ["1"]
        and [p for p in pairs if p[0] not in (shape["activate"], key)] == expected
        and not any(k == shape["notice"] for k, v in pairs)
        and all(
            not c["checked"] for c in after["controls"] if c["name"] == shape["notice"]
        ),
        "成员信息或默认权限发生变化",
    )
    return pairs, key


async def member(sb, page, network, stamp, group, values, receipt):
    form, raw, shape = await open_form(page, sb.origin, stamp["path"], False)
    require(shape == stamp, "新成员字段变化")
    toggle = form.locator(f'input[type=checkbox][name="{shape["activate"]}"]:visible')
    await toggle.check()
    for name, kind in shape["edits"].items():
        item = form.locator(f'[name="{name}"]:visible')
        require(await item.count() == 1, "成员输入框未出现")
        await item.focus()
        await item.fill(values[kind])
        await item.blur()
    label = form.get_by_text(group["account"], exact=True)
    ref = await label.evaluate(r"""e=>{
      const l=e.closest('label[role=option]'), c=l?.control;
      if(!l||!c||c.name||c.type!=='checkbox'||c.checked||c.disabled||l.innerText.trim()!==e.innerText.trim()||
          l.getAttribute('aria-selected')!=='false'||!c.checkVisibility()||c.form!==l.closest('form')||
          l.querySelector('a,button'))return null;
      return l.getAttribute('data-item-id')
    }""")
    require(
        ref
        and re.fullmatch(r"[1-9][0-9]*", ref)
        and [
            r["option"]
            for r in raw["controls"]
            if r.get("option") and r["label"] == group["account"]
        ]
        == [ref],
        "无法唯一读回新组",
    )
    await label.click()
    after = await form.evaluate(DOM)
    pairs, key = check_member(raw, after, shape, values, ref)
    receipt.update(
        marker=digest(values["account"]),
        path=shape["destination"],
        shape=digest(shape),
        choice=key,
        invite=False,
        returns={k: v for k, v in pairs if k in shape["return_fields"]},
        link=dict(label=digest(group["account"]), role=key, identifier=digest(ref)),
        fields=[k for k, v in pairs if not MATRIX.fullmatch(k)],
        inherited=shape["radio_count"],
    )
    await post(sb, page, network, form, shape, pairs, receipt)


async def login_entry(browser, sb):
    ctx = await browser.new_context(service_workers="block", accept_downloads=False)
    try:
        log = {"denied": 0, "requests": {}}
        page = await bootstrap.connect(ctx, sb.origin, log, {"phase": "fixture"})
        res = await page.goto(sb.origin + "/", wait_until="domcontentloaded")
        await page.wait_for_load_state("networkidle", timeout=6500)
        login = await bootstrap._artisan_login(page, sb.origin)
        require(
            res
            and res.status == 200
            and login
            and page.url == sb.origin + login[0]
            and login[0] == login[1]
            and re.fullmatch(
                r"/(?:[a-z]{2}/)?(?:(?:auth/)?(?:log[-_]?in|sign[-_]?in)(?:\.php)?/?)?",
                login[0],
                re.I,
            )
            and log["requests"].get("GET " + login[0] + " 200") == 1,
            "未识别独立登录入口",
        )
        return dict(path=login[0], definition=login[1], status=200, source="/")
    finally:
        await ctx.close()


async def execute(sb, page, network, browser, action, subject, group, row, save):
    result = row["result"] = dict(actors=[], operations=[])
    sessions = {}
    login = await login_entry(browser, sb)
    require(login == row["observed"]["login"], "登录入口发生变化")
    for actor in action["actors"]:
        identity = synthetic()
        role = synthetic()
        op = {"actor": actor, "group": {}}
        result["operations"].append(op)
        await grant(
            sb,
            page,
            network,
            group,
            role,
            action["permission"] if actor == "reader" else None,
            op["group"],
        )
        save()
        await member(sb, page, network, subject, role, identity, op)
        save()
        require(
            len({z["link"]["identifier"] for z in result["operations"]})
            == len(result["operations"]),
            "组未相互隔离",
        )
        jar = await base.authenticate(browser, sb, identity, op, entry=login)
        require(
            jar.records
            not in [s.records for s in (*sb.sessions.values(), *sessions.values())],
            "会话未隔离",
        )
        sessions[actor] = jar
        result["actors"].append(actor)
        save()
    return sessions
