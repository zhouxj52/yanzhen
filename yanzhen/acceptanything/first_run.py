"""Model-approved initial setup for an owned, empty database.

All choices are bound to the observed form. No repository hooks, arbitrary
actions, external destinations, user supplied values or replays of a POST.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin

from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.schema import digest
from . import bootstrap
from .formats import require
from .preferences import HIDDEN

ENTRY = re.compile(
    r"/(?:[a-z]{2}(?:-[A-Z]{2})?/)?(?:setup|install|installation|wizard)/?"
)
SCHEMA = re.compile(
    r"(?:next\s*:\s*)?(?:create|initialize|prepare|migrate|set up) (?:the )?"
    r"(?:database(?: tables| schema)?|tables)|(?:下一步[：:]\s*)?(?:创建|初始化|迁移)数据(?:库|表|库表)",
    re.I,
)
ADMIN = re.compile(
    r"^\s*(?:next\s*:\s*)?(?:create|add|set up) (?:an? |the )?(?:first |initial )?"
    r"(?:admin(?:istrator)?|superuser)(?: user| account)?\s*$|^\s*(?:下一步[：:]\s*)?(?:新建|创建|添加)(?:首个)?管理员(?:账户)?\s*$",
    re.I,
)
TERMS = re.compile(
    r"(?i)\b(?:i agree|accept.*license|terms of|i consent|reinstall|overwrite|fresh install|drop tables)\b|使用条款|同意协议|覆盖已有|删除数据"
)


def candidate(path, dest, title, raw):
    if not ENTRY.fullmatch(path) or not SCHEMA.fullmatch(" ".join(title.split())):
        return
    if not re.fullmatch(
        re.escape(path.rstrip("/")) + r"/(?:migrate|database|schema|tables)/?", dest
    ):
        return
    if not (
        raw["plain"]
        and raw["method"] == "post"
        and raw["enc"] == "application/x-www-form-urlencoded"
    ):
        return
    inputs = {}
    submitted = 0
    for el in raw["controls"]:
        if el["disabled"]:
            return
        name = el["name"]
        if el["type"] == "submit" and el["shown"] and not name:
            submitted += 1
        elif (
            el["type"] == "hidden"
            and name in HIDDEN - {"reload"}
            and el["value"]
            and not el["shown"]
            and name not in inputs
        ):
            inputs[name] = el["value"]
        else:
            return
    if submitted != 1 or not inputs:
        return
    return dict(
        kind="first_run",
        protocol=1,
        path=path,
        destination=dest,
        method="POST",
        database="isolated_new_database",
        actor="seed_admin",
        mail=False,
        strategy="schema_then_account",
    ), inputs


async def action(page, origin, text):
    from .role_fixture import SHAPE

    path = bootstrap.control_path(page.url)
    if page.url != origin + path or TERMS.search(text):
        return
    forms = page.locator("form:visible")
    if await forms.count() != 1:
        return
    form = forms.first
    raw = await form.evaluate(SHAPE)
    dest = bootstrap.control_path(raw["action"])
    if raw["action"] != origin + dest:
        return
    button = form.locator(
        "button[type=submit]:visible,button:not([type]):visible,input[type=submit]:visible"
    )
    if await button.count() != 1:
        return
    label = await button.evaluate("x=>x.innerText||x.value||''")
    resolved = candidate(path, dest, label, raw)
    if resolved:
        return resolved, button


async def select(sb, page, text, model, save, evidence, network, timer):
    """Grant a one-shot POST only on a successfully migrated empty instance."""
    from .artisan_identity import _owned
    from .recovery import choose

    origin = sb.origin
    env = sb.info
    init = env.get("php_initialization") or {}
    if (
        env.get("environment") != "isolated"
        or origin not in MANAGED_ORIGINS
        or init.get("state") != "service_responded"
        or init.get("profile", {}).get("mode") != "isolated_new_database"
        or network.get("first_run")
        or evidence["steps"]
        or sb.sessions
    ):
        return
    plan = await action(page, origin, text)
    if not plan or not await asyncio.to_thread(_owned, sb):
        return
    (option, _), _button = plan
    history = env.setdefault("recovery", [])
    observation = dict(
        snapshot=env["snapshot"],
        path=option["path"],
        view_sha256=digest(text),
        form="create_database_tables",
        has_identity=False,
        mail="local_log",
        status=200,
    )
    if evidence["requests"].get("GET " + option["path"] + " 200") != 1:
        return
    timer.reschedule(None)
    try:
        chosen = await choose(model, history, observation, [option], save)
    finally:
        timer.reschedule(asyncio.get_running_loop().time() + 110)
    if not chosen:
        return "setup_not_selected"
    row = history[-1]
    receipt = row["wizard"] = {"path": option["path"], "view_sha256": digest(text)}
    row["state"] = "blocked"
    try:
        require(await asyncio.to_thread(_owned, sb), "实例归属已变化")
        body = await bootstrap.read_page(page)
        plan = await action(page, origin, body)
        require(
            plan and plan[0][0] == chosen and digest(body) == digest(text),
            "准备页面已变化",
        )
        (_, fields), button = plan
        permit = dict(
            url=origin + option["destination"], fields=fields, frame=page.main_frame
        )
        network.update(phase="first_run", setup_form=permit)
        try:
            await button.click(timeout=10000)
            request = permit.get("sent")
            require(request and not request.redirected_from, "没有观察到准备操作")
            response = await asyncio.wait_for(request.response(), 12)
            require(response is not None, "准备回执未知")
            receipt["submission"] = dict(
                path=option["destination"],
                method="POST",
                count=1,
                status=response.status,
            )
            require(200 <= response.status < 400, "数据库准备失败")
        finally:
            network.pop("setup_form", None)
            network["phase"] = "inspect"
        await page.wait_for_load_state("domcontentloaded", timeout=12000)
        url = bootstrap.control_path(page.url)
        require(
            page.url == origin + url and url == option["destination"],
            "准备入口与观察不一致",
        )
        evidence["steps"].append(
            dict(
                operation="database",
                path=option["path"],
                before=digest(text),
                definition=url,
                completed=True,
            )
        )
        body = await bootstrap.read_page(page)
        candidates = []
        for link in await page.locator(
            "a[href]:visible:not([target]):not([download]):not([onclick])"
        ).all():
            if ADMIN.fullmatch(" ".join((await link.inner_text()).split())):
                candidates.append(link)
        require(len(candidates) == 1 and not TERMS.search(body), "缺少初始身份入口")
        link = candidates[0]
        ref = urljoin(page.url, await link.get_attribute("href"))
        subpage = bootstrap.control_path(ref)
        require(
            ref == origin + subpage
            and re.fullmatch(
                re.escape(option["path"].rstrip("/"))
                + r"/(?:admin|user|account|administrator|superuser)/?",
                subpage,
            ),
            "身份入口不明确",
        )
        await link.click(timeout=10000)
        await page.wait_for_load_state("domcontentloaded", timeout=12000)
        require(page.url == ref, "身份入口变化")
        evidence["steps"].append(
            dict(
                operation="continue",
                path=url,
                before=digest(body),
                definition=subpage,
                completed=True,
            )
        )
        receipt.update(
            account=subpage, link="create_administrator", before=digest(body)
        )
        network["first_run"] = subpage
        evidence["method"] = "first_run"
        row["state"] = "opened"
        return "opened"
    except Exception as exc:
        row["error"] = type(exc).__name__
        if type(exc) is ValueError and str(exc) in {
            "实例归属已变化",
            "准备页面已变化",
            "没有观察到准备操作",
            "准备回执未知",
            "数据库准备失败",
            "准备入口与观察不一致",
            "缺少初始身份入口",
            "身份入口不明确",
            "身份入口变化",
        }:
            row["reason"] = str(exc)
        return "setup_incomplete"
    finally:
        save()


def verified_admin(env):
    """Recognize an installed browser seed without claiming a CLI-created account.

    The live container, network and lease are checked separately by artisan_identity.
    """
    if not isinstance(env, dict) or "identity_artisan" in env:
        return False
    try:
        setup = env["onboarding"]
        steps = setup["steps"]
        requests = setup["requests"]
        rows = []
        for r in env["recovery"]:
            n = (r.get("selection") or {}).get("choice")
            if type(n) is int and 0 < n <= len(r.get("options", ())):
                opt = r["options"][n - 1]
                if opt["kind"] == "first_run":
                    rows.append((r, opt))
        if len(rows) != 1:
            return False
        row, opt = rows[0]
        action = row["wizard"]
        start, db, account = opt["path"], opt["destination"], action["account"]
        seen = row["observed"]
        member, guest = setup["comparison"]

        def once(endpoint, log):
            status = log["status"]
            hits = {
                k: v
                for k, v in requests.items()
                if k.startswith("POST " + endpoint + " ")
            }
            return (
                type(status) is int
                and 200 <= status < 400
                and type(log["count"]) is int
                and log == dict(method="POST", path=endpoint, count=1, status=status)
                and hits == {"POST " + endpoint + " " + str(status): 1}
            )

        return bool(
            row.get("state") == "opened"
            and row["binding"] == digest([seen, row["options"]])
            and env.get("environment") == "isolated"
            and env["php_initialization"]["state"] == "service_responded"
            and env["php_initialization"]["profile"]["mode"] == "isolated_new_database"
            and env["php_initialization"]["profile"]["kind"] == "artisan_migrate"
            and setup["api_session"] == "cookies"
            and guest["status"] in (200, 401, 403)
            and all(
                re.fullmatch("[0-9a-f]{64}", q["view_sha256"]) for q in [guest, member]
            )
            and all(
                type(n) is int and n == 1
                for k, n in requests.items()
                if k.startswith("POST ")
            )
            and ENTRY.fullmatch(start)
            and re.fullmatch(
                re.escape(start.rstrip("/")) + r"/(?:migrate|database|schema|tables)/?",
                db,
            )
            and re.fullmatch(
                re.escape(start.rstrip("/"))
                + r"/(?:admin|user|account|administrator|superuser)/?",
                account,
            )
            and opt
            == dict(
                kind="first_run",
                protocol=1,
                path=start,
                destination=db,
                method="POST",
                database="isolated_new_database",
                actor="seed_admin",
                mail=False,
                strategy="schema_then_account",
            )
            and opt["mail"] is False
            and action["link"] == "create_administrator"
            and action["path"] == start
            and seen
            == dict(
                snapshot=env["snapshot"],
                path=start,
                view_sha256=action["view_sha256"],
                form="create_database_tables",
                has_identity=False,
                mail="local_log",
                status=200,
            )
            and seen["has_identity"] is False
            and all(
                re.fullmatch(r"[0-9a-f]{64}", v)
                for v in (action["before"], action["view_sha256"], env["snapshot"])
            )
            and steps[:2]
            == [
                dict(
                    operation="database",
                    path=start,
                    definition=db,
                    before=action["view_sha256"],
                    completed=True,
                ),
                dict(
                    operation="continue",
                    path=db,
                    definition=account,
                    before=action["before"],
                    completed=True,
                ),
            ]
            and requests.get("GET " + start + " 200")
            == requests.get("GET " + account + " 200")
            == 1
            and steps[2]["operation"] == "account"
            and steps[2]["completed"] is True
            and steps[2]["path"] == steps[2]["definition"] == account
            and steps[2]["fields"].count("password") in (1, 2)
            and steps[2]["fields"].count("email")
            == steps[2]["fields"].count("account")
            == 1
            and set(steps[2]["fields"])
            <= {"password", "account", "email", "name", "site"}
            and once(db, action["submission"])
            and once(account, steps[2]["submission"])
            and setup["actor"] == "seed_admin"
            and setup["method"] == "first_run"
            and setup["state"] == "verified"
            and member["actor"] == "member"
            and guest["actor"] == "anonymous"
            and member["status"] == 200
            and member["signals"]
            and not member["sign_in"]
            and not guest["signals"]
            and member["view_sha256"] != guest["view_sha256"]
        )
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
        return False


async def account(page, form, origin, network, values, fields):
    """Pin the observed controls and prevent mail, invitations and extra assignments."""
    from .role_fixture import SETUP_SHAPE

    # The separate owner check in drive also covers the sole external submitter.
    raw = await form.evaluate(SETUP_SHAPE)
    if not (
        raw["plain"]
        and raw["method"] == "post"
        and page.url == raw["action"]
        and page.url == origin + network["first_run"]
        and raw["enc"] == "application/x-www-form-urlencoded"
        and not TERMS.search(await bootstrap.read_page(page))
    ):
        return
    known = dict((f["n"], kind) for f, kind in fields)
    if not {"email", "account", "password"} <= set(known.values()):
        return
    current = await form.evaluate(
        "form => [...form.querySelectorAll('input,textarea,select')].map(e=>e.name)"
    )
    payload = {}
    csrf = False
    submits = 0
    for el in raw["controls"]:
        kind, name, value = el["type"], el["name"], el["value"]
        if kind == "submit" and not name and el["shown"] and not el["disabled"]:
            submits += 1
            continue
        if not re.fullmatch(r"[\w-]+", name) or name in payload or el["disabled"]:
            return
        if kind == "hidden" and name in HIDDEN - {"reload"} and value:
            csrf = True
        elif kind == "checkbox" and not el["checked"]:
            continue
        elif not el["shown"] or current.count(name) != 1:
            return
        elif current.index(name) in known:
            if (
                kind not in ("email", "text", "password")
                or value != values[known[current.index(name)]]
            ):
                return
        elif (
            kind in ("text", "number", "select-one")
            and not re.search(
                r"(?i)token|pass|user|account|invite|role|grant|payment|email|mail|secret|api|admin|domain|webhook|url|host",
                name,
            )
            and (not value or re.fullmatch(r"[\w-]+", value))
        ):
            pass
        else:
            return
        payload[name] = value
    if csrf and submits == 1:
        return dict(url=raw["action"], fields=payload, frame=page.main_frame)
