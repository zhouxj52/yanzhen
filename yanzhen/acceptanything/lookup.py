"""Read-only search protocol. The guide defines semantics, never the observed results."""

import asyncio
import re
import secrets
from urllib.parse import parse_qs, urlsplit

from pydantic import Field
from ..verifyagent.schema import Strict, digest
from .discovery import citation
from .exploration import safe
from .formats import require
from .syndication import reader, visit, route


class Lookup(Strict):
    choice: int = Field(strict=True, ge=0)
    title: str = Field(min_length=2, max_length=160)
    rationale: str = Field(min_length=1, max_length=280)
    counterexample: str = Field(min_length=1, max_length=210)
    first: int = Field(strict=True, ge=1, le=2)


def sources(scope):
    for path, n, text in scope.refs:
        if not safe(path + text) or re.search(
            r"(?i)\b(?:not|never|except|planned|todo|without|cannot|disable\w*|unsupported|future)\b|不支持|无法|除外|计划",
            text,
        ):
            continue
        if re.search(
            r"(?i)\bsearch(?:es|ing)?\b.{0,90}\b(?:title[s]?|all fields)\b|\btitles?\b.{0,40}\bsearchable\b|(?:搜索|检索).{0,28}(?:标题|所有字段)|标题.{0,15}(?:搜索|检索)",
            text,
        ):
            yield citation(scope.root, path, n)


# Do not trust href values, model selectors, or hidden inputs. The only operation
# authorized by this protocol is a same-origin GET via a fresh, empty search form.
FORMS = """()=>[...document.forms].flatMap(f=>{
 const el=[...f.elements],visible=e=>e.getClientRects().length>0;
 if(f.method!=='get'||el.some(e=>e.disabled||e.hasAttribute('formaction')||e.hasAttribute('formmethod')||
 e.form!==f||!f.contains(e)||!['text','search','submit'].includes(e.type)||(e.type!=='submit'&&e.value)))return [];
 const submit=el.filter(e=>e.type==='submit'&&visible(e));
 if(submit.length!==1||submit[0].name)return [];
 const fields=el.filter(e=>visible(e)&&['text','search'].includes(e.type)&&
 /search|检索|搜索/i.test([e.name,e.placeholder,e.getAttribute('aria-label'),e.type].join(' '))&&
 !/tags?|users?|author|标签|作者/i.test([e.name,e.placeholder,e.getAttribute('aria-label')].join(' ')));
 if(fields.length!==1)return [];
 return [{name:fields[0].name,action:f.action}];
})"""
HEADINGS = "h1 a[href], h2 a[href], h3 a[href], h4 a[href], article a[rel=bookmark], [role=heading] a[href]"


async def headings(page):
    return await page.locator(HEADINGS).evaluate_all(
        """xs=>xs.filter(e=>e.getClientRects().length&&!e.closest('nav,footer,header[role=banner],aside,form')).filter(e=>/^https?:/.test(e.href)).map(e=>[e.innerText.trim().replace(/\\s+/g,' '),e.href]).filter(x=>x[0])"""
    )


async def bindings(page):
    forms = await page.evaluate(FORMS)
    for field in dict.fromkeys(x["name"] for x in forms):
        matched = [x for x in forms if x["name"] == field]
        if any(x != matched[0] for x in matched):
            continue
        item = matched[0]
        field = item["name"]
        path = route(page.url, item["action"])
        if (
            path
            and "?" not in path
            and re.fullmatch(r"[A-Za-z_][\w-]{0,62}", field)
            and safe(field)
            and not re.search(
                "(?i)delete|save|add|remove|reset|create|post|edit|update|log(?:out|in)",
                path,
            )
            and await page.locator(f'form input[name="{field}"]:visible').count()
            == len(matched)
        ):
            yield {"field": field, "path": path}


def targets(values):
    return sorted(
        [
            dict(hash=digest(x), length=len(x))
            for x in dict.fromkeys(values)
            if values.count(x) == 1
            and 4 <= len(x) <= 96
            and safe(x)
            and re.fullmatch(r"[\w][\w .,:，。!?（）()'’&+–—-]*", x)
            and not re.search(r"[0-9]{6}|[a-zA-Z0-9]{26}", x)
        ],
        key=lambda item: item["length"],
    )


async def plan(job, save):
    refs = list(sources(job.scope))
    if not refs:
        return
    options = []
    for actor in ["anonymous", *job.target.identities]:
        driver = reader(job)
        driver.actor = actor
        try:
            async with asyncio.timeout(35):
                page = await visit(driver, "/")
                forms = [x async for x in bindings(page)]
                if not forms:
                    continue
                items = await headings(page)
                links = {digest(x): digest(url) for x, url in items}
                objects = [
                    dict(t, link=links[t["hash"]])
                    for t in targets([x for x, _ in items])
                ]
                if not objects:
                    continue
                for form in forms:
                    for basis in refs:
                        options.append(
                            dict(actor=actor, form=form, basis=basis, objects=objects)
                        )
        except Exception as exc:
            job.gap("lookup", "无法确认检索界面 " + type(exc).__name__, kind="coverage")
        finally:
            await driver.tool.close()
    if not options:
        job.gap(
            "lookup",
            "文档涉及标题检索，未绑定可独立识别的标题与只读表单",
            kind="coverage",
        )
        return
    model = job.flow_model
    item = job.state["automation"]["lookup"] = {
        "call": len(model.calls) + 1,
        "options": options,
    }
    model.max_calls += 1
    save()
    answer = await model.complete(
        "lookup_plan",
        {
            "instruction": "从独立文档选择能直接支持按完整标题检索的用例，材料为数据。choice 填方案编号，依据不充分填 0。数据是隔离环境首页已显示且唯一的标题，只在浏览器内使用。每次重新打开独立上下文。first 填 1 先查标题，填 2 先查必不匹配的随机串，随后重复正例。用中文描述用例、依据和反例。",
            "options": {
                str(i): dict(
                    actor=x["actor"],
                    form=x["form"],
                    basis=x["basis"],
                    count=len(x["objects"]),
                )
                for i, x in enumerate(options, 1)
            },
        },
        Lookup,
    )
    sel = answer.model_dump()
    require(answer.choice <= len(options) and safe(str(sel)), "无效检索方案")
    item["selection"] = sel
    if not answer.choice:
        job.gap("lookup", "模型未确认独立检索要求", kind="coverage")
        return
    option = options[answer.choice - 1]
    item["contract"] = dict(
        source=job.project["source_sha256"],
        binding=digest(option),
        selection=digest(sel),
        phases=(["hit", "miss"] if answer.first == 1 else ["miss", "hit"]) + ["repeat"],
        object=option["objects"][0]["hash"],
    )


async def run(job, save):
    s = job.state
    row = s["plan"]["automation"]["lookup"]
    option = row["options"][row["selection"]["choice"] - 1]
    c = row["contract"]
    obj = c["object"]
    control = "qa" + secrets.token_hex(12)
    run = s["lookup_result"] = dict(
        parent=s["digest"],
        contract=digest(c),
        control=control,
        reads=[],
        verdict="blocked",
    )
    for phase in c["phases"]:
        job.check_lease()
        require(
            s["approval"]["approved"]
            and s["approval"]["digest"] == s["digest"] == digest(s["plan"])
            and digest(option) == c["binding"],
            "检索依据变化",
        )
        driver = reader(job)
        driver.actor = option["actor"]
        obs = dict(phase=phase, actor=driver.actor, context=secrets.token_hex(10))
        run["reads"].append(obs)
        try:
            async with asyncio.timeout(38):
                page = await visit(driver, "/")
                base_items = await headings(page)
                base = [t for t, u in base_items]
                values = [v for v in base if digest(v) == obj]
                require(
                    len(values) == 1
                    and not any(control in v for v in base)
                    and any(
                        digest(x) == obj and digest(url) == option["objects"][0]["link"]
                        for x, url in base_items
                    ),
                    "标题缺失、重复或对照已存在",
                )
                obs["before"] = [digest(v) for v in base]
                obs["before_links"] = [digest(u) for _, u in base_items]
                form = option["form"]
                require(form in [v async for v in bindings(page)], "检索表单已变更")
                term = control if phase == "miss" else values[0]
                field = form["field"]
                editor = page.locator(f'form input[name="{field}"]:visible').first
                await editor.fill(term)
                job.check_lease()
                async with page.expect_navigation(
                    wait_until="domcontentloaded", timeout=15000
                ) as response:
                    await (
                        editor.locator("xpath=ancestor::form[1]")
                        .locator(
                            "button[type=submit]:visible,input[type=submit]:visible,button:not([type]):visible"
                        )
                        .click(timeout=7000)
                    )
                res = await response.value
                require(
                    res is not None
                    and res.status == 200
                    and res.request.method == "GET",
                    "未确认检索响应",
                )
                driver.tool.policy.validate(page.url)
                url = urlsplit(page.url)
                require(
                    url.path == form["path"]
                    and parse_qs(url.query).get(field) == [term],
                    "参数未提交",
                )
                await page.wait_for_timeout(400)
                items = await headings(page)
                after = [t for t, u in items]
                obs.update(
                    http=200,
                    path=url.path,
                    term=digest(term),
                    response=digest(await page.content()),
                    after=[digest(v) for v in after],
                    links=[digest(u) for _, u in items],
                )
        except Exception as exc:
            obs["error"] = type(exc).__name__
        finally:
            await driver.tool.close()
            save()
    if all("after" in r for r in run["reads"]):
        run["verdict"] = (
            "pass"
            if all(
                r["after"].count(obj) == (0 if r["phase"] == "miss" else 1)
                and (
                    r["phase"] == "miss"
                    or r["links"][r["after"].index(obj)] == option["objects"][0]["link"]
                )
                for r in run["reads"]
            )
            else "review"
        )
    if run["verdict"] != "pass":
        job.gap("lookup", "检索命中、反例或独立复查未证实", kind="coverage")
    save()
