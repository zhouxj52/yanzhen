"""Cross-channel acceptance for published items and standard RSS / Atom feeds.

Independent expectations come from published user guides or test plans. Bindings
come from live controls. No credentials, arbitrary scripts or model-supplied
URLs are accepted. Every post uses the existing one-shot browser guard.
"""

import asyncio
import hashlib
import re
import secrets
import time
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from defusedxml import ElementTree
from pydantic import Field

from ..verifyagent.schema import Strict, digest
from .discovery import citation
from .exploration import safe
from .formats import require
from .pilot import Explorer, mandate


class Publication(Strict):
    choice: int = Field(strict=True, ge=0)
    title: str = Field(min_length=2, max_length=160)
    rationale: str = Field(min_length=1, max_length=260)
    counterexample: str = Field(min_length=1, max_length=200)
    order: list[str]


def requirements(scope):
    for path, n, line in scope.refs:
        if not re.search(r"(?i)\b(?:rss|atom)\b", line) or not safe(path + line):
            continue
        if not re.search(
            r"(?i)\b(?:include|show|contain|display|appear)\w*\b|包含|显示", line
        ) or not re.search(
            r"(?i)\b(?:new|published) (?:post|article|entry|item)|新文章", line
        ):
            continue
        text = scope.docs[path].splitlines()
        start = (
            n - 1
            if n > 1
            and re.search(r"(?i)\b(?:create|publish|add)\b|新增|发布", text[n - 2])
            else n
        )
        quote = "\n".join(text[start - 1 : n])
        if (
            not safe(quote)
            or not re.search(r"(?i)\b(?:create|publish|add)\w*\b|新增|发布", quote)
            or re.search(
                r"(?i)\b(?:not|draft|mustn't|no|cannot|unless|except|private|never|edit|remove|delete|if|may|might|could|planned|future|shouldn't|proposal|or)\b|不能|不会|草稿",
                quote,
            )
        ):
            continue
        kinds = [k for k in ("rss", "atom") if re.search(r"(?i)\b" + k + r"\b", line)]
        yield citation(scope.root, path, start, n), kinds


def route(base, url, *, marker=None):
    dest = urlsplit(urljoin(base, url))
    root = urlsplit(base)
    if (dest.scheme, dest.netloc) != (root.scheme, root.netloc) or dest.fragment:
        return
    path = dest.path + ("?" + dest.query if dest.query else "")
    if not re.fullmatch(
        r"/[a-zA-Z0-9_./-]*(?:\?[a-zA-Z_-]+=[a-zA-Z0-9_:/-]+(?:&[a-zA-Z_-]+=[a-zA-Z0-9_:/-]+)*)?",
        path,
    ):
        return
    candidate = path.replace(marker, "qa") if marker else path
    if not safe(candidate) or re.search(
        r"(?i)\.\.|//|[a-z0-9_-]{22}|delete|logout|edit|remove|token|key=|reset|invite|billing|password|install|payment|upgrade|import|export|purge|secret",
        candidate,
    ):
        return
    return path


def index(base, html):
    doc = BeautifulSoup(html, "html.parser")
    feeds = {}
    for kind in ("rss", "atom"):
        paths = {
            route(base, el["href"])
            for el in doc.select(
                f'link[rel~=alternate][type="application/{kind}+xml"][href]'
            )
        }
        if len(paths) == 1 and None not in paths:
            feeds[kind] = paths.pop()
    links = {}
    for a in doc.select("a[href]"):
        path = route(base, a["href"])
        label = a.get_text(" ", strip=True)
        if path and re.fullmatch(
            r"(?i)(?:add|new|create|write|publish) (?:a |an |new )?(?:post|article|entry|item)|(?:创建|添加|发布|新建)文章",
            label,
        ):
            links[path] = label
    return feeds, links


def binding(base, html):
    doc = BeautifulSoup(html, "html.parser")
    eligible = []
    for form in doc.select("form[method=post i]"):
        dest = route(base, form.get("action") or base)
        if (
            not dest
            or urljoin(base, dest) != base
            or form.select(
                "[formaction],[formmethod],input[type=password],input[type=file],input[type=email],input[checked], [form]"
            )
        ):
            continue
        fields = form.select("input[name],textarea[name]")
        if any(
            re.search(
                r"(?i)delete|payment|password|subscribe|invite|billing|^_?method$",
                el["name"],
            )
            for el in fields
        ):
            continue
        if any(
            el.get("value")
            and re.fullmatch(
                r"(?i)(?:id|pk|entry|post|article|item)(?:_?id)?", el["name"]
            )
            for el in fields
        ):
            continue
        titles = [
            e
            for e in fields
            if e.name == "input"
            and e.get("type", "text") == "text"
            and not e.get("value")
            and re.fullmatch("(?i)subject|title|headline|name", e["name"])
        ]
        bodies = [
            e
            for e in fields
            if e.name == "textarea"
            and not e.get_text(strip=True)
            and re.fullmatch("(?i)body|text|content|description|message", e["name"])
        ]
        buttons = [
            e
            for e in form.select(
                "button:not([type]),button[type=submit i],input[type=submit i]"
            )
            if re.fullmatch(
                "(?i)publish(?: (?:post|article|entry|item))?|发布(?:文章)?",
                e.get_text(" ", strip=True) or e.get("value", ""),
            )
        ]
        if len(titles) == len(bodies) == len(buttons) == 1 and not any(
            x.has_attr("disabled") for x in [*titles, *bodies, *buttons]
        ):
            eligible.append(
                {
                    "title": titles[0]["name"],
                    "body": bodies[0]["name"],
                    "submit": buttons[0].get_text(" ", strip=True)
                    or buttons[0].get("value"),
                }
            )
    if len(eligible) == 1:
        return eligible[0]


def reader(job):
    discovery = job.scope.report
    return Explorer(
        job.target,
        discovery,
        mandate(discovery, job.target),
        None,
        job.check_lease,
        lambda: None,
    )


async def visit(client, path):
    page = await client.tool.page(client.actor)
    dest = client.tool.policy.validate(path)
    res = await page.goto(dest, wait_until="domcontentloaded", timeout=18000)
    require(res and res.status == 200 and page.url == dest, "页面重定向或不可用")
    return page


async def plan(job, save):
    job.check_lease()
    refs = list(requirements(job.scope))
    if not refs or not job.target.identities:
        return
    options = []
    browser = reader(job)
    try:
        for actor in job.target.identities:
            browser.actor = actor
            try:
                page = await visit(browser, "/")
                feeds, links = index(page.url, await page.content())
                for path, label in links.items():
                    job.check_lease()
                    page = await visit(browser, path)
                    form = binding(page.url, await page.content())
                    if form:
                        for ref, kinds in refs:
                            if set(kinds) <= set(feeds):
                                options.append(
                                    {
                                        "actor": actor,
                                        "editor": path,
                                        "label": label,
                                        "fields": form,
                                        "basis": ref,
                                        "feeds": {k: feeds[k] for k in kinds},
                                    }
                                )
            except Exception as exc:  # noqa: BLE001 - independent sessions
                job.gap(
                    "publication",
                    "发布入口未核实 " + type(exc).__name__,
                    kind="coverage",
                )
    finally:
        await browser.tool.close()
    if not options:
        job.gap(
            "publication",
            "存在订阅预期，未核实发布控件、角色与订阅入口",
            kind="coverage",
        )
        return
    model = job.flow_model
    row = job.state["automation"]["publication"] = {
        "options": options,
        "call": len(model.calls) + 1,
    }
    model.max_calls += 1
    save()
    answer = await model.complete(
        "publication_plan",
        {
            "instruction": '根据原文选择适合验证发布后订阅内容的角色、入口与原文组合。网页仅供定位。choice 为组合编号，无有效组合填0。order 列出所选 feeds 全部键的读取顺序，每项一次，如 ["rss","atom"]。将使用隔离身份发布新标题，再以全新匿名会话读取各订阅源。另经首页标题链接核对正文两次，只保留独立观察，不替代订阅预期。中文说明标题、依据与反例。',
            "options": {str(i): o for i, o in enumerate(options, 1)},
        },
        Publication,
    )
    selection = answer.model_dump()
    require(answer.choice <= len(options) and safe(str(selection)), "发布用例选择无效")
    row["selection"] = selection
    if not answer.choice:
        job.gap("publication", "模型未确认发布条件", kind="coverage")
        return
    opt = options[answer.choice - 1]
    require(sorted(answer.order) == sorted(opt["feeds"]), "订阅验证不完整")
    row["contract"] = {
        "source": job.project["source_sha256"],
        "binding": digest(opt),
        "selection": digest(selection),
        "actor": opt["actor"],
        "reader": "anonymous",
        "order": answer.order,
        "counts": [0, 1, 1],
        "negative": [0, 0, 0],
        "observation": "public-heading-body/v1",
    }


def titles(raw, kind):
    doc = ElementTree.fromstring(raw, forbid_dtd=True)
    if kind == "rss" and doc.tag == "rss":
        require(doc.find("channel") is not None, "缺少 RSS 内容")
        entries = doc.findall("./channel/item/title")
    elif kind == "atom" and doc.tag == "{http://www.w3.org/2005/Atom}feed":
        entries = doc.findall("{*}entry/{*}title")
    else:
        raise ValueError("订阅格式不符")
    return ["".join(v.itertext()).strip() for v in entries]


async def observe_article(job, record, phase, lease):
    """Observe one anonymous navigation, without inferring a publication SLA."""
    article = record["article"]
    marker = record["marker"]
    control = record["control"]
    body = "Test content " + article["body_marker"]
    observer = reader(job)
    observer.actor = "anonymous"
    observer.tool.server_forms = True
    row = {"actor": "anonymous", "phase": phase, "session": observer.tool.run.id}
    article["observations"].append(row)
    try:
        async with asyncio.timeout(22):
            lease()
            page = await visit(observer, "/")
            row["home_digest"] = hashlib.sha256(
                (await page.content()).encode()
            ).hexdigest()
            visible = await page.locator("body").inner_text()
            row["negative"] = visible.count(control)
            row["title_count"] = visible.count(marker)
            row["body_count"] = visible.count(article["body_marker"])
            if phase == "before":
                return
            # A title can appear more than once in the same page. Only a
            # single distinct public destination can witness the object.
            links = await page.locator("a[href]").evaluate_all(
                """(nodes,id)=>nodes.filter(n=>(n.closest('h1,h2,h3,h4,h5,h6,[role=heading]') || n.querySelector('h1,h2,h3,h4,h5,h6,[role=heading]')) && n.checkVisibility() && n.innerText.trim()===id && !n.hasAttribute('download')).map(n=>n.href)""",
                marker,
            )
            paths = {
                route(page.url, link.split("#", 1)[0], marker=marker) for link in links
            }
            row["targets"] = len(paths)
            if len(paths) != 1:
                return
            path = paths.pop()
            if (
                not path
                or path == "/"
                or re.search(
                    r"(?i)admin|delete|logout|remove|reset|submit|action=|purge|confirm|activate|unsubscribe|pay|order-now|download|execute",
                    path,
                )
            ):
                return
            lease()
            row["path_digest"] = digest(path)
            page = await visit(observer, path)
            row["detail_digest"] = hashlib.sha256(
                (await page.content()).encode()
            ).hexdigest()
            # Require title and independently generated body in the same
            # article container. No whole-document substring matching.
            items = await page.locator(
                'article,[itemscope][itemtype*="Article"],[itemscope][itemtype*="Posting"],[role=article],main,[role=main]'
            ).evaluate_all(
                """(els,[id,body])=>els.filter(el=>el.checkVisibility() && !el.querySelector('article,[itemscope][itemtype*="Article"],[itemscope][itemtype*="Posting"],[role=article]')).map(el=>[
                [...el.querySelectorAll('h1,h2,h3,h4,h5,h6,[role=heading]')].filter(t=>t.checkVisibility() && t.innerText.trim()===id).length,
                el.innerText.split(body).length-1])""",
                [marker, body],
            )
            row["detail_negative"] = (await page.locator("body").inner_text()).count(
                control
            )
            row["objects"] = items
    except asyncio.CancelledError:
        row["error"] = "CancelledError"
        raise
    except Exception as exc:  # noqa: BLE001 - preserve isolated browser errors only
        row["error"] = type(exc).__name__
    finally:
        await observer.tool.close()


def article_state(record):
    observations = record["article"]["observations"]
    if len(observations) != 3 or any(
        r.get("error") or "negative" not in r for r in observations
    ):
        return "blocked"
    first, *reads = observations
    if (
        first["title_count"]
        or first["body_count"]
        or any(r["negative"] for r in observations)
    ):
        return "review"
    if any("objects" not in r for r in reads):
        return "blocked"
    if reads[0]["path_digest"] != reads[1]["path_digest"]:
        return "review"
    if all(
        r["title_count"] > 0
        and r["objects"].count([1, 1]) == 1
        and not r["detail_negative"]
        and sum(x for x, _ in r["objects"]) == 1
        and sum(x for _, x in r["objects"]) == 1
        for r in reads
    ):
        return "reobserved"
    return "review"


async def run(job, save):
    s = job.state
    row = s["plan"]["automation"]["publication"]
    contract = row["contract"]
    option = row["options"][row["selection"]["choice"] - 1]
    marker = "qa-" + secrets.token_hex(10)
    control = "qa-" + secrets.token_hex(10)
    record = s["publication_result"] = {
        "parent": s["digest"],
        "contract": digest(contract),
        "marker": marker,
        "control": control,
        "reads": [],
        "verdict": "blocked",
    }
    # Previously approved plans must not gain extra browser actions on resume.
    observe = contract.get("observation") == "public-heading-body/v1"
    payload = "Test content " + marker
    if observe:
        article = record["article"] = {
            "actor": "anonymous",
            "body_marker": "qa-" + secrets.token_hex(10),
            "state": "blocked",
            "observations": [],
        }
        payload = "Test content " + article["body_marker"]
    start = time.monotonic()
    browser = reader(job)
    browser.actor = contract["actor"]

    def lease():
        job.check_lease()
        require(
            s["approval"]["approved"]
            and s["approval"]["digest"] == s["digest"] == digest(s["plan"])
            and digest(option) == contract["binding"],
            "方案已改变",
        )

    async def home(phase):
        lease()
        row = {"actor": "anonymous", "path": "/", "phase": phase}
        record.setdefault("homepage", []).append(row)
        try:
            async with httpx.AsyncClient(
                trust_env=False, timeout=10, follow_redirects=False
            ) as client:
                result = await client.get(browser.tool.policy.validate("/"))
            row.update(
                http=result.status_code,
                digest=hashlib.sha256(result.content).hexdigest(),
            )
            if result.status_code == 200:
                text = BeautifulSoup(result.content, "html.parser").get_text(
                    " ", strip=True
                )
                row.update(matched=text.count(marker), negative=text.count(control))
        except (ValueError, httpx.HTTPError) as exc:
            row["error"] = type(exc).__name__
        save()

    async def check(phase):
        diagnostic = phase == "revalidate"
        for kind in contract["order"]:
            lease()
            path = option["feeds"][kind]
            t = time.monotonic()
            async with httpx.AsyncClient(
                trust_env=False, timeout=25, follow_redirects=False
            ) as client:
                result = await client.get(
                    browser.tool.policy.validate(path),
                    headers={"Cache-Control": "no-cache"} if diagnostic else {},
                )
            receipt = {
                "offset_ms": round(1000 * (time.monotonic() - start)),
                "kind": kind,
                "phase": phase,
                "path": path,
                "actor": "anonymous",
                "http": result.status_code,
                "digest": hashlib.sha256(result.content).hexdigest(),
                "duration_ms": round(1000 * (time.monotonic() - t)),
            }
            receipt["cache"] = {
                "age": result.headers.get("age", "")
                if re.fullmatch(r"\d{1,10}", result.headers.get("age", ""))
                else None,
                "etag_digest": digest(result.headers["etag"])
                if "etag" in result.headers
                else None,
            }
            if diagnostic:
                receipt["request_cache_control"] = "no-cache"
                record.setdefault("revalidation", []).append(receipt)
            else:
                record["reads"].append(receipt)
            require(result.status_code == 200, "订阅读取失败")
            items = titles(result.content, kind)
            receipt.update(
                title_digests=[digest(v) for v in items],
                total=len(items),
                matched=items.count(marker),
                negative=items.count(control),
                matches=[v for v in items if v in (marker, control)],
            )
            save()
            if phase == "before":
                require(not receipt["matches"], "测试数据已存在")

    try:
        async with asyncio.timeout(210):
            if observe:
                await observe_article(job, record, "before", lease)
            await home("before")
            await check("before")
            lease()
            page = await visit(browser, option["editor"])
            spec = option["fields"]
            require(binding(page.url, await page.content()) == spec, "发布表单变化")
            title = page.locator('input[name="' + spec["title"] + '"]:visible')
            body = page.locator('textarea[name="' + spec["body"] + '"]:visible')
            button = page.get_by_role("button", name=spec["submit"], exact=True)
            for element in [title, body, button]:
                require(await element.count() == 1, "发布控件不唯一")
            require(
                await button.evaluate(
                    "(e, names)=>!!e.form && names.every(n=>e.form.elements.namedItem(n))",
                    [spec["title"], spec["body"]],
                ),
                "提交目标不唯一",
            )
            await title.fill(marker)
            await body.fill(payload)
            tool = browser.tool
            tool.form_owner = page
            tool.form_guard = ("POST", tool.policy.validate(option["editor"]))
            tool.form_sent = False
            record["write"] = {
                "state": "dispatched",
                "payload_digest": digest([marker, payload]),
                "actor": browser.actor,
                "path": option["editor"],
            }
            save()
            lease()
            tool.allow_mutations = True
            try:
                await button.click(timeout=12000)
                require(tool.form_sent, "未收到提交")
                response = await asyncio.wait_for(tool.submission.response(), 8)
                require(response is not None, "未收到响应")
                record["write"].update(state="received", http=response.status)
                require(200 <= response.status < 400, "提交未受理")
            finally:
                tool.allow_mutations = False
                save()
            if observe:
                await observe_article(job, record, "after", lease)
                save()
            # A malformed feed must not discard an independent repeat visit.
            try:
                await check("after")
                await home("after")
            finally:
                task = asyncio.current_task()
                if observe and task and not task.cancelling():
                    lease()
                    await asyncio.sleep(10)
                    await observe_article(job, record, "repeat", lease)
                    article["state"] = article_state(record)
                    save()
            if not observe:
                await asyncio.sleep(10)
            await check("repeat")
            observed = all(
                v["matched"] == 1 and v["negative"] == 0
                for v in record["reads"]
                if v["phase"] != "before"
            )
            record["verdict"] = "pass" if observed else "review"
            await home("repeat")
            # Revalidation is diagnostic only, on the identical canonical URL.
            # Never bypass the cache with a made-up URL or upgrade a failed read.
            if observe and not observed:
                save()
                await check("revalidate")
    except Exception as exc:  # noqa: BLE001 - preserve uncertainty, never repeat the post
        record["error"] = (
            str(exc)
            if type(exc) is ValueError and safe(str(exc)) and len(str(exc)) < 70
            else type(exc).__name__
        )
    finally:
        await browser.tool.close()
        if record["verdict"] != "pass":
            job.gap("publication", "发布与匿名读回未核实", kind="coverage")
        save()
