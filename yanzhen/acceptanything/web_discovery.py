"""Ground browser journeys in authored guides. DOM and routes supply bindings only."""

from html.parser import HTMLParser
import re
import secrets
import httpx
from ..verifyagent.sessions import cookies


def local_path(value):
    return bool(
        re.fullmatch(r"/(?:[\w-]+/)*[\w-]*", value)
        # Opaque capabilities or generated IDs are not navigation examples.
        # Public model transcripts must not carry private subscription URLs.
        and not re.search(
            r"(?i)(?:^|/)(?:[a-f0-9]{24,}|[a-z0-9_-]{32,}|(?:token|secret|key)[-_][a-z0-9_-]+)(?:/|$)",
            value,
        )
        and not re.search(
            r"(?i)/(?:delete|remove|logout|signout|reset|flush|unsubscribe|cancel|export|download|purge)(?:/|$)",
            value,
        )
    )


class Controls(HTMLParser):
    def __init__(self, doc):
        super().__init__()
        self.links = {}
        self.elements = []
        self.anchor = None
        self.feed(doc)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            path = attrs.get("href") or ""
            if local_path(path):
                self.anchor = path
                self.links.setdefault(path, dict(text=[], classes=set()))
                self.links[path]["classes"].update((attrs.get("class") or "").split())
        if tag in {"input", "button", "textarea", "select", "a"}:
            self.elements.append(
                {
                    k: v
                    for k, v in attrs.items()
                    if k
                    in {
                        "type",
                        "data-target",
                        "data-bs-target",
                        "required",
                        "name",
                        "id",
                        "class",
                    }
                }
            )

    def handle_data(self, data):
        if self.anchor and data.strip():
            self.links[self.anchor]["text"].append(data.strip())

    def handle_endtag(self, tag):
        if tag == "a":
            self.anchor = None


def nav(actor, url, key="open"):
    return (
        "以 " + actor + " 打开 " + url,
        dict(actor=actor, kind="navigate", id=key, url=url.lstrip("/") or "."),
    )


def op(actor, key, kind, selector, value=None, by="css"):
    a = dict(kind=kind, id=key, actor=actor, locator=dict(by=by, value=selector))
    if value is not None:
        a["value"] = value
    return ("面板操作 " + kind + " " + selector, a)


def visible(actor, v, at=None, by="css"):
    return (
        dict(source_type="dom_visible", actor=actor, locator=dict(by=by, value=v)),
        True,
        at,
    )


def block(ref, delta):
    return (*ref, ref[1] + delta)


def endpoints(scope, state):
    paths = {
        p.replace("^", "").rstrip("$")
        for p in state.get("paths", [])
        if local_path("/" + p.replace("^", "").rstrip("$"))
    }
    lines_by_file = {file: doc.splitlines() for file, doc in scope.docs.items()}
    seen = set()
    for ref in scope.refs:
        file, line, txt = ref
        m = re.search(r"\bGET\s+(?:[A-Z_]+)?(/[\w/-]+)", txt)
        here = lines_by_file[file][line - 1 : line + 3]
        spec = re.search(r"\bHTTP\s+(2\d\d)\b", "\n".join(here))
        if (
            m
            and spec
            and m[1].lstrip("/") in paths
            and m[1] not in seen
            and not re.search("(?i)authen|token|key required", " ".join(here))
        ):
            seen.add(m[1])
            scope.add(
                [block(ref, len(here) - 1)],
                "按文档请求 " + m[1] + " 并核对 HTTP " + spec[1],
                [
                    (
                        "查询文档端点",
                        dict(id="get", kind="http_request", url=m[1].lstrip("/")),
                    )
                ],
                [(dict(source_type="response", pointer="/status"), int(spec[1]), None)],
                "仅验证文档明确声明的成功状态",
                "api",
            )
        m = re.search(r"(/[\w/-]+/).*?\bGET\b.*?(?:complete list|list of)", txt, re.I)
        auth = m and next(
            (
                r
                for r in scope.refs
                if r[0] == file
                and m[1] in r[2]
                and re.search(r"must be authenticated", r[2], re.I)
            ),
            None,
        )
        if (
            m
            and auth
            and m[1] not in seen
            and "staff" in state["roles"]
            and m[1].lstrip("/") in paths
        ):
            seen.add(m[1])
            scope.add(
                [ref, auth],
                "已登录员工读取 " + m[1] + " 的集合接口",
                [
                    (
                        "员工读取集合",
                        dict(
                            id="get",
                            actor="staff",
                            kind="http_request",
                            url=m[1].lstrip("/"),
                        ),
                    )
                ],
                [
                    (
                        dict(actor="staff", source_type="response", pointer="/status"),
                        200,
                        None,
                    )
                ],
                "只检查集合入口可用，未验证集合完整性",
                "api",
            )


async def documented_web(scope, target, state):
    report = scope.report
    report["inventory"] = dict(
        routes=list(dict.fromkeys([*(path.lstrip("/") for path in state.get("sample_entries",[])), *state.get("paths", [])])),
        observed=[],
        roles=state["roles"],
    )

    async def page(actor, path):
        if not local_path(path):
            return ""
        async with httpx.AsyncClient(
            base_url=target.base_url,
            cookies=cookies(target, actor),
            trust_env=False,
            timeout=8,
            follow_redirects=False,
        ) as client:
            r = await client.get(path)
            if r.status_code in (301, 302, 307, 308):
                alt = r.headers.get("location", "")
                if local_path(alt) and alt.endswith(path) and alt != path:
                    path = alt
                    r = await client.get(path)
            if r.status_code != 200:
                report["limits"].append(f"{actor} {path} 发现阶段 HTTP {r.status_code}")
                return ""
            data = r.text
            for url in Controls(data).links:
                report["inventory"]["observed"].append(
                    dict(actor=actor, source=path, path=url)
                )
            return data

    if state.get("installation"):
        installation = state["installation"]
        login = installation.get("login")
        if login:
            ref = scope.match(
                r'href=["\x27]' + re.escape(login[1:]) + r'["\x27].*?sign in'
            )
            if ref:
                scope.add(
                    [ref],
                    "从安装说明进入登录页并检查账号输入和密码输入",
                    [nav("anonymous", login)],
                    [
                        visible("anonymous", 'form input[type="password"]'),
                        visible("anonymous", 'form input[type="text"]'),
                    ],
                    "仅验证本地安装后的登录表单",
                    "login-form",
                )
                if "admin" in state["roles"]:
                    dest = installation["destination"]
                    scope.add(
                        [ref],
                        "安装时创建的管理员登录后重开管理页并核对当前账号",
                        [
                            nav("admin", dest),
                            (
                                "刷新管理页",
                                dict(id="refresh", kind="reload", actor="admin"),
                            ),
                        ],
                        [
                            visible(
                                "admin",
                                'body :text-is("'
                                + installation["account"]
                                + '"):visible',
                            )
                        ],
                        "本地空库创建账号并在环境准备时登录。验证新会话重开管理页，不检查真实邮箱。",
                        "session",
                    )
    endpoints(scope, state)
    for fn in (shared, browse_admin, browse_staff):
        try:
            await fn(scope, state, page)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            report["limits"].append(fn.__name__ + " 发现未完成 " + type(exc).__name__)

    for c in report["cases"]:
        report["operations"].append(
            dict(kind=c["kind"], id=c["id"], actors=c["actors"], name=c["goal"])
        )


async def shared(scope, state, page):
    space = state.get("space")
    if not space or "owner" not in state["roles"]:
        return
    home = Controls(await page("owner", "/"))
    path = next((p for p, a in home.links.items() if space["title"] in a["text"]), None)
    if not path:
        scope.report["limits"].append("未找到共享资源的导航入口")
        return
    html = await page("owner", path)
    refs = scope.refs
    for el in Controls(html).elements:
        target = el.get("data-target") or el.get("data-bs-target") or ""
        m = re.fullmatch(r"#(?:add|new|create)-([a-z]+)(?:-modal)?", target)
        if not m:
            continue
        term = m[1]
        grants = [
            re.escape(v) for v in space["roles"].values() if re.fullmatch(r"[\w -]+", v)
        ]
        group = r"(?im)^\W*(?:Team )?(?:" + "|".join(grants) + r")s?\W+can:"
        writer = next(
            (
                r
                for r in refs
                if re.search(r"(?i)\bcreate\b.{0,45}\b" + term + r"s?\b", r[2])
                and re.search(
                    group,
                    "\n".join(
                        scope.docs[r[0]].splitlines()[max(0, r[1] - 5) : r[1] - 1]
                    ),
                )
            ),
            None,
        )
        if not writer:
            continue
        lines = scope.docs[writer[0]].splitlines()

        def role_ref(label, verb):
            for i, txt in enumerate(lines):
                if not re.search(
                    r"^\W*(?:Team )?" + re.escape(label) + r"s?\W+(?:members?\W+)?can:",
                    txt,
                    re.I,
                ):
                    continue
                for j in range(i + 1, len(lines)):
                    if not lines[j].strip():
                        continue
                    if not re.match(r"^\s*[-+*]\s+", lines[j]) or re.search(
                        r"(?i)\b(?:cannot|never|not)\b", lines[j]
                    ):
                        break
                    if re.search(
                        r"\b" + verb + r"\b.{0,45}\b" + term + r"s?\b", lines[j], re.I
                    ):
                        return (writer[0], i + 1, txt, j + 1)

        linked = [
            (key, label)
            for key, label in space["roles"].items()
            if key in state["roles"] and re.fullmatch(r"[\w -]+", label)
        ]
        readers = [
            (k, l, role_ref(l, "view")) for k, l in linked if role_ref(l, "view")
        ]
        creators = [
            (k, l, role_ref(l, "create")) for k, l in linked if role_ref(l, "create")
        ]
        inherited = {}
        for k, label in linked:
            if any(k == existing for existing, _, _ in creators):
                continue
            for i, line in enumerate(lines):
                if not re.search(
                    r"\b" + re.escape(label) + r"s?\b.{0,28}same permissions as",
                    line,
                    re.I,
                ):
                    continue
                clause = " ".join(lines[i : i + 3])
                if re.search(
                    r"\b(?:not|never|cannot|unless)\b", line, re.I
                ) or re.search(
                    r"\b(?:except|cannot|may not|must not|not allowed|can not)\b[^.\n]*\b(?:create|add)\b",
                    clause,
                    re.I,
                ):
                    continue
                inherited_from = [
                    r
                    for _, other, r in creators
                    if re.search(
                        r"\bsame permissions as\b.*?\b" + re.escape(other) + r"s?\b",
                        line,
                        re.I,
                    )
                ]
                if len(inherited_from) == 1:
                    inherited[k] = (
                        label,
                        (writer[0], i + 1, line, min(len(lines), i + 3)),
                        inherited_from,
                    )
                    break
        creators.extend((k, label, rule) for k, (label, rule, _) in inherited.items())
        for actor, label, rule in creators:
            for peer, other, view in readers:
                if actor == peer:
                    continue
                title = "qa-" + secrets.token_hex(5)
                attr = "data-target" if el.get("data-target") else "data-bs-target"
                steps = [
                    nav(actor, path),
                    op(actor, "start", "click", f'[{attr}="{target}"]'),
                    op(actor, "name", "fill", target + ' input[name="name"]', title),
                    op(actor, "save", "click", target + ' button[type="submit"]'),
                    op(actor, "created", "wait_for", title, by="text"),
                    nav(peer, path, "peer"),
                    op(peer, "found", "wait_for", title, by="text"),
                ]
                inherited_refs = inherited[actor][2] if actor in inherited else []
                scope.add(
                    [writer, *inherited_refs, rule, view],
                    label + " 新建 " + term + "，由 " + other + " 在同一工作区独立回读",
                    steps,
                    [
                        visible(actor, title, "created", "text"),
                        visible(peer, title, by="text"),
                    ],
                    "框架注入独立登录态，使用真实成员关系和新建数据。未验证登录流程。",
                    "cross-role",
                )


async def browse_admin(scope, state, page):
    if "admin" not in state["roles"] or state["framework"] != "django":
        return
    access = scope.match(r"superuser.*?/admin/|/admin/.*?add a\b") or next(
        (
            block(r, 1)
            for r in scope.refs
            if re.search(r"superuser", r[2], re.I)
            and "/admin/"
            in " ".join(scope.docs[r[0]].splitlines()[r[1] - 1 : r[1] + 1])
        ),
        None,
    )
    inspect = scope.match("inspect (?:the )?contents of database tables")
    if not access:
        return
    hub = "/admin/"
    controls = Controls(await page("admin", hub))
    for url, a in controls.links.items():
        if not url.startswith(hub) or not a["text"]:
            continue
        if inspect and "changelink" in a["classes"]:
            name = a["text"][0]
            scope.add(
                [inspect, access],
                "管理员核对注册资源 " + name + " 的列表入口",
                [
                    nav("admin", hub),
                    op("admin", "visit", "click", f'a.changelink[href="{url}"]'),
                ],
                [visible("admin", "#changelist")],
                "依据管理后台查阅表格的说明，按 Django 列表协议检查入口。未覆盖记录内容和更改权限。",
                "admin-list",
            )
        if "addlink" not in a["classes"]:
            continue
        resource = url.strip("/").split("/")[-2]
        creation = scope.match(
            r"/admin/.*?\badd (?:an? )?(?:\w+ )?" + re.escape(resource) + r"\b"
        )
        if not creation:
            continue
        form = Controls(await page("admin", url))
        required = [e.get("name") for e in form.elements if "required" in e]
        if (
            not required
            or not set(required) <= {"title", "name", "slug"}
            or not any(k in required for k in ("title", "name"))
        ):
            continue
        v = "qa-" + secrets.token_hex(4)
        steps = (
            [nav("admin", url)]
            + [
                op("admin", "enter" + key, "fill", f'input[name="{key}"]', v)
                for key in required
            ]
            + [
                op("admin", "save", "click", 'input[name="_save"]'),
                op("admin", "persist", "reload", "body"),
            ]
        )
        steps[-1][1].pop("locator")
        scope.add(
            [creation],
            "管理员新增 " + resource + "，刷新列表验证持久化",
            steps,
            [visible("admin", v, by="text")],
            "仅填写必填标识，不配置外部邮件服务",
            "admin-create",
        )


def role_area(scope):
    """Pair a positive, unconditional grant with its documented local mount."""
    for r in scope.refs:
        lines = scope.docs[r[0]].splitlines()
        end = min(len(lines), r[1] + 1)
        claim = " ".join(lines[r[1] - 1 : end]).split(". ", 1)[0]
        if not re.search(r"\bstaff\b", r[2], re.I) or re.search(
            r"\b(non[- ]staff|not|never|unless|cannot|denied|except|only|if|without|excluding|must|may not|with permission)\b",
            claim,
            re.I,
        ):
            continue
        match = re.search(
            r"\bstaff\b.{0,95}\baccess (?:to )?(?:all|every) (?:views?|screens?|pages?) (?:in|on|of) (?:the )?(dashboard|backoffice|management|back[- ]office)\b",
            claim,
            re.I,
        )
        if not match:
            continue
        area = match[1].lower().replace(" ", "-")
        ref = scope.match(
            r"(?:localhost|127\.0\.0\.1)(?::\d+)?/" + re.escape(area) + "/"
        )
        if ref:
            return (*r, end), ref, area


async def browse_staff(scope, state, page):
    if "staff" not in state["roles"]:
        return
    grant = role_area(scope)
    if not grant:
        return
    access, ref, area = grant
    base = "/" + area + "/"
    prefix = r"/(?:[\w-]+/)?" + re.escape(area) + "/"
    html = await page("staff", base)
    links = Controls(html).links
    # Supplement visible menu entries with static list endpoints in a documented role area.
    # Never send guesses to parameterized, side-effect or action routes.
    for route in state.get("paths", []):
        url = "/" + route
        if not re.fullmatch(prefix + r"(?:[a-z-]+/)*[a-z-]+s/", url):
            continue
        if not local_path(url):
            continue
        links.setdefault(url, {"text": [url.strip("/").split("/")[-1]]})
    for url, a in links.items():
        if not re.fullmatch(prefix + r"(?:[\w-]+/)+", url) or not a["text"]:
            continue
        if re.search(
            r"/(?:add|new|create|edit|update|bulk|export|import|send|reset|run|logout|delete|cancel|generate|purge|flush|remove|change|download|upload)(?:[-_][\w-]+)?/",
            url,
            re.I,
        ):
            continue
        path = url.lstrip("/")
        steps = [
            (
                "以员工身份读取管理视图 " + url,
                dict(actor="staff", kind="http_request", id="visit", url=path),
            )
        ]
        checks = [
            (dict(actor="staff", source_type="response", pointer="/status"), 200, None)
        ]
        if "admin" in state["roles"]:
            checks.append(
                (dict(actor="admin", source_type="http_status", url=path), 200, None)
            )
        scope.add(
            [access, ref],
            "核对员工访问管理视图 " + url.split(base)[-1],
            steps,
            checks,
            "文档声明员工可访问全部管理视图。以不带额外权限的员工读取页面，用同为员工的管理员独立对照。仅检查 HTTP 访问，不推断内容正确。",
            "staff-view",
        )


class Installer(HTMLParser):
    """Handle local form-based installation on a disposable, empty database."""

    def __init__(self, text):
        super().__init__()
        self.forms = []
        self.current = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "form" and (d.get("method") or "").lower() == "post":
            self.current = (d.get("action") or "", {})
            self.forms.append(self.current)
        if self.current and tag == "input" and d.get("name"):
            self.current[1][d["name"]] = d

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None

    @classmethod
    def setup(cls, sb, state, client):
        from urllib.parse import urljoin, urlsplit
        from .sandbox import read
        from .formats import require

        paths = []
        for path in sb.root.glob("*.html"):
            if path.name.lower().startswith("readme"):
                paths.extend(re.findall(r'href="([\w/-]*install\.php)"', read(path)))
        if not paths:
            return
        start = "/" + paths[0]
        resp = client.get(start)
        require(resp.status_code == 200, "未取得安装表单")
        for action, fields in cls(resp.text).forms:
            if not any(v.get("type") == "password" for v in fields.values()):
                continue
            dest = urljoin(str(resp.url), action)
            require(dest.split("?")[0] == sb.origin + start, "安装表单超出本机隔离入口")
            values = {}
            account = None
            for key, field in fields.items():
                if field.get("type") == "password":
                    values[key] = "Qa!" + sb.secret
                elif field.get("type") == "email":
                    values[key] = "qa@example.test"
                elif re.search(r"user[_-]?(?:name|login)", key):
                    account = values[key] = "qa" + secrets.token_hex(5)
                elif re.search(r"title|site_name", key):
                    values[key] = "qa-" + secrets.token_hex(5)
                elif field.get("type") == "hidden":
                    values[key] = field.get("value", "")
            result = client.post(dest, data=values)
            state["installation"] = dict(path=start, status=result.status_code)
            require(result.status_code == 200, "安装表单返回异常")
            links = re.findall(r'href="([^"]*login\.php)"', result.text)
            for link in links:
                u = urlsplit(urljoin(str(resp.url), link))
                if u.scheme + "://" + u.netloc == sb.origin and re.fullmatch(
                    r"/[\w/-]*login\.php", u.path
                ):
                    state["installation"]["login"] = u.path
                    if not account:
                        return
                    form = client.get(u.path)
                    for action, inputs in cls(form.text).forms:
                        if urljoin(str(form.url), action) != str(form.url):
                            continue
                        user = [n for n, f in inputs.items() if f.get("type") == "text"]
                        pwd = [
                            n for n, f in inputs.items() if f.get("type") == "password"
                        ]
                        if len(user) != 1 or len(pwd) != 1:
                            continue
                        auth = {
                            n: f.get("value", "")
                            for n, f in inputs.items()
                            if f.get("type") == "hidden"
                        }
                        auth.update({user[0]: account, pwd[0]: "Qa!" + sb.secret})
                        reply = client.post(u.path, data=auth)
                        location = urlsplit(
                            urljoin(sb.origin, reply.headers.get("location", ""))
                        )
                        if (
                            reply.status_code not in (302, 303)
                            or location.scheme + "://" + location.netloc != sb.origin
                            or not local_path(location.path)
                        ):
                            break
                        values = {
                            c.name: c.value
                            for c in client.cookies.jar
                            if location.path.startswith(c.path) and not c.is_expired()
                        }
                        if not values or account not in client.get(location.path).text:
                            break
                        state["installation"].update(
                            account=account, destination=location.path
                        )
                        sb.sessions["admin"] = values
                        state["roles"] = ["admin"]
                        from .publishing import provision

                        provision(sb, state, client, auth, user[0], pwd[0])
                        return
                    sb.issues.append("未确认初始账号的登录态")
                    return
            raise ValueError("未能确认隔离安装完成")
        raise ValueError("未找到可绑定的初始账户表单")
