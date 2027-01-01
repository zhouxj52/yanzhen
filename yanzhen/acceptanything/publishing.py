"""Discover cookie-authenticated REST publishing from the isolated installation."""

import json
import re
import secrets
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup


def settings(html, origin):
    for value in re.findall(r'(\{"root":.*?"nonce":.*?\});', html):
        data = json.loads(value)
        root = data.get("root", "")
        if (
            root.startswith(origin + "/")
            and re.fullmatch(r"[\w./-]+(?:\?rest_route=/)?", root[len(origin) :])
            and ".." not in root
            and re.fullmatch("[a-zA-Z0-9]+", data["nonce"])
        ):
            return root[len(origin) + 1 :], {"X-WP-Nonce": data["nonce"]}
    return None, None


def collections(routes):
    accounts = None
    resources = []
    for path, record in routes.items():
        if not re.fullmatch(r"/[\w/-]+", path) or "GET" not in record.get(
            "methods", []
        ):
            continue
        for endpoint in record["endpoints"]:
            if "POST" not in endpoint["methods"]:
                continue
            args = endpoint["args"]
            if {"email", "username", "password", "roles"} <= set(
                args
            ) and path + "/me" in routes:
                accounts = path
            if {"title", "slug", "content", "status", "comment_status"} <= set(
                args
            ) and {"draft", "pending", "publish"} <= set(
                args["status"].get("enum", [])
            ):
                resources.append({"path": path, "hierarchical": "parent" in args})
    return accounts, resources


def provision(sb, state, client, auth, username, password):
    install = state["installation"]
    dest = install["destination"]
    try:
        html = client.get(dest).text
        root, headers = settings(html, sb.origin)
        if not root:
            return
        routes = client.get("/" + root).raise_for_status().json()["routes"]
        accounts, resources = collections(routes)
        if not accounts or not resources:
            return
        link = next(
            (
                urljoin(sb.origin + dest, a["href"])
                for a in BeautifulSoup(html, "html.parser").select("a[href]")
                if a["href"].endswith("/user-new.php") or a["href"] == "user-new.php"
            ),
            None,
        )
        if not link or not link.startswith(sb.origin + "/"):
            raise ValueError()
        roles = {
            o.get("value")
            for o in BeautifulSoup(client.get(link).text, "html.parser").select(
                "select[name=role] option"
            )
        }
        state["publishing"] = {
            "root": root,
            "resources": resources,
            "routes": list(routes),
            "roles": [],
        }
        sb.headers = {"admin": headers}
        for role in sorted(roles & {"editor", "author", "contributor"}):
            try:
                user = "qa" + secrets.token_hex(6)
                secret = secrets.token_urlsafe(25)
                endpoint = "/" + root + accounts.lstrip("/")
                created = (
                    client.post(
                        endpoint,
                        headers=headers,
                        json={
                            "username": user,
                            "password": secret,
                            "email": user + "@example.test",
                            "roles": [role],
                        },
                    )
                    .raise_for_status()
                    .json()
                )
                with httpx.Client(base_url=sb.origin, trust_env=False, timeout=15) as c:
                    c.get(install["login"])
                    c.post(
                        install["login"],
                        data={**auth, username: user, password: secret},
                    )
                    actor_root, h = settings(c.get(dest).text, sb.origin)
                    if actor_root is None:
                        nonce = (
                            c.get(urljoin(dest, "admin-ajax.php?action=rest-nonce"))
                            .raise_for_status()
                            .text
                        )
                        if not re.fullmatch("[a-zA-Z0-9]{10}", nonce):
                            raise ValueError()
                        actor_root, h = root, {"X-WP-Nonce": nonce}
                    if actor_root != root:
                        raise ValueError()
                    me = (
                        c.get(endpoint + "/me", params=None, headers=h)
                        .raise_for_status()
                        .json()
                    )
                    if (
                        not me.get("id")
                        or me["id"] != created["id"]
                        or role not in created["roles"]
                    ):
                        raise ValueError()
                    sb.sessions[role] = {
                        cookie.name: cookie.value
                        for cookie in c.cookies.jar
                        if ("/" + root).startswith(cookie.path)
                        and not cookie.is_expired()
                    }
                    sb.headers[role] = h
                    state["roles"].append(role)
                    state["publishing"]["roles"].append(role)
            except (KeyError, ValueError, httpx.HTTPError, TypeError) as e:
                sb.issues.append(f"{role} 身份准备失败 {type(e).__name__}")
    except (KeyError, ValueError, httpx.HTTPError, TypeError) as e:
        sb.issues.append("未能核实发布协议 " + type(e).__name__)


def editorial(scope, api):
    from .business import Graph

    ref = scope.match(r"publishing platform")
    if not ref:
        scope.report["limits"].append("缺少可引用的发布需求")
        return
    for resource in api["resources"]:
        path = resource["path"]
        roles = api["roles"]
        if "editor" not in roles:
            scope.report["limits"].append(path + " 编辑身份未就绪")
            continue
        creators = (
            ["editor"]
            if resource["hierarchical"]
            else [r for r in roles if r in ("author", "contributor")]
        )
        if not creators:
            scope.report["limits"].append(path + " 投稿身份未就绪")
            continue
        url = api["root"] + path.lstrip("/")
        update = url + "/{{create:/id}}"
        rule = "仓库仅说明发布用途。状态依据 https://wordpress.org/documentation/article/post-status/ 草稿和待审不公开，发布后访客可读。角色依据 https://wordpress.org/documentation/article/roles-and-capabilities/"
        goals = {
            "从草稿开始，公开后由访客核对，再撤回，最终到达 withdrawn": (
                {"draft", "observed"},
                "withdrawn",
            )
        }
        if not resource["hierarchical"]:
            goals[
                "投稿待审，编辑发布后访客核对，改标题后访客再核对，最终到达 corrected"
            ] = ({"pending", "observed"}, "corrected")
        for goal, expectations in goals.items():
            slug = "qa-" + secrets.token_hex(6)
            lookup = (
                url
                + ("&" if "?" in url else "?")
                + "slug="
                + slug
                + "&_fields=id,slug,title,status"
            )
            yield build_graph(
                Graph,
                path,
                ref,
                rule,
                goal,
                expectations,
                slug,
                url,
                lookup,
                update,
                creators,
            )


def build_graph(
    Graph, path, ref, rule, goal, expectations, slug, url, lookup, update, creators
):
    g = Graph(path, ref, rule, {goal: expectations},sample=slug)
    if expectations[1] == "withdrawn":
        g.terminals = ("corrected",)
        # An independent draft-to-revision journey, without a candidate sequence.
        g.guards.append(
            lambda keys, states: states[-1] != "corrected" or states[1] == "draft"
        )

    def request(actor, key, route, body=None):
        action = {
            "id": key,
            "actor": actor,
            "kind": "http_request",
            "method": "POST" if body else "GET",
            "url": route,
            "json_body": body,
        }
        if key == "create":
            action["value"] = "share_id"
        return (actor + " " + key + " " + path, action)

    def check(actor, key, pointer, value):
        return (
            {"actor": actor, "source_type": "response", "pointer": pointer},
            value,
            key,
        )

    def write(actor, key, start, end, route, body):
        checks = [
            check(actor, key, "/body/" + k, v)
            for k, v in body.items()
            if k in ("status", "slug")
        ]
        if key == "revise":
            checks.append(check(actor, key, "/body/title/rendered", body["title"]))
        g.edge(
            actor + "_" + key + "_" + end,
            start,
            end,
            [request(actor, key, route, body)],
            checks,
        )

    def read(key, start, end, title):
        actor = "anonymous"
        checks = [check(actor, key, "/status", 200)]
        if title:
            checks.extend(
                check(actor, key, "/body/0/" + k, v)
                for k, v in [
                    ("slug", slug),
                    ("status", "publish"),
                    ("title/rendered", title),
                ]
            )
        else:
            checks.append(check(actor, key, "/body", []))
        g.edge("visitor_" + key, start, end, [request(actor, key, lookup)], checks)

    for status in ("draft",) if g.terminals else ("pending",):
        for role in creators:
            write(
                role,
                "create",
                "empty",
                status,
                url,
                {
                    "title": slug,
                    "content": slug + "-body",
                    "slug": slug,
                    "status": status,
                },
            )
        read("before_" + status, status, "unlisted", None)
    for role in ("editor", "admin"):
        write(
            role,
            "publish",
            "unlisted",
            "published",
            update,
            {"status": "publish", "slug": slug},
        )
        write(role, "retract", "observed", "offline", update, {"status": "draft"})
        write(
            role,
            "revise",
            "observed",
            "revised",
            update,
            {"title": slug + "-edited"},
        )
    read("read", "published", "observed", slug)
    read("verify_revision", "revised", "corrected", slug + "-edited")
    read("verify_withdrawal", "offline", "withdrawn", None)
    return g
