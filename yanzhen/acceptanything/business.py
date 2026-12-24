"""Plan state transitions, then freeze independently grounded observations."""

import re
import secrets
from dataclasses import dataclass, field

import httpx
from bs4 import BeautifulSoup
from pydantic import Field

from ..verifyagent.planning import ModelUnavailable
from ..verifyagent.schema import Strict
from ..verifyagent.sessions import cookies
from .journey import Journey, JourneyPlan, compile_journeys
from .web_discovery import nav, op, visible


def decision_schema(states):
    from typing import Literal

    from pydantic import create_model

    choices = create_model(
        "Transitions",
        __base__=Strict,
        **{k: (Literal[tuple(keys)], ...) for k, keys in states.items()},
    )
    return create_model(
        "BusinessDecisions",
        __base__=Strict,
        decisions=(choices, ...),
        title=(str, Field(min_length=2, max_length=150)),
        counterexample=(str, Field(min_length=2, max_length=500)),
    )


class Composition(Strict):
    title: str = Field(min_length=2, max_length=150)
    steps: list[str] = Field(
        min_length=2, description="按执行顺序只写动作编号，不附加说明"
    )
    counterexample: str = Field(min_length=2, max_length=500)


class Strategy(Strict):
    title: str = Field(min_length=2, max_length=150)
    route: str = Field(description="只返回一个可用路径编号，例如 R2，不要附加文字")
    counterexample: str = Field(min_length=2, max_length=500)


@dataclass
class Graph:
    resource: str
    basis: tuple
    rule: str
    goals: dict
    edges: dict = field(default_factory=dict)
    additional: list = field(default_factory=list)
    guards: list = field(default_factory=list)
    sample: str = ""
    terminals: tuple = ()

    def edge(self, key, start, end, actions, checks):
        self.edges[key] = (start, end, actions, checks)

    def paths(self, goal):
        milestones, final = self.goals[goal]

        def walk(states, keys):
            if states[-1] == final:
                if milestones.issubset(states) and all(
                    guard(keys, states) for guard in self.guards
                ):
                    yield keys
                return
            for key, (before, end, _, _) in self.edges.items():
                if before == states[-1] and end not in states:
                    yield from walk(states + [end], keys + [key])

        return {"R" + str(n): path for n, path in enumerate(walk(["empty"], []), 1)}

    def prompt(self, goal):
        return {
            "requirement": [x[2] for x in [self.basis, *self.additional]],
            "resource": self.resource,
            "policy": self.rule,
            "goal": goal,
            "transitions": {
                key: {"actor": a[0][1]["actor"], "before": b, "after": e}
                for key, (b, e, a, _) in self.edges.items()
            },
            "routes": self.paths(goal),
            "instructions": "自主选择最能暴露业务错误的角色组合和路径，优先普通业务角色与职责分离。用中文写具体的业务测试标题、反例与预期。route 必须仅填写 routes 中的一个编号字符串。不得自行执行操作或输出结论。",
        }

    def reachable(self):
        # Remove dead ends, but never prescribe an ordering or choose the actor.
        reachable = set(self.terminals)
        pending = list(self.terminals)
        while pending:
            end = pending.pop()
            for start, after, _, _ in self.edges.values():
                if after == end and start not in reachable:
                    reachable.add(start)
                    pending.append(start)
        return {
            key for key, (_, after, _, _) in self.edges.items() if after in reachable
        }

    def from_decisions(self, plan):
        decisions = plan.decisions.model_dump()
        current = "empty"
        keys = []
        while current not in self.terminals:
            key = decisions.pop(current, None)
            if not key or key not in self.edges or self.edges[key][0] != current:
                raise ValueError("缺少合法状态动作 " + current)
            keys.append(key)
            current = self.edges[key][1]
        return self.compose(
            Composition(
                title=plan.title, counterexample=plan.counterexample, steps=keys
            )
        )

    def compose(self, plan):
        # Independent model proposal: no preselected goal or route in this prompt.
        state = "empty"
        states = [state]
        keys = []
        for value in plan.steps:
            key = re.split(r"[:：]", value, 1)[0].strip()
            if key not in self.edges or key in keys:
                raise ValueError("步骤编号未知或重复 " + key[:40])
            before, end, _, _ = self.edges[key]
            if before != state or end in states:
                raise ValueError(f"{key} 需要 {before}，当前为 {state}")
            keys.append(key)
            states.append(end)
            state = end
        if state not in self.terminals or not all(
            guard(keys, states) for guard in self.guards
        ):
            raise ValueError("缺少完整业务终态，或读回身份与基线不一致")
        return keys

    def render(self, keys):
        steps, checks = [], []
        for key in keys:
            _, _, actions, observations = self.edges[key]
            steps.extend(actions)
            checks.extend(observations)
        if (
            not checks
            or len({a["actor"] for _, a in steps}) < 2
            or checks[-1][2] != steps[-1][1]["id"]
            or len({a["id"] for _, a in steps}) != len(steps)
        ):
            raise ValueError("必须跨角色独立读回，不能重复动作")
        return steps, [
            (p, v, None if k == steps[-1][1]["id"] else k) for p, v, k in checks
        ]

    def expand(self, goal, plan):
        paths = self.paths(goal)
        if plan.route not in paths:
            raise ValueError("必须只填写路径编号")
        return self.render(paths[plan.route])


def new_form(actor, path):
    step = nav(actor, path)
    step[1]["value"] = "server_form"
    return [step]


def sharing(path, actor, paths, scope, target):
    base = path.rsplit("/", 2)[0] + "/"
    noun = base.strip("/").split("/")[-1]
    from .obligations import share_reference

    ref = share_reference(scope, noun)
    pattern = r"<(?:str|slug|int):\w+>"
    update = next(
        (
            p
            for p in paths
            if re.fullmatch(re.escape(base) + pattern + r"/(?:update|edit|modify)/", p)
        ),
        None,
    )
    public = next(
        (
            p
            for p in paths
            if re.fullmatch(r"(?:[\w-]+/)*" + re.escape(noun) + "/" + pattern + "/", p)
            and not p.startswith(base)
        ),
        None,
    )
    if not ref or not update or not public:
        return
    change = re.sub(pattern, "{{detail:/id}}", update)
    share = re.sub(pattern, "{{detail:/id}}", public)
    g = Graph(
        noun,
        ref,
        "创建后按同一链接读回。公开时其他人能看到，改为私有后只有所有者能看到。",
        {
            "先公开，由其他身份读到，再收回，最终到达 hidden": (
                {"public", "seen", "private"},
                "hidden",
            ),
            "先创建私有对象，再公开，最终到达 seen": ({"initial_private"}, "seen"),
        },
    )

    def same_reader(keys, states):
        if states[-1] != "hidden":
            return True
        return states[1] == "public" and keys[states.index("seen") - 1].removesuffix(
            "_read_public"
        ) == keys[-1].removesuffix("_check_private")

    g.guards.append(same_reader)
    name = "qa-" + secrets.token_hex(5)
    g.sample = name
    marker = f'h1:has-text("{name}")'
    form = 'form:has(select[name="visibility"]) '
    for val in ["Public", "Private"]:
        g.edge(
            "create_" + val,
            "empty",
            "public" if val == "Public" else "initial_private",
            new_form(actor, path)
            + [
                op(actor, "name", "fill", form + "input[name=name]", name),
                op(
                    actor, "visibility", "select", form + "select[name=visibility]", val
                ),
                op(actor, "save", "click", form + "button[type=submit]"),
                (
                    "重新读取对象标识",
                    {
                        "kind": "reload",
                        "id": "detail",
                        "actor": actor,
                        "value": "share_id",
                    },
                ),
            ],
            [visible(actor, marker, "detail")],
        )
        g.edge(
            "change_to_" + val,
            "seen" if val == "Private" else "initial_private",
            val.lower(),
            [
                nav(actor, change, "edit"),
                op(actor, "change", "select", form + "select[name=visibility]", val),
                op(actor, "commit", "click", form + "button[type=submit]"),
                nav(actor, base + "{{detail:/id}}/", "updated"),
            ],
            [visible(actor, marker, "updated")],
        )
    for role in ["anonymous"] + (
        ["user"] if "user" in target.identities and actor != "user" else []
    ):
        g.edge(
            role + "_read_public",
            "public",
            "seen",
            [nav(role, share, "read")],
            [visible(role, marker, "read")],
        )
        g.edge(
            role + "_check_private",
            "private",
            "hidden",
            [nav(role, share, "hidden")],
            [(visible(role, marker)[0], False, "hidden")],
        )
    # Establish a prior negative observation before opening access.
    for reader in ["anonymous"] + (["user"] if "user" in target.identities else []):
        g.edge(
            reader + "_private_baseline",
            "initial_private",
            "unseen",
            [nav(reader, share, "before")],
            [(visible(reader, marker)[0], False, "before")],
        )
    _, end, actions, checks = g.edges["change_to_Public"]
    g.edges["change_to_Public"] = ("unseen", end, actions, checks)

    def consistent(keys, states):
        if states[-1] != "seen":
            return True
        return keys[1].removesuffix("_private_baseline") == keys[-1].removesuffix(
            "_read_public"
        )

    g.guards.append(consistent)
    if "user" in target.identities and actor != "user":
        g.terminals = ("two_readers",)
        for other in ("anonymous", "user"):
            g.edge(
                other + "_verify_link",
                "seen",
                "two_readers",
                [nav(other, share, "second")],
                [visible(other, marker, "second")],
            )

        def different(keys, states):
            return (
                states[-1] != "two_readers"
                or keys[-2].split("_")[0] != keys[-1].split("_")[0]
            )

        g.guards.append(different)
    return g


def publish(path, actor, scope, target, listing=None):
    name = "qa-" + secrets.token_hex(5)
    steps = new_form(actor, path)
    if listing:
        ref = scope.match(r"(?=.*is_public)(?=.*hid)(?=.*categor)")
        if not ref:
            return
        form = "form:has(input[name=is_public]) "
        steps += [
            op(actor, "name", "fill", form + "input[name=name]", name),
            op(actor, "save", "click", form + "button[value=save]"),
        ]
        address = listing
        match = f'body:has(a:has-text("{name}"):visible)'
        rule = "公开分类应可从前台分类目录找到。依据为公开性规则，具体展示位置属于验收假设。"
    else:
        ref = scope.match(r"django\.contrib\.flatpages")
        if not ref:
            return
        address = "/" + name + "/"
        form = "form:has(textarea[name=content]) "
        steps += [
            op(actor, k, "fill", form + tag + "[name=" + k + "]", val)
            for k, tag, val in [
                ("url", "input", address),
                ("title", "input", name),
                ("content", "textarea", name + "-body"),
            ]
        ]
        steps.append(op(actor, "save", "click", form + "button[type=submit]"))
        match = 'body:has-text("' + name + '-body")'
        rule = "框架规则 https://docs.djangoproject.com/en/4.2/ref/contrib/flatpages/ 指定 URL 可读回公开页面正文，项目引用仅说明使用该模块。"
    g = Graph(
        path,
        ref,
        rule,
        {
            "发布新内容，由不同身份读回并刷新验证，最终到达 persisted": (
                {"published", "seen"},
                "persisted",
            )
        },
    )
    g.edge("publish", "empty", "published", steps, [])
    for r in ["anonymous"] + (
        ["user"] if "user" in target.identities and actor != "user" else []
    ):
        g.edge(
            r + "_read",
            "published",
            "seen",
            [nav(r, address, "read")],
            [visible(r, match, "read")],
        )
        g.edge(
            r + "_revisit",
            "seen",
            "persisted",
            [nav(r, address, "revisit")],
            [visible(r, match, "revisit")],
        )
    return g


async def linked_items(scope, target, paths, actor, path):
    ref = scope.match(r"add (?:a |an )?(?:product|item) to .*?(?:list|collection)")
    basket = scope.match(r"(?:basket|cart).*collection of")
    if not ref or not basket:
        return
    async with httpx.AsyncClient(
        base_url=target.base_url, cookies=cookies(target, actor), trust_env=False
    ) as c:
        for listing in paths:
            if not re.fullmatch(
                r"(?:[\w-]+/)?(?:catalogue|catalog|products|items)/", listing
            ):
                continue
            html = BeautifulSoup((await c.get(listing)).text, "html.parser")
            items = dict.fromkeys(
                x["href"]
                for x in html.select("article a[href]")
                if re.fullmatch("/" + re.escape(listing) + r"[\w/-]+/", x["href"])
            )
            for item in items:
                doc = BeautifulSoup((await c.get(item)).text, "html.parser")
                url = next(
                    (
                        x["href"]
                        for x in doc.select("a[href]")
                        if re.fullmatch(
                            "/" + re.escape(path) + r"[\w-]+/\d+/", x["href"]
                        )
                    ),
                    None,
                )
                form = next(
                    (
                        x["action"]
                        for x in doc.select("form[action]")
                        if re.fullmatch(
                            r"/(?:[\w-]+/)*(?:basket|cart)/add/\d+/", x["action"]
                        )
                    ),
                    None,
                )
                if not form:
                    continue
                if not url:
                    # Empty accounts can expose only an add form. Resolve the
                    # collection creator using its registered typed relation.
                    add = next(
                        (
                            x["action"]
                            for x in doc.select("form[action]")
                            if re.fullmatch(
                                "/" + re.escape(path.rsplit("/", 2)[0]) + r"/add/\d+/",
                                x["action"],
                            )
                        ),
                        None,
                    )
                    if not add:
                        continue
                    obj = add.strip("/").split("/")[-1]
                    if form.strip("/").split("/")[-1] != obj:
                        continue
                    relation = next(
                        (
                            p
                            for p in paths
                            if re.fullmatch(
                                re.escape(path) + r"with-[\w-]+/<int:\w+>/", p
                            )
                        ),
                        None,
                    )
                    if not relation:
                        continue
                    candidate = "/" + re.sub(r"<int:\w+>", obj, relation)
                    r = await c.get(candidate)
                    if r.status_code != 200 or not BeautifulSoup(
                        r.text, "html.parser"
                    ).select_one(
                        "form[method=post i]:has(input[name=name]) select[name=visibility]"
                    ):
                        continue
                    url = candidate
                g = sharing(path, actor, paths, scope, target)
                g.terminals = ()
                g.resource += " · " + item
                g.additional = [ref, basket]
                g.rule += " 商品详情页选择同一商品，接收者在公开列表加入购物车，重开购物车仍须看到该商品。购物车持久性为验收假设。"
                g.goals = {
                    "分享商品，另一身份按链接加入自己的购物车并重读，最终到达 in_cart": (
                        set(),
                        "in_cart",
                    )
                }
                g.edges = {
                    k: v
                    for k, v in g.edges.items()
                    if k == "create_Public" or v[1] == "seen"
                }
                _, _, actions, checks = g.edges["create_Public"]
                actions[:1] = new_form(actor, item) + [nav(actor, url, "choose")]
                from .obligations import scoped_member

                cart_item = scoped_member(item)
                if len(cart_item) > 250:
                    scope.report["limits"].append("商品链接超出定位器支持长度")
                    continue
                selector = f':is(main,[role=main],form,section) :is(li,article,tr,[role=listitem]):has(a[href="{item}"]:visible):not(aside *):not(nav *):visible'
                checks.append(visible(actor, selector, "detail"))
                for key, (b, e, a, ch) in list(g.edges.items()):
                    if e != "seen":
                        continue
                    role = a[0][1]["actor"]
                    ch.append(visible(role, selector, "read"))
                    g.edges[key] = (b, role + "_seen", a, ch)
                    cart = form.split("/add/")[0] + "/"
                    a.insert(0, nav(role, cart, "prior"))
                    ch.append((visible(role, cart_item, "prior")[0], False, "prior"))
                    g.edge(
                        role + "_add_to_cart",
                        role + "_seen",
                        "in_cart",
                        [
                            op(
                                role,
                                "buy",
                                "click",
                                f'form[action="{form}"] button[type=submit]',
                            ),
                            nav(role, cart, "cart"),
                            (
                                "重读购物车",
                                {"kind": "reload", "id": "refresh", "actor": role},
                            ),
                        ],
                        [
                            visible(role, cart_item, "cart"),
                            visible(role, cart_item, "refresh"),
                        ],
                    )

                return g
    scope.report["limits"].append("商品与集合未找到可关联的数据或表单")


async def graphs(scope, target, state):
    paths = state.get("paths", [])
    for path in dict.fromkeys(paths):
        if not re.fullmatch(
            r"(?:[\w-]+/)+(?:create|new|add)/", path
        ) or path.startswith("admin/"):
            continue
        for role in ("owner", "admin"):
            if role not in target.identities:
                continue
            try:
                async with httpx.AsyncClient(
                    base_url=target.base_url,
                    cookies=cookies(target, role),
                    trust_env=False,
                ) as client:
                    r = await client.get(path)
                if r.status_code != 200:
                    continue
                soup = BeautifulSoup(r.text, "html.parser")
                for f in soup.select("form[method=post i]"):
                    if f.get("action", "") not in ("", "/" + path):
                        continue
                    graph = None
                    if f.select_one("input[name=name]") and {"Public", "Private"} <= {
                        t.get("value")
                        for t in f.select("select[name=visibility] option")
                    }:
                        graph = sharing(path, role, paths, scope, target)
                    elif (
                        f.select_one("textarea[name=content]")
                        and f.select_one("input[name=url]")
                        and f.select_one("input[name=title]")
                    ):
                        graph = publish(path, role, scope, target)
                    elif (
                        f.select_one("input[name=is_public][checked]")
                        and f.select_one("input[name=name]")
                        and f.select_one("button[value=save]")
                    ):
                        listing = (
                            next(
                                (
                                    p
                                    for p in paths
                                    if p.endswith("/" + path.split("/")[-4] + "/")
                                    and "<" not in p
                                    and not p.startswith("admin/")
                                    and not path.startswith(p)
                                ),
                                None,
                            )
                            if len(path.split("/")) >= 4
                            else None
                        )
                        if listing:
                            graph = publish(path, role, scope, target, listing)
                    if graph:
                        yield graph
                        if graph.resource != path:
                            linked = await linked_items(
                                scope, target, paths, role, path
                            )
                            if linked:
                                yield linked
                        break
                break
            except httpx.HTTPError as e:
                scope.report["unmapped"].append(path + " " + type(e).__name__)
    if state.get("publishing"):
        from .publishing import editorial

        yield_from = editorial(scope, state["publishing"])
        for graph in yield_from:
            yield graph


async def discover_flows(scope, target, state, model):
    if state.get("publishing"):
        scope.report.setdefault("inventory", {})["rest_routes"] = state["publishing"][
            "routes"
        ]
    plans = {}
    async for graph in graphs(scope, target, state):
        for goal in [*graph.goals, *(["自主设计"] if graph.terminals else [])]:
            model.max_calls += 2
            compose = goal == "自主设计"
            data = graph.prompt(next(iter(graph.goals)) if compose else goal)
            data["source_claims"] = [
                x
                for x in scope.report.get("semantics", [])
                if x["path"] == graph.basis[0]
                and x["line"] <= graph.basis[1] <= x["end"]
            ]
            if compose:
                data.pop("goal")
                data.pop("routes")
                valid = graph.reachable()
                data["transitions"] = {
                    k: v for k, v in data["transitions"].items() if k in valid
                }
                data["states"] = {
                    before: [
                        k
                        for k, v in data["transitions"].items()
                        if v["before"] == before
                    ]
                    for before in dict.fromkeys(
                        v["before"] for v in data["transitions"].values()
                    )
                }
                data["policy"] = (
                    " ".join(x[2] for x in [graph.basis, *graph.additional])
                    if graph.terminals == ("two_readers",)
                    else graph.rule
                )
                data.update(
                    initial="empty",
                    valid_end_states=graph.terminals,
                )
                data["instructions"] = (
                    "自主设计一个符合原文的跨角色业务场景。从 empty 开始，decisions 对每个状态只选择一个动作编号，作为该状态到下一状态的决策，直到目标终态。只输出 schema 中要求的键。若目标为 two_readers，两位读者必须不同。标题与反例用中文。"
                )
                schema = decision_schema(data["states"])
            else:
                schema = Strategy
            for attempt in range(2):
                plan = None
                sizes = [
                    len(x)
                    for x in (
                        scope.sentences,
                        scope.operations,
                        scope.checks,
                        scope.report["cases"],
                    )
                ]
                try:
                    plan = await model.complete(
                        "business_composition" if compose else "business_design",
                        data,
                        schema,
                    )
                    if compose:
                        selected = graph.from_decisions(plan)
                        steps, checks = graph.render(selected)
                    else:
                        steps, checks = graph.expand(goal, plan)
                        selected = data["routes"][plan.route]
                    # Do not reuse a list name across opposing lifecycle scenarios.
                    if graph.sample:
                        import json

                        original = graph.sample
                        steps, checks = json.loads(
                            json.dumps([steps, checks]).replace(
                                original, "qa-" + secrets.token_hex(5)
                            )
                        )
                    scope.add(
                        [graph.basis, *graph.additional],
                        plan.title,
                        steps,
                        checks,
                        graph.rule,
                        "model-flow",
                    )
                    if len(scope.sentences) == sizes[0]:
                        raise ValueError("引用未通过")
                    row = scope.report["cases"][-1]
                    text, catalog = scope.finish()
                    case = Journey(
                        requirement=row["id"],
                        steps=row["steps"],
                        title=plan.title,
                        counterexample=plan.counterexample,
                    )
                    compile_journeys(
                        text, catalog, target, JourneyPlan(cases=[case]), [row["id"]]
                    )
                    row["strategy"] = {
                        "title": plan.title,
                        "counterexample": plan.counterexample,
                        "route": "自主编排" if compose else plan.route,
                        "steps": selected,
                        "choices": data.get("routes", {}),
                        "decisions": plan.decisions.model_dump() if compose else {},
                        "transitions": data["transitions"],
                        "objective": goal,
                        "resource": graph.resource,
                        "call": len(model.calls),
                    }
                    plans[row["id"]] = case
                    break
                except ModelUnavailable:
                    why = "未获得可核验的模型结果"
                    if (model.calls[-1].get("underlying_call") or {}).get(
                        "request_sent"
                    ) is not False:
                        break
                except (ValueError, KeyError) as e:
                    for x, n in zip(
                        (
                            scope.sentences,
                            scope.operations,
                            scope.checks,
                            scope.report["cases"],
                        ),
                        sizes,
                    ):
                        del x[n:]
                    why = str(e)[:220]
                    data["repair"] = why
                    if compose and plan is not None:
                        data["invalid_attempt"] = plan.decisions.model_dump()
            if row_missing(scope, graph.resource, goal):
                scope.report["limits"].append(f"{graph.resource} {goal}：{why}")
    return plans


def row_missing(scope, resource, goal):
    return not any(
        r.get("strategy", {}).get("resource") == resource
        and r["strategy"]["objective"] == goal
        for r in scope.report["cases"]
    )
