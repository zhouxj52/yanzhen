"""Derive testable obligations from authored documentation, never from observed output."""

from __future__ import annotations
import hashlib
import json
import re
import shlex
import copy
from urllib.parse import urlsplit
import httpx
import yaml
from ..verifyagent.response_json import response_json
from .formats import require
from .journey import Catalog
from .sandbox import read, checked_yaml
from ..verifyagent.security import Redactor

SECRET = re.compile(
    r'(?i)(?:bearer\s+\S+|sk-[\w-]{15,}|(?:token|password|api[_-]?key)\s*[:=]\s*["\x27]?\S+|-----BEGIN .*PRIVATE KEY)'
)
DOC = re.compile(
    r"(?i)^(?:(?:docs?|documentation|specs?)/.*|(?:readme(?:\.[a-z-]+)?|prd|requirements|usage|spec|api|guide))\.(?:mdx?|rst|txt|adoc)$"
)
ROUTE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/[\w./{}:-]+)")


def sha(x):
    return hashlib.sha256(x).hexdigest()


def documents(root):
    files = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if re.search(
            r"(?i)(?:^|/)(?:vendor|node_modules|third_party|third-party|site-packages|\.venv)(?:/|$)",
            name,
        ):
            continue
        if (
            DOC.fullmatch(name)
            or name.endswith(".feature")
            or re.fullmatch(
                r"(?i)(?:.*/)?(?:docs?/[^#]+\.(?:md|rst|txt)|readme(?:\.(?:md|rst|html|txt))?)",
                name,
            )
        ) and path.is_file():
            files[name] = read(path)
    return files


def citation(root, path, no, end=None):
    lines = read(root / path).splitlines()
    text = "\n".join(lines[no - 1 : end or no])
    require(text.strip() and not SECRET.search(text), "引文为空或含敏感配置")
    return dict(
        path=path,
        line=no,
        end=end or no,
        quote=text,
        sha256=sha((root / path).read_bytes()),
    )


def clean_line(text):
    return re.sub(
        r"[。！？；]|[.!?;](?=\s|$)",
        lambda m: f"\\u{ord(m[0]):04x}",
        text.replace("\n", " ").replace("\r", " "),
    ).strip()[:340]


class Scope:
    def __init__(self, root):
        self.root = root
        self.docs = documents(root)
        self.refs = []
        self.routes = {}
        self.operations = []
        self.checks = []
        self.sentences = []
        self.samples = {}
        self.report = dict(
            documents=list(self.docs),
            operations=[],
            cases=[],
            unmapped=[],
            excluded=[],
            limits=[],
        )
        # Preserve a list of proposals without treating them as current acceptance criteria.
        for name, body in list(self.docs.items()):
            if re.search(
                r"(?im)^\s*(?:\*\*)?(?:status|状态)(?:\*\*)?\s*[:：]\s*(?:\*\*)?(?:proposed|draft|withdrawn|rejected|superseded|草案|提议|已撤销)\b",
                "\n".join(body.splitlines()[:8]),
            ):
                self.report.setdefault("proposals", []).append(
                    dict(path=name, sha256=sha(body.encode()))
                )
                del self.docs[name]
        self.external = []
        for path, doc in self.docs.items():
            for no, line in enumerate(doc.splitlines(), 1):
                if (
                    path.lower().endswith(".feature")
                    or not line.strip()
                    or SECRET.search(line)
                    or len(line) > 1200
                ):
                    continue
                self.refs.append((path, no, line))
                for m in ROUTE.finditer(line):
                    if not line.lstrip().startswith(("curl", "http")) and not re.search(
                        r"(?i)future|planned|todo|待实现|计划中|不支持", line
                    ):
                        self.routes.setdefault((m[1], m[2]), (path, no, line))
        for path in sorted(root.glob(".env.*")):
            if path.name not in (".env.example", ".env.sample"):
                continue
            for i, line in enumerate(read(path).splitlines(), 1):
                if m := re.match(r"^([A-Z][A-Z0-9_]*_(?:API_KEY|ACCESS_TOKEN))=", line):
                    self.external.append(m[1])
                    self.report["excluded"].append(
                        dict(
                            path=path.name,
                            line=i,
                            name=m[1],
                            reason="外部服务凭据未注入，仅分列同名跳过",
                        )
                    )

    def match(self, pattern):
        return next((r for r in self.refs if re.search(pattern, r[2], re.I)), None)

    def add(
        self, refs, goal, steps, checks, assumption="", kind="business", sample=None
    ):
        refs = list(dict.fromkeys(r for r in refs if r))
        if not refs or not checks or not steps:
            return
        number = len(self.sentences) + 1
        tag = f"【验收{number:02d}】"
        try:
            cites = [
                dict(
                    path=r[0],
                    line=r[1],
                    end=r[1],
                    quote=r[2],
                    sha256=r[3],
                    origin="operator",
                )
                if len(r) > 4 and r[4] == "operator"
                else citation(self.root, r[0], r[1], r[3] if len(r) > 3 else None)
                for r in refs
            ]
            require(Redactor()(cites) == cites, "引文需要脱敏")
            for _, action in steps:
                if action.get("url"):
                    from ..verifyagent.bindings import REFERENCE

                    require(
                        not re.search(r"[{}]", REFERENCE.sub("", action["url"])),
                        "未绑定的路径参数",
                    )
        except ValueError as exc:
            self.report["limits"].append(
                "未采用 " + refs[0][0] + " L" + str(refs[0][1]) + " " + str(exc)
            )
            return
        text = tag + clean_line(goal) + "，依据「" + clean_line(refs[0][2]) + "」。"
        self.sentences.append(text)
        if sample:
            self.samples[f"req-{number}"] = {
                "A": sample,
                "B": sample + "-02",
                "C": sample + "-Mixed07",
            }
        ids = {a["id"]: f"c{number}_{a['id']}" for _, a in steps}

        def bind(value):
            if not value:
                return value
            for old, new in ids.items():
                value = value.replace("{{" + old + ":", "{{" + new + ":")
            return value

        steps = copy.deepcopy(steps)
        checks = copy.deepcopy(checks)
        for _, a in steps:
            a["id"] = ids[a["id"]]
        for index, step in enumerate(steps):
            label, action = step
            if "url" in action:
                action["url"] = bind(action["url"])
            if "locator" in action:
                action["locator"]["value"] = bind(action["locator"]["value"])
            self.operations.append(
                dict(
                    label=label[:178],
                    intent=tag if index == len(steps) - 1 else "",
                    action=dict(
                        timeout_ms=9000,
                        depends_on=[steps[index - 1][1]["id"]] if index else [],
                        **action,
                    ),
                )
            )
        for index, (probe, expected, at) in enumerate(checks):
            p = dict(id=f"condition{number}_{index}", **probe)
            if "url" in p:
                p["url"] = bind(p["url"])
            if "locator" in p:
                p["locator"]["value"] = bind(p["locator"]["value"])
            if at:
                at = ids[at]
                p.update(
                    phase="checkpoint",
                    after_action_id=at,
                    after_action=next(x["kind"] for _, x in steps if x["id"] == at),
                )
            self.checks.append(dict(probe=p, expected=expected, criterion=tag))
        self.report["cases"].append(
            dict(
                id=f"req-{number}",
                goal=goal,
                requirement=text,
                kind=kind,
                basis=cites,
                assumption=assumption,
                steps=[s[1]["id"] for s in steps],
                actors=list(
                    dict.fromkeys(
                        [s[1].get("actor", "anonymous") for s in steps]
                        + [p.get("actor", "anonymous") for p, _, _ in checks]
                    )
                ),
            )
        )

    def finish(self):
        if not self.sentences:
            return "", None
        from ..verifyagent.bindings import REFERENCE

        catalog = Catalog(operations=self.operations, checks=self.checks)
        for item in [o.action for o in catalog.operations] + [
            c.probe for c in catalog.checks
        ]:
            if item.url:
                require(
                    not re.search(r"[{}]", REFERENCE.sub("", item.url)),
                    "仍有未绑定的路径参数",
                )
        return "\n".join(self.sentences), catalog


def request(key, method, path, body=None):
    return f"{method} {path}", dict(
        id=key, kind="http_request", method=method, url=path.lstrip("/"), json_body=body
    )


def response(pointer, expected, at=None):
    return (
        dict(source_type="response", pointer="/body/" + pointer.lstrip("/")),
        expected,
        at,
    )


def reread(url, pointer, expected, at=None):
    return (
        dict(
            source_type="http_json",
            url=url.lstrip("/"),
            pointer="/" + pointer.lstrip("/"),
        ),
        expected,
        at,
    )


def curl_examples(scope):
    for filename, doc in scope.docs.items():
        for m in re.finditer(
            r"(?m)^\s*curl [^\n]*(?:\n(?!\s*(?:\x60{3}|~~~|\n)).*)*", doc
        ):
            text = m[0].strip()
            if SECRET.search(text):
                continue
            try:
                args = shlex.split(text.replace("\\\n", " "))
                url = next(t for t in args if t.startswith(("http://", "https://")))
                body = json.loads(
                    next(
                        args[i + 1]
                        for i, item in enumerate(args)
                        if item in ("-d", "--data", "--data-raw", "--json")
                    )
                )
                if not isinstance(body, dict) or Redactor()(body) != body:
                    continue
                no = doc.count("\n", 0, m.start()) + 1
                yield (
                    urlsplit(url).path,
                    body,
                    (filename, no, text, no + m[0].count("\n")),
                )
            except (StopIteration, IndexError, ValueError):
                continue


def props(schema):
    return schema.get("properties", {})


def choose(fields, pattern):
    return next((k for k in sorted(fields) if re.search(pattern, k, re.I)), None)


def fill(schema, seed, values, depth=0):
    if depth > 7:
        return None
    if schema.get("type") == "array":
        return [fill(schema.get("items", {}), seed, values, depth + 1)]
    fields = props(schema)
    body = {}
    for name, p in fields.items():
        if name in values:
            body[name] = values[name]
            continue
        if name not in schema.get("required", []) and not re.search(
            r"(^text$|tenant_id$|pages?$|documents?$|user_id$)", name
        ):
            continue
        if p.get("type") in ("array", "object") or props(p):
            v = fill(p, seed, values, depth + 1)
        elif p.get("enum"):
            v = p["enum"][0]
        elif p.get("type") in ("integer", "number"):
            v = max(1, p.get("minimum", 1))
        elif p.get("type") == "boolean":
            v = False
        elif name.endswith("_uri"):
            v = "urn:example:" + seed
        elif name.endswith("_version"):
            v = "v1"
        else:
            v = seed
        body[name] = v
    return body


def resolve(api, x, seen=()):
    if not isinstance(x, dict) or len(seen) > 10:
        return {}
    if "$ref" in x:
        ref = x["$ref"]
        if ref in seen or not ref.startswith("#/components/schemas/"):
            return {}
        return resolve(
            api,
            api.get("components", {}).get("schemas", {}).get(ref.split("/")[-1], {}),
            (*seen, ref),
        )
    if "anyOf" in x:
        return resolve(
            api, next((i for i in x["anyOf"] if i.get("type") != "null"), {}), seen
        )
    z = {k: x[k] for k in ("required", "enum", "type", "minimum", "default") if k in x}
    if "properties" in x:
        z["properties"] = {k: resolve(api, v, seen) for k, v in x["properties"].items()}
    if "items" in x:
        z["items"] = resolve(api, x["items"], seen)
    return z


def operations(scope, api):
    def schema(data):
        return resolve(
            api, data.get("content", {}).get("application/json", {}).get("schema", {})
        )

    rows = {}
    for path, methods in api.get("paths", {}).items():
        if (
            not re.fullmatch(r"/[\w./{}-]*", path)
            or ".." in path
            or path.startswith("//")
        ):
            continue
        for verb, details in methods.items():
            key = verb.upper(), path
            if key[0] not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                continue
            src = scope.routes.get(key)
            scope.report["operations"].append(
                dict(method=key[0], path=path, documented=bool(src))
            )
            if not src or key[0] not in ("GET", "POST"):
                continue
            if re.search(
                r"credential|password|token|login|register|/auth|webhook|payment|model/chat|upload|shell|deploy|notify|callback",
                path,
                re.I,
            ):
                scope.report["excluded"].append(
                    dict(path=path, reason="需身份、外部调用或文件授权")
                )
                continue
            responses = details.get("responses", {})
            out = next(
                (schema(d) for k, d in responses.items() if k.startswith("2")), {}
            )
            success = [int(k) for k in responses if re.fullmatch("2[0-9]{2}", k)]
            rows[key] = dict(
                src=src,
                success=success[0] if len(success) == 1 else None,
                body=schema(details.get("requestBody", {})),
                out=out,
            )
    return rows


def flatten(data):
    pairs = {}
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, dict):
                pairs.update(flatten(value))
            elif type(value) in (int, float, str, bool):
                pairs[key] = value
    return pairs


def declarations(scope):
    tools, servers = {}, {}
    for path in sorted(scope.root.rglob("*")):
        name = path.relative_to(scope.root).as_posix()
        if (
            not path.is_file()
            or not re.match(r"^(?:config[s]?|specs?)/", name, re.I)
            or path.suffix not in (".json", ".yaml", ".yml")
        ):
            continue
        try:
            data = (
                checked_yaml(path) if path.suffix != ".json" else json.loads(read(path))
            )
            if not isinstance(data, dict):
                continue
            for item in data.get("tools", []):
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("parameters"), dict)
                    and re.fullmatch(r"\w+", str(item.get("name", "")))
                ):
                    tools[item["name"]] = item
            for host, item in data.get("servers", {}).items():
                if (
                    isinstance(item, dict)
                    and item.get("enabled")
                    and re.fullmatch(r"[\w-]+", host)
                ):
                    servers.setdefault(host, item)
        except (AttributeError, TypeError, ValueError, yaml.YAMLError):
            continue
    return tools, servers


def paired(scope, rows, seed):
    # Pair a documented create endpoint with a parameterized read endpoint.
    for (verb, path), op in rows.items():
        if verb != "POST" or "{" in path:
            continue
        fields = props(op["body"])
        if re.search(r"创建|create|新增|add\b", op["src"][2], re.I):
            for (v, p), readop in rows.items():
                match = re.fullmatch(re.escape(path) + r"/\{(\w+)\}", p)
                if v != "GET" or not match:
                    continue
                ident = match[1]
                field = next(
                    (
                        k
                        for k, x in fields.items()
                        if x.get("type") == "string"
                        and k in props(readop["out"])
                        and k != ident
                    ),
                    None,
                )
                if not field or ident not in props(op["out"]):
                    continue
                sample = seed + "-" + str(len(scope.sentences) + 1)
                body = fill(op["body"], sample, {field: sample})
                scope.add(
                    [op["src"], readop["src"]],
                    "创建记录后以返回标识回读，" + field + " 与提交内容一致",
                    [request("create", verb, path, body)],
                    [reread(path + "/{{create:/" + ident + "}}", field, sample)],
                    "用本次合成样本验证读写一致性",
                    sample=sample,
                )
        if not re.search(r"摄取|索引|ingest|index|upsert", op["src"][2], re.I):
            continue
        # A write declares an array of records. Look for query results sharing a key.
        for array in fields.values():
            record = props(array.get("items", {}))
            if not record:
                continue
            for (method, query), search in rows.items():
                q = choose(props(search["body"]), r"^(query|search|q|keyword)$")
                if (
                    method != "POST"
                    or not q
                    or not re.search(
                        r"search|retrieve|检索|查询", search["src"][2], re.I
                    )
                ):
                    continue
                for listkey, items in props(search["out"]).items():
                    key = choose(
                        set(record) & set(props(items.get("items", {}))),
                        r"^(?!tenant|user|owner|org)(?:.*_)?id$",
                    )
                    if not key:
                        continue
                    sample = seed + "-" + str(len(scope.sentences) + 1)
                    body = fill(op["body"], sample, {})
                    lookup = fill(search["body"], sample, {q: sample})
                    if sample not in str(body):
                        continue
                    # The number of indexed chunks is not guaranteed by the API.
                    assertions = (
                        [
                            (
                                dict(source_type="response", pointer="/status"),
                                op["success"],
                                "index",
                            )
                        ]
                        if op.get("success")
                        else []
                    )
                    assertions.append(response(listkey + "/0/" + key, sample))
                    scope.add(
                        [search["src"], op["src"], scope.match("稳定 ID|stable ID")],
                        query + " 写入后检索，首条结果应回指同一 " + key,
                        [
                            request("index", verb, path, body),
                            request("query", method, query, lookup),
                        ],
                        assertions,
                        "隔离数据集仅写入一个样本，每种内容一份，标识匹配不等同于排序质量",
                        sample=sample,
                    )
                    break


def protocols(scope, rows, seed, controls):
    tools, servers = declarations(scope)
    for url, example, cite in curl_examples(scope):
        if ("POST", url) not in rows:
            continue
        spec = rows["POST", url]
        # Generic function-calling templates, bound only through typed examples.
        for key, nested in example.items():
            if not isinstance(nested, dict):
                continue
            selector = choose(nested, r"^(?:tool_|function_)?name$")
            inputs = choose(nested, r"^(?:arguments|args|input|parameters)$")
            if (
                not selector
                or not inputs
                or not isinstance(nested[selector], str)
                or nested[selector] not in tools
            ):
                continue
            values = flatten(example)
            if key not in props(spec["body"]):
                continue
            idempotency = scope.match(r"需幂等|必须幂等|must be idempotent|幂等与重放")
            replay = choose(props(spec["out"]), r"replay|duplicate")
            if (
                replay
                and idempotency
                and tools[nested[selector]].get("idempotency_key_source")
            ):
                endpoint, target = url, spec
                scope.add(
                    [idempotency, spec["src"], target["src"], cite],
                    "文档示例连续提交两次，首次为新请求，第二次应命中幂等记录",
                    [
                        request("first", "POST", endpoint, example),
                        request("repeat", "POST", endpoint, example),
                    ],
                    [response(replay, False, "first"), response(replay, True)],
                    "使用隔离实例与文档提供的输入",
                )
            gate = scope.match(r"必须人工审批|requires? (?:human )?approval")
            if not gate:
                continue
            for tool, decl in tools.items():
                if not re.search(
                    r"human_required|manual|required_approval",
                    str(decl.get("approval_policy", "")),
                ):
                    continue
                args = fill(decl["parameters"], seed, values)
                body = {**example, key: {selector: tool, inputs: args}}
                if "message" in body:
                    body["message"] = decl.get("description", tool)
                decision_cases(scope, rows, url, spec, body, [gate, cite], controls)
    # MCP is a standard protocol. Only generate retrieval calls from allowlisted read tools.
    examples = {}
    for _, obj, _ in curl_examples(scope):
        examples.update(flatten(obj))
    for (method, path), op in rows.items():
        if method != "POST" or not re.search(r"\bMCP\b", op["src"][2], re.I):
            continue
        params = props(op["body"])
        for server, info in servers.items():
            for primitive in ("resource", "tool"):
                field = primitive + "_name"
                if field not in params or "server_name" not in params:
                    continue
                for name in info.get("allow_" + primitive + "s", []):
                    if not isinstance(name, str) or not re.fullmatch(r"[\w.-]+", name):
                        continue
                    source = (
                        scope.match(r"\b" + re.escape(name) + r"\b.*\bMCP\b")
                        if primitive == "resource"
                        else scope.match(r"\bMCP tool\b")
                    )
                    if not source:
                        continue
                    body = {"server_name": server, field: name}
                    checks = []
                    if primitive == "tool":
                        parameters = tools.get(name, {}).get("parameters", {})
                        needed = parameters.get("required", [])
                        if (
                            not re.match(
                                r"^(get|list|read|fetch|find|query)[_.-]", name
                            )
                            or not needed
                            or not all(k in examples for k in needed)
                        ):
                            continue
                        body["arguments"] = {k: examples[k] for k in needed}
                        checks.extend(
                            response("payload/structuredContent/" + k, examples[k])
                            for k in needed
                            if k.endswith("_id")
                        )
                    else:
                        checks.append(response("payload/contents/0/uri", name))
                    if not checks:
                        continue
                    scope.add(
                        [source, op["src"]],
                        "读取 MCP "
                        + primitive
                        + " "
                        + name
                        + "，核对返回对象标识及类型",
                        [request("read", "POST", path, body)],
                        checks + [response("primitive", primitive)],
                        "按配置允许清单选择只读能力，使用文档示例标识",
                    )
                    break


def decision_cases(scope, rows, url, spec, body, refs, controls):
    out = props(spec["out"])
    for (verb, endpoint), op in rows.items():
        flag = next(
            (
                k
                for k, v in props(op["body"]).items()
                if v.get("type") == "boolean"
                and re.search("approv|accept|confirm", k, re.I)
            ),
            None,
        )
        match = re.search(r"\{(\w+)\}", endpoint)
        if verb != "POST" or not flag or not match:
            continue
        ident = match[1]
        pending = next(
            (k for k, v in out.items() if ident in props(v) and "pending" in k), None
        )
        if not pending:
            continue
        for (v, path), state in rows.items():
            m = re.search(r"\{(\w+)\}", path)
            if v != "GET" or not m or m[1] not in out:
                continue
            fields = props(state["out"])
            status = next(
                (
                    k
                    for k, x in fields.items()
                    if {"pending", "approved", "rejected"} <= set(x.get("enum", []))
                ),
                None,
            )
            result = choose(fields, r"(^|_)results$")
            if not status:
                continue
            readurl = path.replace(m[0], "{{submit:/" + m[1] + "}}")
            ref = "{{submit:/" + pending + "/" + ident + "}}"
            menu = next(
                (
                    t
                    for t in controls
                    if re.search(r"^(审批|审核|approvals?|reviews?)$", t, re.I)
                    and scope.match(re.escape(t) + r".*(?:批准|拒绝|approv|reject)")
                ),
                None,
            )
            for ui in [False, True] if menu else [False]:
                for ok in (False, True):
                    label = "批准" if ok else "拒绝"
                    steps = [request("submit", "POST", url, body)]
                    checks = [reread(readurl, status, "pending", "submit")]
                    if result:
                        checks.append(reread(readurl, result, [], "submit"))
                    if ui:
                        steps.extend(
                            [
                                (
                                    menu,
                                    dict(
                                        id="view",
                                        kind="click",
                                        locator=dict(by="text", value=menu),
                                    ),
                                ),
                                (
                                    label,
                                    dict(
                                        id="decide",
                                        kind="click",
                                        locator=dict(
                                            by="row_button",
                                            value=ref,
                                            role=label
                                            if menu[0] > "\u2fff"
                                            else ("Approve" if ok else "Reject"),
                                        ),
                                    ),
                                ),
                            ]
                        )
                        for visible, at in ((True, "view"), (False, None)):
                            checks.append(
                                (
                                    dict(
                                        source_type="dom_visible",
                                        locator=dict(by="row_cell", value=ref),
                                    ),
                                    visible,
                                    at,
                                )
                            )
                    else:
                        steps.append(
                            request(
                                "decide",
                                verb,
                                endpoint.replace(match[0], ref),
                                fill(op["body"], "qa-reviewer", {flag: ok}),
                            )
                        )
                    checks.append(
                        reread(readurl, status, "approved" if ok else "rejected")
                    )
                    if result and not ok:
                        checks.append(reread(readurl, result, []))
                    if result and ok:
                        for item in body.values():
                            if isinstance(item, dict):
                                for param, value in flatten(item).items():
                                    if param.endswith("_id"):
                                        checks.append(
                                            reread(
                                                readurl,
                                                result + "/0/output/" + param,
                                                value,
                                            )
                                        )
                                        break
                    scope.add(
                        [refs[0], op["src"], spec["src"], state["src"], *refs[1:]],
                        ("页面" if ui else "接口")
                        + label
                        + "后回读决定，审批前不得执行，拒绝必须保持未执行"
                        if not ok
                        else ("页面" if ui else "接口")
                        + label
                        + "后检查状态及受理结果，审批前不得执行",
                        steps,
                        checks,
                        "使用文档样本补齐工具参数，审批路径仅验证隔离模拟对象；批准后按输入标识核对执行结果",
                    )


async def discover(scope, origin, ui, library=(), *, state=None, target=None):
    if state:
        from .web_discovery import documented_web

        await documented_web(scope, target, state)
    if library:
        for i, row in enumerate(library):
            label = row["label"]
            call = row["call"]
            file = row["file"]
            refs = [
                (file, row["start"], row["text"], row["end"]),
                (file, row["imp"], ""),
            ]
            scope.report["operations"].append(dict(name=label, id=i, arguments=call))
            action = request("invoke", "POST", "invoke", {"id": i})[1]
            if call.get("script"):
                scope.add(
                    [
                        (
                            file,
                            row["start"],
                            row["text"].split("$ python")[-1],
                            row["end"],
                        )
                    ],
                    label + " 按终端示例运行，逐行核对输出并检查退出码",
                    [(label, action)],
                    [response("value", row["expected"]), response("exit", 0)],
                    "仅在隔离容器内执行受限示例。按文档输入，提示行单独处理。",
                    "console",
                )
                continue
            scope.add(
                refs,
                label + " 按示例参数调用，核对返回值 " + str(row["expected"])[:130],
                [(label, action)],
                [response("value", row["expected"])],
                "在容器内加载快照的公开函数，参数取自文档，复合值按 JSON 比较",
                "library",
            )
        return scope.finish()
    from . import documented_openapi

    documented_openapi.register(scope)
    async with httpx.AsyncClient(
        base_url=origin, trust_env=False, follow_redirects=False, timeout=8
    ) as client:
        api = {}
        for path in ("/openapi.json", "/swagger.json", "/api/openapi.json"):
            try:
                r = await client.get(path)
                spec = response_json(r.content) if r.status_code == 200 else None
                if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                    api = spec
                    scope.report["api"] = dict(path=path, sha256=sha(r.content))
                    break
            except (httpx.HTTPError, ValueError, AttributeError):
                continue
    controls = []
    if ui:
        from ..verifyagent.schema import Target, Run
        from ..verifyagent.executor import ToolExecutor
        from ..verifyagent.security import TargetPolicy

        target = Target(
            name="隔离环境界面发现",
            base_url=origin + "/",
            authorized=True,
            environment="test",
        )
        tool = ToolExecutor(
            target,
            Run(
                bundle_id="discovery",
                target_id=target.id,
                contract_digest="discovery",
                planner="manual",
            ),
            TargetPolicy(target),
        )
        try:
            page = await tool.page("anonymous")
            from playwright.async_api import TimeoutError as PageTimeout

            try:
                await page.wait_for_load_state("networkidle", timeout=10000)
            except PageTimeout:
                scope.report["ui_still_loading"] = True
            scope.report["ui_observation"] = dict(
                blocked=len(tool.blocks), location_sha256=sha(page.url.encode())
            )
            controls = [
                s.strip()
                for s in await page.locator(
                    'a,button,[role="menuitem"],[role="tab"]'
                ).all_inner_texts()
                if 0 < len(s.strip()) < 52 and not SECRET.search(s)
            ]
            scope.report["controls"] = controls
        except Exception as exc:
            scope.report["limits"].append("页面控件发现失败 " + type(exc).__name__)
        finally:
            await tool.close()
    reference_pages(scope)
    rows = operations(scope, api)
    seed = "qa-" + scope.root.parent.name.replace("_", "-")[-9:]
    for fn, args in (
        (paired, (scope, rows, seed)),
        (protocols, (scope, rows, seed, controls)),
    ):
        try:
            fn(*args)
        except (
            TypeError,
            ValueError,
            IndexError,
            KeyError,
            AttributeError,
            RecursionError,
        ) as exc:
            scope.report["limits"].append(
                "未完整解析 " + fn.__name__ + " " + type(exc).__name__
            )

    def normalized(path):
        return re.sub(
            r"\{[^{}]+\}", "{}", re.sub(r"\{\{[^{}]+\}\}", "{id}", path.strip("/"))
        )

    selected = {
        (a["action"].get("method", "GET"), normalized(a["action"]["url"]))
        for a in scope.operations
        if a["action"].get("url")
    }
    selected.update(
        ("GET", normalized(c["probe"]["url"]))
        for c in scope.checks
        if c["probe"].get("url")
    )
    scope.report["unmapped"] = [
        f"{v} {p}" for v, p in scope.routes if (v, normalized(p)) not in selected
    ]
    return scope.finish()


def reference_pages(scope):
    """Human-authored route descriptions in HTML API reference pages, not handler code."""
    import base64
    import html

    for path in sorted(scope.root.rglob("*.html*")):
        if not re.fullmatch(
            r"(?:index|api|reference)\.html(?:\.tmpl)?", path.name, re.I
        ):
            continue
        file = path.relative_to(scope.root).as_posix()
        for no, line in enumerate(read(path).splitlines(), 1):
            if len(line) > 1200 or SECRET.search(line):
                continue
            m = re.search(
                r"<code>(?:\{\{\.\w+\}\})?(/[^<\s]+)</code>(?:</a>)?\s+([^<]+)", line
            )
            if not m:
                continue
            route, doc = m[1].split("?")[0], html.unescape(m[2]).strip()
            if not re.fullmatch(r"/(?:[\w-]+/)*[:{]\w+\}?", route):
                continue
            pattern = route.rpartition("/")[0] + "/"
            ref = (file, no, line.strip())
            scope.report["operations"].append(
                dict(method="GET", path=route, documented=True)
            )
            if re.search(
                r"(?:returns?|responds? with) (?:the )?(?:given|requested|specified) (?:http )?status code",
                doc,
                re.I,
            ):
                for code in (201, 404):
                    endpoint = pattern + str(code)
                    scope.add(
                        [ref],
                        f"按参数返回 HTTP {code} 状态码",
                        [request("status", "GET", endpoint)],
                        [(dict(source_type="response", pointer="/status"), code, None)],
                        "分别取成功与未找到两种状态",
                    )
            elif re.search(r"base\s*64", doc, re.I):
                text = "Acceptance"
                encoded = base64.urlsafe_b64encode(text.encode()).decode()
                if re.search(r"\b(?:decode[sd]?|decoding)\b", doc, re.I):
                    argument, expected, action = encoded, text, "解码"
                elif re.search(r"\b(?:encode[sd]?|encoding)\b", doc, re.I):
                    argument, expected, action = text, encoded, "编码"
                else:
                    continue
                scope.add(
                    [ref],
                    f"按 Base64 规则{action}，核对返回原文",
                    [request("transform", "GET", pattern + argument)],
                    [response("text", expected)],
                    "使用独立标准库计算预期，按纯文本比较",
                )
            else:
                continue
            if file not in scope.report["documents"]:
                scope.report["documents"].append(file)
