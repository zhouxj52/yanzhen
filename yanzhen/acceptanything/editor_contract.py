"""Wire contract for an optional private text sample, separate from the release gate."""

from __future__ import annotations

import re

from ..verifyagent.schema import digest
from .child_contract import child_registration
from .form_profile import valid_profile

# BEGIN PRIVATE TEXT OBSERVATION
EDITOR_GAPS = {
    "not_ready": "临时身份、授权或隔离服务无法复核",
    "page_changed": "当前页面与先前观察不一致",
    "ambiguous": "没有唯一、可见、空白的新建编辑器",
    "fields": "表单有预填内容、附件、必填项或未识别字段",
    "privacy": "未找到可见且唯一的私有选项，或选择后未能确认私有状态",
    "identity": "当前页面无法核对本次注册的临时身份",
    "plan": "未获得可复核的模型选择",
    "stopped": "模型选择不提交编辑器样本",
    "changed": "点击前表单结构、内容或可见私有状态已改变",
    "blocked": "出现计划外的请求、上传或提交内容，已拦截",
    "submit": "无法确认本次提交，禁止重发",
    "redirect": "提交未返回可核对的同源新记录位置",
    "readback": "两次独立读取未能同时核对标题、正文、私有标识与对照值",
    "browser": "浏览器未完成本轮观察",
}
EDITOR_INSTRUCTION = (
    "先前页面只有复杂表单。现在已再次核对空白编辑器、新注册本人和可见私有选项。"
    "由你决定是否用一个新合成样本做私有保存和两次本人复读。"
    "选 choice=0、focus=stop 停止，或 choice=1 并选择要追踪的观察点。"
    "retention 关注正文保存，identity 关注同一条标题和正文，private_indicator 关注私有标识。"
    "无论关注点如何，均检查两次读回和未提交对照值。不可提供文本、网址、账号或额外参数。"
    "只能说明本次界面表现，不能据此证明权限隔离或需求通过。"
)
EDITOR_TASK = "private_text_sample"
EDITOR_HASH = re.compile(r"[a-f0-9]{64}")
EDITOR_CSRF = re.compile(
    r"(?i)(?:_?csrf(?:middlewaretoken|[-_]?token)?|authenticity_token|_token)"
)
EDITOR_BODY = {"content", "text", "source", "body", "markdown"}
EDITOR_SCOPE = {"private", "visibility", "access", "is_private"}
EDITOR_EMPTY = {
    "name",
    "filename",
    "file_name",
    "url",
    "slug",
    "description",
    "summary",
    "tags",
    "topics",
    "expire_at",
    "expires_at",
    "expiry_at",
}
EDITOR_TTL = {"expire", "expires", "expiry", "expiration"}
EDITOR_RISK = re.compile(
    r"(?i)user|role|share|member|invite|upload|file|project|server|script|execute|command|hook|session|token|payment|billing|deploy|order|team|group|account|email|message|comment|notification|admin|plugin|key|job|setting|permission|config|webhook|site|package|transfer|task|organization|bank|reset|password|auth|release|external|publish|access|integration|endpoint|product|trigger|link|workspace|automation|subscription|backup|checkout|system"
)


def editor_require(value):
    if not value:
        raise ValueError("私有编辑器样本的范围或证据不一致")


def editor_policy(p, request):
    """Only an approved job's own disposable service and registration may qualify."""
    try:
        env = p["automation"]["environment"]
        setup = env["onboarding"]
        pilot = p["pilot"]
        target = p["target"]
        services = env["services"]
        app = env["ready"]["application"]
        member, guest = setup["comparison"]
        editor_require(
            request["authorized"] is True
            and not request.get("url")
            and target["authorized"] is True
            and target["environment"] == "test"
            and not target.get("namespace_header")
            and target["project_id"] == p["project"]["id"]
            and target["identities"] == {"member": {"header_env": {}}}
            and re.fullmatch(
                r"http://127\.0\.0\.1:[1-9][0-9]{0,4}/", target["base_url"]
            )
            and int(target["base_url"].rsplit(":", 1)[-1][:-1]) <= 65535
            and pilot["target"] == target["id"]
            and target["interface"] == "web"
            and pilot["effect"] == "observation-only"
            and pilot["actors"] == ["member", "anonymous"]
            and type(pilot["form_profile_version"]) is int
            and pilot["form_profile_version"] == 1
            and env["environment"] == "isolated"
            and env["state"]["roles"] == ["member"]
            and env["snapshot"] == p["project"]["source_sha256"]
            and EDITOR_HASH.fullmatch(env["snapshot"])
            and len({v["name"] for v in services})
            == len({v["container"] for v in services})
            == len(services)
            and all(EDITOR_HASH.fullmatch(v["container"]) for v in services)
            and any(v["name"] == "yz-edge" for v in services)
            and any(v["name"] == app and v["source_readonly"] is True for v in services)
            and app != "yz-edge"
            and type(setup["version"]) is int
            and setup["version"] == 1
            and setup["actor"] == "member"
            and setup["state"] == "verified"
            and "method" not in setup
            and not setup.get("first_run")
            and setup["api_session"] == "cookies"
            and EDITOR_HASH.fullmatch(setup["synthetic_subject"])
            and all(
                t["completed"] is True and EDITOR_HASH.fullmatch(t["before"])
                for t in setup["steps"]
            )
            and member["actor"] == "member"
            and member["status"] == 200
            and member["sign_in"] is False
            and guest["actor"] == "anonymous"
            and guest["signals"] == []
            and guest["status"] in (200, 401, 403)
            and member["view_sha256"] != guest["view_sha256"]
            and all(EDITOR_HASH.fullmatch(x["view_sha256"]) for x in (member, guest))
            and "account" in member["signals"]
            and child_registration(setup)
        )
        version = p.get("editor_sample", {}).get("version", 2)
        editor_require(type(version) is int and version in (1, 2))
        return {
            "version": version,
            "scope": "one_private_text_sample",
            "effect": "observation-only",
            "actor": "member",
            "plan_binding": digest([target, env["snapshot"], services, setup, pilot]),
        }
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return None


def editor_title(heading):
    if not isinstance(heading, str):
        return None
    name = re.fullmatch(
        r"(?i)(?:new|create)(?: (?:a|an|new))? ([a-z]{2,25})", heading.strip()
    )
    if name and not EDITOR_RISK.search(name[1]):
        return name[1].lower()


def editor_entry(s):
    """Only an observed creation view with no earlier same-path insertion."""
    j = s.get("pilot") or {}
    if (
        j.get("parent") != s["digest"]
        or j.get("effect") != "observation-only"
        or j.get("digest") != digest({k: v for k, v in j.items() if k != "digest"})
    ):
        return None
    steps = j["steps"]
    attempted = {
        v["before"].get("path")
        for v in steps
        if (v.get("action") or {}).get("kind") == "create"
    }
    for n, step in enumerate(steps, 1):
        view = step.get("before") or {}
        scene = view.get("scene") or {}
        path = view.get("path")
        titles = scene.get("headings") or []
        if (
            step.get("actor") != "member"
            or view.get("actor") != "member"
            or path in attempted
            or not isinstance(path, str)
            or not re.fullmatch(r"/|/(?:[a-z][a-z0-9_-]*/)?(?:new|create)/?", path)
            or EDITOR_RISK.search(path)
            or len(titles) != 1
            or not editor_title(titles[0])
            or scene.get("busy")
            or scene.get("dialogs")
            or any(x.get("kind") == "create" for x in step.get("choices", []))
            or not valid_profile(view)
        ):
            continue
        forms = view["form_profile"]["forms"]
        if len(forms) != 1 or not forms[0]["overrides"] or forms[0]["submit"] != 1:
            continue
        return {
            "step": n,
            "path": path,
            "caption": editor_title(titles[0]),
            "binding": digest([j["digest"], n, view]),
        }


def editor_contract(shape):
    editor_require(
        set(shape)
        == {
            "surface",
            "title",
            "body",
            "scope",
            "privacy",
            "expires",
            "empty",
            "file",
            "csrf",
        }
        and shape["surface"] == "visible_textbox"
        and shape["title"] in ("title", "subject", "heading")
        and shape["body"] in EDITOR_BODY
        and shape["scope"] in EDITOR_SCOPE
        and shape["privacy"] in ("menu", "select")
        and shape["expires"] in (None, *EDITOR_TTL)
        and type(shape["file"]) is bool
        and shape["csrf"] is True
        and type(shape["empty"]) is list
        and shape["empty"] == sorted(set(shape["empty"]))
        and set(shape["empty"]) <= EDITOR_EMPTY
    )
    return True


def editor_prompt(shape):
    editor_contract(shape)
    return {
        "instruction": EDITOR_INSTRUCTION,
        "choices": [
            {
                "option": 1,
                "actor": "member",
                "operation": "new_private_text",
                "control": shape["surface"],
                "private_selection": shape["privacy"],
                "file_upload": False,
                "before": "empty",
                "reads": "two_new_browser_contexts",
                "fields": ["title", "body"],
                "expected": "same_title_body_and_private_label",
                "counterexample": "missing_marker_or_unsubmitted_control_seen",
            }
        ],
    }


def editor_choice(call, receipt, choice, expected):
    leaf = call.get("underlying_call") or {}
    rt = call.get("runtime") or {}
    editor_require(
        call["task"] == leaf["task"] == EDITOR_TASK
        and call["provider"] == rt["framework"] == "openjiuwen"
        and rt["native_tools"] == []
        and rt.get("state") == "WorkflowExecutionState.COMPLETED"
        and re.fullmatch("verifyagent-[0-9a-f]{32}", rt["workflow_id"])
        and [(x["node"], x["state"]) for x in rt["nodes"]]
        == [
            (node, state)
            for node in ("request", "model_planning", "schema_validation", "return")
            for state in ("started", "completed")
        ]
        and not call.get("underlying_calls")
        and not leaf.get("underlying_calls")
        and not leaf.get("underlying_call")
        and call.get("usage", {}) == leaf.get("usage", {})
        and set(receipt) == {"source", "metadata", "unvalidated_model_candidate"}
        and call["input_digest"] == leaf["input_digest"] == expected
        and call["status"] == leaf["status"] == "completed"
        and call.get("outcome", "completed")
        == leaf.get("outcome", "completed")
        == "completed"
        and leaf.get("turn_status", "completed") == "completed"
        and leaf["request_sent"] is True
        and leaf["call_record"] == leaf["call_id"] + ".json"
        and re.fullmatch("[0-9a-f]{32}", leaf["call_id"])
        and receipt["source"] == "model_candidate"
        and rt.get("model_provider") == leaf.get("provider")
        and leaf.get("provider")
        and digest(receipt["metadata"]) == digest(leaf)
        and digest(receipt["unvalidated_model_candidate"]) == digest(choice)
        and ("answer_digest" not in leaf or leaf["answer_digest"] == digest(choice))
        and set(choice) == {"choice", "focus"}
        and type(choice["choice"]) is int
        and (
            choice["choice"] == 0
            and choice["focus"] == "stop"
            or choice["choice"] == 1
            and choice["focus"] in ("retention", "identity", "private_indicator")
        )
    )
    return choice["choice"]


def editor_record_path(entry, subject, path):
    """No external links, user-provided slugs, or inferred record numbers."""
    if not isinstance(path, str) or not re.fullmatch(
        r"/[a-zA-Z0-9_-]+/[a-zA-Z0-9-]+/?", path
    ):
        return None
    owner, key = path.strip("/").split("/")
    collection = entry["path"].strip("/").split("/")[0]
    if re.fullmatch(r"qa[0-9a-f]{12}", owner) and digest(owner) == subject:
        scope = "own"
    elif (
        owner == collection
        and collection not in ("new", "create")
        and owner in (entry["caption"] + "s", entry["caption"] + "es")
    ):
        scope = "collection"
    else:
        return None
    if not re.fullmatch(
        r"[1-9][0-9]{0,17}|[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
        key,
    ):
        return None
    return editor_location(entry, subject, scope, digest(key))


def editor_location(entry, subject, scope, object_hash):
    collection = entry["path"].strip("/").split("/")[0]
    editor_require(
        scope == "own"
        or scope == "collection"
        and collection not in ("new", "create")
        and collection in (entry["caption"] + "s", entry["caption"] + "es")
    )
    editor_require(EDITOR_HASH.fullmatch(object_hash))
    route = [scope, subject if scope == "own" else digest(collection), object_hash]
    return {"scope": scope, "binding": digest(route), "object_sha256": object_hash}


def editor_marks(seed):
    return ["qa-" + digest([seed, kind])[:16] for kind in ("title", "body", "control")]


def editor_navigation(location, subject, title):
    """Distinct visible landmarks must identify the exact same owned object."""
    return {
        "version": 2,
        "owner": subject,
        "main": {"headings": 1, "title": digest(title), "record": location},
        "nav": {"current_pages": 1, "title": digest(title), "record": location},
    }


def editor_verdict(j):
    if "reason" in j:
        return "stopped" if j["reason"] == "stopped" else "incomplete"
    reads = j.get("reads", [])
    if len(reads) != 2:
        return "incomplete"
    repeated = "navigation" in reads[0]
    if repeated and digest(reads[0]["navigation"]) != digest(
        reads[1].get("navigation")
    ):
        return "incomplete"
    if all(
        r.get("status") == 200
        and ("navigation" in r) == repeated
        and digest(r.get("counts")) == digest([2 if repeated else 1, 1, 0])
        and all(r.get(k) is True for k in ("private", "subject", "title", "body"))
        for r in reads
    ):
        return "observed"
    return "incomplete"


def verify_editor(s, p):
    policy = p.get("editor_sample")
    row = s.get("editor_report")
    if not policy:
        editor_require(row is None and "editor_sample" not in p)
        return
    editor_require(
        digest(policy) == digest(editor_policy(p, s["request"]))
        and digest(p) == s["digest"]
    )
    entry = editor_entry(s)
    if not entry:
        editor_require(row is None)
        return
    if row is None:
        editor_require(
            any(g.get("source") == "private_editor" for g in s.get("gaps", []))
        )
        return
    editor_require(
        s["approval"]["approved"] is True
        and s["approval"]["digest"] == s["digest"]
        and s["approval"]["replay"] is False
        and row["parent"] == s["digest"]
        and row["basis"] == "observation"
        and (
            row["state"] != "observed"
            or not any(g.get("source") == "private_editor" for g in s.get("gaps", []))
        )
        and digest(entry) == digest(row["entry"])
        and digest(row["pilot"]) == digest(s["pilot"]["digest"])
        and row["digest"] == digest({k: v for k, v in row.items() if k != "digest"})
        and row["state"] == editor_verdict(row)
    )
    expected = {
        "parent",
        "basis",
        "entry",
        "pilot",
        "usage",
        "receipts",
        "digest",
        "state",
        "denied",
    }
    editor_require(
        set(row["denied"]) == {"media", "requests"}
        and all(type(n) is int and n >= 0 for n in row["denied"].values())
        and (not row["denied"]["requests"] or row.get("reason") == "blocked")
        and (row["state"] not in ("incomplete", "stopped") or "reason" in row)
    )
    reason = row.get("reason")
    if "reason" in row:
        expected.add("reason")
        editor_require(
            reason in EDITOR_GAPS
            and any(
                g.get("source") == "private_editor"
                and g.get("reason") == EDITOR_GAPS[reason]
                for g in s.get("gaps", [])
            )
        )
    calls = row["usage"]["calls"]
    receipts = row["receipts"]
    editor_require(
        type(calls) is list
        and type(receipts) is list
        and all(
            type(row["usage"].get(k)) is int and row["usage"][k] == v
            for k, v in (
                (
                    "actual_model_requests",
                    sum(
                        int((c.get("underlying_call") or c).get("request_sent") is True)
                        for c in calls
                    ),
                ),
                ("model_attempts", len(calls)),
                ("planning_rounds", len(calls)),
            )
        )
    )
    if "shape" in row:
        expected.update(("shape", "input_digest"))
        editor_require(
            editor_contract(row["shape"])
            and row["input_digest"] == digest(editor_prompt(row["shape"]))
        )
    else:
        editor_require(
            reason is not None
            and reason not in ("stopped", "submit", "redirect", "readback", "plan")
        )
    if "decision" in row:
        expected.add("decision")
        editor_require("shape" in row and len(calls) == len(receipts) == 1)
        chosen = editor_choice(
            calls[0], receipts[0], row["decision"], row["input_digest"]
        )
        if not chosen:
            editor_require(
                reason in ("stopped", "blocked", "browser") and set(row) == expected
            )
            return
        editor_require(reason not in ("stopped", "plan"))
    else:
        editor_require(
            reason is not None
            and reason not in ("stopped", "submit", "redirect", "readback")
        )
        editor_require(len(calls) <= 1 and len(receipts) <= 1)
        if calls:
            c = calls[0]
            editor_require(
                "shape" in row
                and c["task"] == EDITOR_TASK
                and c["input_digest"] == row["input_digest"]
            )
            leaf = c.get("underlying_call") or {}
            if leaf:
                editor_require(
                    leaf["input_digest"] == row["input_digest"]
                    and leaf["task"] == EDITOR_TASK
                )
            if receipts:
                editor_require(digest(leaf) == digest(receipts[0]["metadata"]))
                candidate = receipts[0]["unvalidated_model_candidate"]
                if candidate is not None:
                    editor_require(
                        receipts[0]["source"] == "model_candidate"
                        and set(candidate) == {"choice", "focus"}
                        and candidate["focus"]
                        in ("retention", "identity", "private_indicator", "stop")
                        and type(candidate["choice"]) is int
                        and candidate["choice"] in (0, 1)
                        and (
                            "answer_digest" not in leaf
                            or leaf["answer_digest"] == digest(candidate)
                        )
                    )
                else:
                    editor_require(receipts[0]["source"] == "no_candidate")
        else:
            editor_require(not receipts)
        editor_require(set(row) == expected)
        return
    if "prepared" not in row:
        editor_require(
            reason
            in (
                "not_ready",
                "privacy",
                "blocked",
                "changed",
                "identity",
                "browser",
                "ambiguous",
                "fields",
            )
            and set(row) == expected
        )
        return
    expected.add("prepared")
    prep = row["prepared"]
    marks = editor_marks(prep["seed"])
    editor_require(
        EDITOR_HASH.fullmatch(prep["seed"])
        and len(set(marks)) == 3
        and digest(prep)
        == digest(
            {
                "seed": prep["seed"],
                "pre_counts": [0, 0, 0],
                "title_visible": True,
                "body_visible": True,
                "private_visible": True,
                "empty_file": True,
                "contract": digest(
                    [entry, row["shape"], row["input_digest"], row["decision"], marks]
                ),
            }
        )
    )
    if "write" not in row:
        editor_require(
            reason
            in ("blocked", "changed", "not_ready", "privacy", "submit", "browser")
            and set(row) == expected
        )
        return
    expected.add("write")
    write = row["write"]
    editor_require(
        write["method"] == "POST"
        and write["actor"] == "member"
        and write["payload_checked"] is True
        and write["attempts"] == 1
        and type(write["attempts"]) is int
        and write["path"] == entry["path"]
        and write["scope"] == "private"
        and write["uploads"] is False
        and write["binding"] == digest([row["parent"], prep, marks[:2], row["shape"]])
        and set(write)
        == {
            "method",
            "actor",
            "path",
            "payload_checked",
            "scope",
            "uploads",
            "attempts",
            "binding",
            "status",
        }
        and (
            write["status"] is None
            or type(write["status"]) is int
            and 100 <= write["status"] <= 599
        )
    )
    if "location" not in row:
        editor_require(
            reason in ("submit", "not_ready", "blocked", "browser", "redirect")
            and (reason != "redirect" or write["status"] is not None)
            and set(row) == expected
        )
        return
    expected.update(("location", "reads"))
    loc = row["location"]
    subject = p["automation"]["environment"]["onboarding"]["synthetic_subject"]
    editor_require(
        digest(loc)
        == digest(editor_location(entry, subject, loc["scope"], loc["object_sha256"]))
        and write["status"] in (302, 303)
        and type(row["reads"]) is list
        and len(row["reads"]) <= 2
    )
    for n, r in enumerate(row["reads"], 1):
        extra = set()
        if "navigation" in r:
            extra.add("navigation")
            editor_require(
                policy["version"] == 2
                and loc["scope"] == "own"
                and digest(r["counts"]) == digest([2, 1, 0])
                and r["title"] is True
                and r["subject"] is True
                and digest(r["navigation"])
                == digest(editor_navigation(loc, subject, marks[0]))
            )
        editor_require(
            set(r)
            == extra
            | {
                "number",
                "actor",
                "status",
                "counts",
                "subject",
                "private",
                "title",
                "body",
                "source_sha256",
                "location",
                "context",
                "binding",
            }
            and r["actor"] == "member"
            and type(r["number"]) is int
            and r["number"] == n
            and r["location"] == loc["binding"]
            and EDITOR_HASH.fullmatch(r["source_sha256"])
            and EDITOR_HASH.fullmatch(r["context"])
            and len({x["context"] for x in row["reads"]}) == len(row["reads"])
            and type(r["status"]) is int
            and r["status"] == 200
            and type(r["counts"]) is list
            and len(r["counts"]) == 3
            and all(type(k) is int and k >= 0 for k in r["counts"])
            and all(type(r[k]) is bool for k in ("private", "subject", "title", "body"))
            and r["binding"]
            == digest(
                [
                    write,
                    loc,
                    prep["contract"],
                    {k: v for k, v in r.items() if k != "binding"},
                ]
            )
        )
    if "read_error" in row:
        expected.add("read_error")
        failed = row["read_error"]
        editor_require(
            reason in ("readback", "blocked", "browser")
            and row["state"] == "incomplete"
            and len(row["reads"]) < 2
            and set(failed)
            == {
                "number",
                "actor",
                "status",
                "html",
                "source_sha256",
                "location",
                "context",
                "binding",
            }
            and failed["actor"] == "member"
            and type(failed["number"]) is int
            and failed["number"] == len(row["reads"]) + 1
            and failed["location"] == loc["binding"]
            and EDITOR_HASH.fullmatch(failed["source_sha256"])
            and EDITOR_HASH.fullmatch(failed["context"])
            and all(failed["context"] != r["context"] for r in row["reads"])
            and type(failed["status"]) is int
            and 100 <= failed["status"] <= 599
            and type(failed["html"]) is bool
            and not (failed["status"] == 200 and failed["html"])
            and failed["binding"]
            == digest(
                [
                    write,
                    loc,
                    prep["contract"],
                    {k: v for k, v in failed.items() if k != "binding"},
                ]
            )
        )
    editor_require(
        (
            reason in ("not_ready", "blocked", "browser", "readback")
            or reason is None
            and row["state"] == "observed"
        )
        and set(row) == expected
    )


# END PRIVATE TEXT OBSERVATION
