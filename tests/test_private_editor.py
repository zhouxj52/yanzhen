"""Offline Chromium and protocol examples. The HTTP transport and planner are in memory."""

import asyncio
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace
from urllib.parse import parse_qsl

import httpx
import pytest
from pydantic import ValidationError

from yanzhen import store
from yanzhen.acceptanything import editor_contract as contract
from yanzhen.acceptanything import editor_sample as flow
from yanzhen.acceptanything.interruption import unresolved
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
HOST = "http://127.0.0.1:40281"
USER = "qa" + "9" * 12
NONCE = "synthetic-anti-forgery"
SESSION = "synthetic-session-value"
ID = "a" * 32

# Synthetic shared editor. The page alone owns the hidden controls.
DOCUMENT = """<!doctype html><meta charset="UTF-8">
<header>OWNER</header><h1>New note</h1>
<form method="post">
<input type="hidden" name="_csrf" value="NONCE">
<input name=title required>
<select name=expiry><option value=never>Never</option></select>
<input type="hidden" name=content>
<div role=textbox contenteditable=true style="height:48px;width:300px"></div>
<input type=file name=attachment>
<input type=hidden name=visibility value=public>
<button id=savebutton type=submit>Create public note</button>
<button type=button aria-controls=panel aria-haspopup=menu aria-expanded=false>Visibility</button>
<div id=panel role=menu hidden>
<button type=button role=menuitem data-value=public>Public</button>
<button type=button role=menuitem data-value=7>Private</button>
</div>
</form>
<img src="https://images.invalid/pixel">
<script type=module src=/assets/app-41e.js></script>
""".replace("OWNER", USER).replace("NONCE", NONCE)
LOGIC = """
const f=document.forms[0], one=s=>document.querySelector(s),trigger=one('[aria-controls]');
trigger.onclick=()=> {one("#panel").hidden=false; trigger.setAttribute("aria-expanded","true");};
one("[data-value='7']").onclick=()=>{
    f.elements.visibility.value="7";
    one("#savebutton").innerText="Create private note";
    one("#panel").hidden=true;
    trigger.setAttribute("aria-expanded","false");
};
f.onsubmit=()=>{
    f.elements.content.value=one('[role=textbox]').innerText;
    f.elements.attachment.remove();
};
"""
SELECT = """<!doctype html><meta charset='UTF-8'><header>OWNER</header><h1>Create memo</h1>
<form method=post>
<input type=hidden name=authenticity_token value="NONCE">
<input name=subject>
<input type=hidden name=body>
<div role=textbox contenteditable=true style="height:42px;width:220px"></div>
<select name=access><option value=public>Public</option><option value=private>Only me</option></select>
<button type=submit>Save memo</button>
</form>
<script>document.forms[0].onsubmit=event=>{event.target.elements.body.value=document.querySelector('[role=textbox]').innerText;}</script>
""".replace("OWNER", USER).replace("NONCE", NONCE)


def seal(row):
    row["digest"] = digest({k: v for k, v in row.items() if k != "digest"})


def registered(target):
    setup = {
        "version": 1,
        "actor": "member",
        "state": "verified",
        "api_session": "cookies",
        "synthetic_subject": digest(USER),
        "steps": [
            {
                "operation": "account",
                "path": "/register",
                "definition": "/register",
                "fields": ["account", "password"],
                "completed": True,
                "before": digest("registration"),
            }
        ],
        "requests": {"POST /register 302": 1, "GET / 200": 2},
        "comparison": [
            {
                "actor": "member",
                "status": 200,
                "sign_in": False,
                "signals": ["account"],
                "view_sha256": digest("account"),
            },
            {
                "actor": "anonymous",
                "status": 200,
                "signals": [],
                "view_sha256": digest("anonymous"),
            },
        ],
    }
    env = {
        "environment": "isolated",
        "snapshot": digest("files"),
        "onboarding": setup,
        "state": {"roles": ["member"]},
        "services": [
            {"name": "site", "container": digest("site"), "source_readonly": True},
            {"name": "yz-edge", "container": digest("edge"), "source_readonly": False},
        ],
        "ready": {"application": "site"},
    }
    plan = {
        "automation": {"environment": env},
        "target": target.model_dump(),
        "project": {"id": ID, "source_sha256": env["snapshot"]},
        "pilot": {
            "target": target.id,
            "form_profile_version": 1,
            "actors": ["member", "anonymous"],
            "effect": "observation-only",
        },
    }
    return plan


def bind(job, menu=True):
    p = registered(job.target)
    request = {"authorized": True, "url": None}
    p["editor_sample"] = contract.editor_policy(p, request)
    assert p["editor_sample"] and p["editor_sample"] == review["editor_policy"](
        p, request
    )
    form = {
        "fields": 3 if menu else 2,
        "submit": 1,
        "required": int(menu),
        "named": 0,
        "invisible": 0,
        "populated": 1,
        "upload": int(menu),
        "compound": 0,
        "empty_options": 0,
        "formats": 0,
        "overrides": True,
        "reasons": ["complex_controls", "nonblank"],
    }
    path = "/" if menu else "/memos/new"
    heading = "New note" if menu else "Create memo"
    view = {
        "path": path,
        "actor": "member",
        "scene": {"forms": 1, "headings": [heading]},
        "form_profile": {
            "forms": [form],
            "binding": digest(["member", path, None, 1, [form]]),
        },
    }
    pilot = {
        "parent": digest(p),
        "effect": "observation-only",
        "steps": [{"actor": "member", "before": view, "choices": []}],
    }
    seal(pilot)
    job.state = {
        "id": "2" * 32,
        "plan": p,
        "request": request,
        "gaps": [],
        "pilot": pilot,
        "digest": digest(p),
        "approval": {"approved": True, "digest": digest(p), "replay": False},
    }
    env = p["automation"]["environment"]
    prefix = "yz-job-" + job.state["id"]
    job.sandbox = SimpleNamespace(
        origin=HOST,
        net=prefix + "-internal",
        prefix=prefix,
        info=env,
        networks=[digest("internal"), digest("gateway")],
        target_id=job.target.id,
        services={s["name"]: s["container"] for s in env["services"]},
        registration_subject=digest(USER),
        sessions={"member": job.jar},
    )
    assert contract.editor_entry(job.state)
    return path


@pytest.fixture
def station(monkeypatch, tmp_path):
    job = SimpleNamespace(
        auto=True,
        check_lease=lambda: None,
        target=Target(
            name="临时隔离部署",
            environment="test",
            authorized=True,
            identities={"member": {}},
            project_id=ID,
            base_url=HOST + "/",
        ),
    )
    job.jar = sessions.BrowserSession.capture(
        [
            {
                "domain": "127.0.0.1",
                "name": "ident",
                "value": SESSION,
                "httpOnly": True,
                "path": "/",
            }
        ]
    )
    job.gap = lambda source, reason, kind: job.state["gaps"].append(
        {"source": source, "reason": reason, "kind": kind}
    )
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    job.path = bind(job)
    job.html = DOCUMENT
    job.js = LOGIC
    job.address = "/" + USER + "/" + ID
    job.answer = {"choice": 1, "focus": "retention"}
    job.requests = []
    job.prompts = []
    job.history = []
    job.write = None
    job.mutate = lambda x: x
    job.reply_change = lambda: None
    job.destination = 303
    job.dropped = False
    job.reads = 0
    job.read_code = 200
    job.asset_code = 200
    job.asset_headers = {"Content-Type": "text/javascript"}
    job.asset_credentials = []
    job.document_credentials = []

    def request(r):
        job.requests.append((r.method, str(r.url)))
        assert str(r.url).startswith(HOST + "/")
        if r.method == "GET" and r.url.path in (
            "/assets/app-41e.js",
            "/assets/base.css",
        ):
            job.asset_credentials.append(r.headers.get("cookie"))
            if r.url.path.endswith(".css"):
                return httpx.Response(
                    200, text="", headers={"Content-Type": "text/css"}
                )
            return httpx.Response(
                job.asset_code, text=job.js, headers=job.asset_headers
            )
        job.document_credentials.append(r.headers.get("cookie"))
        assert SESSION in r.headers["cookie"]
        if r.method == "GET" and r.url.path == job.path:
            return httpx.Response(
                200, text=job.html, headers={"Content-Type": "text/html"}
            )
        if r.method == "POST" and r.url.path == job.path:
            assert not job.write
            job.write = dict(parse_qsl(r.content.decode(), keep_blank_values=True))
            if job.dropped:
                raise httpx.ReadTimeout("simulated after dispatch")
            return httpx.Response(job.destination, headers={"Location": job.address})
        if r.method == "GET" and r.url.path == job.address:
            job.reads += 1
            payload = job.write
            title = payload.get("title", payload.get("subject"))
            text = payload.get("content", payload.get("body"))
            html = f"<header>{USER}</header><main><h2>{title}</h2><span>Private</span><pre>{text}</pre></main>"
            return httpx.Response(
                job.read_code,
                text=job.mutate(html),
                headers={"Content-Type": "text/html"},
            )
        raise AssertionError("unexpected relay")

    transport = httpx.MockTransport(request)
    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real(transport=transport, **kw)
    )

    class Script(flow.ModelClient):
        async def complete(self, task, data, schema):
            assert (
                self.provider == "openjiuwen" and self.max_calls == 1 and not self.calls
            )
            assert task == contract.EDITOR_TASK and schema == flow.EditorDecision
            assert schema.model_json_schema()[
                "additionalProperties"
            ] is False and strict_schema(schema)
            job.prompts.append(data)
            if job.answer is None:
                raise TimeoutError()
            result = schema.model_validate(job.answer)
            leaf = {
                "task": task,
                "call_id": ID,
                "call_record": ID + ".json",
                "input_digest": digest(data),
                "provider": "fixture",
                "status": "completed",
                "request_sent": True,
                "answer_digest": digest(job.answer),
            }
            call = {
                "task": task,
                "input_digest": digest(data),
                "provider": self.provider,
                "status": "completed",
                "runtime": {
                    "framework": "openjiuwen",
                    "native_tools": [],
                    "model_provider": "fixture",
                    "state": "WorkflowExecutionState.COMPLETED",
                    "workflow_id": "verifyagent-" + ID,
                    "nodes": [
                        {"node": n, "state": s}
                        for n in (
                            "request",
                            "model_planning",
                            "schema_validation",
                            "return",
                        )
                        for s in ("started", "completed")
                    ],
                },
                "underlying_call": leaf,
            }
            self.calls.append(call)
            receipt = {
                "metadata": leaf,
                "unvalidated_model_candidate": job.answer,
                "source": "model_candidate",
            }
            path = tmp_path / "verifyagent" / "model-calls" / leaf["call_record"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(receipt))
            job.reply_change()
            return result

    monkeypatch.setattr(flow, "ModelClient", Script)
    MANAGED_ORIGINS.add(HOST)
    sessions.bind(job.target, job.sandbox.sessions)
    try:
        yield job
    finally:
        sessions.expire(job.target.id)
        MANAGED_ORIGINS.remove(HOST)


def execute(job):
    asyncio.run(
        flow.run(job, lambda: job.history.append(deepcopy(job.state["editor_report"])))
    )
    row = job.state["editor_report"]
    assert not any(
        t in json.dumps([row, job.prompts]) for t in [SESSION, USER, NONCE, job.address]
    )
    contract.verify_editor(job.state, job.state["plan"])
    review["verify_editor"](job.state, job.state["plan"])
    return row


@pytest.mark.parametrize("menu", [True, False])
def test_offline_chromium_round_trip(station, menu):
    j = station
    if not menu:
        j.path = bind(j, False)
        j.html = SELECT
        j.address = "/memos/17"
    report = execute(j)
    assert report["state"] == "observed", (
        report.get("reason"),
        j.requests,
        report["denied"],
        [x["state"] for x in j.history],
    )
    assert [k for k, url in j.requests] == (["GET", "GET"] if menu else ["GET"]) + [
        "POST",
        "GET",
        "GET",
    ]
    assert report["denied"] == {"requests": 0, "media": int(menu)}
    assert j.reads == 2 and not j.state["gaps"] and len(j.prompts) == 1
    one, two, control = contract.editor_marks(report["prepared"]["seed"])
    assert j.write == (
        {
            "title": one,
            "content": two,
            "_csrf": NONCE,
            "visibility": "7",
            "expiry": "never",
        }
        if menu
        else {
            "subject": one,
            "body": two,
            "authenticity_token": NONCE,
            "access": "private",
        }
    )
    assert control not in j.write.values() and control not in str(j.prompts)
    assert any(
        t.get("write")
        and t["write"]["status"] is None
        and unresolved({"editor_report": t})
        for t in j.history
    )
    assert not unresolved(j.state)
    calls = len(j.requests)
    assert execute(j) == report and len(j.requests) == calls


@pytest.mark.parametrize(
    "answer,reason",
    [
        (None, "plan"),
        ({"choice": 0, "focus": "stop"}, "stopped"),
        ({"choice": 0, "focus": "retention"}, "plan"),
        ({"choice": 1, "focus": "stop"}, "plan"),
        ({"choice": True, "focus": "identity"}, "plan"),
        ({"choice": 1, "focus": "identity", "text": "forbidden"}, "plan"),
    ],
)
def test_planner_may_stop_or_fail_but_never_force_a_submit(station, answer, reason):
    station.answer = answer
    row = execute(station)
    assert row["reason"] == reason and len(station.prompts) == 1
    assert station.write is None and station.reads == 0 and "write" not in row
    if row["receipts"]:
        assert row["receipts"][0]["unvalidated_model_candidate"] == answer
    assert execute(station) == row and len(station.prompts) == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"choice": -1, "focus": "identity"},
        {"choice": "1", "focus": "retention"},
        {"choice": True, "focus": "identity"},
        {"choice": 1.0, "focus": "retention"},
        {"choice": 1, "focus": "title"},
        {"choice": 2, "focus": "identity"},
        {"choice": 1},
        {"choice": 1, "focus": "private_indicator", "path": "/"},
    ],
)
def test_no_freeform_editor_fields(payload):
    with pytest.raises(ValidationError):
        flow.EditorDecision.model_validate(payload)


@pytest.mark.parametrize(
    "fault", ["session", "lease", "container", "network", "subject", "extra", "origin"]
)
def test_revoke_before_write(station, fault):
    job = station

    def revoke():
        if fault == "session":
            sessions.expire(job.target.id)
        elif fault == "lease":
            job.auto = False
        elif fault == "container":
            job.sandbox.services["site"] = digest("changed")
        elif fault == "network":
            job.sandbox.networks[0] = job.sandbox.networks[1]
        elif fault == "subject":
            job.sandbox.registration_subject = digest("new user")
        elif fault == "extra":
            job.sandbox.sessions["coworker"] = job.jar
        elif fault == "origin":
            job.sandbox.origin = "https://elsewhere.invalid"

    job.reply_change = revoke
    row = execute(job)
    assert row["reason"] == "not_ready" and row["decision"]["choice"] == 1
    assert not job.write and "write" not in row and "prepared" not in row
    assert all(method == "GET" for method, _ in job.requests)


@pytest.mark.parametrize(
    "fault",
    [
        "public",
        "override",
        "opaque",
        "repeat",
        "unknown",
        "user",
        "hidden",
        "publisher",
        "nohtml",
    ],
)
def test_refused_surfaces_and_changed_data(station, fault):
    job = station
    if fault == "public":
        job.js = LOGIC.replace("Create private note", "Create public note")
    elif fault == "override":
        job.html = DOCUMENT.replace("id=savebutton", "id=savebutton formmethod=get")
    elif fault == "opaque":
        job.html = DOCUMENT.replace("data-value=7", "data-value=public")
    elif fault == "repeat":
        job.html = DOCUMENT.replace(">Public<", ">Private<")
    elif fault == "unknown":
        job.html = DOCUMENT.replace("name=content", "name=other")
    elif fault == "user":
        job.html = DOCUMENT.replace(USER, "qa" + "0" * 12)
    elif fault == "hidden":
        job.html = DOCUMENT.replace("name=title", "style='opacity:0' name=title")
    elif fault == "publisher":
        job.html = DOCUMENT.replace("New note", "New subscription")
    elif fault == "nohtml":
        job.html = DOCUMENT.replace(
            'method="post"', 'method="post" enctype="multipart/form-data"'
        )
    row = execute(job)
    assert row["state"] == "incomplete"
    assert not job.write and "write" not in row and not job.prompts


@pytest.mark.parametrize(
    "change",
    [
        "f.elements.visibility.value='public';",
        "f.elements.content.value='altered';",
        "f.elements.title.value='altered';",
        "f.elements._csrf.value='changed';",
        "f.insertAdjacentHTML('beforeend','<input name=extra value=1>');",
        "f.insertAdjacentHTML('beforeend','<input name=visibility value=7>');",
        "f.action='/unexpected';",
        "f.method='GET';",
    ],
)
def test_intercept_changed_submission_before_transport(station, change):
    job = station
    job.js = LOGIC.replace(
        "f.elements.attachment.remove();", "f.elements.attachment.remove();" + change
    )
    row = execute(job)
    assert row["state"] == "incomplete" and row["reason"] == "blocked"
    assert len(job.prompts) == 1 and row["denied"]["requests"] >= 1
    assert not job.write and "write" not in row
    assert [m for m, _ in job.requests] == ["GET", "GET"]


def test_uncertain_write_is_never_replayed(station):
    station.dropped = True
    row = execute(station)
    assert row["write"]["status"] is None and row["reason"] == "submit"
    assert "location" not in row and "reads" not in row
    assert row["state"] == "incomplete" and station.write
    assert execute(station) == row and len(station.prompts) == 1
    assert [m for m, _ in station.requests] == ["GET", "GET", "POST"]


@pytest.mark.parametrize(
    "status,address",
    [
        (200, None),
        (307, None),
        (308, None),
        (500, None),
        (302, "https://elsewhere.invalid/notes/15"),
        (303, "/items/22"),
        (303, "//elsewhere.invalid/17"),
        (302, "/" + USER + "/settings"),
        (303, "/qa123456789abc/16"),
        (303, "/" + USER + "/1?q=2"),
    ],
)
def test_unbound_redirect_never_followed(station, status, address):
    station.destination = status
    if address is not None:
        station.address = address
    row = execute(station)
    assert row["state"] == "incomplete" and row["reason"] == "redirect"
    assert row["write"]["status"] == status and station.write and not station.reads
    assert "location" not in row and "reads" not in row


@pytest.mark.parametrize(
    "change",
    ["public", "body", "title", "extra", "subject", "duplicate", "status", "hidden"],
)
def test_two_consistent_positive_reads_are_required(station, change):
    j = station

    def mutate(html):
        if j.reads == 1:
            return html
        if change == "public":
            return html.replace("Private", "Public")
        if change == "body":
            return html.replace(j.write["content"], "")
        if change == "title":
            return html.replace(j.write["title"], "")
        if change == "subject":
            return html.replace(USER, "guest")
        if change == "extra":
            return (
                html
                + contract.editor_marks(j.state["editor_report"]["prepared"]["seed"])[2]
            )
        if change == "hidden":
            return html.replace("<pre>", "<pre hidden>")
        if change == "duplicate":
            return html + j.write["content"]
        return html

    if change == "status":
        j.read_code = 403
    else:
        j.mutate = mutate
    row = execute(j)
    assert row["reason"] == "readback" and row["state"] == "incomplete"
    assert j.reads == (1 if change == "status" else 2)
    if change == "status":
        assert not row["reads"] and row["read_error"]["status"] == 403
        assert row["read_error"]["number"] == 1 and row["read_error"]["html"] is True
        row["read_error"]["status"] = 200
        seal(row)
        for verify in (contract.verify_editor, review["verify_editor"]):
            with pytest.raises(ValueError):
                verify(j.state, j.state["plan"])
    assert j.write and len(j.prompts) == 1
    assert len([x for x in j.requests if x[0] == "POST"]) == 1 and j.state["gaps"]


@pytest.mark.parametrize(
    "raw",
    [
        b"a=1&b=2&b=2",
        b"a=1&b=%32",
        b"a=1&b=2&x=",
        b"a=1&b=2\x00",
        b"a=1&b",
        b"a=1&A=1",
        b"a=1&a=2",
        b"b=1&a=2",
        None,
        b"\x80",
    ],
)
def test_only_exact_form_urlencoding(raw):
    expected = {"a": "1", "b": "2"}
    assert flow.exact_body(b"b=2&a=1", expected)
    assert not flow.exact_body(raw, expected)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/new",
        "/foo/create",
        "/notes/1?new=1",
        "/notes/1#anchor",
        "/notes/0",
        "/notes/../1",
        "/notes/%31",
        "/Notes/2",
        "/users/1",
        "/notes/1/edit",
        "//notes/3",
        "/notes/free-text-slug",
        "/qa000000000000/4",
    ],
)
def test_location_binding(path):
    entry = {"caption": "note", "path": "/notes/new"}
    assert (
        contract.editor_record_path(entry, digest(USER), "/notes/3")["scope"]
        == "collection"
    )
    assert (
        contract.editor_record_path(entry, digest(USER), "/" + USER + "/3")["scope"]
        == "own"
    )
    assert contract.editor_record_path(entry, digest(USER), path) is None


def test_audit_binds_evidence_even_when_outer_digest_resealed(station):
    execute(station)

    def reject(mutate):
        s = deepcopy(station.state)
        row = s["editor_report"]
        mutate(row)
        seal(row)
        for verify in (contract.verify_editor, review["verify_editor"]):
            with pytest.raises((ValueError, TypeError, KeyError)):
                verify(s, s["plan"])

    for change in (
        lambda r: r.update(parent=digest("other")),
        lambda r: r.update(basis="requirement"),
        lambda r: r.update(authority=True),
        lambda r: r["entry"].update(path="/new"),
        lambda r: r.update(receipts=[]),
        lambda r: r.update(input_digest=digest("other")),
        lambda r: r["receipts"][0].update(
            unvalidated_model_candidate={"choice": 0, "focus": "stop"}
        ),
        lambda r: r["usage"]["calls"][0]["runtime"].update(nodes=[]),
        lambda r: r["usage"]["calls"][0]["runtime"].update(state="interrupted"),
        lambda r: r["usage"].update(actual_model_requests=True),
        lambda r: r["usage"]["calls"][0].update(outcome="unknown"),
        lambda r: r["shape"].update(csrf=False),
        lambda r: r["prepared"].update(pre_counts=[0, 0, 1]),
        lambda r: r["prepared"].update(private_visible=False),
        lambda r: r["write"].update(status=307),
        lambda r: r["write"].update(scope="public"),
        lambda r: r["write"].update(attempts=True),
        lambda r: r["write"].update(attempts=2),
        lambda r: r["write"].update(uploads=True),
        lambda r: r["write"].update(method="PUT"),
        lambda r: r["location"].update(object_sha256=digest("other")),
        lambda r: r["reads"].pop(),
        lambda r: r["reads"].reverse(),
        lambda r: r["reads"][1].update(context=r["reads"][0]["context"]),
        lambda r: r["reads"][0].update(title=False),
        lambda r: r["reads"][0].update(counts=[1, 1, 1]),
        lambda r: r["reads"][1].update(source_sha256=digest("other")),
        lambda r: r["denied"].update(requests=1),
    ):
        reject(change)


def test_no_replay_or_unguarded_policy(station):
    p = station.state["plan"]
    for mutate in (
        lambda q: q["target"].update(base_url="http://127.0.0.1:70000/"),
        lambda q: q["target"].update(base_url="https://example.org/"),
        lambda q: q["target"].update(authorized=1),
        lambda q: q["target"].update(interface="api"),
        lambda q: q["target"].update(namespace_header="X-ID"),
        lambda q: q["automation"]["environment"].update(snapshot=digest("other")),
        lambda q: q["automation"]["environment"]["services"][0].update(
            source_readonly=False
        ),
        lambda q: q["automation"]["environment"]["onboarding"].update(
            state="unverified"
        ),
        lambda q: q["automation"]["environment"]["onboarding"]["requests"].update(
            {"POST /register 302": True}
        ),
        lambda q: q["pilot"].update(effect="release-blocking"),
    ):
        q = deepcopy(p)
        mutate(q)
        for policy in (contract.editor_policy, review["editor_policy"]):
            assert policy(q, station.state["request"]) is None
    for req in ({"authorized": False}, {"authorized": True, "url": HOST}):
        assert contract.editor_policy(p, req) is None
    j = station.state["pilot"]
    j["steps"][0]["action"] = {"kind": "create"}
    seal(j)
    asyncio.run(flow.run(station, lambda: None))
    assert (
        not station.requests
        and not station.prompts
        and "editor_report" not in station.state
    )


def test_real_workflow_with_in_memory_provider_and_offline_chromium(
    station, monkeypatch
):
    """Exercise the installed framework, not an external model or hosted application."""
    pytest.importorskip("openjiuwen")
    from yanzhen import settings
    from yanzhen.verifyagent import planning as planner

    confirmed = []
    original = planner.ModelClient
    # This overrides only the model client's explicit transport; app requests are
    # already routed through the station's separate in-memory httpx client.
    async_client = httpx._client.AsyncClient

    def only_memory(request):
        assert str(request.url) == "https://mock.invalid/chat/completions"
        data = json.loads(request.content)
        assert data["messages"][1]["role"] == "user"
        assert data["messages"][1]["content"] and SESSION not in str(data)
        confirmed.append(data["messages"][1]["content"])
        return httpx.Response(
            200,
            json={
                "model": "test-only",
                "id": "fake-window",
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"choice": 1, "focus": "private_indicator"}
                            )
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 23, "completion_tokens": 11},
            },
        )

    def model_config(provider):
        return {
            "enabled": provider == "deepseek",
            "model": "test-only",
            "key": "in-memory",
            "allow_no_key": False,
            "base_url": "https://mock.invalid",
        }

    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "deepseek")
    monkeypatch.setenv("YZ_VERIFY_BUDGET_CNY", "0")
    monkeypatch.setattr(settings, "model_config", model_config)
    monkeypatch.setattr(planner, "model_config", model_config)
    client = async_client(transport=httpx.MockTransport(only_memory), trust_env=False)

    def build(provider, *, max_calls):
        return original(provider, max_calls=max_calls, client=client)

    monkeypatch.setattr(flow, "ModelClient", build)
    try:
        row = execute(station)
    finally:
        asyncio.run(client.aclose())
    assert row["state"] == "observed", (row.get("reason"), row["usage"]["calls"])
    assert len(confirmed) == 1 and station.reads == 2
    assert row["usage"]["actual_model_requests"] == 1
    assert (
        row["usage"]["prompt_tokens"] == 23 and row["usage"]["completion_tokens"] == 11
    )
    assert row["receipts"][0]["unvalidated_model_candidate"] == {
        "choice": 1,
        "focus": "private_indicator",
    }
    assert row["usage"]["calls"][0]["runtime"]["framework"] == "openjiuwen"


def test_no_write_when_durable_receipt_cannot_be_recorded(station):
    attempted = []

    def save():
        row = station.state["editor_report"]
        if "write" in row and not attempted:
            attempted.append(row["write"]["status"])
            raise OSError("isolated test of journal failure")

    asyncio.run(flow.run(station, save))
    row = station.state["editor_report"]
    assert attempted == [None] and station.write is None and "location" not in row
    assert row["state"] == "incomplete" and row["write"]["status"] is None
    assert execute(station) == row and not station.write


def test_authorization_is_rechecked_after_dispatch_is_journalled(station):
    def save():
        row = station.state["editor_report"]
        if "write" in row:
            station.auto = False

    asyncio.run(flow.run(station, save))
    row = station.state["editor_report"]
    assert row["state"] == "incomplete" and row["reason"] == "not_ready"
    assert row["write"]["status"] is None and station.write is None
    assert execute(station) == row and station.write is None


def test_assets_cannot_read_or_replace_session(station):
    station.asset_headers["Set-Cookie"] = "ident=from-static; Path=/"
    station.js += """
    const style = document.createElement('link');
    style.rel = 'stylesheet';
    style.href = '/assets/base.css';
    document.head.appendChild(style);
    """
    row = execute(station)
    assert row["state"] == "observed"
    assert station.asset_credentials == [None, None]
    assert station.document_credentials == ["ident=" + SESSION] * 4
    assert "from-static" not in str(row)


@pytest.mark.parametrize(
    "code,content",
    [(302, "text/javascript"), (401, "text/javascript"), (200, "text/html")],
)
def test_asset_redirect_and_wrong_content_remain_blocked(station, code, content):
    station.asset_code = code
    station.asset_headers = {
        "Content-Type": content,
        "Location": "/assets/next.js",
        "Set-Cookie": "ident=other; Path=/",
    }
    row = execute(station)
    assert row["state"] == "incomplete" and row["reason"] == "blocked"
    assert not station.write and not station.prompts
    assert station.asset_credentials == [None]
    assert all("/next.js" not in url for _, url in station.requests)


@pytest.mark.parametrize("visible", [True, False])
def test_transient_privacy_menu_requires_visible_stable_options(station, visible):
    delayed = 'one("#panel").style.opacity="0";one("#panel").hidden=false;'
    if visible:
        delayed += 'setTimeout(()=>one("#panel").style.opacity="1",150);'
    station.js = LOGIC.replace('one("#panel").hidden=false;', delayed)
    row = execute(station)
    if visible:
        assert row["state"] == "observed" and station.reads == 2
    else:
        assert row["reason"] == "privacy" and not station.write and not station.prompts


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "sibling",
        "other_member",
        "anonymous",
        "not_current",
        "two_current",
        "not_heading",
        "hidden_link",
        "uncertain",
        "query",
        "legacy",
        "second_changed",
        "duplicate_body",
    ],
)
def test_same_owned_object_title_in_current_navigation(station, fault):
    j = station
    if fault == "legacy":
        s = j.state
        s["plan"]["editor_sample"]["version"] = 1
        s["approval"]["digest"] = s["digest"] = s["pilot"]["parent"] = digest(s["plan"])
        seal(s["pilot"])

    def page(html):
        title = j.write["title"]
        target = j.address
        identity = USER
        current = 'aria-current="page"'
        other = ""
        if fault == "sibling":
            target = "/" + USER + "/17"
        if fault == "query":
            target += "?copy=1"
        if fault == "other_member":
            target = "/qa" + ("0" * 12) + "/" + ID
        if fault == "anonymous":
            identity = "guest"
        if fault == "not_current" or fault == "second_changed" and j.reads == 2:
            current = ""
        if fault == "two_current":
            other = '<a aria-current="page" href="/else">other</a>'
        if fault == "hidden_link":
            current += " hidden"
            # A hidden link must not justify a second, unrelated visible title.
            other = f"<span>{title}</span>"
        if fault == "uncertain":
            current = 'aria-current="location"'
        tag = "h2" if fault == "not_heading" else "h1"
        extra = j.write["content"] if fault == "duplicate_body" else ""
        return (
            f'<header>{identity}</header><nav><a {current} href="{target}"><span>{title}</span></a>{other}</nav>'
            f'<main><{tag}><a href="{j.address}">{title}</a></{tag}><span>Private</span><pre>{j.write["content"]}</pre>{extra}</main>'
        )

    j.mutate = page
    row = execute(j)
    if fault != "none":
        assert row["state"] == "incomplete" and row["reason"] == "readback"
        return
    assert row["state"] == "observed" and len(row["reads"]) == 2
    assert all(
        r["counts"] == [2, 1, 0] and r["navigation"]["version"] == 2
        for r in row["reads"]
    )
    for change in (
        lambda x: x["nav"].update(record={"scope": "own", "binding": digest("other")}),
        lambda x: x.update(owner=digest("guest")),
        lambda x: x["main"].update(title=digest("sibling")),
        lambda x: x["nav"].update(current_pages=2),
        lambda x: x.update(version=1),
    ):
        state = deepcopy(j.state)
        trial = state["editor_report"]
        for item in trial["reads"]:
            change(item["navigation"])
            del item["binding"]
            item["binding"] = digest(
                [trial["write"], trial["location"], trial["prepared"]["contract"], item]
            )
        seal(trial)
        for verifier in (review["verify_editor"], contract.verify_editor):
            with pytest.raises(ValueError):
                verifier(state, state["plan"])
