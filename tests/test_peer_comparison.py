"""An ordinary disposable web application. No external account, service or provider."""

from __future__ import annotations

import asyncio
import json
import runpy
import secrets
import threading
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace as NS
from urllib.parse import parse_qs

import httpx
import pytest

from yanzhen.acceptanything import bootstrap, peer
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest, now

CLI = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
POS, NEG = "qa-" + "f" * 16, "qa-" + "a" * 16
SCOPE = {"field": "title", "marker": POS, "control": NEG, "pointer": "/body"}
ITEM = {"id": 31, "title": POS}
CHOICE = {
    "case": "req-1",
    "first": "peer",
    "expectation": "separate",
    "hypothesis": "另一账号的列表没有新记录",
    "counterexample": "另一账号两次都收到同一条记录",
}


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Pagination-Total-Pages": "2", "X-Pagination-Result-Count": "1"},
        {"X-Pagination-Total-Pages": "1", "X-Pagination-Result-Count": "5"},
        {"X-Pagination-Total-Pages": "1"},
        {"X-Total-Count": "2"},
        {"Link": "other"},
        {"X-Pagination-Some-Thing": "ok"},
        {"Content-Range": "items 0-1/7"},
    ],
)
def test_page_is_not_absence(headers):
    with pytest.raises(ValueError):
        peer.projection(SCOPE, b'[{"title":"other"}]', headers)


@pytest.mark.parametrize(
    "body",
    [
        b'[{"title":"other","title":"another"}]',
        b'[{"x":1}]',
        b'{"data":[{"title":"other"}]}',
        b"{}",
    ],
)
def test_malformed_body(body):
    with pytest.raises(ValueError):
        peer.projection(SCOPE, body, {})


def test_disallow_background_requests_and_added_fields():
    n = {
        "phase": "account",
        "replay_registration": {
            "posts": {"/api/register": 201, "/api/login": 200},
            "forms": [
                {
                    "operation": "account",
                    "fields": ["account", "password"],
                    "path": "/register",
                    "definition": "/register",
                }
            ],
        },
    }
    with pytest.raises(ValueError):
        peer.guard_form(
            n, dict(n["replay_registration"]["forms"][0], fields=["email", "password"])
        )
    for route in ["/api/login", "/api/other", "/api/register?q=1"]:
        with pytest.raises(ValueError):
            peer.authorize_once(n, NS(method="POST", redirected_from=None, url=route))
    req = NS(method="POST", redirected_from=None, url="/api/register")
    peer.authorize_once(n, req)
    with pytest.raises(ValueError):
        peer.authorize_once(n, req)
    with pytest.raises(ValueError):
        peer.authorize_once({"phase": "confirm", "replay_registration": {}}, req)


def event(rows):
    return peer.projection(SCOPE, json.dumps(rows).encode(), {})


@pytest.mark.parametrize(
    ("before", "owner", "one", "two", "expected"),
    [
        ([], [ITEM], [], [], "not_in_peer_responses"),
        ([], [ITEM], [ITEM], [ITEM], "also_in_peer_responses"),
        ([], [ITEM], [ITEM], [], "peer_mismatch"),
        ([], [ITEM], [ITEM, ITEM], [ITEM], "peer_mismatch"),
        ([], [], [], [], "owner_mismatch"),
        ([], [dict(ITEM, id=5)], [], [], "owner_mismatch"),
        ([], [ITEM], [dict(ITEM, id=5)], [dict(ITEM, id=5)], "peer_mismatch"),
        ([], [ITEM], [dict(ITEM, title=NEG)], [], "control_mismatch"),
        ([ITEM], [ITEM], [], [], "control_mismatch"),
    ],
)
def test_compare_unequal_or_stale_data(before, owner, one, two, expected):
    events = [
        {"status": 200, "sample": event(rows), "phase": phase, "actor": who}
        for (phase, who), rows in zip(
            peer.comparison_order({"choice": CHOICE}),
            [before, before, one, owner, owner, two],
        )
    ]
    assert peer.classify(events, digest(31)) == expected
    assert peer.classify(events[:-1], digest(31)) == "incomplete"


class Application(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, raw, status=200, form=False):
        self.send_response(status)
        self.send_header(
            "Content-Type", "text/html; charset=utf-8" if form else "application/json"
        )
        self.end_headers()
        self.wfile.write(raw.encode())

    def actor(self):
        return self.server.accounts.get(self.headers.get("cookie", ""))

    def do_GET(self):
        if self.path == "/api/books":
            actor = self.actor()
            self.server.reads.append(actor)
            if not actor:
                return self.reply("{}", 401)
            return self.reply(json.dumps(self.server.data[actor]))
        if self.path == "/register":
            return self.reply(
                '<form method="post" action="/register">Register'
                '<input name="username" type="text" required>'
                '<input name="password" type="password" required>'
                '<button type="submit">Register</button></form>',
                form=True,
            )
        if self.path != "/":
            return self.reply("{}", 404)
        if self.actor():
            return self.reply(
                "<span>" + self.actor() + "</span><a href='/logout'>Logout</a>",
                form=True,
            )
        return self.reply('<a href="/register">Register</a>', form=True)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/register":
            user = parse_qs(body.decode())["username"][0]
            cookie = "sid=" + secrets.token_hex(8)
            self.server.accounts[cookie] = user
            self.server.data[user] = []
            self.send_response(303)
            self.send_header("Set-Cookie", cookie + "; HttpOnly; Path=/")
            self.send_header("Location", "/")
            self.end_headers()
            return
        if (
            self.path == "/api/books"
            and self.actor()
            and json.loads(body) == {"title": POS}
        ):
            self.server.data[self.actor()].append(ITEM)
            return self.reply(json.dumps(ITEM), 201)
        return self.reply("{}", 400)


class Designer:
    max_calls = 0

    def __init__(self):
        self.calls = []

    async def complete(self, task, data, schema):
        # Protocol fixture only, separately exercised with openJiuwen in real jobs.
        self.calls.append(
            {
                "task": task,
                "status": "completed",
                "runtime": {"framework": "openjiuwen"},
                "input_digest": digest(data),
                "underlying_call": {
                    "request_sent": True,
                    "status": "completed",
                    "input_digest": digest(data),
                },
            }
        )
        return schema(comparisons=[CHOICE])


async def scenario(server, hook=None):
    origin = "http://127.0.0.1:" + str(server.server_port)
    MANAGED_ORIGINS.add(origin)
    try:
        info = {"environment": "isolated", "snapshot": "1" * 64, "ready": True}
        sb = NS(origin=origin, sessions={}, info=info, library=False, issues=[])
        await bootstrap.prepare(sb)
        assert info["onboarding"]["state"] == "verified", info["onboarding"]
        target = Target(
            name="临时隔离部署",
            environment="test",
            authorized=True,
            base_url=origin + "/",
            identities={"member": {}},
        )
        option = {
            "path": "/api/books",
            "options": {"title": {}},
            "source": "api.json",
            "version": "4" * 64,
            "created": 201,
            "read_text": {"key": "summary", "quote": "Get my books", "line": 3},
            "pointer": "/body",
        }
        actions = [
            {
                "id": f"s{i}",
                "kind": "http_request",
                "actor": "member",
                "url": "api/books",
                "method": m,
                "json_body": {"title": POS} if m == "POST" else None,
            }
            for i, m in enumerate(["GET", "POST", "GET", "GET"])
        ]
        case = {
            "id": "req-1",
            "goal": "创建记录",
            "kind": "collection-flow",
            "actors": ["member"],
            "steps": [x["id"] for x in actions],
            "assumption": "观察条件未获确认",
            "resource": 1,
        }
        report = {"collections": {"candidates": [option]}, "cases": [case]}
        a = {"environment": info, "discovery": report}
        state = {"automation": a}
        model = Designer()
        job = NS(
            state=state,
            sandbox=sb,
            target=target,
            flow_model=model,
            bundle=NS(frozen=True),
            scope=NS(report=report),
            check_lease=lambda: None,
            gap=lambda *args, **kw: pytest.fail(str(args)),
        )
        await peer.plan(job, lambda: None)
        assert a["peer_comparison"]["state"] == "planned", a["peer_comparison"]
        contract = {
            "id": "req-1",
            "probes": [{"row_count": {"field": "title", "marker": NEG}}],
        }
        p = {
            "automation": a,
            "project": {"source_sha256": info["snapshot"]},
            "contracts": [contract],
            "scenarios": {"req-1": {"actions": actions}},
            "target": target.model_dump(),
        }
        state.update(
            plan=p,
            digest=digest(p),
            approval={"digest": digest(p), "approved": True, "confirmed_at": now()},
            model={"calls": model.calls},
            design_review=[
                {
                    "metadata": model.calls[0]["underlying_call"],
                    "unvalidated_model_candidate": {"comparisons": [CHOICE]},
                }
            ],
            actions=[],
        )
        await peer.begin(job, lambda: None)
        assert len(server.accounts) == 2 and set(sb.sessions) == {"member"}
        member = next(iter(server.accounts))
        async with httpx.AsyncClient(
            trust_env=False, headers={"Cookie": member}
        ) as client:
            for act in actions:
                res = await client.request(
                    act["method"], origin + "/" + act["url"], json=act["json_body"]
                )
                state["actions"].append(
                    {
                        "action": act,
                        "contract_id": "req-1",
                        "ok": True,
                        "timestamp": now(),
                        "observed_value": {
                            "body": res.json(),
                            "status": res.status_code,
                            "method": act["method"],
                            "url": str(res.url),
                        },
                        "evidence_id": secrets.token_hex(16),
                    }
                )
        await peer.finish(job, lambda: None)
        assert len(server.reads) == 9 and all(server.reads)
        row = state["peer_result"]["samples"][0]
        assert (
            row["state"] == "not_in_peer_responses"
            and row["consistent_with_hypothesis"] is True
        )
        assert all(k not in json.dumps(state["peer_result"]) for k in server.accounts)
        if hook is not None:
            return await hook(job)
        return state
    finally:
        MANAGED_ORIGINS.discard(origin)


@pytest.fixture(scope="module")
def real_pair():
    with ThreadingHTTPServer(("127.0.0.1", 0), Application) as app:
        app.accounts, app.data, app.reads = {}, {}, []
        th = threading.Thread(target=app.serve_forever, daemon=True)
        th.start()
        try:
            return asyncio.run(scenario(app))
        finally:
            app.shutdown()
            th.join()


def test_repeated_browser_registration_and_two_real_clients(real_pair):
    assert real_pair["peer_result"]["state"] == "recorded"


def test_independent_receipt(real_pair):
    CLI["verify_peer"](real_pair, real_pair["plan"])


@pytest.mark.parametrize(
    "what",
    [
        "owner",
        "clock",
        "same",
        "wrong",
        "paged",
        "claims",
        "reorder",
        "evidence",
        "input",
        "agent",
        "status",
        "drop",
        "authority",
        "stale",
    ],
)
def test_cli_rejects_wrong_witness_even_after_rehash(real_pair, what):
    s = deepcopy(real_pair)
    p = s["plan"]
    ledger = s["peer_result"]
    sample = ledger["samples"][0]
    e = sample["events"]
    if what == "owner":
        e[3]["actor"] = "peer"
    elif what == "clock":
        e[0]["time"] = now()
    elif what == "same":
        ledger["onboarding"]["comparison"][0]["view_sha256"] = p["automation"][
            "environment"
        ]["onboarding"]["comparison"][0]["view_sha256"]
    elif what == "wrong":
        e[-1]["sample"] = event([dict(ITEM, title=NEG)])
    elif what == "paged":
        e[-1]["sample"]["pagination"] = {
            "x-pagination-total-pages": "2",
            "x-pagination-result-count": "0",
        }
    elif what == "claims":
        sample["state"] = "also_in_peer_responses"
    elif what == "reorder":
        e.reverse()
    elif what == "evidence":
        sample["evidence"] = "other"
    elif what == "input":
        s["model"]["calls"][0]["input_digest"] = "2" * 64
    elif what == "agent":
        s["design_review"][0]["unvalidated_model_candidate"] = {}
    elif what == "status":
        e[1]["status"] = 403
    elif what == "drop":
        ledger["samples"].clear()
    elif what == "authority":
        ledger["basis"] = "direct"
    elif what == "stale":
        s["actions"][1]["observed_value"]["body"]["id"] = 56
    peer.seal(sample)
    with pytest.raises(ValueError):
        CLI["verify_peer"](s, p)


def test_separate_login_cannot_reuse_or_expand_setup(real_pair):
    setup = real_pair["peer_result"]["onboarding"]
    for key in (
        "POST /setup 200",
        "POST /register 303",
        "POST /admin/login 200",
        "POST /api/install 200",
    ):
        obj = deepcopy(setup)
        obj["requests"][key] = obj["requests"].get(key, 0) + 1
        with pytest.raises(ValueError):
            peer.registration(obj)
