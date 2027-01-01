"""The web harness is real. A local model double tests only the observation protocol."""

import asyncio
import json
import runpy
import threading
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import surfaces as bridge
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest
from yanzhen.verifyagent.sessions import BrowserSession

CLI = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
YES, NO = "qa-" + "f" * 16, "qa-" + "a" * 16


def project(host):
    target = Target(
        name="隔离验收",
        environment="test",
        authorized=True,
        base_url=host + "/",
        identities={"member": {}},
    )
    api = "/api/items"
    case = {
        "kind": "collection-flow",
        "id": "r1",
        "resource": 1,
        "goal": "创建后读回",
        "actors": ["member"],
    }
    opt = {"path": api, "read_text": {"quote": "Get all items."}, "pointer": "/body"}
    obj = {"id": 41, "name": YES}
    test = {
        "id": "r1",
        "probes": [{"pointer": "/body", "row_count": {"field": "name", "marker": NO}}],
    }
    steps = []
    trace = []
    for number, method in enumerate(["GET", "POST", "GET", "GET"]):
        row = {
            "kind": "http_request",
            "actor": "member",
            "url": api[1:],
            "json_body": {"name": YES} if method == "POST" else None,
            "id": "a" + str(number),
            "method": method,
        }
        steps.append(row)
        params = {
            "body": obj if number == 1 else [obj] if number else [],
            "method": method,
            "status": 201 if number == 1 else 200,
            "url": host + api,
        }
        trace.append(
            {
                "contract_id": "r1",
                "evidence_id": "v" + str(number),
                "action": row,
                "observed_value": params,
                "ok": True,
            }
        )
    plan = {
        "pilot": {"version": 2},
        "target": target.model_dump(),
        "automation": {
            "environment": {"environment": "isolated"},
            "discovery": {"cases": [case], "collections": {"candidates": [opt]}},
            "peer_comparison": {"cases": ["r1"]},
        },
        "scenarios": {"r1": {"actions": steps}},
        "contracts": [test],
    }
    plan["surface"] = bridge.surface_policy(plan)
    state = {
        "plan": plan,
        "actions": trace,
        "digest": digest(plan),
        "approval": {"approved": True, "digest": digest(plan)},
        "peer_result": {
            "samples": [
                {
                    "case": "r1",
                    "state": "not_in_peer_responses",
                    "identity": digest(41),
                    "evidence": "v1",
                }
            ]
        },
    }

    def session(name):
        return BrowserSession.capture(
            [
                {
                    "domain": "127.0.0.1",
                    "name": "role",
                    "value": name,
                    "path": "/",
                    "httpOnly": True,
                }
            ]
        )

    return SimpleNamespace(
        state=state,
        target=target,
        peer_session=session("trialbeta"),
        check_lease=lambda: None,
        sandbox=SimpleNamespace(
            origin=host, sessions={"member": session("trialalpha")}
        ),
        gap=lambda *x, **y: None,
    )


@pytest.mark.parametrize(
    "bad",
    [
        "/api/id",
        "/auth",
        "//foreign.test/a",
        "/books?edit=1",
        "/books/delete",
        "/admin/books",
        "/account/settings",
        "/orders/pay",
        "/items/new",
        "/items/erase",
        "/items/send",
        "/logout",
        "/books/222",
        "/profile",
        "/assess#login",
        "/mail",
        "/scripts/sync",
        "/users/forgot",
        "/items/disable",
        "/items/download",
        "/private/books",
    ],
)
def test_paths(bad):
    assert not bridge.surface_safe(bad) and not CLI["surface_safe"](bad)


@pytest.mark.parametrize(
    "what",
    [
        "marker",
        "counter",
        "initial",
        "page",
        "id",
        "last",
        "method",
        "actor",
        "first",
        "missing",
        "partial",
        "mismatch",
        "unapproved",
    ],
)
def test_parent(what):
    s = deepcopy(project("http://127.0.0.1:7000").state)
    policy = s["plan"]["surface"]
    spec = policy["resources"][0]
    assert bridge.surface_origin(s, spec) == CLI["surface_origin"](s, spec)
    for a in s["actions"]:
        a["observed_value"] = deepcopy(a["observed_value"])
    first, post, one, two = s["actions"]
    if what == "marker":
        post["observed_value"]["body"]["name"] = NO
    if what == "counter":
        two["observed_value"]["body"].append({"name": NO})
    if what == "initial":
        first["observed_value"]["body"] = [{"name": YES}]
    if what == "page":
        two["observed_value"]["list_totals"] = {"x-total-pages": 2}
    if what == "id":
        one["observed_value"]["body"][0]["id"] = 45
    if what == "last":
        two["observed_value"]["body"] = []
    if what == "method":
        post["observed_value"]["method"] = "PUT"
    if what == "actor":
        post["action"]["actor"] = "other"
    if what == "first":
        one["observed_value"]["status"] = 201
    if what == "missing":
        s["actions"].pop()
    if what == "partial":
        one["observed_value"]["partial_collection"] = True
    if what == "mismatch":
        two["evidence_id"] = "v2"
    if what == "unapproved":
        one["observed_value"]["url"] += "/foreign"
    assert bridge.surface_origin(s, spec) is CLI["surface_origin"](s, spec) is None


class Controller:
    def __init__(self, provider, max_calls):
        self.calls = []
        self.max_calls = max_calls

    async def complete(self, task, request, schema):
        n = len(self.calls)
        if n:
            assert request["observed"][0]["observations"][0]["state"] == "not_observed"
        item = request["choices"][0]
        assert item["path"] == ("/catalog" if n == 0 else "/inventory")
        out = schema(
            choice=item["n"],
            purpose="观察实际展示的位置",
            expected="两次复查同一条新记录",
        )
        key = f"entry{n}.json"
        meta = {
            "request_sent": True,
            "status": "completed",
            "call_record": key,
            "input_digest": digest(request),
        }
        self.calls.append(
            {
                "task": task,
                "runtime": {"framework": "openjiuwen"},
                "underlying_call": meta,
                "status": "completed",
                "input_digest": digest(request),
            }
        )
        path = bridge.store.ARTIFACTS / "verifyagent" / "model-calls" / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {"metadata": meta, "unvalidated_model_candidate": out.model_dump()}
            )
        )
        return out

    def usage(self):
        return {"calls": self.calls}


class Site(BaseHTTPRequestHandler):
    def log_message(self, *_):
        return

    def do_POST(self):
        self.server.posted = True
        self.send_error(404)

    def do_GET(self):
        who = self.headers.get("Cookie")
        self.server.visits.append((self.path, who))
        nav = (
            "<header>"
            + YES
            + "</header><aside>"
            + YES
            + '</aside><a href="/api/read">no</a><a href="/items/new">new</a>'
        )
        if self.path == "/":
            data = '<a href="/catalog">Catalog</a>'
            if who == "role=trialbeta" and not self.server.private:
                data += '<a href="/inventory">Inventory</a>'
        elif self.path == "/catalog":
            data = '<a href="/inventory">Inventory</a><p hidden>' + YES + "</p>"
        elif self.path == "/inventory":
            data = (
                "<main>Library<span>"
                + (YES if who == "role=trialalpha" else "none")
                + "</span><div>"
                + YES
                + ".txt</div></main>"
            )
        else:
            self.send_error(404)
            return
        if self.server.tracking:
            data += '<script>fetch("/metrics",{method:"POST"}).catch(()=>{})</script>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            ("<!doctype html><html><body>" + nav + data + "</body></html>").encode()
        )


def run_trial(monkeypatch, tmp_path, private=False, tracking=False):
    monkeypatch.setattr(bridge, "ModelClient", Controller)
    monkeypatch.setattr(bridge.store, "ARTIFACTS", Path(tmp_path))
    with ThreadingHTTPServer(("127.0.0.1", 0), Site) as app:
        app.visits = []
        app.posted = False
        app.tracking = tracking
        app.private = private
        t = threading.Thread(target=app.serve_forever, daemon=True)
        t.start()
        host = f"http://127.0.0.1:{app.server_port}"
        MANAGED_ORIGINS.add(host)
        try:
            job = project(host)
            asyncio.run(bridge.run(job, lambda: None))
            assert not app.posted
            assert sum(x == ("/inventory", "role=trialbeta") for x in app.visits) == (
                0 if private else 2
            )
            state = job.state
            j = state["surface_report"]
            assert "trialalpha" not in str(j) and YES not in str(j)
            CLI["verify_surface"](state, state["plan"])
            return state
        finally:
            app.shutdown()
            t.join()
            MANAGED_ORIGINS.discard(host)


@pytest.fixture(scope="module")
def paired(tmp_path_factory):
    with pytest.MonkeyPatch.context() as monkeypatch:
        return run_trial(monkeypatch, tmp_path_factory.mktemp("matched"))


def test_real_browser_uses_new_sessions_and_feedback(paired):
    report = paired["surface_report"]
    row = report["trials"][0]
    assert row["state"] == "compared", row
    assert report["observations"] == 10
    assert [v["state"] for v in row["rounds"][-1]["reads"]] == [
        "visible",
        "not_observed",
    ]


@pytest.mark.parametrize(
    "what",
    [
        "request",
        "effect",
        "id",
        "actor",
        "selected",
        "origin",
        "status",
        "counter",
        "extra",
        "control",
        "permission",
        "missing",
        "parent",
        "order",
        "after",
    ],
)
def test_cli_requires_each_page_and_call_even_after_rehash(paired, what):
    s = deepcopy(paired)
    report = s["surface_report"]
    row = report["trials"][0]
    turn = row["rounds"][-1]
    page = turn["reads"][0]["pages"][1]
    if what == "request":
        turn["request"]["choices"].clear()
    if what == "effect":
        report["mode"] = "write"
    if what == "id":
        page["id"] = 1
    if what == "actor":
        page["actor"] = "peer"
    if what == "selected":
        turn["selected"]["path"] = "/extra"
    if what == "origin":
        row["origin"] = "0" * 64
    if what == "status":
        page["status"] = 403
    if what == "counter":
        page["controls"] = [1]
    if what == "extra":
        page["links"].append("/delete")
    if what == "control":
        page["hits"] = [0]
    if what == "permission":
        row["initial"][1]["links"].remove("/inventory")
    if what == "missing":
        turn["reads"][0]["pages"].pop()
    if what == "parent":
        s["actions"].pop()
    if what == "order":
        turn["reads"].reverse()
    if what == "after":
        report["usage"]["calls"].append(dict(report["usage"]["calls"][0]))
    bridge.seal_surface(report)
    with pytest.raises((IndexError, ValueError, KeyError)):
        CLI["verify_surface"](s, s["plan"])


@pytest.mark.parametrize(
    ("private", "tracking", "result"),
    [(True, False, "owner_only"), (False, True, "restricted_observation")],
)
def test_not_visible_or_limited_is_not_verified(
    monkeypatch, tmp_path, private, tracking, result
):
    report = run_trial(monkeypatch, tmp_path, private, tracking)["surface_report"]
    assert report["trials"][0]["state"] == result
