"""Real two-account HTTP/browser integration with synthetic, fixed planning choices."""

import asyncio
import json
import runpy
import threading
from copy import deepcopy
from http.server import ThreadingHTTPServer

import pytest

from yanzhen.acceptanything import account_observation, observations, pilot
from yanzhen.acceptanything.draft_trace import draft_evidence
from yanzhen.verifyagent.schema import digest
from yanzhen.verifyagent.sessions import bind, expire

base = runpy.run_path("tests/test_peer_comparison.py")
cli = base["CLI"]


class App(base["Application"]):
    def do_POST(self):
        if self.path != "/api/books":
            return super().do_POST()
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        actor = self.actor()
        if (
            not actor
            or set(payload) != {"title"}
            or not payload["title"].startswith("qa-")
        ):
            return self.reply("{}", 400)
        item = dict(payload, id=len(self.server.data[actor]) + 1)
        self.server.data[actor].append(item)
        return self.reply(json.dumps(item), 201)


class Actor:
    def __init__(self):
        self.calls = []
        self.max_calls = 0

    async def complete(self, task, msg, schema):
        self.calls.append(msg)
        op = ["create_api", "compare_accounts", "end"][len(self.calls) - 1]
        i = (
            0
            if op == "end"
            else next(int(k) for k, v in msg["choices"].items() if v["kind"] == op)
        )
        return schema(
            goal=1,
            choice=i,
            purpose="核对本人记录",
            state="continue" if i else "observed",
            alternatives=[],
            evidence="查看本人和另一临时成员的记录列表",
            next_requirement="",
            defer=[],
            selections=[],
        )


async def pilot_case(job):
    s = job.state
    p = s["plan"]
    d = p["automation"]["discovery"]
    p["automation"]["environment"]["environment"] = "isolated"
    d.update(
        draft_version=2,
        blueprints=[
            {
                "id": "new",
                "refs": ["r"],
                "flow": {
                    "title": "创建记录",
                    "roles": ["成员"],
                    "steps": ["创建", "同级账号对照"],
                    "preconditions": ["两名成员"],
                    "expected": "核对返回",
                    "counterexample": "其他对象",
                },
            }
        ],
    )
    d["collections"]["probes"] = [
        {"actor": "member", "resource": 1, "observed_collection": True}
    ]
    p["pilot"] = policy = pilot.mandate(d, job.target, detailed=True, pathways=True)
    p["draft_trace_version"] = 2
    s["approval"]["digest"] = s["digest"] = s["peer_result"]["parent"] = digest(p)
    s["pilot"] = j = {
        "parent": s["digest"],
        "steps": [],
        "batches": [],
        "scoped": observations.scoped(s),
        "prior_trials": [],
    }
    assert (
        j["scoped"] == cli["scoped_context"](s, p)
        and j["scoped"][0]["kind"] == "identity_sample"
    )
    bind(job.target, job.sandbox.sessions)
    try:
        agent = pilot.Explorer(
            job.target, d, policy, Actor(), lambda: None, lambda: None
        )
        agent.accounts = account_observation.Reader(job, j)
        await agent.run(j)
        assert len(j["steps"]) == 3, [
            (x.get("status"), x.get("reason"), x.get("action")) for x in j["steps"]
        ]
        assert not any(
            x["kind"] == "compare_accounts" for x in j["steps"][-1]["choices"]
        )
        j["readbacks"] = pilot.summarize(j["steps"])
        return s
    finally:
        expire(job.target.id)


@pytest.fixture(scope="module")
def case():
    with ThreadingHTTPServer(("127.0.0.1", 0), App) as app:
        app.accounts, app.data, app.reads = {}, {}, []
        t = threading.Thread(target=app.serve_forever, daemon=True)
        t.start()
        try:
            s = asyncio.run(base["scenario"](app, pilot_case))
            assert all(k not in json.dumps(s["pilot"]) for k in app.accounts)
            assert sorted(len(x) for x in app.data.values()) == [0, 2]
            assert len(app.reads) == 14
            assert app.reads[-4:] == [
                app.reads[-1],
                app.reads[-2],
                app.reads[-2],
                app.reads[-1],
            ]
            assert app.reads[-1] != app.reads[-2]
            return s
        finally:
            app.shutdown()
            t.join()


def review(s):
    p = s["plan"]
    prior = []
    for step in s["pilot"]["steps"]:
        cli["review_account_read"](s, p, cli["account_sources"](s, p), step, prior)
        prior.append(step)


def test_controlled_members(case):
    s = case
    j = s["pilot"]
    assert j["steps"][1]["after"]["account"]["state"] == "owner_only"
    assert j["steps"][1]["status"] == "executed"
    assert j["batches"][0]["business_attempts"] == 2
    assert account_observation.ACCOUNT_GUIDE in j["instructions"]
    review(s)
    assert draft_evidence(s, s["plan"])["counts"] == {"readback": 1}
    assert draft_evidence(s, s["plan"]) == cli["draft_evidence"](s, s["plan"])


@pytest.mark.parametrize(
    "bad",
    [
        "time",
        "identity",
        "role",
        "count",
        "control",
        "missing",
        "partial",
        "shared",
        "chain",
        "method",
        "status",
        "path",
        "target",
        "parent",
        "replayed",
        "scope",
        "request",
        "source",
        "plan",
        "members",
        "identifier",
        "origin",
        "goal",
        "counts",
        "phase",
        "self",
        "offer",
        "before",
    ],
)
def test_rehashed_counterexamples(case, bad):
    s = deepcopy(case)
    w, step, end = s["pilot"]["steps"]
    rec = step["account_trial"]
    ev = rec["events"]
    opt = step["action"]
    if bad == "time":
        ev[1]["time"] = "2021-01-01T00:00:00+00:00"
    if bad == "identity":
        rec["identity"] = "0" * 64
    if bad == "role":
        ev[0]["actor"] = "peer"
    if bad == "count":
        ev[1]["sample"]["hits"] = True
    if bad == "control":
        ev[0]["sample"]["controls"] = 1
    if bad == "missing":
        ev.pop()
    if bad == "partial":
        ev[0]["sample"]["coverage"]["partial"] = True
    if bad == "shared":
        rec["state"] = "shared"
    if bad == "method":
        ev[2]["method"] = "POST"
    if bad == "status":
        ev[2]["status"] = 403
    if bad == "path":
        ev[0]["path"] = "/other"
    if bad == "target":
        s["plan"]["target"]["id"] = "other"
    if bad == "parent":
        s["peer_result"]["parent"] = "f" * 64
    if bad == "replayed":
        end["choices"].append(opt.copy())
    if bad == "scope":
        s["peer_result"]["state"] = "unavailable"
    if bad == "request":
        step.pop("authorization")
    if bad == "source":
        w["action"]["resource"] = 3
    if bad == "plan":
        s["plan"]["pilot"].pop("peer_read_version")
    if bad == "members":
        step["actor"] = "anonymous"
    if bad == "identifier":
        ev[3]["sample"]["identities"] = ["1" * 64]
    if bad == "origin":
        opt["created"] = 0
    if bad == "goal":
        step["goal"] = "unrelated"
    if bad == "counts":
        step["after"]["counts"] = {"R1": 1}
    if bad == "phase":
        ev[0]["phase"] = "again"
    if bad == "self":
        rec["control"] = w["marker"]
    if bad == "offer":
        step["choices"] = []
    if bad == "before":
        w["status"] = "blocked"
    rec["chain"] = "0" * 64 if bad == "chain" else digest(ev)
    with pytest.raises((ValueError, KeyError, IndexError)):
        review(s)


def test_same_id_only(case):
    t = deepcopy(case["pilot"]["steps"][1]["account_trial"])
    e = t["events"]
    for i in [1, 2]:
        e[i]["sample"] = deepcopy(e[0]["sample"])
    assert account_observation.account_result(e, t["identity"]) == "shared"
    e[2]["sample"]["identities"] = ["a" * 64]
    assert account_observation.account_result(e, t["identity"]) == "peer_mismatch"
    e[2].update(error="Timeout")
    assert account_observation.account_result(e, t["identity"]) == "incomplete"


def test_visible_control_history_and_reviewer_same_projection():
    from yanzhen.acceptanything import agenda

    prior = [
        {
            "actor": "member",
            "status": "executed",
            "before": {"path": "/"},
            "action": {"kind": "home"},
            "choices": [
                {"kind": k}
                for k in (
                    "compare_content",
                    "compare_accounts",
                    "read_api",
                    "compare_json",
                )
            ],
        }
    ]
    assert agenda.seen_pages(prior) == cli["review_seen_pages"](prior)
    assert "compare_accounts" in cli["review_seen_pages"](prior)[0]["offered"]
