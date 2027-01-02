"""HTTP and browser controls for independent readback and replay."""

import asyncio
import contextlib
import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import followup
from yanzhen.acceptanything import followup_proof as proof
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest


@contextlib.contextmanager
def isolated(mode="healthy"):
    marker = "qa-0123456789abcde1"
    record = {"id": 15, "visibility": "PRIVATE", "text": "## " + marker}
    writes = []
    reads = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, value, status=200, html=False):
            self.send_response(status)
            self.send_header(
                "Content-Type", "text/html" if html else "application/json"
            )
            self.end_headers()
            self.wfile.write((value if html else json.dumps(value)).encode())

        def do_GET(self):
            actor = self.headers.get("Authorization")
            if self.path == "/":
                self.reply("<h2>" + marker + "</h2>", html=True)
            elif self.path == "/api/me":
                self.reply(
                    {"id": 1 if actor == "Bearer writer" or mode == "same" else 2}
                )
            elif self.path == "/api/pages":
                reads.append(self.path)
                if mode == "unready" and len(reads) == 1:
                    return self.reply({}, 503)
                if mode == "forbidden":
                    return self.reply({}, 403)
                self.reply([record])
            elif self.path == "/api/pages/15" and actor == "Bearer writer":
                self.reply(record)
            else:
                if mode == "deleted" and self.path == "/api/pages/15":
                    record["text"] = "no longer available"
                self.reply({}, 403)

        def do_PATCH(self):
            writes.append(self.path)
            if mode == "lost":
                self.close_connection = True
                return
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if mode != "stale":
                record.update(data)
            self.reply(record)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = "http://127.0.0.1:" + str(server.server_port)
    MANAGED_ORIGINS.add(origin)
    target = Target(
        name="临时隔离部署",
        base_url=origin + "/",
        environment="test",
        authorized=True,
        identities={"member": {}},
    )
    jars = {"member": sessions.BrowserSession((), bearer="Bearer writer")}
    sessions.bind(target, jars)
    info = {
        "environment": "isolated",
        "snapshot": digest("fixture"),
        "onboarding": {
            "state": "verified",
            "actor": "member",
            "synthetic_subject": digest("writer"),
        },
    }
    goal = "作者在页面中看到新建的标题。仅创建者可以读取私有记录，另一位已登录成员不能读取。编辑保存后重新读取应显示新内容。"
    d = {
        "operations": [
            {"method": k, "path": v}
            for k, v in (
                ("GET", "/api/me"),
                ("GET", "/api/pages"),
                ("POST", "/api/pages"),
                ("GET", "/api/pages/{id}"),
                ("PATCH", "/api/pages/{id}"),
            )
        ],
        "collections": {
            "candidates": [
                {
                    "path": "/api/pages",
                    "pointer": "/body",
                    "options": {"text": {"visibility": "PRIVATE"}},
                }
            ]
        },
        "obligations": [{"id": "criterion", "text": goal}],
        "blueprints": [
            {"id": "original", "refs": ["criterion"], "flow": {"title": goal}}
        ],
    }
    plan = {
        "project": {"source_sha256": info["snapshot"]},
        "target": target.model_dump(),
        "automation": {"discovery": d, "environment": info},
        "pilot": {"sample_format_version": 1},
    }
    plan["object_reuse_version"] = 2
    plan["followup"] = proof.approval(plan)
    step = {
        "method": "POST",
        "goal": "original",
        "marker": marker,
        "payload_digest": digest(record),
        "precondition": {"count": 0},
        "actor": "member",
        "status": "executed",
        "action": {
            "kind": "create_api",
            "resource": 1,
            "field": "text",
            "format": "heading",
            "path": "/api/pages",
        },
    }
    s = {
        "plan": plan,
        "digest": digest(plan),
        "approval": {"digest": digest(plan), "approved": True},
        "pilot": {"steps": [step]},
    }
    job = SimpleNamespace(
        state=s,
        target=target,
        sandbox=SimpleNamespace(info=info, origin=origin, sessions=jars),
        check_lease=lambda: None,
        peer_session=sessions.BrowserSession((), bearer="Bearer reader"),
        gap=lambda *a, **k: None,
    )
    try:
        yield job, writes
    finally:
        sessions.expire(target.id)
        MANAGED_ORIGINS.remove(origin)
        server.shutdown()
        server.server_close()
        thread.join()


async def control(job, item=None):
    item = item or proof.sources(job.state)[0]
    events = []
    path = None
    for act in ("locate", "page", "peer", "change", "read_after"):
        e = {"action": act, "source": item["id"]}
        path, result = await followup.perform(
            job, item, events, e, {}, lambda: None, path
        )
        e.update(result=result, state="observed")
        events.append(e)
    return events


@pytest.mark.parametrize(
    "mode,expected", [("healthy", "observed"), ("stale", "difference")]
)
def test_cross_account_change(mode, expected):
    with isolated(mode) as (job, writes):
        events = asyncio.run(control(job))
        assert proof.classify(events) == expected
        assert writes == ["/api/pages/15"]
        assert events[1]["result"]["visible"] and events[1]["result"]["matched"]
        assert events[2]["result"]["status"] == 403
        assert not proof.options(proof.sources(job.state)[0], events)
        assert not proof.options(
            proof.sources(job.state)[0], [{"state": "blocked", "action": "locate"}]
        )


def test_different_credentials_do_not_prove_different_members():
    with isolated("same") as (job, writes):
        with pytest.raises(ValueError, match="登录成员"):
            asyncio.run(control(job))
        assert not writes


def test_authority_changes_invalidate_work():
    with isolated() as (job, writes):
        assert not proof.sources(dict(job.state, pilot={"steps": []}))
        changed = copy.deepcopy(job.state["plan"])
        changed["automation"]["environment"]["environment"] = "public"
        assert not proof.approval(changed)
        job.state["plan"]["project"]["source_sha256"] = "changed"
        with pytest.raises(ValueError):
            followup.lease(job)
        assert not writes


def test_service_restores_without_changing_goal_or_duplicate_write():
    with isolated("unready") as (job, writes):
        events = []
        token = followup._recoveries.set(events)
        try:
            original = proof.sources(job.state)[0]
            trace = asyncio.run(control(job))
            assert proof.sources(job.state)[0] == original
            assert proof.classify(trace) == "observed"
            assert (
                len(events) == 1
                and events[0]["reason"] == "503"
                and events[0]["status"] == 200
            )
            assert len(writes) == 1
        finally:
            followup._recoveries.reset(token)


def test_unauthorized_read_cannot_recover_by_retry():
    with isolated("forbidden") as (job, writes):
        with pytest.raises(ValueError, match="集合读取失败"):
            asyncio.run(control(job))
        assert not writes


def test_interrupted_dispatch_is_pending_not_reissued():
    from yanzhen.acceptanything.interruption import unresolved

    interrupted = {
        "followup": {
            "tasks": [
                {
                    "turns": [{"state": "returned", "call": 1}],
                    "events": [{"action": "change", "state": "executing", "call": 1}],
                }
            ]
        }
    }
    assert unresolved(interrupted) == ["/followup/tasks/0/events/0"]
    assert proof.classify(interrupted["followup"]["tasks"][0]["events"]) == "unknown"


def test_reuse_is_read_only_and_never_carries_a_verdict():
    with isolated("healthy") as (job, writes):
        p = job.state["plan"]
        p["automation"]["discovery"]["blueprints"].append(
            {"id": "more", "refs": ["criterion"], "flow": {"title": "独立身份的读回"}}
        )
        p["object_reuse_version"] = 1
        p["followup"] = proof.approval(p)
        owner, linked = proof.sources(job.state)
        assert owner["marker"] == linked["marker"] and owner["id"] != linked["id"]
        assert linked["goal"] == "more" and linked["prepared_by"] == "original"
        assert proof.options(linked, []) == ["locate"]
        locate = {
            "action": "locate",
            "state": "observed",
            "result": {"private": True, "matched": True},
        }
        assert proof.options(linked, [locate]) == ["peer"]
        assert not linked["permission"]["edit"]
        assert (
            proof.classify(
                [
                    locate,
                    {
                        "action": "peer",
                        "state": "observed",
                        "result": {"visible": True},
                    },
                ]
            )
            == "difference"
        )
        assert not writes


def test_authentication_uses_stable_comparable_subjects():
    assert followup.identity({"profile": {"id": 7}}) == followup.identity(
        {"user": {"id": "7"}}
    )
    assert followup.principal({"id": 7})[0] != followup.principal({"uid": 7})[0]
    assert followup.identity({"name": "Display name"}) is None


def test_lease_lost_before_planning_archives_each_unexecuted_goal():
    with isolated() as (job, writes):
        s = job.state
        s["plan"]["followup_guard"] = 1
        s["digest"] = s["approval"]["digest"] = digest(s["plan"])
        s["gaps"] = []
        job.gap = lambda key, reason, kind: s["gaps"].append(
            {"source": key, "reason": reason, "kind": kind}
        )
        job.sandbox.sessions["member"] = sessions.BrowserSession(
            (), bearer="Bearer different"
        )
        asyncio.run(followup.run(job, lambda: None))
        proof.replay(s)
        assert not writes and s["followup"]["tasks"][0]["status"] == "unverified"
        s["followup"]["tasks"][0]["status"] = "observed"
        s["followup"]["digest"] = digest(
            {k: v for k, v in s["followup"].items() if k != "digest"}
        )
        with pytest.raises(ValueError):
            proof.replay(s)


def reuse_plan(job):
    s = job.state
    p = s["plan"]
    p["automation"]["discovery"]["blueprints"].append(
        {"id": "another", "refs": ["criterion"], "flow": {"title": "另一成员的视图"}}
    )
    p["object_reuse_version"] = 2
    p["followup"] = proof.approval(p)
    s["digest"] = s["approval"]["digest"] = digest(p)
    return proof.sources(s)


def test_same_object_readers_run_before_any_editor():
    async def exercise():
        with isolated() as (job, writes):
            reader, editor = reuse_plan(job)
            assert reader["prepared_by"] == editor["goal"]
            assert reader["permission"]["edit"] is False
            path, first = await followup.locate(job, reader)
            events = [{"action": "locate", "state": "observed", "result": first}]
            assert proof.options(reader, events) == ["peer"]
            _, peer = await followup.perform(
                job, reader, events, {"action": "peer"}, {}, lambda: None, path
            )
            assert peer["status"] == 403 and peer["owner_rechecked"] == first["value"]
            assert not writes
            steps = await control(job, editor)
            assert steps[-1]["result"]["changed"]
            assert len(writes) == 1
            with pytest.raises(ValueError, match="标记"):
                await followup.locate(job, reader)

    asyncio.run(exercise())


def test_peer_denial_alone_does_not_prove_the_record_still_exists():
    async def exercise():
        with isolated("deleted") as (job, writes):
            reader, _ = reuse_plan(job)
            path, first = await followup.locate(job, reader)
            with pytest.raises(ValueError, match="原记录"):
                await followup.perform(
                    job,
                    reader,
                    [{"action": "locate", "state": "observed", "result": first}],
                    {"action": "peer"},
                    {},
                    lambda: None,
                    path,
                )
            assert not writes

    asyncio.run(exercise())


def test_observation_index_never_promotes_a_partial_goal():
    with isolated() as (job, writes):
        item, other = reuse_plan(job)
        record = {
            "source": item,
            "events": [
                {
                    "action": "locate",
                    "state": "observed",
                    "result": {
                        "matched": True,
                        "value": proof.sample_digest(item),
                        "private": True,
                    },
                }
            ],
        }
        index = proof.observations(job.state, record)
        assert not index["observations"] and index["gaps"] and not index["complete"]
        record["source"] = other
        record["events"].append(
            {"action": "page", "state": "observed", "result": {"matched": True}}
        )
        index = proof.observations(job.state, record)
        assert [r["kind"] for r in index["observations"]] == [
            "created_value",
            "rendered_sample",
        ]
        assert index["complete"] is False and not writes
        assert index["requirement"]["basis"][0]["id"] == "criterion"
        job.state["plan"]["automation"]["discovery"]["obligations"][0]["conflict"] = (
            True
        )
        assert not proof.observations(job.state, record)["requirement"]["basis"]


@pytest.mark.parametrize("v", [0, True, None, 3, 2.0])
def test_reuse_protocol_rejects_unknown_version(v):
    p = {"object_reuse_version": v}
    with isolated() as (job, writes):
        with pytest.raises(ValueError, match="复用协议"):
            proof.approval(dict(job.state["plan"], **p))
        assert not writes
