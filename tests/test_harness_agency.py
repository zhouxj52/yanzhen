"""Replay boundaries on autonomous runs and independent synthetic fixtures."""

import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace as NS
import pytest
from yanzhen.acceptanything import (
    harness_agent as agent,
    harness_coverage as coverage,
    harness_goals as goals,
    harness_planner as planner,
    harness_normalize as normalize,
    harness_proof as proof,
    harness_tools as tools,
    pilot_observations as observations,
)


def test_native_operation_is_bound_to_model_receipt():
    async def invoke(messages, *, timeout, tools):
        assert {t.name for t in tools} == {
            "prepare",
            "lookup",
            "probe",
            "execute",
            "defer",
        }
        return NS(
            content="", tool_calls=[NS(name="lookup", arguments='{"read":"entry"}')]
        )

    t = dict(packet="p", turns=[], attempts=[])
    r = asyncio.run(
        planner.invoke(
            NS(invoke=invoke),
            {"model": "local"},
            t,
            "plan",
            dict(goal_protocol=6, autonomous=True, available_extras=["web"]),
        )
    )
    assert r["status"] == "returned", r
    policy = dict(agent={"version": 2})
    assert proof.environment_images(t, policy, {"image": "initial"}) == {0: "initial"}
    r["answer"] = '{"read":"altered"}'
    with pytest.raises(ValueError):
        proof.environment_images(t, policy, {"image": "initial"})
    for raw in ['{"read":"a","read":"b"}', '{"read":"a","gap":"b"}']:
        with pytest.raises(ValueError):
            agent.extract(NS(tool_calls=[NS(name="lookup", arguments=raw)]), "plan")


def test_environment_binding_and_recovery():
    new = "sha256:" + "a" * 64

    async def go():
        calls = []

        async def thread(fn, root, mode, extras, row):
            calls.append(extras)
            if len(calls) == 1:
                raise RuntimeError("build interrupted")
            await asyncio.sleep(0.002)
            row.update(manifest_sha256="b" * 64)
            return new

        c = NS(root="root", summary={}, job=NS(thread=thread))
        env = agent.Environments(c)
        assert "error" in await env.prepare(["x"])
        v = await asyncio.gather(env.prepare(["x"]), env.prepare(["x"]))
        assert len(calls) == 2 and v[0] == v[1] and v[0]["image"] == new

    asyncio.run(go())
    evidence = dict(
        turn=0,
        snapshot="snapshot",
        image=new,
        manifest="b" * 64,
        started=2,
        finished=3,
        extras=["x"],
    )
    evidence["receipt"] = proof.digest(evidence)
    t = dict(
        turns=[
            dict(
                status="returned", answer='{"extras":["x"]}', finished=1, action="plan"
            ),
            dict(started=4),
        ],
        environments=[evidence],
    )
    policy = dict(agent=dict(extras=["x"], selected=[]))
    plan = dict(image="base", snapshot="snapshot")
    assert proof.environment_images(t, policy, plan) == {0: "base", 1: new}
    for patch in [
        dict(snapshot="wrong"),
        dict(extras=["z"]),
        dict(started=0),
        dict(finished=5),
        dict(image="x"),
    ]:
        d = {**evidence, **patch}
        d.pop("receipt")
        d["receipt"] = proof.digest(d)
        with pytest.raises(ValueError):
            proof.environment_images(dict(t, environments=[d]), policy, plan)


def test_source_feedback_and_safe_envelope():
    msg = agent.line_feedback({"sources": [{}]}, dict(checks=[dict(line=77)]), "wrong")
    assert "77" in msg and "1 至 1" in msg
    for stmt in ["return {'x': value}", "print({'x': value})"]:
        assert normalize.result_expression(stmt) == "{'x': value}"
    for stmt in [
        "print = book\nprint({'x': value})",
        "return value",
        "print({'x': value}, file=f)",
    ]:
        assert normalize.result_expression(stmt) == stmt
    assert coverage.offline_inputs("origin=b'https://example.org'")
    assert not coverage.offline_inputs("origin=b'https://example.org.fake'")
    assert not coverage.offline_inputs("requests.get(b'https://example.org')")


@pytest.mark.parametrize(
    "expr,valid",
    [
        ("r.headers.get('x')", True),
        ("r.headers.get('x','')", False),
        ("r.headers['x']", False),
        ("None", False),
    ],
)
def test_nullable_controls_only_when_explicit(expr, valid):
    spec = dict(
        program="r=client.read()\nv=" + expr + "\n{'key':v}",
        checks=[dict(left="key", op="eq", expected="active", line=1)],
    )
    aim = dict(wrong=dict(key=None))
    assert bool(goals.controls(aim, spec, nullable="lookup")) == valid
    assert goals.controls(aim, spec, nullable=True) == []
    assert not goals.controls(dict(wrong=dict(key="active")), spec, nullable="lookup")


def test_passive_projection_only():
    page = dict(
        id="p",
        packages=["sample"],
        sources=[dict(quote="Read returns the peer key after opening.")],
    )

    def bind(value):
        code = (
            "import sample\nasync def show(peer):\n await peer.open()\n await peer.send("
            + value
            + ")\nresult=sample.read(show)\n{'value':result}"
        )
        return proof.bind(
            dict(
                program=code,
                title="读取键",
                why="比较实际值",
                checks=[dict(line=1, op="eq", left="value", expected=1)],
            ),
            page,
            version=6,
        )

    bind("peer['key']")
    for value in [
        "1",
        "other.key",
        "peer.key+1",
        "peer.compute()",
        "peer.key if flag else 1",
    ]:
        with pytest.raises(ValueError):
            bind(value)


def test_async_call_in_worker_thread_is_observed(tmp_path):
    site = tmp_path / "project"
    site.mkdir()
    (site / "sample.py").write_text("""import threading, asyncio
class Client:
    async def send(self,x):
        self.value=x
def run(callback):
    client=Client()
    t=threading.Thread(target=lambda:asyncio.run(callback(client)))
    t.start()
    t.join()
    return getattr(client,'value',None)
""")
    for i, prefix in enumerate(["await ", ""]):
        code = (
            "import sample\nasync def hook(peer):\n "
            + prefix
            + "peer.send(3)\nr=sample.run(hook)\n{'x':r}"
        )
        driver = tools.DRIVER.replace("/tmp/project", str(site)).replace(
            "/tmp/work", str(tmp_path / f"w{i}")
        )
        r = json.loads(
            subprocess.check_output(
                [sys.executable, "-I", "-c", driver, code, "journey"]
            )
        )
        if prefix:
            assert r.get("value") == {"x": 3}, r
            assert any("Client.send" in e["function"] for e in r["calls"])
        else:
            assert r.get("error") == "UnawaitedCoroutine", r


def test_only_unique_synthetic_entries_leave_browser():
    payload = dict(
        body=[
            dict(name="unknown"),
            dict(
                name="tag",
                email="other",
                createdAt="2026-01-01T08:00:00+08:00",
                updated="2026-01-01",
            ),
            dict(name="dup"),
            dict(name="dup"),
        ]
    )
    args = ("/body", "name", {"a": "tag", "b": "dup"}, {"a": 1, "b": 2})
    assert observations.rows(payload, *args) == [
        dict(slot="a", position=2, times={"createdAt": "2026-01-01T00:00:00+00:00"})
    ]
    assert observations.rows(dict(payload, partial_collection=True), *args) == []


def test_rename_preserves_receiver_and_exact_rule():
    a = {"left": "kind", "expected": "str", "op": "eq", "line": 2}
    b = {**a, "left": "key"}
    orig = "v=f(1)\nkind=type(v).__name__\n{'kind':kind}"
    new = "v=f(1)\n{'key':type(v).__name__}"
    assert goals._same_projection(a, b, orig, new)
    for bad in [dict(b, line=1), dict(b, expected="int"), dict(b, op="ne")]:
        assert not goals._same_projection(a, bad, orig, new)
    for bad in [
        new.replace("1", "2"),
        new.replace("v)", "w)"),
        new.replace("type(v).__name__", "'str'"),
    ]:
        assert not goals._same_projection(a, b, orig, bad)


def test_repeat_requires_exact_actor_and_freshness():
    cmd = dict(kind="read_api", field="body", path="/items", resource=1)
    item = dict(
        action=cmd,
        status="executed",
        actor="author",
        payload_digest="abc",
        http=200,
        api_counts={"R1": 1},
    )
    twice = [item, item]
    assert observations.repeated(twice, "author", cmd)
    assert not observations.repeated(twice, "peer", cmd)
    for items in [
        [item],
        [item, dict(item, payload_digest="changed")],
        [*twice, dict(action={"kind": "create_api"})],
        [*twice, dict(write_unconfirmed=True)],
    ]:
        assert not observations.repeated(items, "author", cmd)


def test_formatted_sample_round_trip():
    from aiohttp import web
    from yanzhen.acceptanything import pilot
    from yanzhen.verifyagent.projects import MANAGED_ORIGINS
    from yanzhen.verifyagent.schema import Target
    from yanzhen.verifyagent.sessions import bind, expire
    import html

    async def run():
        values = []

        async def api(req):
            if req.method == "POST":
                record = await req.json()
                values.append(record)
                return web.json_response(record, status=201)
            return web.json_response(values)

        async def home(req):
            return web.Response(
                text="<main><p><strong>"
                + html.escape(values[0]["body"][2:-2])
                + "</strong></p></main>",
                content_type="text/html",
            )

        app = web.Application()
        app.router.add_route("*", "/entries", api)
        app.router.add_get("/", home)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        base = "http://127.0.0.1:" + str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(base)
        target = Target(
            name="临时隔离部署",
            base_url=base + "/",
            environment="test",
            authorized=True,
            identities={"author": {}},
        )
        bind(target, {"author": {"identity": "synthetic"}})
        discovery = dict(
            obligations=[],
            draft_version=2,
            blueprints=[{"id": "trial"}],
            collections=dict(
                candidates=[
                    dict(
                        path="/entries",
                        pointer="/body",
                        options={"body": {}},
                        created=201,
                    )
                ],
                probes=[dict(actor="author", resource=1, observed_collection=True)],
            ),
        )
        policy = pilot.mandate(discovery, target, detailed=True, pathways=True)
        actor = pilot.Explorer(
            target, discovery, policy, None, lambda: None, lambda: None
        )
        actor.actor = "author"
        try:
            options = actor.options([])
            create = next(x for x in options if x.get("format") == "strong")
            read = next(x for x in options if x["kind"] == "read_api")
            first = {}
            await actor.execute(None, create, first)
            assert values == [{"body": "**" + first["marker"] + "**"}]
            got = {}
            await actor.execute(None, read, got)
            assert got["api_counts"] == {"R1": 1}
            assert got["result_view"] == [dict(slot="R1", position=1, times={})]
            view, _ = await actor.ui_snapshot()
            assert view["counts"] == {"R1": 1}
            assert view["rendered"]["R1"]["emphasis"] is True
            assert "body" not in str(view["rendered"])
            browser = await actor.page()
            await browser.set_content("<main><p>" + first["marker"] + "</p></main>")
            other, _ = await actor.ui_snapshot()
            assert not other["rendered"]["R1"]["emphasis"]
            with pytest.raises(ValueError):
                observations.sample(first["marker"], "raw_input")
        finally:
            await actor.tool.close()
            expire(target.id)
            MANAGED_ORIGINS.discard(base)
            await runner.cleanup()

    asyncio.run(run())


def test_browser_initial_read_needs_witness_and_get_schema(tmp_path):
    from yanzhen.acceptanything.rpc_observation import derive, allowed

    origin = "http://127.0.0.1:52344"
    route = "/example.v2.Settings/GetProfile"
    file = tmp_path / "profile.proto"
    proto = """syntax = "proto3";
    package example.v2;
    service Settings {
      rpc GetProfile(Blank) returns (Result) {
         option (google.api.http) = {get: "/api/me"};
      }
      rpc SetProfile(Blank) returns (Result) {
         option (google.api.http) = {post: "/api/me"};
      }
    }"""
    file.write_text(proto)
    setup = dict(environment=dict(environment="isolated", onboarding=dict(requests={})))
    assert not derive(tmp_path, setup)
    setup["environment"]["onboarding"]["requests"] = {"POST " + route + " 200": 1}
    permit = derive(tmp_path, setup)
    assert list(permit) == [route]
    request = dict(
        url=origin + route,
        method="POST",
        resource_type="fetch",
        redirected_from=None,
        headers={"content-type": "application/proto", "connect-protocol-version": "1"},
        post_data_buffer=b"",
    )
    assert allowed(NS(**request), origin, permit)
    for delta in (
        dict(url=origin + route + "?x"),
        dict(post_data_buffer=b"nonempty"),
        dict(headers=dict(request["headers"], **{"x-method-override": "DELETE"})),
        dict(url=origin + route.replace("/Get", "/Set")),
        dict(redirected_from=object()),
    ):
        assert not allowed(NS(**{**request, **delta}), origin, permit)
    for delta in [
        proto.replace("get:", "post:"),
        proto.replace("option", "//option"),
        proto.replace("returns (Result)", "returns (stream Result)"),
        proto.replace('"/api/me"', '"/api/token"'),
        proto.replace("get:", "post:").replace("post:", '/*get: "/api/me"*/ post:'),
    ]:
        file.write_text(delta)
        assert not derive(tmp_path, setup)


def test_browser_reads_do_not_waive_formal_wait_or_other_requests():
    from yanzhen.verifyagent.executor import ToolExecutor

    page = object()
    activity = {"requests": set(), "at": 0}
    tool = NS(
        inflight={"pending-other-session"},
        page_activity={page: activity},
        ui_checkpoints={},
    )

    async def exercise():
        await ToolExecutor.settle(tool, page, NS(id="pilot", timeout_ms=800))
        with pytest.raises(TimeoutError):
            await ToolExecutor.settle(tool, page, NS(id="formal", timeout_ms=100))
        activity["requests"].add("active-this-page")
        with pytest.raises(TimeoutError):
            await ToolExecutor.settle(tool, page, NS(id="pilot", timeout_ms=100))

    asyncio.run(exercise())


def test_same_projection_does_not_confuse_boolean_with_number():
    p = "result = target()\n{'before':result}"
    q = "result = target()\n{'after':result}"
    a = {"left": "before", "right": {"value": [True]}}
    b = {"left": "after", "right": {"value": [1]}}
    assert not goals._same_projection(a, b, p, q)


def test_version_optional_modifier_requires_untouched_goal_and_receipt():
    import ast
    import hashlib
    from yanzhen.acceptanything.harness_setup import unsupported_option

    first = 'a.run("one", trace=True)\n{"output":a.read()}'
    change = first.replace(", trace=True", "")
    call = ast.parse(first).body[0].value
    event = dict(
        line=call.lineno,
        column=0,
        end_line=call.end_lineno,
        end_column=call.end_col_offset,
        kind="call",
        function="client/api.py:71:Client.run",
        direct=True,
        seq=1,
    )
    proof_hash = hashlib.sha256(
        (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()
    ).hexdigest()
    fail = dict(
        error="ValueError",
        detail="Trace only supported in v 4.0",
        journal=dict(events=[event], sha256=proof_hash, count=1, complete=True),
    )

    def permits(p=change, goal="run one", obs=fail, sig="Client.run(item, trace=...)"):
        return unsupported_option(first, p, obs, sig, goal)

    assert permits()
    assert not permits(goal="run with TRACE")
    assert not permits(p=change.replace("one", "two"))
    assert not permits(p=change.replace("read", "write"))
    assert not permits(obs=dict(fail, value={"output": 0}))
    assert not permits(obs=dict(fail, detail="invalid trace"))
    assert not permits(obs=dict(fail, journal=dict(fail["journal"], sha256="f" * 64)))
    assert not permits(sig="Client.run(item, trace)")


def test_ordered_fields_each_require_provenance():
    from yanzhen.acceptanything.harness_witness import inspect_program

    checks = [dict(left="out", expected=["x", 2], op="eq", line=1)]

    def inspect(expr, fields="name, count = req.parts"):
        program = f"""from localpkg import Result, call
async def handle(req):
    {fields}
    return Result({{'name':name,'count':count}})
r = call(handle)
q = call(handle)
{{'out':{expr}}}"""
        return inspect_program(program, checks, ["localpkg"], advanced=True)

    valid = "[r['name'], r['count']]"
    assert not inspect(valid)
    assert inspect("[r['name'], 2]")
    assert inspect("[r['name'], r['name']]")
    assert inspect("[r['name'], q['count']]")
    assert inspect(valid, "name, count = ['x',2]")
    assert inspect(valid, "name, name = req.parts")
    assert inspect(valid, "name, count = req.parts or ['x',2]")


def test_termination_does_not_create_a_readout():
    from yanzhen.acceptanything.harness_witness import _Program
    import ast

    def relay(body):
        return _Program._passive_forward(
            ast.parse("async def pipe(r):\n " + body).body[0]
        )

    assert relay("await r.accept(); await r.send(r.name); await r.close()")
    assert not relay("await r.accept(); await r.close()")
    assert not relay("await r.send('made up'); await r.close()")
    assert not relay("await r.send(r.name); await r.close(400)")
    assert not relay("await r.send(r.name); await other.close()")


def test_model_uses_original_document_indices_for_every_request():
    checks = agent.definitions("plan", {"1": "x", "2": "b"})["execute"][1]["checks"]
    props = checks["items"]["properties"]
    assert props["line"]["enum"] == [1, 2]
    assert {"eq", "raises", "ne", "once", "length"} <= set(props["op"]["enum"])
    assert checks["uniqueItems"] is True
    assert (
        "enum"
        not in agent.definitions("plan")["execute"][1]["checks"]["items"]["properties"][
            "line"
        ]
    )


def test_literal_after_callback_is_fixed_and_independently_falsifiable():
    from yanzhen.acceptanything import (
        harness_predicates as pred,
        harness_witness as witness,
    )

    code = """from project import Client, Reply
async def handler(req):
    return Reply(b"x" * 100)
c = Client(handler)
first=c.get('/one')
second=c.get('/two')
x=first.headers.get('content-mode')
y=second.headers.get('content-mode')
absent=None
present="active"
{'a':x,'b':y,'c':absent,'d':present}"""
    rules = [
        dict(left="a", op="eq", right="c", line=1),
        dict(left="b", op="eq", right="d", line=1),
    ]
    assert pred.fixed_inputs(code) == {"c": None, "d": "active"}
    assert not witness.inspect_program(code, rules, ["project"], advanced=True)
    assert witness.inspect_program(code, rules[:1], ["project"], advanced=True)
    assert witness.inspect_program(
        code.replace('present="active"', "present=y"), rules, ["project"], advanced=True
    )
    assert witness.inspect_program(
        code.replace("second.headers", "first.headers"),
        rules,
        ["project"],
        advanced=True,
    )
    assert (
        pred.fixed_inputs(
            code.replace("return Reply", "global present\n    return Reply")
        )
        == {}
    )
    wrong = dict(wrong=dict(a="active", b=None))
    spec = dict(program=code, checks=rules)
    assert goals.controls(wrong, spec, nullable="lookup") == [1, 2]
    assert not goals.controls(
        wrong,
        dict(
            spec,
            program=code.replace("absent=None", "absent=x").replace(
                'present="active"', "present=y"
            ),
        ),
        nullable="lookup",
    )


def test_service_imports_all_workflow_entrypoints():
    from yanzhen.acceptanything.api import Fusion
    from yanzhen.acceptanything import workflow

    assert Fusion.__module__.endswith(".api")
    assert callable(workflow.digest)


def test_only_operational_edits_distinguish_retries():
    original = {
        "program": "from pkg import client\nres=client()\n{'a':res.one}",
        "checks": [dict(left="a", op="eq", expected="a", line=2)],
    }
    assert agent.correction_key(original) == agent.correction_key(
        dict(original, why="different", program=original["program"] + " # comment")
    )
    assert agent.correction_key(original) != agent.correction_key(
        dict(original, program=original["program"].replace(".one", ".two"))
    )
    assert agent.correction_key(original) != agent.correction_key(
        dict(original, checks=[dict(left="a", op="eq", expected="a", line=4)])
    )
    hints = agent.retry_advice(original, "right 必须引用观测键", {})
    assert "citations" not in hints
    assert hints["available_output_keys"] == ["a"] and "expected" in hints["binding"]


def test_title_in_between_does_not_renumber_eligible_references():
    sources = {
        "1": "## Storage",
        "2": "Save returns the key.",
        "3": "lookup(key)",
        "4": "On miss, lookup returns None.",
    }
    properties = agent.definitions("plan", sources)["execute"][1]["checks"]["items"]
    assert properties["properties"]["line"]["enum"] == [2, 4]
    assert properties["oneOf"] == [{"required": ["expected"]}, {"required": ["right"]}]


def test_recovered_task_cannot_use_build_image_or_change_snapshot():
    image = "sha256:" + "a" * 64
    requests = [
        dict(extras=["opt"], profile="full"),
        dict(extras=[], profile="runtime"),
    ]
    state = dict(
        turns=[
            dict(
                status="returned",
                action="plan",
                answer=json.dumps(r),
                finished=i * 4 + 1,
                started=i * 4,
            )
            for i, r in enumerate(requests)
        ]
        + [dict(started=8)]
    )
    auth = dict(agent=dict(version=3, extras=["opt"], selected=[]))
    base = dict(image="build-only", strategy="build", snapshot="fixed", journeys=auth)
    attempts = []

    async def thread(fn, root, profile, extras, row):
        attempts.append((profile, extras))
        if profile == "full":
            raise RuntimeError("versions conflict")
        row["manifest_sha256"] = "7" * 64
        return image

    c = NS(root="root", summary={}, job=NS(thread=thread), progress=lambda: None)
    c.environments = agent.Environments(c)

    async def go():
        task = dict(turns=[])
        for i, r in enumerate(requests):
            task["turns"].append(state["turns"][i])
            rec = await agent.provision(c, task, base, r["extras"], [], r["profile"])
            rec.update(started=4 * i + 2, finished=4 * i + 3)
            rec.pop("receipt")
            rec["receipt"] = proof.digest(rec)
        with pytest.raises(ValueError):
            await agent.provision(c, task, base, ["undeclared"], [], "runtime")
        return task["environments"]

    state["environments"] = asyncio.run(go())
    assert attempts == [("full", ["opt"]), ("runtime", [])]
    assert proof.environment_images(state, auth, base) == {0: None, 1: None, 2: image}
    assert base["image"] == "build-only"
    for delta in (
        dict(profile="full"),
        dict(snapshot="wrong"),
        dict(extras=["opt"]),
        dict(finished=9),
        dict(manifest=""),
    ):
        copy = [dict(q) for q in state["environments"]]
        copy[-1].update(delta)
        copy[-1].pop("receipt")
        copy[-1]["receipt"] = proof.digest(copy[-1])
        with pytest.raises(ValueError):
            proof.environment_images(dict(state, environments=copy), auth, base)
    with pytest.raises(ValueError):
        proof.environment_images(
            state, dict(agent=dict(auth["agent"], version=2)), base
        )


def test_replacing_runtime_invalidates_generated_build_files():
    old = agent.harness_snapshot.Volume(
        "yz-read-123",
        "digest",
        bytecode_image="old",
        generated=dict(image="old", text="compiled"),
    )
    assert agent.view(old, "old") == old
    assert agent.view(old, "new").generated is None
    assert not agent.view(old, "new").bytecode_image


def test_clock_resumes_on_a_real_error_transition(monkeypatch):
    from yanzhen.acceptanything import harness_progress

    tick = [1.0]
    monkeypatch.setattr(harness_progress.time, "monotonic", lambda: tick[0])
    progress = harness_progress.Progress()
    tick[0] += 200
    before = dict(error="ImportError")
    assert progress.stalled()
    assert not progress.transition(before, dict(error="ImportError", detail="changed"))
    assert not progress.transition(before, {})
    assert progress.transition(before, dict(value={"seen": 1}))
    assert not progress.stalled()
    tick[0] += 200
    assert not progress.transition(before, dict(value={"seen": 2}))
    assert progress.stalled()


def test_long_inference_does_not_spend_correction_time(monkeypatch):
    from yanzhen.acceptanything import harness_progress

    clock = [100.0]
    monkeypatch.setattr(harness_progress.time, "monotonic", lambda: clock[0])
    monitor = harness_progress.Progress()
    for n in range(3):
        began = clock[0]
        clock[0] += 195
        monitor.inference_finished(began)
        clock[0] += 1
        assert not monitor.stalled() and not monitor.overdue()
    assert monitor.inference == 585
    monitor.request_action = True
    assert monitor.new_blocker(("plan", "invalid key"))
    assert not monitor.request_action
    monitor.request_action = True
    assert not monitor.new_blocker(("plan", "invalid key"))
    assert monitor.request_action
    clock[0] += 181
    assert monitor.overdue() and monitor.stalled()


def test_callback_feedback_uses_syntax_and_no_model_supplied_executable():
    code = "def f(req):\n    global captured\n    captured=f'{req.data}'\n    return Response(captured)\n{'a':answer}"
    hints = agent.retry_advice(
        {"program": code}, "仅可定义空函数或直接读取输入公开字段的回调", {}
    )
    assert {q["kind"] for q in hints["callback_sites"]} == {"Global", "JoinedStr"}
    assert "captured" not in str(hints)


def test_pilot_browser_bursts_do_not_spend_api_requests():
    from aiohttp import web
    from yanzhen.acceptanything import pilot
    from yanzhen.verifyagent.projects import MANAGED_ORIGINS
    from yanzhen.verifyagent.schema import Target

    async def run():
        seen = []

        async def service(req):
            seen.append((req.method, req.path))
            if req.path == "/":
                return web.Response(text="<main>ready</main>", content_type="text/html")
            return web.json_response({"result": "ready"})

        app = web.Application()
        app.router.add_route("*", "/{path:.*}", service)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        base = "http://127.0.0.1:" + str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(base)
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        foreign = next(
            port for _, port in runner.addresses if not base.endswith(":" + str(port))
        )
        target = Target(
            name="隔离轮询", base_url=base + "/", environment="test", authorized=True
        )
        discovery = dict(obligations=[], draft_version=2, blueprints=[{"id": "x"}])
        policy = pilot.mandate(discovery, target, detailed=True, pathways=True)
        actor = pilot.Explorer(
            target, discovery, policy, None, lambda: None, lambda: None
        )
        try:
            page = await actor.page()
            await page.evaluate(
                """async port => {
                await Promise.allSettled(Array.from({length:310},
                    (_,i) => fetch('/poll?t=' + i)))
                await Promise.allSettled([fetch('/write', {method:'POST'}),
                    fetch('http://127.0.0.1:' + port + '/foreign')])
            }""",
                foreign,
            )
            assert all(
                method == "GET" and path in ("/", "/poll") for method, path in seen
            ), set(seen)
            stats = actor.tool.browser_traffic.stats
            assert any("Cross-origin" in msg for msg in actor.tool.blocks)
            assert stats["seen"] >= 312 and stats["saturated"] and stats["paced"]
            assert stats["denied"] > stats["saturated"]
            assert actor.tool.network_budget == 300
            result = await actor.tool.request("anonymous", "GET", "/state")
            assert result["body"] == {"result": "ready"}
            assert actor.tool.network_budget == 299
            await page.evaluate(
                """() => {window.poller = setInterval(() =>
                fetch('/blocked?secret=' + Date.now(),{method:'POST'}).catch(()=>{}),120)}"""
            )
            for _ in range(2):
                view, _ = await actor.snapshot()
                if view.get("browser_error") == "repeated_unapproved_request":
                    break
            assert view["browser_error"] == "repeated_unapproved_request"
            assert "secret" not in str(view) and "blocked" not in str(view)
            assert all(method == "GET" for method, _ in seen)
            await page.evaluate("clearInterval(window.poller)")
            result = await actor.tool.request("anonymous", "GET", "/state")
            assert result["body"] == {"result": "ready"}
            assert actor.tool.network_budget == 298
            j = dict(steps=[])
            await actor.renew_client(j, "timeout")
            assert actor.tool.browser_traffic.stats == stats
            assert actor.tool.network_budget == 298
            await actor.renew_client(j, "batch_boundary", new_batch=True)
            assert not any(actor.tool.browser_traffic.stats.values())
            assert actor.tool.network_budget == 300
            old = dict(policy)
            old.pop("browser_flow_version")
            previous = pilot.Explorer(
                target, discovery, old, None, lambda: None, lambda: None
            )
            assert previous.tool.browser_traffic is None
            await previous.tool.close()
        finally:
            await actor.tool.close()
            MANAGED_ORIGINS.discard(base)
            await runner.cleanup()

    asyncio.run(run())


def test_pilot_browser_counts_are_versioned_and_bounded():
    from pathlib import Path
    import runpy

    review = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )["review_browser_traffic"]
    policy = dict(progress_version=1, browser_flow_version=1)
    page = dict(seen=5, paced=3, saturated=2, denied=2)
    review(policy, {"page": page})
    review({}, {"initial": 300})
    with pytest.raises(ValueError):
        review({}, {"page": page})
    for patch in [dict(paced=4), dict(denied=1), dict(seen=True), dict(denied=-1)]:
        with pytest.raises(ValueError):
            review(policy, {"page": page | patch})


def test_supplemental_references_must_precede_execution_and_replay_exactly():
    def packet(name, module, path, quote):
        return dict(
            id=name,
            topic=module,
            packages=[module],
            documents={"1": path},
            sources=[dict(path=path, line=1, quote=quote, sha256="d" * 64)],
        )

    a = packet("a", "x", "current.md", "Use the provided conversion client.")
    b = packet(
        "b", "x", "errors.md", "Conversion raises InputError if the value is negative."
    )
    c = packet(
        "c", "x", "upgrading.rst", "Conversion raises InputError for older versions."
    )
    d = packet(
        "d", "y", "other.md", "Conversion raises InputError if the value is negative."
    )
    packets = {p["id"]: p for p in [a, b, c, d]}
    query = "conversion InputError"
    refs = proof.reference_search(a, packets.values(), query)
    assert refs == [dict(packet="b", line=1)]
    task = dict(
        turns=[
            dict(status="returned", action="plan", answer=json.dumps({"read": query}))
        ],
        attempts=[dict(turn=1)],
        diagnostics=[dict(turn=0, query=query, extra_sources=refs)],
    )
    options = dict(version=3, reference_search=1)
    found = proof.reference_view(task, a, packets, options)
    assert found["sources"] == a["sources"] + b["sources"]
    assert found["documents"] == {"1": "current.md", "2": "errors.md"}
    assert not proof.reference_search(found, packets.values(), query)
    assert len(a["sources"]) == 1
    for alt in (
        dict(attempts=[dict(turn=0)]),
        dict(diagnostics=task["diagnostics"] * 2),
        dict(
            diagnostics=[
                dict(turn=0, query=query, extra_sources=[dict(packet="d", line=1)])
            ]
        ),
    ):
        with pytest.raises(ValueError):
            proof.reference_view(task | alt, a, packets, options)
    with pytest.raises(ValueError):
        proof.reference_view(task, a, packets, {})


def test_switch_rebuilds_metadata_per_image_or_returns_a_recoverable_error(monkeypatch):
    from yanzhen.acceptanything import harness_build
    import hashlib

    for_vol = agent.harness_snapshot.Volume(
        "yz-read-" + "a" * 32, "b" * 64, "initial", {"image": "initial"}
    )
    calls = []

    def make(root, image, view):
        assert not view.generated and not view.bytecode_image
        calls.append(image)
        if len(calls) == 1:
            raise ValueError("missing build tools")
        text = "VERSION='2'"
        return dict(
            image=image,
            path="src/entry/version.py",
            module="entry.version",
            text=text,
            sha256=hashlib.sha256(text.encode()).hexdigest(),
        )

    def prepare(root, profile, extras, row):
        row["manifest_sha256"] = "a" * 64
        return "sha256:" + "3" * 64

    async def worker(fn, *args):
        return fn(*args)

    monkeypatch.setattr(agent.harness_env, "prepare", prepare)
    monkeypatch.setattr(harness_build, "generate", make)

    async def run():
        env = agent.Environments(
            NS(root="p", summary={}, job=NS(thread=worker), probe_source=for_vol)
        )
        r = await env.prepare(["full"])
        assert "error" in r and "image" not in r
        s = await env.prepare(["full"])
        assert len(calls) == 2 and "text" not in s["generated"]
        assert env.source(s["image"]).generated["image"] == s["image"]
        assert env.source("initial") == for_vol
        assert await env.prepare(["full"]) == s and len(calls) == 2

    asyncio.run(run())


def test_history_only_exclusion_does_not_get_retried_as_a_current_requirement(
    monkeypatch,
):
    from yanzhen.acceptanything import harness_journeys as jobs

    page = dict(
        id="packet",
        focus="",
        topic="sample",
        packages=["some"],
        usage=[],
        sources=[
            dict(path="upgrading.rst", quote="Legacy call returns green."),
            dict(path="history.md", quote="Legacy call returns blue."),
        ],
        history_sources=[1, 2],
    )
    t = jobs.work(page)
    c = NS(
        job=NS(state=dict(journeys=dict(version=6))), config={}, progress=lambda: None
    )

    async def respond(model, config, task, action, data):
        assert data.get("decompose") and data["eligible_source_numbers"] == []
        row = dict(
            status="returned",
            purpose="decomposition",
            action=action,
            answer=json.dumps(
                dict(primary=None, also=[], excluded=[dict(line=1, reason="旧版约定")]),
                ensure_ascii=False,
            ),
        )
        task["turns"].append(row)
        return row

    monkeypatch.setattr(planner, "invoke", respond)
    policy = dict(
        journeys=dict(agent=dict(version=3, reference_search=1, extras=[], selected=[]))
    )
    asyncio.run(jobs.handle(c, None, t, page, policy, set(), set()))
    jobs.finish(t, 6, page)
    assert len(t["turns"]) == 1 and t["verdict"] == "blocked" and "旧版约定" in t["gap"]


def test_negative_input_is_not_a_withdrawal_of_basis():
    program = """import sample
class Payload(sample.Form):
    name=sample.Name()
form=Payload()
form.submit({'name':'abc','other':'z'})
{'outcome':'returned'}"""
    spec = dict(
        program=program, protocol=6, basis_version=1, checks=[dict(op="raises")]
    )
    statement = "输入字典包含模型中未定义的键 'other'，操作按约定拒绝。"

    def evaluate(text, other=spec):
        return proof.withdrawn_basis(dict(spec=other), dict(reason=text))

    assert not evaluate(statement)
    assert evaluate(statement, dict(spec, basis_version=None))
    assert evaluate(statement.replace("other", "name"))
    assert evaluate(statement.replace("other", "absent"))
    assert evaluate("文档未定义的键 'other'。")
    assert evaluate(statement + " 文档未规定这种输入下的结果。")
    assert evaluate(statement, dict(spec, checks=[dict(op="eq")]))


def test_conflicting_literal_expectations_are_returned_before_dispatch():
    packet = dict(
        id="abc",
        packages=["sample"],
        basis_version=1,
        sources=[
            dict(
                quote="read returns a dictionary with value equal to 1 and rank equal to 2."
            )
        ],
    )
    question = dict(
        title="业务字段回读",
        why="核对输入字段的实际结果",
        program="import sample\nx=sample.read()\n{'result':x}",
        checks=[
            dict(
                line=1, left="result", op="eq", field="value", format="json", expected=i
            )
            for i in (1, 2)
        ],
    )
    with pytest.raises(ValueError, match="同一个结果字段"):
        proof.bind(question, packet, version=6)
    question["checks"][1]["field"] = "rank"
    assert proof.bind(question, packet, version=6)["basis_version"] == 1


def test_denial_loop_is_per_page_and_not_a_startup_burst():
    from yanzhen.verifyagent.executor import BrowserTraffic

    page = {}
    other = {}
    traffic = BrowserTraffic()
    for i in range(200):
        traffic.rejection(page, NS(method="POST", url="/same?session=secret"), 0.01)
        traffic.rejection(other, NS(method="POST", url=f"/{i}"), i / 20)
    assert not traffic.repeating(page, 0.4)
    assert not traffic.repeating(other, 10)
    for i in range(16):
        traffic.rejection(page, NS(method="POST", url=f"/same?session={i}"), 11 + i / 5)
    assert traffic.repeating(page, 14)
    assert not traffic.repeating(other, 14)
    assert not traffic.repeating(page, 15)
    assert "same" not in str(page) and "secret" not in str(page)


def test_compaction_remembers_missing_entries_until_new_execution():
    from yanzhen.acceptanything.harness_progress import Progress

    def obs(member, op="activate"):
        return dict(
            error="AttributeError",
            detail=f"'Client' object has no attribute '{member}'",
            calls=[dict(function=op)],
        )

    p = Progress()
    assert p.observe("client.open()", obs("open"))
    assert not p.observe("client.load()", obs("load"))
    assert p.request_action and p.no_entry_progress
    assert p.observe("client.find()", obs("find", "select"))
    assert not p.no_entry_progress
    records = [
        dict(image="one", observed=obs("old")),
        dict(image="two", observed=obs("open")),
        dict(image="two", observed=obs("load")),
    ]
    data = dict(
        attempt_history=["x" * 4000] * 12,
        missing_members=proof.missing_members(records, "two"),
    )
    trimmed = agent.compact(data)
    assert trimmed["missing_members"] == {"Client": ["load", "open"]}
    assert len(trimmed["attempt_history"]) < 12
    records.append(dict(image="two", observed={"value": {}}))
    assert not proof.missing_members(records, "two")
    assert p.observe("client.run()", {"value": 1})
    assert not p.missing_at
    assert p.observe("client.start()", obs("start"))
    assert not p.observe("client.open()", obs("open"))


def test_fault_fixture_requires_observed_same_project_call(tmp_path):
    from yanzhen.acceptanything import harness_witness as verify

    site = tmp_path / "project"
    site.mkdir()
    (site / "service.py").write_text("""
from types import SimpleNamespace
def request(cb, use=True):
    if use:
        try:
            cb(object())
        except RuntimeError:
            return SimpleNamespace(status_code=500)
    return SimpleNamespace(status_code=500)
""")
    code = """import service
def boom(request):
    raise RuntimeError()
r = service.request(boom)
{'status': r.status_code}"""
    checks = [dict(left="status", op="eq", expected=500)]

    def inspect(text):
        return verify.inspect_program(text, checks, ["service"], advanced=True)

    def run(text, index):
        driver = tools.DRIVER.replace("/tmp/project", str(site)).replace(
            "/tmp/work", str(tmp_path / f"w{index}")
        )
        obs = json.loads(
            subprocess.check_output(
                [sys.executable, "-I", "-c", driver, text, "journey"]
            )
        )
        assert obs.get("value") == {"status": 500}, obs
        tools._checked_journal(obs["journal"], text)
        return verify.witness(text, checks, ["service"], obs, advanced=True)

    assert not inspect(code)
    assert not run(code, 1)
    assert run(code.replace("request(boom)", "request(boom, False)"), 2)
    assert run(
        code.replace(
            "r = service.request(boom)",
            "service.request(boom)\nr = service.request(boom, False)",
        ),
        3,
    )
    assert inspect(code.replace("RuntimeError()", "RuntimeError('answer')"))
    assert inspect(code.replace("raise RuntimeError()", "return 500"))
    assert inspect(code.replace("r.status_code", "r.body"))
    assert inspect(code.replace("def boom", "@service.route\ndef boom"))


def test_response_flags_keep_only_observed_independent_names(tmp_path):
    from yanzhen.acceptanything import harness_witness as verify

    site = tmp_path / "project"
    site.mkdir()
    (site / "siteapp.py").write_text("""
class Response: pass
def call(n):
    data = [
        'k=private; Path=/personal; SecUre; HttpOnly; SameSite=Strict',
        'k=Secure; Domain=private',
        'k=private; Secure; Secure',
        'k=private, other=abc; Secure',
        'k=private; Secure=no'
    ]
    obj=Response()
    obj.headers = {'Set-Cookie':data[n]} if n<len(data) else {}
    return obj
""")
    for n in range(6):
        text = f"import siteapp\nr=siteapp.call({n})\n{{'flags':response_flags(r)}}"
        checks = [dict(left="flags", op="contains", expected="Secure", line=1)]
        assert not verify.inspect_program(text, checks, ["siteapp"], advanced=True)
        driver = tools.DRIVER.replace("/tmp/project", str(site)).replace(
            "/tmp/work", str(tmp_path / f"observed{n}")
        )
        wire = subprocess.check_output(
            [sys.executable, "-I", "-c", driver, text, "journey"]
        )
        assert b"private" not in wire and b"personal" not in wire
        obs = json.loads(wire)
        if n >= 2:
            assert obs.get("error") == "ValueError" and "value" not in obs
            continue
        tools._checked_journal(obs["journal"], text)
        assert not verify.witness(text, checks, ["siteapp"], obs, advanced=True), obs
        assert obs["value"]["flags"] == (
            ["Domain"] if n else ["HttpOnly", "Path", "SameSite", "Secure"]
        )
        obs["value"]["flags"] = ["Secure"]
        assert verify.witness(text, checks, ["siteapp"], obs, advanced=True)
    assert verify.inspect_program(
        text.replace("response_flags(r)", "response_flags({'a':1})"),
        checks,
        ["siteapp"],
        advanced=True,
    )


def test_request_receipt_checks_feedback_and_only_current_tools():
    async def reply(messages, *, timeout, tools):
        return NS(
            content="", tool_calls=[NS(name="lookup", arguments='{"read":"entry"}')]
        )

    t = dict(packet="p", turns=[], attempts=[])

    def ask(**values):
        return asyncio.run(
            planner.invoke(
                NS(invoke=reply),
                {"model": "local"},
                t,
                "plan",
                dict(goal_protocol=6, autonomous=True, **values),
            )
        )

    r = ask()
    assert r["context_receipt"]["history"] == []
    t["probes"] = [
        {
            "image": "image",
            "turn": 0,
            "observed": {
                "error": "AttributeError",
                "detail": "'Client' object has no attribute 'post'",
            },
        }
    ]
    two = ask(attempt_history=[{"step": 0}], missing_members={"Client": ["post"]})
    assert two["context_receipt"]["history"] == [0]
    policy = {"agent": {"version": 3}}
    assert proof.environment_images(t, policy, {"image": "image"}) == {
        0: "image",
        1: "image",
    }
    two["context_receipt"]["missing_members"] = {}
    with pytest.raises(ValueError, match="未将"):
        proof.environment_images(t, policy, {"image": "image"})
    assert ask(conclude=True)["status"] == "invalid"


def test_callback_adjacent_dictionary_only():
    prefix = "import service\ndef stub(x):\n    pass\n"
    suffix = "r = service.run(stub)\nresult = {'x':r}\nresult"
    assert normalize.result_expression(prefix + suffix).endswith("{'x': r}")
    for body in (
        "result=1\n" + suffix,
        suffix.replace("'x':r", "'x':result"),
        suffix.replace("\nresult", "\nresult") + ".get('x')",
    ):
        assert normalize.result_expression(prefix + body) == prefix + body


def test_public_read_never_inherits_writer_identity_or_offers_creation():
    from aiohttp import web
    from yanzhen.acceptanything import business_plan, collections_api, pilot
    from yanzhen.verifyagent import sessions
    from yanzhen.verifyagent.projects import MANAGED_ORIGINS
    from yanzhen.verifyagent.schema import Target

    async def exercise():
        seen = []

        async def service(request):
            seen.append(
                (
                    request.method,
                    request.path,
                    request.headers.get("Cookie"),
                    request.headers.get("Authorization"),
                )
            )
            if request.path.endswith("denied"):
                return web.json_response({}, status=403)
            if request.path.endswith("partial"):
                return web.json_response({"items": []}, status=206)
            return web.json_response({"items": [{"body": "not-in-archive"}]})

        app = web.Application()
        app.router.add_route("*", "/{path:.*}", service)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        base = "http://127.0.0.1:" + str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(base)
        target = Target(
            name="隔离身份",
            base_url=base + "/",
            identities={"member": {}},
            environment="test",
            authorized=True,
        )
        sessions.bind(target, {"member": {"id": "writer"}})
        option = dict(
            path="/api/items", options={"body": {}}, pointer="/body/items", created=201
        )
        try:
            public = await collections_api.public_observation(target, option, 1)
            assert public.get("observed_collection") and "not-in-archive" not in str(
                public
            )
            for route in ["/api/denied", "/api/partial"]:
                failed = await collections_api.public_observation(
                    target, dict(option, path=route), 1
                )
                assert not failed.get("observed_collection")
            discovery = dict(
                blueprints=[{"id": "x"}],
                obligations=[],
                draft_version=2,
                collections=dict(
                    probes=[
                        dict(actor="member", resource=1, observed_collection=True),
                        public,
                    ],
                    candidates=[option],
                ),
            )
            policy = pilot.mandate(discovery, target, detailed=True, pathways=True)
            assert (
                "匿名"
                in business_plan.available_collections(policy, discovery)[1][
                    "attempt_only"
                ]
            )
            explorer = pilot.Explorer(
                target, discovery, policy, None, lambda: None, lambda: None
            )
            try:
                explorer.reader = None
                create = next(
                    q for q in explorer.options([]) if q["kind"] == "create_api"
                )
                explorer.actor = "anonymous"
                guest = explorer.options([])
                assert not any(q["kind"] == "create_api" for q in guest)
                with pytest.raises(ValueError, match="匿名"):
                    await explorer.execute(None, create, {})
                row = {}
                await explorer.execute(
                    None, next(q for q in guest if q["kind"] == "read_api"), row
                )
                assert row["http"] == 200 and row["method"] == "GET"
                assert len(seen) == 4 and all(
                    m == "GET" and not cookies and not authorization
                    for m, _, cookies, authorization in seen
                )
            finally:
                await explorer.tool.close()
        finally:
            sessions.expire(target.id)
            MANAGED_ORIGINS.discard(base)
            await runner.cleanup()

    asyncio.run(exercise())


def test_interpreter_is_bound_to_environment_recipe_and_model_request():
    assert agent.harness_env.compatible_runtimes(">=3.14,<3.15") == ["3.14"]
    assert not agent.harness_env.compatible_runtimes("==3.12.7")
    assert not agent.harness_env.compatible_runtimes("unparseable")
    calls = []

    async def build(fn, root, profile, extras, row):
        python = row["requested_python"]
        calls.append(python)
        row.update(python=python, manifest_sha256="a" * 64, recipe_sha256="b" * 64)
        return "sha256:" + ("3" if python == "3.13" else "4") * 64

    auth = dict(
        agent=dict(version=3, extras=[], selected=[], runtimes=["3.13", "3.14"])
    )
    base = dict(journeys=auth, image="base", snapshot="frozen")
    c = NS(root="r", summary={}, job=NS(thread=build), progress=lambda: None)
    c.environments = agent.Environments(c)
    task = dict(turns=[])

    async def go():
        for i, v in enumerate(auth["agent"]["runtimes"]):
            task["turns"].append(
                dict(
                    status="returned",
                    action="repair",
                    started=i * 4,
                    finished=i * 4 + 1,
                    answer=json.dumps(dict(profile="runtime", extras=[], python=v)),
                )
            )
            item = await agent.provision(c, task, base, [], [], "runtime", v)
            item.update(started=i * 4 + 2, finished=i * 4 + 3)
            item.pop("receipt")
            item["receipt"] = proof.digest(item)
        task["turns"].append(dict(started=8))
        with pytest.raises(ValueError):
            await agent.provision(c, task, base, [], [], "runtime", "3.12")

    asyncio.run(go())
    assert calls == ["3.13", "3.14"]
    assert proof.environment_images(task, auth, base) == {
        0: "base",
        1: "sha256:" + "3" * 64,
        2: "sha256:" + "4" * 64,
    }
    entry = task["environments"][-1]
    entry.pop("receipt")
    entry.pop("runtime_recipe")
    entry["receipt"] = proof.digest(entry)
    with pytest.raises(ValueError):
        proof.environment_images(task, auth, base)


def test_runtime_helper_is_accepted_through_the_formal_planner():
    from yanzhen.acceptanything import harness_journeys as journeys

    page = dict(
        id="packet",
        basis_version=1,
        inputs=[],
        packages=["service"],
        sources=[dict(quote="A protected response includes the Secure flag.")],
    )
    original = dict(
        title="属性",
        why="检查响应",
        program="import service\nr=service.call()\n{'flags':response_flags(r)}",
        checks=[dict(left="flags", op="contains", line=1, expected="Secure")],
    )
    assert journeys.design(original, page, version=6)["checks"] == original["checks"]
    with pytest.raises(ValueError):
        journeys.design(
            dict(
                original,
                program=original["program"].replace(
                    "response_flags(r)", 'r.headers.get("Set-Cookie")'
                ),
            ),
            page,
            version=6,
        )


def test_empty_dependency_list_is_a_verifiable_declaration(tmp_path):
    from yanzhen.acceptanything import python_package

    p = tmp_path / "pyproject.toml"
    base = '[project]\nname="example"\nversion="1.0"\nrequires-python=">=3.11"\n'
    p.write_text(base + "dependencies=[]\n")
    pkg = python_package.resolve(tmp_path, runtime=True)
    assert pkg.manifest == b""
    assert pkg.receipt()["distributions"] == 0
    assert b"pytest" in python_package.resolve(tmp_path).manifest
    for text in (
        "",
        'dependencies=[]\ndynamic=["dependencies"]\n',
        'dependencies="invalid"\n',
    ):
        p.write_text(base + text)
        with pytest.raises(ValueError):
            python_package.resolve(tmp_path, runtime=True)


def test_deferred_project_type_is_input_only():
    from yanzhen.acceptanything import harness_witness as witness

    code = """from service import Base, Field
class Child(Base):
    name = Field()
class Parent(Base):
    nested = Field(lambda: Child())
out = Parent().dump({"name":"input"})
{'x':out['x']}"""
    rule = [dict(left="x", op="eq", expected=1, line=1)]

    def inspect(src):
        return witness.inspect_program(src, rule, ["service"], advanced=True)

    assert not inspect(code)
    for alt in ("Field()", "Child(1)", "Child().run()", "1", "unknown()"):
        assert inspect(code.replace("Child()", alt))
    assert inspect(code.replace("out =", "Child = Field\nout ="))
    assert inspect(code.replace("out =", "from service import Field as Child\nout ="))


def test_response_flags_observe_server_generated_attributes_with_callback():
    from yanzhen.acceptanything import harness_witness as witness

    code = """from service import Response, Client
def endpoint(request):
    request.session["key"]="sample"
    return Response("ok")
client=Client(endpoint)
r=client.get("/")
{'flags':response_flags(r)}"""
    rule = [dict(left="flags", op="contains", expected="Secure", line=1)]

    def inspect(src):
        return witness.inspect_program(src, rule, ["service"], advanced=True)

    assert not inspect(code)
    assert inspect("from service import response_flags\n" + code)
    assert inspect(code.replace('"ok"', '"Secure"'))
    assert inspect(
        code.replace(
            'Response("ok")', 'Response("ok", headers={"Set-Cookie":"key=1; Secure"})'
        )
    )


def test_coverage_reviewer_receives_readings_without_verdict_for_new_protocol():
    record = dict(
        original=dict(aim=dict(when="read", then="state", risk="wrong", wrong={"v": 2}))
    )
    last = dict(
        spec=dict(program="import pkg\nr=pkg.read()\n{'v':r}", sources=[], checks=[]),
        evaluation=dict(rows=[dict(actual=2, verdict="fail")]),
        observed={},
    )
    old = goals.alignment_input(record, last)
    assert (
        goals.alignment_instruction(old) == goals.ALIGNMENT
        and old["readings"][0]["match"] == "fail"
    )
    last["spec"]["basis_version"] = 1
    data = goals.alignment_input(record, last)
    assert not {"readings", "error"}.intersection(data)
    last["evaluation"]["rows"][0].update(actual=1, verdict="pass")
    last["observed"]["error"] = "something else"
    assert goals.alignment_input(record, last) == data
    assert goals.alignment_instruction(data) != goals.ALIGNMENT


def test_probe_and_execution_refuse_identical_raw_response_reads():
    import ast

    programs = [
        "import sample\nx=sample.request()\n{'v':x.headers['Set-Cookie']}",
        "import sample\nx=sample.request()\n{'v':x.headers.get('set-cookie')}",
        "from sample import response_flags as reader\nr=sample.request()\n{'v':reader(r)}",
    ]
    for program in programs:
        with pytest.raises(ValueError, match="response_flags"):
            proof.validate_readouts(ast.parse(program).body)
        with pytest.raises(ValueError, match="response_flags"):
            tools.observe(None, "sha256:" + "a" * 64, program, "journey")
    proof.validate_readouts(
        ast.parse("import sample\nr=sample.request()\n{'v':response_flags(r)}").body
    )
    proof.validate_readouts(
        ast.parse("import sample\nr=sample.inspect('Set-Cookie')\n{'v':r}").body
    )


def test_lookup_after_tool_error_preserves_reason_under_document_pressure():
    turns = [
        dict(action="plan", status="returned", answer=json.dumps(q))
        for q in [
            dict(program="sample.call()"),
            dict(read="sample"),
            dict(read="alias"),
        ]
    ]
    t = dict(
        turns=turns,
        diagnostics=[
            dict(turn=0, reason="wrong name"),
            dict(turn=0, intervention="act", reason="no progress"),
        ],
    )
    payload = dict(
        attempt_history=agent.history(t),
        sources={"1": "x" * 30000},
        usage=["a" * 5000, "b" * 5000],
    )
    compact = agent.compact(payload)
    assert compact["attempt_history"][0]["rejected"] == "wrong name"
    assert compact["attempt_history"][-1]["step"] == 2
    assert compact["sources"] == payload["sources"]


def test_fault_is_bound_across_context_dispatch_without_trusting_another_thread(
    tmp_path,
):
    from yanzhen.acceptanything import harness_witness as witness

    root = tmp_path / "project"
    root.mkdir()
    (root / "package.py").write_text("""
import contextvars
import threading
from types import SimpleNamespace
def request(handler, propagate=True):
    def worker():
        try:
            handler(object())
        except RuntimeError:
            pass
    context=contextvars.copy_context() if propagate else contextvars.Context()
    thread=threading.Thread(target=context.run,args=(worker,))
    thread.start()
    thread.join()
    return SimpleNamespace(status_code=503,headers={'X-Check':'yes'})
""")
    code = """import package
def handler(request):
    raise RuntimeError()
r = package.request(handler)
{'status':r.status_code,'header':r.headers.get("X-Check")}"""
    checks = [
        dict(left="status", op="eq", expected=503),
        dict(left="header", op="eq", expected="yes"),
    ]
    for n, text in enumerate(
        (code, code.replace("request(handler)", "request(handler,False)"))
    ):
        driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
            "/tmp/work", str(tmp_path / f"w{n}")
        )
        observed = json.loads(
            subprocess.check_output(
                [sys.executable, "-I", "-c", driver, text, "journey"]
            )
        )
        errors = witness.witness(text, checks, ["package"], observed, advanced=True)
        assert bool(errors) == bool(n), errors
    assert witness.inspect_program(code, checks[1:], ["package"], advanced=True)
    unrelated = code.replace(
        "r = package.request(handler)",
        "r = package.request(handler)\nz=package.request(handler)",
    ).replace("r.headers", "z.headers")
    assert witness.inspect_program(unrelated, checks, ["package"], advanced=True)


def test_reprojection_requires_every_field_and_the_original_counterexample():
    before = """def send(item):
    region,code=item.pair
    return Response(f"{region}/{code}")
value=service.read(send)
{"raw":value}"""
    after = """def send(item):
    return Response({'zone':item.pair.region,'id':item.pair.code})
value=service.read(send)
{"zone":value['zone'],"id":value['id']}"""
    old = dict(
        rule=dict(left="raw", line=2, op="eq", expected="asia/19"), program=before
    )
    checks = [
        dict(left="zone", line=2, op="eq", expected="asia"),
        dict(left="id", line=2, op="eq", expected=19),
    ]

    def compare(
        rules,
        negative="west/2",
        src=after,
        text="region asia and code 19",
        definition=old,
    ):
        return goals.preserved_parts(
            definition,
            dict(checks=rules, program=src),
            dict(wrong=dict(raw=negative)),
            text,
        )

    ok = compare(checks)
    assert ok["negative"] == dict(zone="west", id=2)
    assert not compare(checks, src=after.replace("read(send)", "write(send)"))
    assert not compare(checks, src=after.replace("read(send)", "read()"))
    assert not compare(checks, src=after.replace("read(send)", "read(send, 1)"))
    assert not compare(checks[1:])
    assert not compare([checks[0], dict(checks[1], expected=True)])
    assert not compare([checks[0], dict(checks[1], line=1)])
    assert not compare(checks, src=after.replace("pair.code", "other.code"))
    assert not compare(checks, negative="west")
    assert not compare(checks, negative="asia/2")
    assert not compare(checks, text="region asia and code unspecified")
    assert not compare(
        checks,
        definition=dict(old, program=before.replace("region}/{code", "code}/{region")),
    )


def test_attribute_name_projection_does_not_allow_value_changes():
    prefix = "import api\nr=api.send()\n"
    old = dict(
        program=prefix + "{'raw':r.headers['Set-Cookie']}",
        rule=dict(left="raw", line=1, op="not_contains", expected="Max-Age"),
    )
    new = dict(
        program=prefix + "{'properties':response_flags(r)}",
        checks=[dict(old["rule"], left="properties")],
    )
    target = dict(wrong={"raw": "id=; Max-Age=10; Path=/"})
    assert goals.preserved_parts(old, new, target, "")["negative"] == {
        "properties": ["Max-Age"]
    }
    assert not goals.preserved_parts(
        old, dict(new, program=new["program"].replace("send", "drop")), target, ""
    )
    assert not goals.preserved_parts(
        old, dict(new, checks=[dict(new["checks"][0], op="contains")]), target, ""
    )
    assert not goals.preserved_parts(old, new, dict(wrong={"raw": "id=Max-Age"}), "")


def test_incomplete_links_are_repairable_without_overturning_explicit_refusal():
    record = dict(
        original=dict(
            aim=dict(when="send", then="reply", wrong=dict(ok=0), risk="empty")
        ),
        gaps=[],
        status="checked",
    )
    spec = dict(
        program='import app\nr=app.send()\n{"x":r.x,"y":r.y}',
        basis_version=1,
        projection_version=1,
        checks=[dict(left="x"), dict(left="y")],
        sources=[],
    )
    last = dict(spec=spec, evaluation={}, observed=dict(calls=[dict(caller=2)]))

    def answer(n, missing=None, operation=2):
        data = dict(
            complete=not missing,
            links=[dict(check=n, operation=operation, effect="output")],
            missing=missing or [],
        )
        return dict(answer=json.dumps(data), status="returned", receipt=str(n))

    def supplement(first):
        return goals.clarification(record, last, first, proof.decode)

    assert supplement(answer(1))["unlinked"] == [2]
    assert not supplement(answer(1, ["missing operation"]))
    assert not supplement(answer(8))
    assert not supplement(dict(answer(1), status="unknown"))
    assert not supplement(dict(answer(1), answer="broken"))

    def checked(second):
        return goals.apply_alignment(record, last, answer(1), proof.decode, second)[
            "alignment"
        ]["checked"]

    assert checked(answer(2))
    for bad in [
        None,
        answer(1),
        answer(3),
        answer(2, operation=1),
        answer(2, missing=["not observed"]),
    ]:
        assert not checked(bad)


def test_rejected_attempt_reports_all_missing_sources_and_operation_error():
    page = dict(
        packages=["api"],
        sources=[dict(quote="The response contains two independent labels.")],
    )
    plan = dict(
        program="import api\nr=api.submit()\n{'a':'self','b':r.other}",
        checks=[
            dict(line=1, op="eq", left="a", expected="absent"),
            dict(line=1, op="eq", left="b", expected="unknown"),
        ],
    )
    prior = json.dumps(plan)
    advice = agent.retry_advice(plan, "缺少原文依据", page)["preflight"]
    assert [n["check"] for n in advice["checks"]] == [1, 2]
    assert advice["program"] and "a" in advice["program"][0]
    assert prior == json.dumps(plan)
    with pytest.raises(ValueError, match="缺少原文依据"):
        proof.bind(dict(plan, title="send", why="observe"), page, version=6)


def test_advice_distinguishes_invalid_keys_and_unsupported_citations():
    page = dict(packages=["api"], sources=[dict(quote="# Result")])
    plan = dict(
        program="import api\nr=api.send()\n{'x':r.status}",
        checks=[
            dict(line=1, op="eq", left="y", expected=0),
            dict(line=2, op="eq", left="x", expected=0),
            dict(line=1, op="eq", left="x", expected=0),
            None,
        ],
    )
    assert [q["check"] for q in agent.preflight_feedback(plan, page)["checks"]] == [
        1,
        2,
        3,
        4,
    ]
    for malformed in ["not valid", "", "pass", "{1}", "return x", "{**x}"]:
        agent.preflight_feedback(dict(plan, program=malformed), page)


@pytest.mark.parametrize(
    "behavior,expected",
    [
        ("normal", "pass"),
        ("always", "fail"),
        ("never", "blocked"),
        ("nocontext", "blocked"),
        ("reuse", "blocked"),
        ("worker", "pass"),
        ("worker_async", "pass"),
    ],
)
def test_tallies_require_an_executed_positive_control(tmp_path, behavior, expected):
    from yanzhen.acceptanything import harness_journeys as journeys

    root = tmp_path / "project"
    root.mkdir()
    (root / "service.py").write_text(
        """
import contextvars, asyncio, threading
behavior=%r
class Reply: pass
shared=Reply()
def dispatch(handler, value):
    def run():
        if behavior == 'worker_async':
            asyncio.run(handler(value))
        else:handler(value)
    if (value>0 and behavior!='never') or behavior=='always':
        if behavior in ('worker','nocontext','worker_async'):
            ctx=contextvars.Context() if behavior=='nocontext' else contextvars.copy_context()
            job=threading.Thread(target=ctx.run,args=(run,))
            job.start()
            job.join()
        else:run()
    return shared if behavior=='reuse' else Reply()
"""
        % behavior
    )
    code = """import service
def handler(item):
    pass
normal=service.dispatch(handler,1)
denied=service.dispatch(handler,-1)
{'normal':callback_count(normal,handler),'denied':callback_count(denied,handler)}"""
    if behavior == "worker_async":
        code = code.replace("def handler", "async def handler")
    checks = [
        dict(left="normal", op="eq", expected=1, line=1),
        dict(left="denied", op="eq", expected=0, line=1),
    ]
    page = dict(
        id="item",
        packages=["service"],
        sources=[
            dict(
                quote="Dispatch invokes the handler once for positive inputs and never for negative inputs."
            )
        ],
        basis_version=1,
        projection_version=1,
    )
    plan = dict(program=code, checks=checks, title="dispatch", why="trigger")
    spec = journeys.design(plan, page, version=6)
    driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
        "/tmp/work", str(tmp_path / "work")
    )
    obs = json.loads(
        subprocess.check_output([sys.executable, "-I", "-c", driver, code, "journey"])
    )
    tools._checked_journal(obs["journal"], code)
    result = proof.assess(spec, obs, page)
    assert result["verdict"] == expected, (result, obs)
    if expected == "pass":
        obs["value"]["denied"] = 1
        assert proof.assess(spec, obs, page)["verdict"] == "blocked"
    with pytest.raises(ValueError, match="正向对照"):
        journeys.design(dict(plan, checks=checks[1:]), page, version=6)
    for altered in (
        code.replace("dispatch(handler,-1)", "dispatch(handler,1)"),
        code.replace("dispatch(handler,-1)", "other(handler,-1)"),
    ):
        with pytest.raises(ValueError, match="正向对照"):
            journeys.design(dict(plan, program=altered), page, version=6)


def test_mismatched_callback_control_and_reserved_input_never_pass():
    from yanzhen.acceptanything import harness_witness as w

    code = """import service
def one(item):pass
def two(item):pass
a=service.dispatch(one,1)
b=service.dispatch(two,0)
{'a':callback_count(a,one),'b':callback_count(b,one)}"""
    checks = [dict(left="a", op="eq", expected=1), dict(left="b", op="eq", expected=0)]
    assert w.inspect_program(code, checks, ["service"], advanced=True)
    altered = code.replace("dispatch(two", "dispatch(one").replace(
        "one(item)", "one(__yz_entered__)"
    )
    assert w.inspect_program(altered, checks, ["service"], advanced=True)


def test_execution_failure_is_never_passed_as_expected_business_rejection():
    rule = dict(left="outcome", line=1, op="raises", expected="RuntimeError")
    proposal = dict(checks=[rule])
    hints = agent.retry_advice(proposal, "拒绝条件须指明原文中明确的业务异常名", {})
    assert (
        hints["unsupported_exception"] == "RuntimeError"
        and "defer" in hints["next_step"]
    )
    assert (
        agent.unsupported_exception(dict(checks=[dict(rule, expected="ValueError")]))
        is None
    )


def test_second_missing_receiver_requires_own_fresh_site_and_unchanged_goal(tmp_path):
    import copy

    root = tmp_path / "project"
    root.mkdir()
    (root / "module.py").write_text("""
class Convert:
    def number(self,v):return int(v)
    def display(self,v):return str(v)
""")
    page = dict(
        id="one",
        packages=["module"],
        sources=[
            dict(
                quote="Parsing a number produces an integer. Displaying it returns the original decimal string."
            )
        ],
    )
    code = """from module import Convert
n=Convert().number('12')
{'n':n,'out':Convert.display(n)}"""
    plan = dict(
        title="round trip",
        why="text",
        program=code,
        checks=[
            dict(line=1, left="n", op="eq", expected=12),
            dict(line=1, left="out", op="eq", expected="12"),
        ],
    )

    def run(code, n):
        driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
            "/tmp/work", str(tmp_path / f"w{n}")
        )
        return json.loads(
            subprocess.check_output(
                [sys.executable, "-I", "-c", driver, code, "journey"]
            )
        )

    obs = run(code, 0)
    receipt = tools._checked_journal(obs["journal"], code)
    assert tools._journey_error(obs, code, receipt) == {
        "receiver_site": obs["receiver_site"]
    }
    fixed = goals.bind_receiver(code, obs, page["packages"])
    assert fixed and "Convert().display(n)" in fixed
    for change in [
        dict(receiver_site=None),
        dict(receiver_site=[1, 0, 1, 2]),
        dict(calls=[]),
        dict(value={}),
    ]:
        assert not goals.bind_receiver(code, dict(obs, **change), page["packages"])
    other = copy.deepcopy(obs)
    other["journal"]["events"][0]["line"] += 1
    assert not goals.bind_receiver(code, other, page["packages"])
    spec = proof.bind(plan, page, version=6)
    trial = proof.bind(
        dict(plan, program=fixed), page, spec, observation=obs, version=6
    )
    assert proof.assess(trial, run(fixed, 1), page)["verdict"] == "pass"
    with pytest.raises(ValueError):
        proof.bind(
            dict(plan, program=fixed.replace("12", "11")),
            page,
            spec,
            observation=obs,
            version=6,
        )


@pytest.mark.parametrize(
    "method,kind,alias,state",
    [
        ("GetView", "get", "/api/{name=views/*}:getInfo", "success"),
        ("ListNotes", "get", "/api/notes", "deferred"),
        ("BatchGetOptions", "post", "/api/options:batchGet", "success"),
    ],
)
def test_browser_initialization_reads_need_matching_wire_evidence(
    tmp_path, method, kind, alias, state
):
    from yanzhen.acceptanything import rpc_observation as rpc
    from pathlib import Path
    import runpy

    module = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )
    file = tmp_path / "view.proto"
    declaration = """syntax = "proto3"; package demo.v1;
service Reader {
 rpc %s(Arguments) returns (Items) {
    option (google.api.http) = {%s: "%s"%s};
 }
}""" % (method, kind, alias, ' body: "*"' if kind == "post" else "")
    file.write_text(declaration)
    origin = "http://127.0.0.1:4333"
    path = "/demo.v1.Reader/" + method
    connection = dict(
        method="POST",
        resource_type="fetch",
        url=origin + path,
        redirected_from=None,
        headers={"connect-protocol-version": "1", "content-type": "application/proto"},
        post_data_buffer=b"test-body",
    )
    setup = dict(actor="member", state="verified", requests={}, blocked={})
    discovery = dict(
        collections=dict(
            candidates=[
                dict(
                    path=alias, operation_notes=dict(get=dict(quote="Reads the list."))
                )
            ],
            probes=[
                dict(
                    resource=1,
                    actor="member",
                    status=200,
                    observed_collection=True,
                    body="1" * 64,
                )
            ],
        )
    )
    automation = dict(
        environment=dict(environment="isolated", onboarding=setup), discovery=discovery
    )
    req = NS(**connection)
    rpc.remember(setup, dict(phase="confirm", member=False), req, origin, state)
    assert "read_samples" not in setup
    rpc.remember(setup, dict(phase="confirm", member=True), req, origin, state)
    assert "test-body" not in json.dumps(setup)
    assert not rpc.derive(tmp_path, automation)
    if state == "success":
        setup["requests"]["POST " + path + " 200"] = 1
    else:
        setup["blocked"]["POST " + path] = "confirm"
    permits = rpc.derive(tmp_path, automation)
    assert path in permits
    assert module["rederive_ui_reads"](tmp_path, automation) == permits
    event = rpc.permit(req, origin, permits, "member")
    assert event and not rpc.permit(req, origin, permits, "anonymous")
    check = module["check_ui_reads"]
    policy = dict(actors=["member", "anonymous"])
    check(automation, policy, permits, [event])
    for edit in [
        dict(actor="anonymous"),
        dict(sample="0" * 64),
        dict(path="/demo.v1.Reader/GetSomethingElse"),
    ]:
        with pytest.raises(ValueError):
            check(automation, policy, permits, [event | edit])
    for edit in [
        dict(post_data_buffer=b"changed"),
        dict(redirected_from=object()),
        dict(url=origin + path + "?q=1"),
        dict(method="PUT"),
    ]:
        assert not rpc.permit(NS(**(connection | edit)), origin, permits, "member")
    file.write_text(declaration.replace(alias, "/api/invoices:delete"))
    assert not rpc.derive(tmp_path, automation)
    file.write_text(declaration.replace("option", "//option"))
    assert not rpc.derive(tmp_path, automation)
    file.write_text(declaration)
    if state == "deferred":
        discovery["collections"]["probes"][0]["actor"] = "other"
        assert not rpc.derive(tmp_path, automation)


def test_real_browser_reuses_only_confirmed_initialization_read(tmp_path, monkeypatch):
    from aiohttp import web
    from playwright.async_api import async_playwright
    from yanzhen.acceptanything import bootstrap, pilot, rpc_observation as rpc
    from yanzhen.verifyagent.projects import MANAGED_ORIGINS
    from yanzhen.verifyagent.schema import Target
    from yanzhen.verifyagent import sessions

    async def exercise():
        seen = []
        path = "/example.v1.Profile/GetUserProfile"
        (tmp_path / "service.proto").write_text(
            'package example.v1; service Profile { rpc GetUserProfile(Query) returns (View) {option (google.api.http)={get:"/api/profile"};} }'
        )

        async def service(request):
            if request.path == "/":
                return web.Response(text="<main>ready</main>", content_type="text/html")
            if request.method == "POST":
                seen.append((request.path, await request.read()))
            return web.json_response({"loaded": True})

        app = web.Application()
        app.router.add_route("*", "/{path:.*}", service)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        origin = "http://127.0.0.1:" + str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(origin)
        target = Target(
            name="隔离页面",
            base_url=origin + "/",
            identities={"member": {}},
            environment="test",
            authorized=True,
        )
        sessions.bind(target, {"member": {"id": "test"}})
        discovery = dict(obligations=[], draft_version=2, blueprints=[{"id": "g"}])
        explorer = pilot.Explorer(
            target,
            discovery,
            pilot.mandate(discovery, target, detailed=True, pathways=True),
            None,
            lambda: None,
            lambda: None,
        )
        statement = """async ([path,text])=>{try{
          const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/proto','Connect-Protocol-Version':'1'},body:text});
          document.querySelector('main').textContent=(await r.json()).loaded?'visible':'pending';
          return r.status;}catch(e){return 0}}"""
        try:
            setup = dict(
                requests={}, steps=[], state="verified", actor="member", denied=0
            )
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                page = await bootstrap.connect(
                    await browser.new_context(),
                    origin,
                    setup,
                    dict(member=True, phase="confirm"),
                )
                await page.goto(origin)
                assert await page.evaluate(statement, [path, "sample-one"]) == 200
                await browser.close()
            events = []
            permits = rpc.derive(
                tmp_path,
                dict(environment=dict(environment="isolated", onboarding=setup)),
            )
            from yanzhen.verifyagent.executor import BrowserTraffic
            explorer.tool.ui_reads = (permits, events)
            delay, pacing, resume = asyncio.Event(), asyncio.Event(), asyncio.Event()
            traffic = explorer.tool.browser_traffic = BrowserTraffic()
            async def throttle(request):
                if request.method == "POST" and delay.is_set():
                    pacing.set()
                    await resume.wait()
            monkeypatch.setattr(traffic, "page", lambda: throttle)
            page = await explorer.page()
            assert await page.evaluate(statement, [path, "sample-one"]) == 200
            assert await page.locator("main").inner_text() == "visible"
            assert await page.evaluate(statement, [path, "sample-two"]) == 0
            assert (
                await page.evaluate(
                    statement, [path.replace("Get", "Set"), "sample-one"]
                )
                == 0
            )
            explorer.actor = "anonymous"
            anon = await explorer.page()
            assert await anon.evaluate(statement, [path, "sample-one"]) == 0
            assert len(events) == 1 and "sample-one" not in str(events)
            assert seen == [(path, b"sample-one")] * 2
            delay.set()
            pending = asyncio.create_task(page.evaluate(statement, [path, "sample-one"]))
            await asyncio.wait_for(pacing.wait(), 4)
            browser = explorer.tool.browser
            close = browser.close
            async def release_on_close():
                resume.set()
                assert await asyncio.wait_for(pending, 4) == 0
                await close()
            monkeypatch.setattr(browser, "close", release_on_close)
            await explorer.tool.close()
            assert seen == [(path, b"sample-one")] * 2
            assert len(events) == 1
        finally:
            if not explorer.tool._closing:
                await explorer.tool.close()
            sessions.expire(target.id)
            MANAGED_ORIGINS.discard(origin)
            await runner.cleanup()

    asyncio.run(exercise())


def test_full_response_headers_not_emitted_even_by_diagnostic_probe(tmp_path):
    import ast
    from yanzhen.acceptanything.harness_proof import validate_readouts

    with pytest.raises(ValueError, match="Set-Cookie"):
        validate_readouts(ast.parse('k="Set-Cookie"\nr.headers.get(k)').body)
    site = tmp_path / "project"
    site.mkdir()
    (site / "subject.py").write_text("def read(): return {'SET-cookie':'private-value'}")
    for i, expr in enumerate(("dict(subject.read())", "list(subject.read().items())")):
        driver = tools.DRIVER.replace("/tmp/project", str(site)).replace(
            "/tmp/work", str(tmp_path / f"read{i}"))
        program = "import subject\n{'wrapped':" + expr + "}"
        wire = subprocess.check_output([sys.executable, "-I", "-c", driver, program, "observe"])
        assert b"private-value" not in wire
        assert b"response_flags" in wire


def test_input_only_forward_and_mutual_factories_are_not_new_oracles():
    from yanzhen.acceptanything import harness_witness as witness

    sample = """from service import Shape, Field
class Container(Shape):
    entry = Field(lambda: Item())
class Item(Shape):
    entry = Field(lambda: Container())
v = Container().dump({'entry': {'name': 'sample'}})
{'x':v['entry']}"""
    rules = [dict(left="x", op="eq", expected={}, line=1)]
    def inspect(code):
        return witness.inspect_program(code, rules, ["service"], advanced=True)

    assert not inspect(sample)
    assert not inspect(sample.replace("lambda: Item()", "lambda: Container()"))
    for edit in (
        sample.replace("lambda: Item()", "Item()"),
        sample.replace("class Item(Shape)", "class Item"),
        sample.replace("v =", "Item = Shape\nv ="),
        sample.replace("v =", "from service import Other as Item\nv ="),
        sample.replace("v =", "class Item(Shape):\n    field=Field()\nv ="),
        sample.replace("lambda: Container()", "lambda: Container().dump({})"),
        sample.replace("lambda: Container()", "lambda: Run()"),
        sample.replace("v['entry']", "Container"),
    ):
        assert inspect(edit)


@pytest.mark.parametrize("active", [True, False])
def test_passive_decorated_observation_tracks_real_project_dispatch(tmp_path, active):
    from yanzhen.acceptanything import harness_journeys as journeys, harness_proof as proof
    root = tmp_path / "project"
    root.mkdir()
    (root/"service.py").write_text("""
def on_read(fn):
    fn.observed=True
    return fn
class Handler:
    def read(self, data):
        if getattr(self.process, 'observed', False) and %s:
            self.process(data)
        return dict(data)
""" % active)
    code = """from service import Handler, on_read
class Observe(Handler):
    @on_read
    def process(self, value, **options):
        return value
reply=Observe().read({'key':1})
{'calls':callback_count(reply,Observe.process)}"""
    checks=[dict(left="calls",op="eq",expected=1,line=1)]
    page=dict(id="observation",packages=["service"],basis_version=1,projection_version=1,
              sources=[dict(quote="Read calls the decorated method once.")])
    plan=dict(program=code,checks=checks,title="读回",why="验证钩子调用")
    spec=journeys.design(plan,page,version=6)
    driver=tools.DRIVER.replace("/tmp/project",str(root)).replace("/tmp/work",str(tmp_path/"work"))
    obs=json.loads(subprocess.check_output([sys.executable,"-I","-c",driver,code,"journey"]))
    tools._checked_journal(obs["journal"],code)
    result=proof.assess(spec,obs,page)
    assert result["verdict"] == ("pass" if active else "fail"), (result,obs)
    for changed in (
        code.replace("return value","return 1"),
        code.replace("return value","return dict(value)"),
        code.replace("return value","self.count=1\n        return value"),
        code.replace("@on_read","@unknown"),
        code.replace("reply=Observe","Observe=Handler\nreply=Observe"),
    ):
        with pytest.raises(ValueError):
            journeys.design(dict(plan,program=changed),page,version=6)


def test_many_reworded_rejections_cannot_erase_stalled_inference(monkeypatch):
    from yanzhen.acceptanything import harness_progress as hp

    now = [0]
    monkeypatch.setattr(hp.time, "monotonic", lambda: now[0])
    p = hp.Progress()
    for i in range(3):
        start = now[0]
        now[0] += (211 if i == 0 else 17)
        p.inference_finished(start)
        p.rejected("bad-arguments", str(i))
        p.new_blocker(("plan", f"new diagnostic {i}"))
        assert p.no_observation() == (i == 2)
    assert p.observe("x.compute()", dict(value={"count": 3}))
    assert not p.no_observation()
    for i in range(3):
        start = now[0]
        now[0] += 75
        p.inference_finished(start)
        p.read("widget", [])
    assert p.no_observation()
    assert p.transition({"error":"ImportError"}, {"value":{"count":3}})
    assert not p.no_observation()


def test_a_later_failure_before_the_original_call_is_not_recovery():
    from yanzhen.acceptanything.harness_progress import Progress
    m=Progress()
    a={"error":"ImportError","calls":[{"function":"app.start"}]}
    b={"error":"AttributeError","calls":[{"function":"app.start"},{"function":"app.read"}]}
    c={"error":"ModuleNotFoundError","calls":[{"function":"app.start"}]}
    assert m.transition(a,b)
    assert not m.transition(b,c)
    m.since_effect=210
    m.stale_turns=4
    m.rejected("program","bad binding")
    m.observe("app.missing()",c)
    assert m.no_observation()
    assert m.transition(c,{"value":None})
    assert not m.no_observation()
