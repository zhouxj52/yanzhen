"""Payload-level tests use real openJiuwen with a deterministic model transport."""

import asyncio
import json
import uuid
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import (
    harness_progress,
    harness_proof,
    jiuwen_harness,
    native_resume,
    native_trace,
    native_web,
)
from yanzhen.acceptanything import native_business as business
from yanzhen.acceptanything import native_proof as proof
from yanzhen.acceptanything import native_session as session
from yanzhen.acceptanything.workflow import Submission
from yanzhen.verifyagent.source_workflow import load_runtime

digest = proof.digest
CODE = "from sample import convert\nanswer=convert(' ABC ')\n{'answer':answer}"
DOC = dict(
    quote="The value returned by the public operation must be abc.",
    path="README.md",
    line=1,
    sha256="5" * 64,
)
SOURCE = dict(
    source_sha256="1" * 64,
    provenance=dict(repository="https://github.com/example/package", commit="7" * 40),
)
CLAIM = dict(
    ref=1,
    goal="Normalize the text",
    condition="surrounding spaces",
    expected='{"answer":"abc"}',
)
OBS = dict(
    value={"answer": "abc"},
    structural=False,
    calls=[dict(function="sample.py:1:convert", caller=2)],
    channel="value",
    source_modules=1,
    journal=dict(
        events=[
            dict(
                seq=1,
                kind="call",
                line=2,
                column=7,
                end_line=2,
                end_column=23,
                function="sample.py:1:convert",
                direct=True,
            )
        ],
        count=1,
        complete=True,
        sha256="89f1f7c4448d07f99cd427d8137fa617df1ff05480bd7cf62bd4b3ca4710addd",
    ),
)


def stub(model_calls, monkeypatch):
    load_runtime()
    from openjiuwen.core.foundation.llm import AssistantMessage, Model, ToolCall

    async def invoke(self, messages, **kw):
        action = model_calls.pop(0)
        if isinstance(action, str):
            return AssistantMessage(content=action)
        if action is None:
            return AssistantMessage(content="结束，无权自签。")
        name, args = action
        return AssistantMessage(
            content="",
            tool_calls=[
                ToolCall(
                    id="test-" + uuid.uuid4().hex,
                    type="function",
                    name=name,
                    arguments=json.dumps(args),
                )
            ],
        )

    monkeypatch.setattr(Model, "invoke", invoke)


def controller():
    h = dict(
        model="local",
        engine="openjiuwen.harness.DeepAgent",
        snapshot=SOURCE["source_sha256"],
        steps=[],
        calls=[],
        rounds=[],
        trials=[],
        plans=[],
        attempts=[],
    )
    job = SimpleNamespace(
        identifier=uuid.uuid4().hex,
        state=dict(request=dict(authorized=True)),
        thread=asyncio.to_thread,
        gap=lambda *a, **kw: None,
    )
    job.state["harness"] = h
    c = SimpleNamespace(
        progress=lambda: None,
        config=dict(model="local", enabled=True, base_url="http://127.0.0.1:1/v1"),
        ledger=h,
        job=job,
        probe_source=None,
    )
    job.controller = c
    return c


def run_guest(monkeypatch):
    c = controller()
    h = c.ledger
    s = c.job.state
    stub(
        [
            None,
            ("execute", dict(CLAIM, program="broken()")),
            ("repair", dict(task=1, reason="Wrong signature", program=CODE)),
            (
                "execute",
                dict(CLAIM, ref=2, program=CODE.replace(":answer}", ":'abc'}")),
            ),
            None,
        ],
        monkeypatch,
    )
    seen = []

    def observe(root, image, code, mode):
        assert mode == "native-journey" and h["steps"][-1]["execution"]["commitment"]
        seen.append(code)
        return (
            dict(error="TypeError", detail="Invalid input")
            if code == "broken()"
            else deepcopy(OBS)
        )

    async def blind(config, context):
        assert "observed" not in context
        entry = dict(
            input=digest([proof.REVIEW, context]),
            model="local",
            status="returned",
            answer=dict(
                supported=True, quote=DOC["quote"], reason="Literal in the contract"
            ),
        )
        return dict(entry, receipt=digest(entry))

    monkeypatch.setattr(business.tools, "observe", observe)
    monkeypatch.setattr(business, "blind", blind)

    async def run():
        await session.run(
            c, "discovery", jiuwen_harness.POLICY, "选择环境", [], None, lambda: {}
        )
        page = dict(
            topic="sample",
            packages=["sample"],
            sources=[DOC, dict(DOC, line=2), dict(DOC, line=3)],
        )
        page.update(id=digest(page))
        policy = dict(
            version=7,
            design=digest(h),
            snapshot=h["snapshot"],
            strategy="full",
            image="sha256:" + "d" * 64,
            policy=digest(jiuwen_harness.POLICY),
            journeys=dict(
                version=7,
                packets=[page["id"]],
                reading=digest({}),
                policy=digest(business.POLICY),
                review=digest(proof.REVIEW),
                agent=dict(extras=[], runtimes=[]),
            ),
        )
        plan = dict(project=SOURCE, automation=dict(harness=policy))
        s.update(
            plan=plan,
            approval=dict(approved=True, digest=digest(plan)),
            journeys=dict(version=7, packets=[page], reading={}),
        )
        await business.run(c, policy)

    asyncio.run(run())
    assert len(seen) == 3
    return s


def test_model_only_actions_and_immutable_repair(monkeypatch):
    s = run_guest(monkeypatch)
    replay = harness_proof.verify(s)
    assert replay["summary"]["repairs"] == 1
    assert replay["coverage"]["unexecuted"] == [3]
    assert [x["verdict"] for x in replay["tasks"]] == ["pass", "review"]
    one, two = replay["tasks"][0]["attempts"]
    assert one["verdict"] == "blocked" and two["previous"] == one["receipt"]
    assert two["task"] == one["task"] and two["program"] != one["program"]
    s["harness"]["steps"][1]["arguments"]["task"] = 2
    with pytest.raises(ValueError):
        harness_proof.verify(s)


@pytest.mark.parametrize("value,expected", [("abc", "pass"), ("ABC", "fail")])
def test_independent_comparison(value, expected):
    obs = deepcopy(OBS)
    obs["value"]["answer"] = value
    result = proof.evaluate(
        proof.frozen(CLAIM), dict(packages=["sample"]), DOC, CODE, obs
    )
    assert result["verdict"] == expected
    ctx = proof.review_input(proof.frozen(CLAIM), DOC, CODE, CODE)
    r = dict(
        input=digest([proof.REVIEW, ctx]),
        model="local",
        status="returned",
        answer=dict(supported=True, reason="ok", quote="invented"),
    )
    assert (
        proof.conclusion(result, dict(r, receipt=digest(r)), ctx, "local")[0]
        == "review"
    )
    obs["journal"]["events"].clear()
    assert (
        proof.evaluate(proof.frozen(CLAIM), dict(packages=["sample"]), DOC, CODE, obs)[
            "verdict"
        ]
        == "review"
    )


def test_resume_without_replaying_uncertain_action(monkeypatch):
    s = run_guest(monkeypatch)
    s.update(
        id="b" * 32,
        sha256="a" * 64,
        status="interrupted",
        interruption={"version": 1},
        finished="2030",
    )
    h = s["harness"]
    h["steps"].append(dict(phase="business", arguments={"task": 1}, tool="repair"))
    h["rounds"].append(
        dict(session="unfinished", phase="business", policy=digest(business.POLICY))
    )
    h["calls"].append(dict(session="unfinished", phase="business", status="unknown"))
    prefix, current, marker = native_resume.checkpoint(
        s, SOURCE, "local", jiuwen_harness.POLICY
    )
    assert current["summary"]["executions"] == 3 and len(marker["pending"]) == 2
    assert (
        marker["prefix"] == digest(prefix)
        and len(h["steps"]) == len(prefix["steps"]) + 1
    )
    for project in (
        dict(SOURCE, source_sha256="9" * 64),
        dict(SOURCE, provenance=dict(SOURCE["provenance"], commit="3" * 40)),
    ):
        with pytest.raises(ValueError):
            native_resume.checkpoint(s, project, "local", jiuwen_harness.POLICY)
    with pytest.raises(ValueError):
        Submission(
            repository=SOURCE["provenance"]["repository"],
            authorized=True,
            resume_business=s["id"],
        )


def test_browser_act_and_end_without_fabricating_another_click(monkeypatch):
    from yanzhen.acceptanything.pilot import PilotMove

    c = controller()
    j = dict(steps=[], batches=[])
    goals = [dict(title="first", id="a"), dict(title="later", id="b")]
    portal = native_web.Browser(c.job, j, lambda: None, goals)
    choice = dict(goal=1, choice=1, purpose="Read the new object")
    stub(
        [
            ("open_goals", {"numbers": [2]}),
            ("act", dict(decision=json.dumps(choice))),
            None,
        ],
        monkeypatch,
    )

    class Actuator:
        tool = SimpleNamespace(network_budget=300)

        def lease(self):
            pass

        async def explore(self, group, j):
            assert group == [goals[1]]
            answer = await portal.choose({"one": "read"}, PilotMove)
            assert answer.model_dump() == choice
            j["steps"].append(
                dict(
                    call=1,
                    move=choice,
                    status="executed",
                    input_digest=digest({"one": "read"}),
                    actor="member",
                    action=dict(kind="read_api"),
                    goal=group[0]["id"],
                )
            )
            await portal.choose({"two": "write"}, PilotMove)
            pytest.fail("unrequested write")

        async def replay(self, j):
            pass

    async def close():
        pass

    Actuator.tool.close = close
    asyncio.run(portal.run(Actuator()))
    assert (
        j["unselected"] == ["a"]
        and len(j["steps"]) == 1
        and j["batches"][0]["stop"] == "suspended"
    )
    j["usage"] = portal.usage()
    plan = dict(
        project=SOURCE,
        pilot=dict(
            native_version=1,
            native_discovery=digest(c.ledger),
            native_policies={"browser": digest(native_web.BROWSER)},
        ),
    )
    s = dict(
        pilot=j,
        plan=plan,
        harness=c.ledger,
        request={"authorized": True},
        approval={"approved": True, "digest": digest(plan)},
    )
    native_trace.web(s, "browser")
    j["steps"][0]["move"]["choice"] = 2
    with pytest.raises(ValueError):
        native_trace.web(s, "browser")


def test_progress_hints_never_close_the_task():
    a = dict(
        phase="business",
        tool="execute",
        execution=dict(
            program=CODE,
            task="1",
            image="a",
            observed=OBS,
            verdict="review",
            reasons=[],
        ),
        receipt="test",
    )
    b = deepcopy(a)
    assert "相同操作" in harness_progress.native_feedback([a, b], b)
    b["execution"]["image"] = "b"
    assert "程序已执行" in harness_progress.native_feedback([a, b], b)
    b["execution"].update(verdict="pass")
    assert harness_progress.native_feedback([a, b], b) is None


def test_resealed_fake_feedback_is_rejected(monkeypatch):
    state = run_guest(monkeypatch)
    step = state["harness"]["steps"][-1]
    step["result"]["observed"]["value"]["answer"] = "counterfeit"
    step.pop("receipt")
    step["receipt"] = digest(step)
    h = state["harness"]
    j = state["journeys"]
    j.update(
        tip=step["receipt"], seal=digest([h["rounds"], h["calls"], step["receipt"]])
    )
    with pytest.raises(ValueError, match="读数"):
        proof.verify(state)


def test_multiple_requests_cannot_spend_the_same_model_choice(monkeypatch):
    state = run_guest(monkeypatch)
    h = state["harness"]
    s = deepcopy(h["steps"][-1])
    s["previous"] = s.pop("receipt")
    s["receipt"] = digest(s)
    h["steps"].append(s)
    with pytest.raises(ValueError):
        proof.check_events(h)


def test_approved_auxiliary_service_is_driven_by_tool_results(monkeypatch, tmp_path):
    from yanzhen import store
    from yanzhen.acceptanything import native_actions
    from yanzhen.acceptanything.pilot import PilotMove

    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    c = controller()
    job = c.job
    job.check_lease = lambda: None
    policy = dict(
        native_version=1, native_policies={"actions": digest(native_actions.POLICY)}
    )
    plan = dict(project=SOURCE, pilot=policy)
    job.state.update(
        digest=digest(plan),
        plan=plan,
        approval=dict(approved=True, digest=digest(plan)),
    )
    actual = []
    choice = dict(goal=1, choice=1, purpose="Read item")

    async def action():
        client = job.native_actions
        move = await client.complete(
            "read_item", dict(actor="member", options=[1]), PilotMove
        )
        actual.append(move.model_dump())
        job.state["surface_report"] = dict(usage=client.usage())

    stub(
        [
            ("open_action", dict(name="surface")),
            ("decide", dict(decision=json.dumps(choice))),
            None,
        ],
        monkeypatch,
    )

    async def run():
        await native_actions.Actions(
            job, lambda: None, {"surface": action}, "service"
        ).run()

    asyncio.run(run())
    assert actual == [choice]
    native_trace.adapters(job.state)
    job.state["surface_report"]["usage"]["calls"][0]["underlying_call"]["session"] = (
        "other"
    )
    with pytest.raises(ValueError):
        native_trace.adapters(job.state)


def test_repair_can_only_supplement_not_exchange_the_business_requirement():
    claim = proof.frozen(
        dict(CLAIM, operators='{"answer":"prefix"}', expected='{"answer":"ab"}')
    )
    refs = [
        (dict(packages=["sample"]), dict(DOC, quote="### Name")),
        (dict(packages=["sample"]), DOC),
        (dict(packages=["sample"]), dict(DOC, path="OTHER.md")),
    ]
    page, source = proof.supplementary({"support": 2}, claim, refs)
    assert source["initial_basis"] == refs[0][1]
    assert proof.evaluate(claim, page, source, CODE, OBS)["verdict"] == "pass"
    with pytest.raises(ValueError):
        proof.supplementary({"support": 3}, claim, refs)


def test_relabelled_constant_and_missing_condition_do_not_earn_a_vote():
    page = dict(packages=["sample"])
    original = proof.frozen(CLAIM)
    assert (
        proof.evaluate(original, page, DOC, CODE.replace(":answer}", ":'abc'}"), OBS)[
            "verdict"
        ]
        == "review"
    )
    no_expectations = proof.frozen(dict(CLAIM, expected="{}"))
    assert proof.evaluate(no_expectations, page, DOC, CODE, OBS)["verdict"] == "review"


def test_resumed_session_preserves_prefix_and_leaves_repeat_decisions_to_agent(
    monkeypatch,
):
    s = run_guest(monkeypatch)
    s.update(id="b" * 32, sha256="c" * 64, status="completed", finished="2030")
    h, j, marker = native_resume.checkpoint(s, SOURCE, "local", jiuwen_harness.POLICY)
    c = controller()
    c.job.state = s
    c.ledger = s["harness"] = h
    s["request"].update(
        resume_business=marker["parent"],
        ref_kind="commit",
        ref=SOURCE["provenance"]["commit"],
    )
    policy = s["plan"]["automation"]["harness"]
    policy.update(resume=marker)
    s["approval"]["digest"] = digest(s["plan"])
    runs = []

    def observe(root, image, code, mode):
        runs.append(code)
        return deepcopy(OBS)

    monkeypatch.setattr(business.tools, "observe", observe)
    stub(
        [
            json.dumps(
                dict(decision="continue", summary="check the intermediate result")
            ),
            ("repair", dict(task=1, program=CODE, reason="verify again")),
            ("execute", dict(CLAIM, program=CODE)),
            ("execute", dict(CLAIM, ref=99, program=CODE)),
            ("repair", dict(task=2, support=-1, reason="check citation", program=CODE)),
            None,
        ],
        monkeypatch,
    )
    asyncio.run(business.run(c, policy))
    replay = proof.verify(s)
    assert len(runs) == 4 and replay["summary"]["executions"] == 7
    assert [len(t["attempts"]) for t in replay["tasks"]] == [4, 2, 1]
    assert replay["tasks"][-1]["verdict"] == "review"
    assert replay["coverage"]["attempted"] == [1, 2]
    assert replay["tasks"][0]["attempts"][:2] == j["tasks"][0]["attempts"]
    s["request"]["ref"] = "4" * 40
    with pytest.raises(ValueError):
        proof.verify(s)


def test_material_inventory_does_not_compile_business_programs(tmp_path, monkeypatch):
    (tmp_path / "sample").mkdir()
    monkeypatch.setattr(
        jiuwen_harness.coverage,
        "plan",
        lambda *a: pytest.fail("unexpected task planner"),
    )
    records = list(
        jiuwen_harness.index_examples(
            tmp_path,
            [
                dict(path="index.md", code=CODE, start=10),
                dict(path="index.md", code="def incomplete(", start=20),
            ],
        )
    )
    assert records[0]["topic"] == "sample" and len(records) == 2
    assert all(not row["cases"] and "program" not in row for row in records)
    assert not hasattr(jiuwen_harness.Controller, "trial")


def test_session_retains_reading_across_compression_and_resume():
    def page(start):
        return dict(
            phase="business",
            tool="sources",
            arguments=dict(start=start),
            result=dict(rows=[{"ref": i} for i in range(start, start + 3)]),
            receipt="test",
        )

    note = dict(
        phase="business",
        tool="note",
        arguments=dict(text="my next experiment"),
        result=dict(saved=True),
        receipt="test",
    )
    steps = [page(4), page(7), note, page(4), page(11)]
    memory = business.reading_state(steps, 16, [1, 2, 3])
    assert memory["delivered"] == 12 and memory["source_ranges"] == [[1, 9], [11, 13]]
    assert memory["recent_searches"][-2]["new"] == 0
    assert memory["agent_notes"] == ["my next experiment"]
    assert memory["reads_since_execution"] == 4
    steps.append(
        dict(
            phase="business",
            tool="execute",
            execution={},
            arguments={},
            result={},
            receipt="test",
        )
    )
    assert business.reading_state(steps, 16)["reads_since_execution"] == 0
    pending = page(14)
    del pending["receipt"]
    assert business.reading_state(steps + [pending], 16) == business.reading_state(
        steps, 16
    )


def test_repeated_readout_mismatch_keeps_original_keys_in_agent_memory():
    raw = {
        "task": digest(proof.frozen(CLAIM)),
        "image": "i",
        "program": CODE,
        "verdict": "review",
        "reasons": ["left"],
        "observed": {"value": {"raw": "abc"}},
    }
    a = dict(
        phase="business", tool="execute", arguments=CLAIM, execution=raw, receipt="a"
    )
    b = dict(
        phase="business",
        tool="repair",
        arguments={"task": 1, "reason": "switch comparison"},
        execution=deepcopy(raw),
        receipt="b",
    )
    trace = [a, b, deepcopy(b)]
    old = digest(trace)
    context = harness_progress.comparison_context(trace, b)
    assert context["expected"] == {"answer": "abc"} and context["observed_keys"] == [
        "raw"
    ]
    assert context["missing_keys"] == ["answer"] and context["additional_keys"] == [
        "raw"
    ]
    hint = harness_progress.native_feedback(trace, trace[-1])
    assert "连续 3 次" in hint and "answer" in hint and "raw" in hint
    assert digest(trace) == old


def test_native_sdk_compacts_repeat_context_without_rejecting_requested_tools(
    monkeypatch,
):
    load_runtime()
    from openjiuwen.core.foundation.llm import AssistantMessage, Model, ToolCall

    c = controller()
    messages_seen = []
    dispatched = []

    async def invoke(self, messages, **kwargs):
        messages_seen.append(str(messages))
        if len(messages_seen) > 14:
            return AssistantMessage(content="end")
        return AssistantMessage(
            content="",
            tool_calls=[
                ToolCall(
                    id="e" + str(len(messages_seen)),
                    type="function",
                    name="read_event",
                    arguments='{"i":5}',
                )
            ],
        )

    monkeypatch.setattr(Model, "invoke", invoke)

    async def read(name, args, step):
        dispatched.append(args["i"])
        return dict(value="guest-result")

    asyncio.run(
        session.run(
            c,
            "business",
            "Observe",
            "Check",
            [session.bound("read_event", "Read", {"i": {"type": "integer"}}, ["i"])],
            read,
            lambda: {},
        )
    )
    assert dispatched == [5] * 14 and len(messages_seen) == 15
    assert any(
        "跳出重复工具调用" in message
        or "break out of the repeated tool calls" in message
        for message in messages_seen
    )
    assert c.ledger["rounds"][0]["tool_loop_compact"]["bailout_threshold"] == 0
    assert native_trace.check_events(c.ledger) == c.ledger["steps"][-1]["receipt"]


def test_alternating_reads_only_compact_the_context_when_there_is_no_new_material():
    load_runtime()
    from openjiuwen.core.foundation.llm import UserMessage

    def search(keyword, refs=()):
        return dict(
            phase="business",
            tool="sources",
            arguments=dict(query=keyword),
            result=dict(new_refs=list(refs), rows=[]),
            receipt="row",
        )

    a, b = search("alpha"), search("beta")
    assert session.repeated_read([a, b]) is None
    assert session.repeated_read([a, search("beta", [3]), a]) is None
    assert session.repeated_read([a, dict(a, tool="execute"), a]) is None
    assert (
        session.repeated_read(
            [a, dict(a, result=dict(new_refs=[], rows=[dict(ref=4)]))]
        )
        is None
    )
    history = [a, b, a, b]
    before = digest(history)
    memo = session.repeated_read(history)
    assert memo["distinct_searches"] == 2
    messages = [
        dict(role="system", content="isolation"),
        dict(role="user", content="intent"),
        dict(role="assistant", content="read"),
        dict(role="tool", content="receipt"),
    ]
    short = session.compact(messages, lambda: {"uncovered": 3}, memo)
    assert (
        short[:2] == messages[:2]
        and len(short) == 3
        and isinstance(short[-1], UserMessage)
    )
    assert '"uncovered":3' in short[-1].content and digest(history) == before


def test_native_resume_can_finish_with_unresolved_evidence(monkeypatch):
    s = run_guest(monkeypatch)
    s.update(id="b" * 32, sha256="d" * 64, status="completed", finished="2030")
    h, j, marker = native_resume.checkpoint(s, SOURCE, "local", jiuwen_harness.POLICY)
    c = controller()
    c.job.state = s
    c.ledger = s["harness"] = h
    s["request"].update(
        resume_business=marker["parent"],
        ref_kind="commit",
        ref=SOURCE["provenance"]["commit"],
    )
    policy = s["plan"]["automation"]["harness"]
    policy.update(resume=marker)
    s["approval"]["digest"] = digest(s["plan"])
    stub(
        [
            json.dumps(
                dict(decision="finish", summary="remaining evidence is incomplete")
            )
        ],
        monkeypatch,
    )
    monkeypatch.setattr(
        business.tools, "observe", lambda *a: pytest.fail("unrequested tool")
    )
    asyncio.run(business.run(c, policy))
    verified = proof.verify(s)
    assert verified["tasks"] == j["tasks"] and verified["coverage"] == j["coverage"]
    assert verified["summary"]["review"] and verified["summary"]["pending"] == 0
    assert h["calls"][-1]["requested"] == [] and h["rounds"][-1]["tools"] == []
