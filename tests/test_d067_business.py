"""Counterexamples for independent predicates, identity, batch and response scope."""

from __future__ import annotations
import asyncio
from copy import deepcopy
from pathlib import Path
import runpy
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
import httpx
import pytest
from pydantic import ValidationError
from yanzhen.acceptanything import (
    pilot,
    role_transfer as rt,
    role_contract as rc,
    visibility as vis,
    visibility_contract as vc,
)
from yanzhen.verifyagent.schema import digest

BT = chr(96)


def quotation(raw):
    return raw.replace("~", BT)


@pytest.mark.parametrize(
    "s",
    [
        "It only shows items with ~type: public~ or ~status: active~.",
        "Typically this endpoint only returns rows with ~type: public~.",
        "If enabled, it only shows ~type: public~.",
        "Only returns items with ~type: public~ and ~type: internal~.",
        "Only returns items with ~type: public~ when logged in.",
        "Only returns items with ~type: public~. It only shows ~type: private~.",
        "This endpoint only returns records without ~type: public~.",
        "Here is an example. Suppose it only returns rows with ~status: draft~.",
        "It only shows records with ~type: public~ and empty fields.",
    ],
)
def test_do_not_treat_a_hint_or_disjunction_as_a_conjunction(s):
    assert not vc.rules(quotation(s))


def test_predicates_support_explicit_conjunctions_only():
    assert vc.rules(
        quotation(
            "> **Note:** This endpoint only returns rows with ~type: public~ and ~state: live~. Some text."
        )
    ) == {"type": "public", "state": "live"}
    assert vc.rules(quotation("该接口仅返回~state=live~且~type:public~。")) == {
        "type": "public",
        "state": "live",
    }
    assert vc.public_access("This is an unauthenticated request.")
    assert not vc.public_access("Anonymous access is disabled.")
    assert not vc.public_access("Anonymous access is not permitted.")


@pytest.mark.parametrize(
    "raw,headers",
    [
        ({"data": [], "total": 1}, {}),
        ({"results": [{"name": "a"}], "count": True}, {}),
        ({"results": [], "count": 0, "next": "/page2"}, {}),
        ({"data": {"results": [], "total": 0}, "meta": {"total": 5}}, {}),
        ({"results": [], "total": 0, "page": 2}, {}),
        ({"results": []}, {}),
        ({"data": [], "has_more": True}, {}),
        ({"data": [], "total": 0, "next_cursor": "abc"}, {}),
        ([], {"Link": "<next>"}),
        ([], {"X-Total-Count": "10"}),
        ([], {"Content-Range": "items 0-0/12"}),
        ([{"title": "different"}], {}),
        ({"data": {"results": [], "total": 0}, "count": 1}, {}),
    ],
)
def test_an_incomplete_collection_is_not_a_negative_result(raw, headers):
    with pytest.raises(ValueError):
        vis.public_observation(raw, "name", ["a"], headers)


def test_list_counts_only_exact_marker_and_distinct_repetitions():
    data = {
        "data": {
            "results": [{"name": "a"}, {"name": "aa"}, {"name": "a"}],
            "count": 3,
            "next": None,
        }
    }
    r = vis.public_observation(data, "name", ["a", "b"], {"x-total-count": "3"})
    assert r["count"] == 3 and r["hits"] == [2, 0] and r["scope"]["totals"] == [3]
    with pytest.raises(ValueError):
        rt.collection({"results": [], "count": 1}, "x", "name")
    with pytest.raises(ValueError):
        vis.entity_id({"id": True})


def proposal():
    option = dict(
        drafts=["requirement"],
        markers=["label"],
        path="/app/notices",
        view="/app/public/notices",
        detail="/app/notices/{id}",
        filters={"state": "open", "view": "all"},
        params=[
            dict(key="state", choices=["open", "closed"]),
            dict(key="view", choices=["all", "private"]),
        ],
    )
    selection = vc.Plan(
        draft=1,
        marker="label",
        values=["open", "all"],
        controls=[
            dict(field="state", different="closed"),
            dict(field="view", different="private"),
        ],
        title="公告开放范围",
        counterexample="默认不展示已关闭内容",
        steps=["创建", "核对", "另开浏览器读取"],
        expected="仅开放公告可见",
        rationale="原文要求",
    )
    contract = vc.compile_case(option, "author", "c" * 64, selection)
    return option, selection, contract


def test_every_negative_control_changes_one_disclosed_dimension():
    opt, choice, contract = proposal()
    base, *alternatives = contract["variants"]
    assert len(alternatives) == 2
    for item in alternatives:
        assert {k for k, v in item["values"].items() if base["values"][k] != v} == {
            item["change"]
        }
    for change in [
        {"controls": choice.controls[:1]},
        {"controls": choice.controls[:1] * 2},
        {"values": ["closed", "all"]},
        {"marker": "email"},
        {"draft": 0},
        {"steps": ["不足"]},
    ]:
        with pytest.raises(ValueError):
            vc.compile_case(opt, "author", "c" * 64, choice.model_copy(update=change))
    with pytest.raises(ValueError):
        vc.compile_case(
            {**opt, "params": opt["params"] * 2}, "author", "c" * 64, choice
        )
    with pytest.raises(ValueError):
        vc.compile_case(opt, "anonymous", "c" * 64, choice)
    with pytest.raises(ValueError):
        vc.compile_case(
            {**opt, "detail": "/elsewhere/{id}"}, "author", "c" * 64, choice
        )


def example_job():
    option, choice, contract = proposal()
    target = NS(model_dump=lambda mode: {"id": "lease-123"})
    journal = dict(
        version=2,
        cases=[dict(call=1, contract=contract)],
        rounds=[dict(call=1, selection=choice.model_dump(), option=option)],
    )
    plan = dict(
        target=target.model_dump(mode="json"), automation=dict(visibility=journal)
    )
    s = dict(
        plan=plan,
        digest=digest(plan),
        approval=dict(approved=True, digest=digest(plan)),
    )
    return NS(
        target=target,
        state=s,
        project=dict(source_sha256="c" * 64),
        gap=lambda *a, **kw: None,
    )


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        ("none", "verified"),
        ("interrupted", "blocked"),
        ("same_id", "blocked"),
        ("partial", "blocked"),
        ("unmatched", "blocked"),
        ("exposed", "review"),
        ("flaky", "review"),
        ("expired", "blocked"),
        ("invalid_type", "blocked"),
        ("foreign_id", "blocked"),
        ("server", "blocked"),
    ],
)
def test_visibility_full_flow_repeated_independent_read_and_no_replay(
    monkeypatch, failure, expected
):
    job = example_job()
    data = []
    calls = []

    async def exchange(job, actor, method, path, body):
        calls.append((actor, method, path))
        if actor == "anonymous":
            assert path == "/app/public/notices" and method == "GET" and not body
            rows = [
                row for row in data if row["state"] == "open" and row["view"] == "all"
            ]
            if failure == "partial":
                return httpx.Response(200, json={"data": rows, "total": 7})
            if failure == "exposed" or failure == "flaky" and len(calls) == 9:
                rows = data
            return httpx.Response(200, json={"data": rows})
        assert actor == "author"
        if method == "POST":
            data.append(dict(**body, id=len(data) + 1))
            if failure == "interrupted":
                raise TimeoutError
            if failure == "same_id":
                data[-1]["id"] = 1
            if failure == "server":
                return httpx.Response(502, json={"id": 1})
            if failure == "expired":
                job.state["approval"]["approved"] = False
            return httpx.Response(201, json=data[-1])
        if failure == "invalid_type":
            return httpx.Response(200, text="{}")
        record = data[int(path.split("/")[-1]) - 1].copy()
        if failure == "unmatched":
            record["label"] = "different"
        if failure == "foreign_id":
            record["id"] = 9999
        return httpx.Response(200, json={"data": record})

    monkeypatch.setattr(vis, "writer_session", lambda _, actor: actor)
    monkeypatch.setattr(vis, "exchange", exchange)
    asyncio.run(vis.run(job, lambda: None))
    (result,) = job.state["visibility_results"]
    assert result["state"] == expected
    from yanzhen.acceptanything.observations import scoped

    reviewer = runpy.run_path(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    facts = scoped(job.state)
    assert facts == reviewer["scoped_context"](job.state, job.state["plan"])
    assert len(facts) == int(expected == "verified")
    if facts:
        assert facts[0]["hits"] == [[1, 0, 0], [1, 0, 0]]
        assert not any(value in str(facts) for value in result["markers"])
        forged = deepcopy(job.state)
        forged["visibility_results"][0]["parent"] = "0" * 64
        assert not scoped(forged)
    before = len(calls)
    with pytest.raises(ValueError, match="不能重放"):
        asyncio.run(vis.run(job, lambda: None))
    assert len(calls) == before
    if failure == "interrupted":
        assert len(data) == 1 and result["events"][-1]["state"] == "unknown"
    verify = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )["verify_public_view_ledger"]
    contract = job.state["plan"]["automation"]["visibility"]["cases"][0]["contract"]
    verify(result, contract, job.state["digest"])
    if failure == "none":
        assert len(calls) == 9 and result["events"][-1]["hits"] == [1, 0, 0]
        for field, value in (
            ("hits", [1, 0, 1]),
            ("actor", "author"),
            ("prior", "a" * 64),
            ("status", 401),
            ("response_sha256", "f" * 64),
        ):
            forged = deepcopy(result)
            forged["events"][-1][field] = value
            forged["chain"] = digest(forged["events"])
            with pytest.raises((ValueError, AssertionError, RuntimeError, SystemExit)):
                verify(forged, contract, job.state["digest"])


def transfer_proposal():
    actors = {
        "admin": dict(superuser=True, staff=True),
        "viewer": dict(superuser=False, staff=False),
        "peer": dict(superuser=False, staff=False),
    }
    resource = dict(
        writers=["admin"],
        links={
            k: [i]
            for i, k in enumerate(
                ("create", "writer", "shared", "login", "members", "participate"), 1
            )
        },
        modes=["membership", "shared"],
        business_roles=[dict(name="editor", id=8)],
        variants=[dict(markers=["title"], fixed={}, choices=[])],
        path="/api/boards",
        detail="/api/boards/{id}",
    )
    choice = rc.Transfer(
        resource=1,
        writer="admin",
        reader="viewer",
        control="anonymous",
        variant=1,
        marker_field="title",
        enum_values=[],
        role_number=0,
        create_ref=1,
        writer_ref=2,
        read_ref=3,
        boundary_ref=4,
        title="公开看板只读",
        expectation="任何登录用户可以查看",
        counterexample="匿名不能查看",
        steps=["创建", "查看"],
    )
    return resource, actors, choice


def test_transfer_cannot_reuse_privilege_or_substitute_evidence():
    resource, actors, choice = transfer_proposal()
    assert rc.scenarios([resource], "a", actors, choice)["mode"] == "shared"
    for change in (
        dict(writer="viewer"),
        dict(reader="admin"),
        dict(control="viewer"),
        dict(control="peer"),
        dict(boundary_ref=3),
        dict(marker_field="unknown"),
        dict(role_number=1),
        dict(read_ref=4),
    ):
        with pytest.raises(ValueError):
            rc.scenarios([resource], "a", actors, choice.model_copy(update=change))
    choice = choice.model_copy(
        update=dict(read_ref=6, boundary_ref=5, role_number=1, control="peer")
    )
    assert "initial_relation" in rc.scenarios([resource], "a", actors, choice)["phases"]
    with pytest.raises(ValueError):
        rc.scenarios(
            [resource], "a", actors, choice.model_copy(update={"reader": "peer"})
        )
    assert not rc.role_options(
        [dict(name="Administrator", id=1), dict(name="Viewer", id=True)]
    )


def test_same_response_is_not_an_independent_identity(monkeypatch):
    actor = lambda subject: dict(subject=subject, staff=False, superuser=False)
    active = {"author": {"session": "one"}, "reader": {"session": "two"}}
    job = NS(
        sandbox=NS(
            info={
                "state": {"principals": {"author": actor("s1"), "reader": actor("s2")}}
            },
            sessions=active,
        ),
        target=NS(identities=dict(active)),
    )
    monkeypatch.setattr(
        rt.sessions, "cookies", lambda target, name: active.get(name, {})
    )
    assert len(rt.proof_prefix(job)) == 2
    active["reader"]["session"] = "one"
    with pytest.raises(ValueError):
        rt.proof_prefix(job)


@pytest.mark.parametrize(
    "discrepancy",
    [
        "server",
        "reuse",
        "missing",
        "body",
        "wrong_id",
        "control",
        "id",
        "value",
        "matched",
        "none",
    ],
)
def test_transfer_denial_requires_a_real_response_distinct_from_positive(discrepancy):
    resource, actors, choice = transfer_proposal()
    contract = rc.scenarios([resource], "a", actors, choice)
    events = [
        dict(
            phase=p,
            state="observed",
            object_id=None if "control" in p else 51,
            status=403 if "control" in p else 200,
            matched="control" not in p,
            marker_in_body="control" not in p,
            hits=0,
        )
        for p in contract["phases"]
    ]
    if discrepancy == "server":
        events[-1]["status"] = 500
    if discrepancy == "control":
        events[-1]["status"] = 404
    if discrepancy == "body":
        events[-1]["marker_in_body"] = True
    if discrepancy == "id":
        events[-1]["object_id"] = 51
    if discrepancy == "value":
        events[-1]["value_sha256"] = "a" * 64
    if discrepancy == "matched":
        events[-1]["matched"] = True
    if discrepancy == "wrong_id":
        events[-2]["object_id"] = 999
    if discrepancy == "missing":
        events.pop()
    if discrepancy == "reuse":
        events[-1] = events[-2]
    outcome = rt.summarize(contract, events)
    assert (outcome == "verified") == (discrepancy == "none")
    if discrepancy in ("missing", "reuse", "server"):
        assert outcome == "blocked"


def test_stop_evidence_is_scoped_to_current_goal_not_any_attempt():
    row = dict(
        batch=["first", "second"],
        choices=[dict(kind="open"), dict(kind="switch")],
        progress=dict(
            business_attempts={"1": 1}, preparation_steps={}, last_obstacle={}
        ),
    )
    args = dict(
        goal=2,
        choice=0,
        purpose="需要准备数据",
        state="missing_data",
        evidence="没有可用的记录",
        alternatives=[1],
        next_requirement="准备可核对的数据",
    )
    assert (
        pilot.stopped(pilot.PilotDecision(**args), row)["alternatives"]
        == row["choices"][:1]
    )
    for change in (
        dict(state="observed"),
        dict(next_requirement=""),
        dict(choice=1),
        dict(alternatives=[1, 1]),
        dict(alternatives=[3]),
        dict(choice=4, state="continue"),
        dict(evidence="   "),
    ):
        with pytest.raises(ValueError):
            pilot.stopped(pilot.PilotDecision(**{**args, **change}), row)
    with pytest.raises(ValidationError):
        pilot.PilotDecision(**dict(args, alternatives=[True]))


def test_unknown_dispatch_does_not_repeat_affected_goals_or_stop_unrelated_batches(
    monkeypatch,
):
    async def explore(group, journal):
        if group[0]["id"] == "A":
            runner.model.calls.append(dict(underlying_call=dict(outcome="unknown")))
            return "model_unknown"
        return "model_stop"

    runner = NS(
        explore=explore,
        discovery={},
        policy={},
        model=NS(calls=[]),
        tool=NS(close=AsyncMock()),
        replay=AsyncMock(),
    )
    monkeypatch.setattr(
        pilot,
        "chunks",
        lambda goals: [[dict(id="A")], [dict(id="A"), dict(id="B")], [dict(id="A")]],
    )
    journal = dict(batches=[], steps=[])
    asyncio.run(pilot.Explorer.run(runner, journal))
    assert [(row["goals"], row["stop"]) for row in journal["batches"]] == [
        (["A"], "model_unknown"),
        (["B"], "model_stop"),
    ]
    runner.replay.assert_awaited_once()


def test_projection_preserves_distinct_identity_and_server_only_evidence():
    from yanzhen.acceptanything.observations import records

    reviewer = runpy.run_path(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    rows = [
        dict(
            status="executed",
            actor="writer",
            call=1,
            goal="entry",
            table_probe=dict(
                slot="R1",
                state="returned",
                fields="matched",
                observations=["body-never-forward"],
            ),
            submitted_fields=dict(
                fields=[dict(field="group", value="hidden-label")],
                clock=dict(minutes=17),
            ),
            after=dict(counts={"R1": 0}),
        ),
        dict(status="blocked", actor="reader", call=2, goal="entry", record_read={}),
    ]
    for call, actor, code, count, state in (
        (3, "reader", 200, 1, "observed"),
        (4, "control", 404, 0, "not_found"),
    ):
        rows.append(
            dict(
                status="executed",
                actor=actor,
                call=call,
                goal="entry",
                record_read=dict(
                    slot="R1",
                    status=code,
                    matches=count,
                    state=state,
                    location="/unshared",
                ),
            )
        )
    for pos in range(5):
        assert records(rows[:pos]) == reviewer["review_record_history"](rows[:pos])
    table, reader, control = records(rows)
    assert table["comparison"] == "matched" and table["visible"] == 0
    assert table["names"] == ["group"] and table["minutes"] == 17
    assert reader["visible"] == 1 and reader["actor"] == "reader"
    assert control["status"] == 404 and control["state"] == "not_found"
    assert control["visible"] == 0 and control["actor"] == "control"
    assert not any(
        value in str(records(rows))
        for value in ("unshared", "body-never-forward", "hidden-label")
    )
