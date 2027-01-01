"""The pilot may inspect concrete past objects but never turns a revisit into a pass."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import (
    bootstrap,
    observed_objects as observations,
    pilot,
    recovery,
)
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
roles = ("writer", "reviewer", "guest")
token = "qa" + "a" * 16


def session():
    actors = {role: {"subject": digest(role)} for role in roles}
    target = {"id": "fixture", "identities": list(roles)}
    phases = [
        "baseline",
        "create",
        "owner_read",
        "peer_read",
        "control_read",
        "repeat_read",
        "repeat_control",
    ]
    trace = []
    for index, phase in enumerate(phases):
        denied = phase in ("control_read", "repeat_control")
        trace.append(
            dict(
                phase=phase,
                state="observed",
                method="POST" if index == 1 else "GET",
                path="/data/7" if index > 1 else "/data",
                status=403 if denied else 200,
                hits=0,
                matched=not denied,
                marker_in_body=not denied,
                value_sha256=None if denied else digest(token),
                object_id=None if denied else 7,
            )
        )
    contract = dict(
        writer=roles[0],
        reader=roles[1],
        control=roles[2],
        actors=digest(actors),
        mode="shared",
        source=digest("fixture"),
        path="/data",
        detail="/data/{id}",
        field="title",
        phases=phases,
    )
    plan = dict(
        automation=dict(transfers=dict(actors=actors, cases=[dict(contract=contract)])),
        project=dict(source_sha256=contract["source"]),
        target=target,
        pilot=dict(
            actors=list(roles), object_reads=1, decision_version=2, handoff_version=1
        ),
    )
    state = dict(
        plan=plan,
        digest=digest(plan),
        approval=dict(approved=True, digest=digest(plan)),
        transfer_results=[
            dict(
                parent=digest(plan),
                state="verified",
                events=trace,
                chain=digest(trace),
                object_id=7,
                marker=token,
                contract=digest(contract),
            )
        ],
    )
    return SimpleNamespace(
        check_lease=lambda: None,
        state=state,
        actors=actors,
        target=SimpleNamespace(model_dump=lambda: target),
    )


def test_once_per_identity_only_from_verified_events(monkeypatch):
    job = session()
    reader = observations.Reader(job)
    (option,) = reader.options("reviewer")
    assert set(option) == {
        "kind",
        "root",
        "step",
        "collection",
        "sample",
    } and not reader.options("else")
    assert "revisit" not in pilot.BUSINESS_ACTIONS
    events = []

    async def get(_, actor, method, path):
        events.append((actor, method, path))
        return (
            dict(status=200, size=20, response_sha256=digest("response")),
            dict(id=7, title=token),
        )

    monkeypatch.setattr(observations.transport, "proof_prefix", lambda _: job.actors)
    monkeypatch.setattr(observations.transport, "request", get)

    async def exercise():
        for act in [
            dict(option, root=True),
            dict(option, step=False),
            dict(option, path="/else"),
            dict(option, step=1),
        ]:
            with pytest.raises(ValueError):
                await reader.observe("reviewer", act)
        with pytest.raises(ValueError):
            await reader.observe("stranger", option)
        row = await reader.observe("reviewer", option)
        assert not reader.options("reviewer") and reader.options("writer")
        with pytest.raises(ValueError):
            await reader.observe("reviewer", option)
        job.state["transfer_results"][0]["events"][2]["path"] = "/data/8"
        with pytest.raises(ValueError):
            await reader.observe("writer", option)
        assert not list(observations.objects(job.state))
        return row

    response = asyncio.run(exercise())
    assert response["same"] is True and events == [("reviewer", "GET", "/data/7")]


@pytest.mark.parametrize(
    "body,status,expected",
    [
        (dict(id=7, title=token), 200, True),
        (dict(id=7, title=token), 403, False),
        (dict(id=8, title=token), 200, False),
        (dict(id=True, title=token), 200, False),
        (dict(id=7, title=token + "!"), 200, False),
        (dict(id=7, pk=8, title=token), 200, False),
        (None, 403, False),
    ],
)
def test_object_response_and_offline_replay(monkeypatch, body, status, expected):
    job = session()
    reader = observations.Reader(job)
    actor = "guest"
    (option,) = reader.options(actor)

    async def get(*_):
        return dict(status=status, size=21, response_sha256=digest("response")), body

    monkeypatch.setattr(observations.transport, "proof_prefix", lambda _: job.actors)
    monkeypatch.setattr(observations.transport, "request", get)
    receipt = asyncio.run(reader.observe(actor, option))
    assert receipt["same"] is expected
    r = dict(
        actor=actor,
        http=status,
        action=option,
        choices=[option],
        move={"choice": 1},
        authorization="approved",
        status="executed",
        object_receipt=receipt,
        after=dict(
            actor=actor, channel="api", path="[object]", counts={}, same_object=expected
        ),
    )

    def verify(row, seen):
        review["review_object_options"](job.state, job.state["plan"], row, seen)

    seen = set()
    verify(r, seen)
    with pytest.raises(ValueError):
        verify(r, seen)
    for delta in [
        dict(actor="other"),
        dict(object_id=8),
        dict(received_id=True),
        dict(method="POST"),
        dict(path="/else"),
        dict(size=-1),
        dict(same=not expected),
        dict(fields_sha256=digest("other")),
        dict(choice=dict(option, step=False)),
    ]:
        changed = deepcopy(r)
        changed["object_receipt"].update(delta)
        with pytest.raises(ValueError):
            verify(changed, set())
    for altered in [
        dict(option, step=False),
        dict(option, collection="/else"),
        dict(option, root=2),
    ]:
        with pytest.raises(ValueError):
            verify(dict(r, choices=[option, altered]), set())
    with pytest.raises(ValueError):
        verify(dict(r, status="blocked"), set())
    with pytest.raises(ValueError):
        verify(dict(r, after=dict(r["after"], same_object=not expected)), set())


def test_expired_follow_up_preserves_proven_session_and_keeps_planning_failure():
    async def run():
        sb = SimpleNamespace(info={"onboarding": {"state": "verified"}}, issues=[])
        ledger = []

        async def hang(*a):
            await asyncio.Event().wait()

        model = SimpleNamespace(calls=[], max_calls=0, complete=hang)

        async def after(*unused):
            await recovery.choose(
                model, ledger, {}, [{"kind": "initial_preferences"}], lambda: None
            )

        await bootstrap.advance_verified(sb, after, None, None, None, limit=0.01)
        assert sb.info["onboarding"]["state"] == "verified" and sb.issues
        assert sb.info["preference_observation"]["error"] == "TimeoutError"
        assert ledger[0]["state"] == "unavailable" and "selection" not in ledger[0]

    asyncio.run(run())
