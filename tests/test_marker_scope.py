"""An unresolved general list must stay unresolved even after a successful scoped trial."""

from __future__ import annotations

import asyncio
import json
import runpy
from copy import deepcopy

import pytest
from aiohttp import web

from yanzhen.acceptanything import (
    collaboration_contract,
    marker_scope,
    obligations,
    peer,
    pilot,
    query_contract,
    surfaces,
)
from yanzhen.acceptanything import collections_api as api
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Action, Run, Target, digest
from yanzhen.verifyagent.security import TargetPolicy

shared = runpy.run_path("tests/test_frozen_workflows.py")
review = shared["REVIEW"]


def doc():
    root = shared["legacy_spec"]()
    get = root["paths"]["/entries"]["get"]
    get["responses"]["200"]["schema"] = get["responses"]["200"]["schema"]["properties"][
        "entries"
    ]
    get["description"] = "Returns all entries."
    get["parameters"] = [
        {
            "name": "search",
            "in": "query",
            "type": "string",
            "description": "Search entries by title.",
        }
    ]
    return root


class Planner:
    def __init__(self):
        self.calls = []
        self.max_calls = 0

    async def complete(self, name, request, schema):
        assert name == "collection_plan"
        assert request["resources"][1]["read_scope"]["parameter"]["name"] == "search"
        self.calls.append(request)
        return schema(
            cases=[
                api.Design(
                    resource=1,
                    writer="member",
                    reader="member",
                    field="title",
                    verification=api.phases("member", "member"),
                    title="检索本次新建标题",
                    counterexample="新建后检索不到标记",
                )
            ]
        )


async def trial(tmp, mode=""):
    record = []
    log = []
    source = doc()
    get = source["paths"]["/entries"]["get"]
    if mode == "undeclared":
        del get["parameters"]
    if mode == "unrelated":
        get["parameters"][0]["description"] = "Search entries by location."
    if mode == "ambiguous":
        get["parameters"].append({**get["parameters"][0], "name": "q"})
    if mode == "forbidden":
        get["parameters"][0]["name"] = "callback"
    if mode == "duplicate":
        get["parameters"] *= 2
    (tmp / "swagger.json").write_text(json.dumps(source, indent=2))

    async def handle(req):
        log.append((req.method, req.path_qs))
        if req.method == "PUT":
            assert not req.query and not record
            data = await req.json()
            record.append(dict(id=19, **data))
            return web.json_response(record[0], status=201)
        base = [{"id": 3, "title": "Inbox"}, {"id": 5, "title": "Saved"}]
        if not req.query:
            return web.json_response(base, headers={"X-Total-Count": "1"})
        value = req.query["search"]
        out = [row for row in record if row["title"] == value]
        if mode == "ignored" or mode == "nonempty" and len(log) == 4:
            out = base
        if mode == "second" and len(log) == 3:
            out = base
        if mode == "stale" and len(log) == 4:
            out = [{"id": 5, "title": value}]
        headers = {"X-Total-Count": str(len(out))}
        if mode == "partial" or mode == "later" and len(log) == 4:
            headers["X-Next-Page"] = "more"
        if mode == "repeat" and len(log) == 7:
            out = [{"id": 20, "title": value}]
        return web.json_response(out, headers=headers)

    app = web.Application()
    app.add_routes([web.get("/api/entries", handle), web.put("/api/entries", handle)])
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    base = f"http://127.0.0.1:{runner.addresses[0][1]}"
    target = Target(
        name="本地临时",
        base_url=base + "/",
        authorized=True,
        environment="test",
        identities={"member": {}},
    )
    MANAGED_ORIGINS.add(base)
    sessions.bind(target, {"member": ("sid", "synthetic-session")})
    ex = None
    try:
        scope = Scope(tmp)
        obligations.register(scope, [])
        api.declarations(scope)
        model = Planner()
        plans = await api.plan(scope, target, {}, model, lambda: None)
        if mode in {
            "undeclared",
            "unrelated",
            "ambiguous",
            "forbidden",
            "duplicate",
            "partial",
            "ignored",
            "second",
        }:
            assert not plans and not model.calls and not record
            assert 0 < len(log) <= 3
            return
        assert plans, scope.report["collections"]
        obligations.attach(scope)
        (item,) = plans.values()
        cid = item.requirement
        bundle = compile_journeys(
            *scope.finish(), target, JourneyPlan(cases=[item]), [cid]
        )
        obligations.qualify(bundle, scope)
        contract = bundle.contracts[0]
        case = scope.report["cases"][0]
        j = scope.report["collections"]
        opt = j["candidates"][0]
        plan = {
            "target": target.model_dump(),
            "contracts": [contract.model_dump()],
            "scenarios": {cid: bundle.discovery["design"]["scenarios"][0]},
            "automation": {
                "environment": {"environment": "isolated"},
                "discovery": scope.report,
            },
        }
        receipt = shared["model"]("collection_plan", j["rounds"][0]["decision"])
        review["verify_collections"](receipt, plan, scope.report)
        review["verify_marker_filter"](j, case, opt, tmp)
        assert all(x.source.basis == "assumption" for x in contract.postconditions)
        assert not j["probes"][0].get("observed_collection")
        assert "read_scope" in case
        assert not [q for q in pilot.api_options(scope.report, "member")]
        ex = ToolExecutor(
            target,
            Run(
                bundle_id=bundle.id,
                target_id=target.id,
                contract_digest=bundle.digest,
                planner="manual",
            ),
            TargetPolicy(target),
        )
        ex.bindings = True
        ex.current_contract = cid
        for op in scope.operations:
            act = Action(**op["action"])
            if act.method == "PUT":
                if mode == "marker":
                    act.json_body["title"] = "qa-" + "0" * 16
                if mode == "key":
                    act.value["marker_query"] = "bogus"
                if mode == "scope":
                    act.value.pop("marker_query")
                if mode == "actor":
                    act.actor = "anonymous"
            result = await ex.act(act, approved=True)
            if act.method == "PUT" and mode in {
                "marker",
                "key",
                "scope",
                "actor",
                "stale",
                "nonempty",
                "later",
            }:
                assert not result["ok"] and not record
                return
            assert result["ok"], result["error"]
            for check in contract.probes:
                if (
                    check.after_action_id == act.id
                    or check.phase == "after"
                    and act.id == item.steps[-1]
                ):
                    proof = await ex.probe(check)
                    if check.row_count and proof.provenance.get("ok"):
                        assert (
                            review["count_evidence"](
                                result["observed_value"],
                                check.model_dump(),
                                proof.provenance,
                            )
                            == proof.observed_value
                        )
        assert len(record) == 1 and len(log) == 7
        plan["surface"] = surfaces.surface_policy(plan)
        assert plan["surface"] == review["surface_policy"](plan)
        spec = plan["surface"]["resources"][0]
        s = {"plan": plan, "actions": ex.run.trace}
        witness = surfaces.surface_origin(s, spec)
        assert witness == review["surface_origin"](s, spec)
        if mode == "repeat":
            assert not witness
            return
        assert witness["markers"] == [record[0]["title"]]
        assert all(
            x[1].endswith("?search=" + record[0]["title"])
            for x in (log[3], log[5], log[6])
        )
        return s, receipt
    finally:
        if ex:
            await ex.close()
        sessions.expire(target.id)
        MANAGED_ORIGINS.discard(base)
        await runner.cleanup()


@pytest.mark.parametrize(
    "mode",
    [
        "",
        "undeclared",
        "unrelated",
        "ambiguous",
        "forbidden",
        "duplicate",
        "partial",
        "ignored",
        "second",
        "marker",
        "key",
        "scope",
        "actor",
        "stale",
        "nonempty",
        "later",
        "repeat",
    ],
)
def test_independent_empty_baselines_and_verified_create(tmp_path, mode):
    asyncio.run(trial(tmp_path, mode))


def test_scoped_paths_survive_transfer_to_new_browser_and_peer(tmp_path):
    s, _ = asyncio.run(trial(tmp_path))
    p = s["plan"]
    d = p["automation"]["discovery"]
    case = d["cases"][0]
    cid = case["id"]
    opt = d["collections"]["candidates"][0]
    choice = next(peer.menu(d))
    assert choice["scope"] == "仅检索本次测试标记"
    p["automation"]["peer_comparison"] = {
        "cases": [cid],
        "rounds": [{"selected": [cid], "decision": {"comparisons": [{"case": cid}]}}],
    }
    spec = peer.spec(p, cid)
    assert spec["path"].endswith("?search=" + spec["marker"])
    grant = {"parent": opt["path"]}
    info = {
        "parent": 19,
        "marker": spec["marker"],
        "parameter": case["read_scope"]["parameter"],
    }
    action = ("reader_list", "peer", "parent")
    assert (
        collaboration_contract.share_request(grant, info, action)["path"]
        == spec["path"]
    )
    assert review["share_request"](grant, info, action)["path"] == spec["path"]
    assert marker_scope.scoped_get(case, opt["path"], spec["marker"]) == spec["path"]
    assert review["scoped_get"](case, opt["path"], spec["marker"]) == spec["path"]
    offer = query_contract.query_offer(case, opt, [info["parameter"]])
    assert "marker_filter" == offer["scope"]
    batch = {
        "selected": [cid],
        "request": {"resources": [offer]},
        "decision": {"scenarios": [{"case": cid, "option": 1, "first": "saved"}]},
        "call": 1,
    }
    p["automation"]["query_trials"] = {"rounds": [batch]}
    (c,) = query_contract.query_contracts(p)
    assert c["sequence"] == ["saved", "absent"] * 2
    assert review["query_contracts"](p) == [c]
    events = [
        {
            "phase": phase,
            "observation": "same" if phase == "saved" else "empty",
            "sample": {"inventory": digest(phase)},
        }
        for phase in c["sequence"]
    ]
    row = {"origin": info, "events": events, "contract": c}
    assert (
        review["query_outcome"](row)
        == query_contract.query_outcome(row)
        == "filtered_samples"
    )
    events[-1]["sample"]["inventory"] = digest("impossible")
    assert query_contract.query_outcome(row) == "unstable"


def test_forged_filter_receipts_and_endpoint_are_rejected(tmp_path):
    s, receipt = asyncio.run(trial(tmp_path))
    for attack in [
        "scope",
        "repeat",
        "substitute",
        "URL",
        "unverified",
        "false_total",
        "param",
        "original_request",
        "control",
        "reuse",
    ]:
        p = deepcopy(s["plan"])
        d = p["automation"]["discovery"]
        case = d["cases"][0]
        j = d["collections"]
        probe = j["probes"][0]
        trial_ = probe["filter_trial"]
        actions = p["scenarios"][case["id"]]["actions"]
        marker = actions[1]["json_body"]["title"]
        if attack == "scope":
            case.pop("read_scope")
        if attack == "repeat":
            trial_["checks"][1] = deepcopy(trial_["checks"][0])
        if attack == "substitute":
            trial_["checks"][0]["length"] = 2
        if attack == "URL":
            actions[3]["url"] = "api/entries"
        if attack == "unverified":
            probe["observed_collection"] = True
        if attack == "false_total":
            probe["totals"] = {"x-total-count": 2}
        if attack == "param":
            actions[1]["value"]["marker_query"] = "extra"
        if attack == "original_request":
            trial_["parameter"]["name"] = "other"
        if attack == "control":
            trial_["checks"][1]["totals"] = {"x-total-count": 1}
        if attack == "reuse":
            sample = trial_["checks"][0]
            sample["marker"] = marker
            sample["path"] = marker_scope.scoped_get(case, "/api/entries", marker)
        if attack in ("repeat", "reuse", "control", "substitute"):
            case["read_scope"]["probes"] = digest(trial_)
        with pytest.raises((KeyError, ValueError)):
            review["verify_collections"](receipt, p, d)
    (tmp_path / "swagger.json").write_text("{}")
    p = s["plan"]
    d = p["automation"]["discovery"]
    j = d["collections"]
    with pytest.raises(ValueError):
        review["verify_marker_filter"](j, d["cases"][0], j["candidates"][0], tmp_path)
