"""A count of design drafts is not a count of verified business journeys."""

import runpy
from copy import deepcopy
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from yanzhen.acceptanything.draft_trace import draft_evidence
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
web = Path("yanzhen/web")


def state():
    goals = [
        "sample",
        "scope",
        "passive",
        "deferred",
        "closed",
        "untouched",
        "attempt",
        "unserved",
        "ready",
    ]
    evidence = [{"id": "ob", "text": "Read records", "line": 1, "path": "README"}]
    d = {
        "blueprints": [
            {
                "id": k,
                "cases": ["req1"],
                "refs": ["ob"],
                "flow": {
                    "title": "同名 <x-test> 标题 " + k,
                    "counterexample": "反例",
                    "expected": "更新",
                    "roles": ["甲"],
                    "steps": ["读回"],
                    "preconditions": ["已有账号"],
                },
            }
            for k in goals
        ],
        "obligations": evidence,
        "cases": [
            {
                "id": "req1",
                "kind": "linked-views",
                "view_draft": "scope",
                "assertions": [{"id": "a"}],
            }
        ],
    }
    a = {"discovery": d, "preparation": {"environment": {"state": "ready"}}}
    p = {"automation": a, "draft_trace_version": 1, "pilot": {"drafts": goals}}
    steps = [
        {
            "call": 1,
            "goal": "sample",
            "batch": goals,
            "status": "executed",
            "action": {"kind": "compare_json"},
            "after": {
                "sample": {
                    "state": "same",
                    "peer": "anonymous",
                    "checks": [
                        {
                            "outcome": "same",
                            "actor": "member",
                            "view": "list",
                            "status": 200,
                        }
                    ],
                }
            },
        },
        {
            "call": 2,
            "goal": "passive",
            "batch": goals,
            "status": "blocked",
            "action": {"kind": "open"},
            "reason": "只读受限",
            "restricted_view": {
                "kind": "navigation_only",
                "path": "/notes",
                "denied": [{}],
            },
        },
        {
            "call": 3,
            "goal": "attempt",
            "batch": goals,
            "status": "executed",
            "action": {"kind": "create"},
            "deferred": [
                {
                    "state": "missing_data",
                    "goal": 4,
                    "required": "缺少对象",
                    "observation": "列表为空",
                }
            ],
        },
        {
            "call": 4,
            "status": "stop",
            "batch": goals,
            "closure": {"scope": "goal", "number": 5},
            "move": {"choice": 0, "goal": 5},
            "stop_detail": {
                "category": "missing_identity",
                "required": "需第二位成员",
                "observation": "暂无会话",
            },
        },
        {
            "call": 5,
            "status": "stop",
            "batch": goals,
            "closure": {"scope": "batch", "number": 0},
            "move": {"choice": 0, "goal": 0},
            "stop_detail": {
                "category": "missing_basis",
                "required": "整批缺依据",
                "observation": "没有引用",
            },
        },
        {
            "call": 6,
            "goal": "ready",
            "batch": ["ready"],
            "status": "executed",
            "action": {"kind": "open"},
        },
    ]
    s = {
        "status": "blocked",
        "workflow_state": "COMPLETED",
        "digest": digest(p),
        "plan": p,
        "automation": a,
        "sha256": "1" * 64,
        "coverage": [
            {
                "checks": [
                    {
                        "contract_id": "req1",
                        "predicate_id": "a",
                        "verdict": "fail",
                        "evidence": ["receipt"],
                    }
                ]
            }
        ],
        "pilot": {
            "steps": steps,
            "batches": [
                {"goals": goals[:7], "stop": "model_stop"},
                {"goals": goals[7:], "stop": "model_unknown"},
            ],
        },
    }
    s["draft_trace"] = draft_evidence(s, p)
    return s


def test_no_credit_from_shared_quotes_or_batch_stop():
    s = state()
    ledger = s["draft_trace"]
    rows = {r["id"]: r for r in ledger["rows"]}
    assert ledger["counts"] == {
        "readback": 2,
        "limited_view": 1,
        "preparation": 1,
        "attempt": 1,
        "design": 4,
    }
    assert sum(ledger["without_attempt"].values()) == 6
    assert rows["passive"]["actions"] == [] and rows["passive"]["pages"] == [2]
    assert (
        rows["closed"]["context"] == "missing_identity"
        and rows["deferred"]["context"] == "missing_data"
    )
    assert rows["untouched"]["context"] == "no_goal_reason"
    assert (
        rows["unserved"]["attribution"] == "batch"
        and rows["unserved"]["context"] == "model_unknown"
    )
    assert (
        rows["sample"]["readbacks"] == [1]
        and rows["scope"]["evidence"][0]["channel"] == "linked_views"
    )
    assert all("verdict" not in r and "passed" not in r for r in rows.values())
    review["check_draft_trace"](s, s["plan"])


def test_only_direct_qualified_observations():
    s = state()
    s["coverage"][0]["checks"][0]["ambiguous"] = True
    s["pilot"]["steps"][0]["after"]["sample"]["state"] = "unavailable"
    assert "readback" not in draft_evidence(s, s["plan"])["counts"]
    assert draft_evidence(s, s["plan"])["counts"]["attempt"] == 3
    s["coverage"] = []
    s["pilot"]["steps"] = []
    s["pilot"]["batches"] = []
    s["plan"].pop("pilot")
    s["automation"]["preparation"]["environment"]["state"] = "blocked"
    assert draft_evidence(s, s["plan"])["without_attempt"] == {"environment": 9}
    s["automation"]["preparation"]["environment"]["state"] = "ready"
    assert draft_evidence(s, s["plan"])["without_attempt"] == {"no_protocol": 9}


@pytest.mark.parametrize(
    "bad",
    [
        "reference",
        "owner",
        "batch",
        "stop",
        "trigger",
        "extra",
        "counts",
        "running",
        "missing",
        "parent",
    ],
)
def test_reviewer_checks_projection(bad):
    s = state()
    rows = s["draft_trace"]["rows"]
    if bad == "owner":
        rows[0]["id"] = "scope"
    if bad == "reference":
        rows[0]["readbacks"].append(2)
    if bad == "batch":
        rows[0]["batch"]["number"] = 2
    if bad == "stop":
        rows[5]["stop"] = rows[4]["stop"]
    if bad == "trigger":
        s["pilot"]["steps"][0]["after"]["sample"]["state"] = "difference"
    if bad == "extra":
        rows.append(deepcopy(rows[0]))
    if bad == "counts":
        s["draft_trace"]["counts"]["readback"] += 1
    if bad == "running":
        s["workflow_state"] = "RUNNING"
    if bad == "missing":
        del s["draft_trace"]
    if bad == "parent":
        s["draft_trace"]["parent"] = "b" * 64
    with pytest.raises(ValueError):
        review["check_draft_trace"](s, s["plan"])


def test_roles_without_authority_never_claim_other_draft():
    s = state()
    a = s["automation"]
    role = {
        "domain": "untouched",
        "roles": None,
        "role_basis": "observation_only",
        "path": "/records",
    }
    a["role_collection"] = {"contract": role}
    events = [{"kind": "create", "sent": True}]
    res = s["role_collection_result"] = {
        "events": events,
        "chain": digest(events),
        "parent": digest(s["plan"]),
        "contract": digest(role),
        "state": "consistent",
    }
    out = draft_evidence(s, s["plan"])
    assert (
        out["counts"]["readback"] == 3
        and out["rows"][5]["evidence"][0]["channel"] == "role_collection"
    )
    res["chain"] = "a" * 64
    assert draft_evidence(s, s["plan"])["counts"]["readback"] == 2


def test_draft_groups_use_persisted_rows_at_390px():
    s = state()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            tab = browser.new_page(viewport={"width": 390, "height": 800})
            errors = []
            tab.on("pageerror", lambda x: errors.append(str(x)))
            tab.set_content(
                (web / "fusion.html").read_text().replace('src="/static/fusion.js"', "")
            )
            tab.add_style_tag(path=str(web / "fusion.css"))
            tab.add_script_tag(
                content=(web / "fusion.js").read_text().strip().removesuffix("init();")
            )
            tab.evaluate(
                """s=>{current=s;document.getElementById('root').innerHTML=draftList(s,s.automation.discovery);}""",
                s,
            )
            tab.locator(".drafts>summary").click()
            root = tab.locator(".drafts")
            assert (
                "有直接读回 2" in root.inner_text()
                and "仅完成设计 4" in root.inner_text()
            )
            assert root.locator("x-test").count() == 0
            root.locator(".draft-group>summary", has_text="缺少身份").click()
            root.locator('[data-detail="draft:4"]').click()
            assert "需第二位成员" in tab.locator("#panel").inner_text()
            assert "整批缺依据" not in tab.locator("#panel").inner_text()
            assert root.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            assert not errors
        finally:
            browser.close()


def replay_case(surface="read_api", same=False):
    s = state()
    p = s["plan"]
    p["draft_trace_version"] = 2
    j = s["pilot"]
    s["digest"] = j["parent"] = digest(p)
    path = "/examples"
    writer = j["steps"][2]
    writer.update(
        action={"kind": "create_api", "slot": "R1"},
        actor="member",
        marker="qa-" + "1" * 16,
    )
    read = j["steps"][5]
    who = "member" if same else "reader"
    read.update(
        actor=who,
        action={"kind": surface, "slot": "R1"},
        after={"counts": {"R1": 1}, "path": path},
    )
    edge = {
        "slot": "R1",
        "write": 3,
        "read": 6,
        "writer": "member",
        "reader": who,
        "cross_session": not same,
        "count": 1,
    }
    j["readbacks"] = [edge]
    trial = {
        "edge": deepcopy(edge),
        "control": "qa-" + "0" * 16,
        "path": path,
        "channel": "api" if surface == "read_api" else "browser",
        "state": "reobserved",
    }
    counts = {"R1": 1, "absent": 0}
    if surface == "read_api":
        obs = [{"http": 200, "payload_digest": "a" * 64, "api_counts": counts}]
    else:
        obs = [{"actor": who, "path": path, "counts": counts}]
        if surface == "search":
            for value, n in [(writer["marker"], 1), (trial["control"], 0), ("", 1)]:
                obs.append(
                    {
                        "actor": who,
                        "path": path,
                        "counts": {"R1": n, "absent": 0},
                        "query": value,
                    }
                )
    trial["observations"] = obs
    j["replays"] = [trial]
    s["draft_trace"] = draft_evidence(s, p)
    return s


@pytest.mark.parametrize("surface", ["read_api", "open", "home", "reload", "search"])
@pytest.mark.parametrize("same", [True, False])
def test_fresh_read_origin_only(surface, same):
    s = replay_case(surface, same)
    r = s["draft_trace"]["rows"]
    assert r[6]["progress"] == "readback"
    assert r[6]["evidence"] == [
        {"channel": "pilot_replay", "source": 1, "acted": True, "readback": True}
    ]
    assert r[8]["progress"] != "readback"
    review["verify_replays"](s["pilot"])
    review["check_draft_trace"](s, s["plan"])
    p = s["plan"]
    p["draft_trace_version"] = 1
    s["pilot"]["parent"] = digest(p)
    assert draft_evidence(s, p)["rows"][6]["progress"] == "attempt"


@pytest.mark.parametrize(
    "bad",
    [
        "index",
        "owner",
        "other",
        "bool",
        "count",
        "path",
        "control",
        "failed",
        "not_found",
        "counterexample",
        "missing",
        "orphan",
        "plan",
        "sent",
        "responded",
        "unlinked",
        "search",
        "selector",
        "swapped",
        "status",
        "marker",
        "role",
        "same_probe",
    ],
)
def test_replay_cannot_upgrade_unrelated_or_incomplete(bad):
    s = replay_case(
        "search" if bad in ("search", "selector", "swapped", "role") else "read_api"
    )
    j = s["pilot"]
    t = j["replays"][0]
    ed = t["edge"]
    w, r = j["steps"][2], j["steps"][5]
    obs = t["observations"]
    if bad == "index":
        ed["write"] = 0
    if bad == "owner":
        w["actor"] = "anonymous"
    if bad == "other":
        w["goal"] = "no_such_draft"
    if bad == "bool":
        obs[0]["api_counts"]["R1"] = True
    if bad == "count":
        r["after"]["counts"]["R1"] = 2
    if bad == "path":
        t["path"] = "/other"
    if bad == "control":
        obs[0]["api_counts"]["absent"] = 1
    if bad == "failed":
        t["state"] = "review"
    if bad == "not_found":
        obs[0]["api_counts"]["R1"] = 0
    if bad == "counterexample":
        obs[0]["api_counts"].pop("absent")
    if bad == "missing":
        t.pop("observations")
    if bad == "orphan":
        j.pop("readbacks")
    if bad == "plan":
        j["parent"] = "0" * 64
    if bad == "sent":
        w["status"] = "blocked"
    if bad == "responded":
        r["status"] = "blocked"
    if bad == "unlinked":
        w["action"]["slot"] = "R2"
    if bad == "search":
        obs[-1]["counts"]["R1"] = 0
    if bad == "selector":
        obs[2]["query"] = "different"
    if bad == "swapped":
        obs.reverse()
    if bad == "status":
        obs[0]["http"] = 404
    if bad == "marker":
        t["control"] = w["marker"]
    if bad == "role":
        obs[0]["actor"] = "member"
    if bad == "same_probe":
        ed["cross_session"] = False
    assert draft_evidence(s, s["plan"])["rows"][6]["progress"] != "readback"
    with pytest.raises(ValueError):
        review["check_draft_trace"](s, s["plan"])


def test_replay_link_ui():
    s = replay_case("read_api")
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        try:
            tab = b.new_page()
            tab.add_script_tag(
                content=(web / "fusion.js").read_text().strip().removesuffix("init();")
            )
            out = tab.evaluate(
                "s=>draftTraces(s,s.automation.discovery).map(t=>t.timeline.filter(r=>r.record?.replay))",
                s,
            )
            assert len(out[6]) == 1 and sum(map(len, out)) == 1
            assert out[6][0]["record"]["reader"]["call"] == 6
        finally:
            b.close()


@pytest.mark.parametrize("version", [1, 2, 3, True, 4, None])
def test_gate_writes_the_same_trace_that_the_offline_reviewer_requires(monkeypatch, version):
    import asyncio
    from types import SimpleNamespace

    from yanzhen.acceptanything import workflow

    s = state()
    del s["draft_trace"]
    s["automation"]["discovery"].pop("obligations")
    p = s["plan"]
    p["draft_trace_version"] = version
    s["digest"] = digest(p)
    if version == 3:
        report = {
            "parent": s["digest"],
            "tasks": [
                {
                    "source": {"goal": "untouched", "prepared_by": "sample"},
                    "events": [
                        {"action": "locate", "state": "observed"},
                        {"action": "peer", "state": "observed"},
                        {"action": "page", "state": "blocked"},
                    ],
                }
            ],
        }
        report["digest"] = digest(report)
        s["followup"] = report
    job = SimpleNamespace(
        state=s, auto=True, sandbox=None, directory=None, bundle=None, run=None,
        coverage=[], req=SimpleNamespace(scope_confirmed=False),
    )
    monkeypatch.setattr(workflow.bridge, "decide", lambda *_: {"gate": {"decision": "allow"}})
    if type(version) is not int or version not in (1, 2, 3):
        with pytest.raises(ValueError):
            asyncio.run(workflow.Job.gate(job))
        with pytest.raises(ValueError):
            review["check_draft_trace"](s, p)
        return
    asyncio.run(workflow.Job.gate(job))
    assert s["draft_trace"]["version"] == version
    review["check_draft_trace"](s, p)
    if version == 3:
        row = next(v for v in s["draft_trace"]["rows"] if v["id"] == "untouched")
        assert [x["channel"] for x in row["evidence"]] == ["followup_peer"]
        row["evidence"].clear()
        with pytest.raises(ValueError):
            review["check_draft_trace"](s, p)
