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
