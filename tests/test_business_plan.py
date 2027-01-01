"""Ground business plans in prior views, keeping all non-evidence separate."""

import asyncio
import json
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import business_plan as bp
from yanzhen.acceptanything import draft_trace, pilot
from yanzhen.verifyagent.codex_sol import strict_schema
from yanzhen.verifyagent.schema import Target, digest

agenda = runpy.run_path("tests/test_agenda.py")
review = agenda["verify"]


def route(goal=2):
    return {
        "pathways": [
            {
                "goal": goal,
                "actors": ["anonymous"],
                "plan": "选择两个不同对象后重读",
                "countercheck": "核对列表中另一项",
                "alternative": "尝试已知入口",
            }
        ],
        "rationale": "访客可从列表读取",
    }


def hold(**overrides):
    return {
        "gaps": [
            {
                "goals": [1],
                "observations": [1],
                "kind": "missing_entry",
                "explanation": "页面没有可提交的表单",
                "next_step": "确认身份切换后的入口",
                **overrides,
            }
        ]
    }


class Designer:
    bad = False
    unknown = False

    def __init__(self, provider, max_calls):
        self.calls = []
        self.max_calls = max_calls

    async def complete(self, task, data, schema):
        strict_schema(schema)
        meta = {
            "task": task,
            "call_record": f"choice-{len(self.calls)}.json",
            "input_digest": digest(data),
            "request_sent": True,
            "status": "completed",
        }
        self.calls.append(
            {
                "task": task,
                "input_digest": digest(data),
                "status": "completed",
                "runtime": {"framework": "openjiuwen"},
                "underlying_call": meta,
            }
        )
        out = bp.store.ARTIFACTS / "verifyagent" / "model-calls" / meta["call_record"]
        out.parent.mkdir(parents=True, exist_ok=True)
        if self.unknown:
            meta.update(outcome="unknown", status="failed")
            out.write_text(json.dumps({"metadata": meta}))
            raise TimeoutError()
        original = (
            route(15 if self.bad else 2) if task == "business_pathways" else hold()
        )
        out.write_text(
            json.dumps({"metadata": meta, "unvalidated_model_candidate": original})
        )
        return schema(**original)

    def usage(self):
        return {"calls": self.calls}


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(bp.store, "ARTIFACTS", tmp_path)
    monkeypatch.setattr(bp, "ModelClient", Designer)


def state():
    flow = {
        "title": "阅读示例",
        "roles": ["访客"],
        "steps": ["打开"],
        "expected": "显示记录",
        "preconditions": ["已有数据"],
        "counterexample": "不返回无关记录",
    }
    d = {
        "draft_version": 2,
        "blueprints": [
            {"id": str(i), "refs": ["D"], "flow": flow} for i in range(1, 4)
        ],
    }
    target = Target(
        name="本地",
        base_url="http://127.0.0.1:9600/",
        authorized=True,
        environment="test",
    )
    policy = pilot.mandate(d, target, detailed=True)
    policy.update(pathway_version=1)
    p = {"automation": {"discovery": d}, "pilot": policy, "draft_trace_version": 1}
    return {
        "plan": p,
        "digest": digest(p),
        "pilot": {
            "batches": [],
            "steps": [],
            "prior_trials": [],
            "scoped": [],
            "parent": digest(p),
        },
    }


async def run(s):
    planner = bp.Planner(s, lambda: None, lambda: None)
    p = s["plan"]
    j = s["pilot"]
    group = list(pilot.goals(p["automation"]["discovery"], p["pilot"]))
    b = {"goals": ["1", "2", "3"], "stop": "pending"}
    j["batches"].append(b)
    b["plan"] = await planner.begin(group, j)
    step = {
        "call": 1,
        "status": "executed",
        "goal": "1",
        "actor": "anonymous",
        "before": {"path": "/"},
        "after": {"path": "/catalog"},
        "action": {"kind": "navigate"},
        "batch": b["goals"],
        "choices": [{"kind": "navigate"}],
    }
    j["steps"].append(step)
    b.update(decisions=1, stop="model_stop")
    await planner.close_batch(group, [step], b, b["plan"], 1)
    planner.finish()
    return s


def test_advice_never_counts_as_observation_or_attempt(isolated):
    s = asyncio.run(run(state()))
    p = s["plan"]
    assert [r["state"] for r in s["business_plan"]["rounds"]] == [
        "accepted",
        "accepted",
    ]
    review["verify_business_plan"](s, p)
    rows = draft_trace.draft_evidence(s, p)
    assert rows == review["draft_evidence"](s, p)
    a, b, c = rows["rows"]
    assert a["attribution"] == "retrospective" and a["context"] == "missing_entry"
    assert (
        b["context"] == c["context"] == "not_reached"
        and b["progress"] == c["progress"] == "design"
    )
    assert not any(r["readbacks"] or r["actions"] for r in (a, b, c))


@pytest.mark.parametrize("cause", ["invalid", "unknown"])
def test_invalid_plan_not_accepted_or_reissued(isolated, monkeypatch, cause):
    monkeypatch.setattr(Designer, "unknown" if cause == "unknown" else "bad", True)
    s = asyncio.run(run(state()))
    assert s["pilot"]["batches"][0]["plan"] is None
    assert [r["state"] for r in s["business_plan"]["rounds"]] == (
        ["unknown"] if cause == "unknown" else ["rejected", "accepted"]
    )
    review["verify_business_plan"](s, s["plan"])


@pytest.mark.parametrize(
    "tamper", ["actor", "digest", "ref", "alias", "receipt", "call", "stop", "extra"]
)
def test_detect_drift_even_if_rehashed(isolated, tamper):
    s = asyncio.run(run(state()))
    j = s["pilot"]
    plan = s["business_plan"]
    r = plan["rounds"]
    if tamper == "actor":
        r[0]["decision"]["pathways"][0]["actors"] = ["invented"]
    if tamper == "digest":
        r[1]["input_digest"] = "1" * 64
    if tamper == "ref":
        r[1]["decision"]["gaps"][0]["observations"] = [2]
    if tamper == "alias":
        j["batches"][0]["plan"] = route(1)
    if tamper == "receipt":
        plan["receipts"][0]["unvalidated_model_candidate"]["pathways"][0]["goal"] = True
    if tamper == "call":
        j["steps"][0]["call"] = 4
    if tamper == "stop":
        j["batches"][0]["stop"] = "model_unknown"
    if tamper == "extra":
        r.append(r[-1])
    plan.pop("digest")
    plan["digest"] = digest(plan)
    with pytest.raises(ValueError):
        review["verify_business_plan"](s, s["plan"])


@pytest.mark.parametrize(
    "params",
    [
        {"goals": [2]},
        {"goals": [1, 1]},
        {"observations": [True]},
        {"observations": [1, 1]},
        {"observations": []},
        {"kind": "bad"},
        {"kind": []},
        {"explanation": "English"},
    ],
)
def test_refuse_unobserved_claims_or_other_goals(params):
    req = {
        "observations": [{"call": 1, "goal": 1}],
        "goals": {"1": "目录", "2": "购物"},
    }
    assert not bp.hold_valid(hold(**params), req)
    assert not review["hold_valid"](hold(**params), req)


def test_previous_browser_information_contains_no_values():
    previous = [
        {
            "actor": "reader",
            "before": {"path": "/info/"},
            "choices": [{"kind": "create", "value": "forbidden"}, None, "unknown"],
        },
        {"actor": "owner", "before": {"path": "/a?key=forbidden"}},
    ]
    rows = bp.planning_observations(previous)
    assert (
        len(rows) == 1
        and "forbidden" not in str(rows)
        and rows[0]["operations"] == ["create"]
    )


def test_preserve_options_and_available_targets():
    doc = {
        "available": {"goal": [1, 2, 3]},
        "progress": {"current": 3},
        "goals": {str(i): {"title": "浏览", "steps": ["打开"]} for i in range(1, 4)},
        "choices": {"1": {"kind": "navigate"}},
    }
    full = deepcopy(doc)
    bp.focused_request(doc, route())
    assert "steps" not in doc["goals"]["1"]
    for n in ("2", "3"):
        assert "steps" in doc["goals"][n]
    assert doc["choices"] == full["choices"] and doc["available"] == full["available"]
    full["choices"]["2"] = {"kind": "create"}
    bp.focused_request(full, route())
    assert "steps" in full["goals"]["1"]


def test_real_browser_plan_to_prompt_round_trip(isolated, monkeypatch):
    original = pilot.Explorer.run
    s = {}

    async def instrument(agent, j):
        p = {"automation": {"discovery": agent.discovery}, "pilot": agent.policy}
        j["parent"] = digest(p)
        s.update(plan=p, digest=digest(p), pilot=j)
        agent.planner = bp.Planner(s, lambda: None, lambda: None)
        await original(agent, j)
        agent.planner.finish()

    monkeypatch.setattr(pilot.Explorer, "run", instrument)
    policy, d, log = asyncio.run(agenda["real_browser"](pathways=True))
    review["verify_business_plan"](s, s["plan"])
    assert log["batches"][0]["plan"] == route()
    review["verify_pilot_inputs"](policy, d, log)
    log["batches"][0]["plan"] = route(3)
    with pytest.raises(ValueError):
        review["verify_pilot_inputs"](policy, d, log)


def test_mobile_summary_keeps_review_and_unexecuted_advice_distinct(isolated):
    from pathlib import Path

    from playwright.sync_api import sync_playwright

    s = asyncio.run(run(state()))
    s.update(workflow_state="COMPLETED", status="completed", sha256="a" * 64)
    s["automation"] = s["plan"]["automation"]
    s["draft_trace"] = draft_trace.draft_evidence(s, s["plan"])
    s["business_plan"]["rounds"][1]["decision"]["gaps"][0]["explanation"] += "<x-test>"
    web = Path("yanzhen/web")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            tab = browser.new_page(viewport={"width": 390, "height": 800})
            errors = []
            tab.on("pageerror", lambda err: errors.append(str(err)))
            tab.set_content(
                (web / "fusion.html").read_text().replace('src="/static/fusion.js"', "")
            )
            tab.add_style_tag(path=str(web / "fusion.css"))
            tab.add_script_tag(
                content=(web / "fusion.js").read_text().strip().removesuffix("init();")
            )
            rows = tab.evaluate(
                """s=>{current=s;document.getElementById('root').innerHTML=draftList(s,s.automation.discovery);return draftTraces(s);}""",
                s,
            )
            assert rows[0]["retro"] and rows[0]["stop"] == "确认身份切换后的入口"
            assert rows[1]["plan"] and not rows[1]["acted"] and not rows[1]["observed"]
            root = tab.locator(".drafts")
            root.locator("summary").first.click()
            assert "模型复盘" in root.inner_text()
            for idx in (0, 1):
                tab.evaluate(
                    """i=>{document.querySelector('[data-detail="draft:'+i+'"]').click()}""",
                    idx,
                )
                content = tab.locator("#panel")
                if idx == 0:
                    assert "页面没有可提交的表单" in content.inner_text()
                    assert content.locator("x-test").count() == 0
                else:
                    content.locator("summary", has_text="模型执行计划").click()
                    assert "核对列表中另一项" in content.inner_text()
                    assert "页面没有可提交的表单" not in content.inner_text()
                assert content.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            assert not errors
        finally:
            browser.close()


def test_planning_authority_is_rederived_and_never_implicitly_enabled():
    s = state()
    d = s["plan"]["automation"]["discovery"]
    target = Target(
        name="本地",
        base_url="http://127.0.0.1:9600/",
        authorized=True,
        environment="test",
    )
    ordinary = pilot.mandate(d, target, detailed=True)
    assert "pathway_version" not in ordinary
    assert "pathway_version" not in pilot.mandate(
        {}, target, detailed=True, pathways=True
    )
    policy = pilot.mandate(d, target, detailed=True, pathways=True)
    assert policy["pathway_version"] == 1
    for attack in (True, 2, None):
        with pytest.raises(ValueError):
            pilot.Explorer(
                target, d, dict(policy, pathway_version=attack), None, None, None
            )
