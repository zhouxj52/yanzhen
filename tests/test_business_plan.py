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


def test_collections_bound_to_observed_identity_only():
    d={"collections":{"candidates":[{"path":"/entries","secret":"not-shared"},{"path":"/unobserved"}],
                      "probes":[{"actor":"writer","resource":1,"observed_collection":True},
                                {"actor":"unknown","resource":2,"observed_collection":True},
                                {"actor":"writer","resource":2,"observed_collection":False}]}}
    p={"progress_version":1,"actors":["writer","anonymous"]}
    q=bp.pathway_input(p,d,[],[],[],[])
    assert q["observed_collections"]==[{"actor":"writer","path":"/entries","resource":1,"observed":"GET"}]
    assert "not-shared" not in str(q)
    assert q==review["pathway_input"](p,d,[],[],[],[])
    p.pop("progress_version")
    assert "observed_collections" not in bp.pathway_input(p,d,[],[],[],[])


@pytest.mark.parametrize("grounded", [True, False])
def test_followup_requires_separate_confirmed_object(isolated, monkeypatch, grounded):
    site = runpy.run_path("tests/test_pilot.py")["site"]
    original = pilot.Explorer.__init__
    result={}
    def initialize(agent,target,discovery,policy,model,lease,save):
        flow=dict(title="对象回读",roles=["用户"],steps=["新建第一条","新建第二条"],expected="两项可独立访问",
                  preconditions=["已登录"],counterexample="第二项覆盖第一项")
        discovery.update(draft_version=2,blueprints=[{"id":"A","refs":["spec"],"flow":flow}])
        if grounded:
            discovery.update(outline_prompt=dict(version=1), obligations=[
                dict(id="spec", text="两个对象分别读回")])
        policy=pilot.mandate(discovery,target,detailed=True,pathways=True)
        original(agent,target,discovery,policy,model,lease,save)
        result.update(policy=policy,d=discovery)
    async def flaky(agent):
        raise TimeoutError("No stable DOM")
    original_run=pilot.Explorer.run
    async def run(agent,j):
        j.update(prior_trials=[],scoped=[])
        p={"automation":{"discovery":agent.discovery},"pilot":agent.policy}
        j["parent"]=digest(p)
        s=dict(plan=p,digest=digest(p),pilot=j)
        agent.planner=bp.Planner(s,lambda:None,lambda:None)
        await original_run(agent,j)
        agent.planner.finish()
    class Model:
        def __init__(self):
            self.calls=[]
            self.max_calls=0
        async def complete(self,task,data,schema):
            n=len(self.calls)
            self.calls.append({"outcome":"completed"})
            if n>=4:
                return schema(goal=0,choice=0,purpose="回读结束",state="no_progress",evidence="已核对集合",
                              alternatives=[],next_requirement="缺少界面状态",defer=[],selections=[])
            kind=("create_api","read_api")[n%2]
            choice=next(int(i) for i,a in data["choices"].items() if a["kind"]==kind and a["path"]=="/records")
            assert all(a["kind"]!="create_api" for a in data["choices"].values()) if n%2 else True
            return schema(goal=1,choice=choice,purpose="复核记录",state="continue",evidence="可访问集合",
                          alternatives=[],next_requirement="",defer=[],selections=[])
    monkeypatch.setattr(pilot.Explorer,"__init__",initialize)
    monkeypatch.setattr(pilot.Explorer,"ui_snapshot",flaky)
    monkeypatch.setattr(pilot.Explorer,"run",run)
    log,values=asyncio.run(site(Model(),api=True))
    assert len(set(values))==2,[(s.get("reason"), s["status"]) for s in log["steps"]]
    assert log["steps"][2]["additional_sample"]==["R1"]
    assert log["steps"][3]["api_counts"]=={"R1":1,"R2":1}
    review["verify_pilot_inputs"](result["policy"],result["d"],log)
    if grounded:
        wrong = deepcopy(result["d"])
        wrong["obligations"][0]["text"] = "两个对象合并"
        with pytest.raises(ValueError):
            review["verify_pilot_inputs"](result["policy"],wrong,log)
    log["steps"][2]["additional_sample"]=["R2"]
    with pytest.raises(ValueError):
        review["verify_pilot_inputs"](result["policy"],result["d"],log)


def test_no_progress_is_local_to_a_goal_and_preserves_role_steps():
    from types import SimpleNamespace
    p=state()["plan"]
    d=p["automation"]["discovery"]
    flow=d["blueprints"][0]["flow"]
    flow.update(roles=["作者","查看者"],steps=["创建","切换身份","读回"])
    for i,row in enumerate(d["blueprints"]):
        row["flow"]=dict(flow,expected=f"不同结果{i}")
    async def run():
        log=[]
        class Tool:
            async def close(self):pass
        class Isolated:
            discovery=d
            policy={**p["pilot"],"progress_version":1,"request_scope":"test"}
            tool=Tool()
            model=SimpleNamespace(calls=[])
            async def explore(self,group,j):
                assert len(group)==1
                assert group[0]["roles"]==flow["roles"] and group[0]["steps"]==flow["steps"]
                log.append(group[0]["id"])
                if len(log)==1:return "no_progress"
                if len(log)==2:raise RuntimeError("lost connection")
                return "model_stop"
            async def replay(self,j):pass
        j={"steps":[],"batches":[]}
        await pilot.Explorer.run(Isolated(),j)
        assert log==["1","2","3"]
        assert [b["stop"] for b in j["batches"]]==["no_progress","interrupted","model_stop"]
        assert [b["without_business"] for b in j["batches"]]==[["1"],["2"],["3"]]
    asyncio.run(run())


def test_original_basis_is_attached_to_plan_and_review_by_local_number():
    d = dict(obligations=[
        dict(id="b", text="内容归到写作当天"),
        dict(id="a", text="可查阅历史记录"),
        dict(id="private", text="无关材料"),
    ])
    group = [dict(id="first", refs=["a", "b"], title="时间线"),
             dict(id="second", refs=["b"], title="归档")]
    old = bp.pathway_input(dict(actors=[]), d, group, [], [], [])
    assert "source_text" not in old
    p = dict(actors=[], grounding_version=1)
    msg = bp.pathway_input(p, d, group, [], [], [])
    assert msg["source_text"] == {"1": "可查阅历史记录", "2": "内容归到写作当天"}
    assert msg["source_refs"] == {"1": [1, 2], "2": [2]}
    assert review["pathway_input"](p, d, group, [], [], []) == msg
    for change in (dict(conflict=True), dict(origin="withheld"), dict(text="")):
        variant = deepcopy(d)
        variant["obligations"][0].update(change)
        with pytest.raises(ValueError):
            bp.pathway_input(p, variant, group, [], [], [])


def test_following_batch_knows_member_reads_even_when_page_never_settled():
    policy = dict(actors=["member","anonymous"], sample_role_version=1, progress_version=1, result_view_version=1)
    d = dict(collections=dict(
        candidates=[dict(path="/api/notes", options={"text": {}})],
        probes=[dict(actor="member", resource=1, observed_collection=True, status=200)]
    ))
    action = dict(kind="read_api",path="/api/notes",resource=1)
    item = dict(actor="member", action=action, status="executed", http=200, before=dict(browser_error="requests_unsettled"),
        after=dict(records=[dict(position=2, times=dict(createdAt="time-must-not-leak"))]),
        api_counts=dict(R1=1,R2=0))
    steps=[dict(item,status="blocked"),dict(item,http=403),dict(item,actor="anonymous"),item]
    msg = bp.active_channels(policy,d,steps)
    assert msg==review["active_channels"](policy,d,steps)
    assert 'time-must-not-leak' not in json.dumps(msg)
    assert msg["verified_channels"]==[dict(actor="member", collection="/api/notes", resource=1, readable=True,
        observed=[dict(step=4,action="read_api",status=200,unique_markers=1,available_times=["createdAt"],positions=[2])])]
    assert bp.active_channels(policy,{},steps)=={}


def test_execution_recreates_versioned_planning_authority():
    from yanzhen.verifyagent.projects import MANAGED_ORIGINS
    target=Target(name="临时隔离部署",base_url="http://127.0.0.1:36116/",authorized=True,environment="test")
    auto=state()["plan"]["automation"]
    d=auto["discovery"]
    origin=target.base_url.rstrip("/")
    MANAGED_ORIGINS.add(origin)
    try:
        policy=pilot.mandate(d,target,detailed=True,pathways=True)
        assert policy["sample_role_version"]==1
        def load(cfg):
            return pilot.Explorer(target,d,cfg,None,lambda:None,lambda:None)
        load(policy)
        previous=policy.copy()
        previous.pop("sample_role_version")
        load(previous)
        with pytest.raises(ValueError):
            load(dict(policy,sample_role_version=True))
        with pytest.raises(ValueError):
            load(dict(policy,sample_role_version=2))
        with pytest.raises(ValueError):
            load(dict(policy,progress_version=0))
    finally:
        MANAGED_ORIGINS.remove(origin)
