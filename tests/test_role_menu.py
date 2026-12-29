"""Read back the role action from the exact offer and raw model decision."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import role_collection as rc
from yanzhen.verifyagent.schema import digest

offline = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def scenario():
    quote = "Import a file.\nSchedule a backup.\nKeep multiple projects together."
    basis = [
        ("files", "导入数据", "导入成功", quote),
        ("projects", "同时保存项目", "保存多个项目", quote),
        ("reader", "查看项目", "项目名称可见", "Readers have access to projects."),
    ]
    claims = [
        {
            "blueprint": key,
            "title": title,
            "expected": expected,
            "refs": ["doc" if q == quote else "rules"],
            "basis": [q],
        }
        for key, title, expected, q in basis
    ]
    form = {
        "path": "/projects/create",
        "destination": "/projects",
        "label": "Create",
        "field": "name",
        "fields": ["_token", "name"],
        "token": "_token",
        "defaults": {},
        "button": "a" * 64,
    }
    opt = {
        "collection": "/projects",
        "permission": "permission[projects.view]",
        "form": form,
        "roles": ["reader"],
        "domain": ["files", "projects", "reader"],
    }
    setup = {
        "state": "provisioned",
        "selection": {"choice": 1},
        "observed": {"claims": claims},
        "options": [
            {
                "permission": opt["permission"],
                "form": "matrix",
                "strategy": "paired_read",
                "role_goals": opt["roles"],
                "domain_goals": opt["domain"],
            }
        ],
        "result": {
            "actors": ["reader", "control"],
            "operations": [{"actor": "reader"}, {"actor": "control"}],
        },
    }
    data = {
        "option": 2,
        "check_permission": False,
        "records": 2,
        "order": ["control", "reader"],
        "title": "同一账户新建两个项目",
        "expected": "读回这两条不同的名称",
        "counterexample": "第二条覆盖了第一条",
        "reason": "原文支持同时保存，未直接规定读取权限",
    }
    return opt, setup, data


def test_only_one_index_can_be_chosen():
    option, setup, data = scenario()
    for lib in (vars(rc), offline):
        menu, mapping = lib["role_menu"]([option], setup)
        assert "line" not in str(menu) and "blueprint" not in str(menu)
        assert [
            x["option"] for y in menu["entries"][0]["evidence"] for x in y["cases"]
        ] == [1, 2, 3]
        assert len(mapping) == 3
        choice = lib["expand_role"]([option], setup, data)
        assert (
            choice["witness"] == 1 and choice["choice"] == 1 and choice["domain"] == 2
        )
        chosen = lib["role_basis"](option, choice, setup)
        assert chosen["source"]["line"] == 3 and chosen["domain"] == "projects"
        assert chosen["role_basis"] == "observation_only"
        choice = lib["expand_role"](
            [option], setup, dict(data, option=3, check_permission=True)
        )
        assert lib["role_basis"](option, choice, setup)["roles"] == "reader"
        assert lib["expand_role"]([option], setup, dict(data, option=0))["choice"] == 0


@pytest.mark.parametrize(
    "fields",
    [
        {"option": 4},
        {"option": True},
        {"choice": 1},
        {"witness": 3},
        {"roles": 1},
        {"check_permission": True},
        {"option": 0, "check_permission": True},
        {"option": 3, "check_permission": 1},
        {"order": ["reader", "reader"]},
        {"option": -1},
        {"order": "control"},
        {"reason": "wrong"},
        {"records": True},
        {"records": 3},
    ],
)
def test_no_ambiguous_or_invented_choice(fields):
    opt, setup, data = scenario()
    for func in (rc.expand_role, offline["expand_role"]):
        with pytest.raises(ValueError):
            func([opt], setup, dict(data, **fields))


async def generate(monkeypatch, patch=None, missing=False):
    opt, setup, data = scenario()
    if missing:
        for c in setup["observed"]["claims"]:
            c["basis"] = ["Back up the database."]
    data.update(patch or {})
    version = "b" * 64
    env = {"snapshot": version, "recovery": [setup]}
    disc = {"test_identities": {"binding": digest(setup["result"])}}
    auto = {"environment": env, "discovery": disc}
    state = {
        "automation": auto,
        "design_review": [],
        "gaps": [],
        "model": {"calls": []},
    }

    async def complete(task, request, cls):
        assert cls is rc.RoleDecision
        assert request == offline["role_menu"]([opt], setup)[0]
        leaf = {
            "status": "completed",
            "request_sent": True,
            "input_digest": digest(request),
        }
        state["model"]["calls"].append(
            {
                "task": task,
                "status": "completed",
                "runtime": {"framework": "openjiuwen"},
                "underlying_call": leaf,
                "input_digest": digest(request),
            }
        )
        state["design_review"].append(
            {"metadata": leaf, "unvalidated_model_candidate": deepcopy(data)}
        )
        return cls.model_validate(data)

    async def discover(b, job, action, ledger):
        ledger["links"] = [opt["collection"]]
        ledger["observed"] = [
            {
                "entry": opt["collection"],
                "status": 200,
                "form": opt["form"],
                "table": {"empty": True, "heads": 1},
            }
        ]
        yield opt

    async def browser(driver):
        async def close():
            pass

        return SimpleNamespace(close=close)

    monkeypatch.setattr(rc, "discover", discover)
    monkeypatch.setattr(rc, "browser", browser)
    job = SimpleNamespace(
        sandbox=SimpleNamespace(info=env),
        check_lease=lambda: None,
        scope=SimpleNamespace(report=disc),
        state=state,
        flow_model=SimpleNamespace(
            complete=complete, calls=state["model"]["calls"], max_calls=0
        ),
        gap=lambda source, reason, kind: state["gaps"].append(
            {"source": source, "reason": reason, "kind": kind}
        ),
    )
    await rc.plan(job, lambda: None)
    plan = state["plan"] = {"automation": auto, "project": {"source_sha256": version}}
    if "contract" in auto["role_collection"]:
        job.gap("role-collection", "尚未执行", "coverage")
    state["digest"] = digest(plan)
    state["approval"] = {"approved": True, "digest": state["digest"]}
    return job


@pytest.mark.parametrize(
    ("patch", "missing", "status"),
    [
        ({}, False, "planned"),
        ({"option": 0}, False, "declined"),
        ({"option": 55}, False, "unsupported"),
        ({"check_permission": True}, False, "unsupported"),
        ({}, True, "unavailable"),
    ],
)
def test_live_mapping_and_offline_recovery(monkeypatch, patch, missing, status):
    job = asyncio.run(generate(monkeypatch, patch, missing))
    s = job.state
    prop = s["automation"]["role_collection"]
    assert prop["version"] == 3 and prop["state"] == status
    assert bool(s["model"]["calls"]) != missing
    assert ("contract" in prop) == (status == "planned")
    offline["verify_role_collection"](s, s["plan"])
    if status == "planned":
        prop["selection"]["domain"] = 1
        with pytest.raises(ValueError):
            offline["verify_role_collection"](s, s["plan"])
        s["digest"] = s["approval"]["digest"] = digest(s["plan"])
        with pytest.raises(ValueError, match="决策"):
            asyncio.run(rc.run(job, lambda: None))
        assert "role_collection_result" not in s


@pytest.mark.parametrize(
    "tamper",
    ["decision", "input", "source", "receipt", "option", "instruction", "version"],
)
def test_replay_detects_mismatched_offer_and_evidence(monkeypatch, tamper):
    s = asyncio.run(generate(monkeypatch)).state
    prop = s["automation"]["role_collection"]
    if tamper == "decision":
        prop["decision"]["option"] = 1
    elif tamper == "input":
        prop["input_digest"] = "c" * 64
    elif tamper == "source":
        s["automation"]["environment"]["recovery"][0]["observed"]["claims"][1][
            "title"
        ] = "另一个预期"
    elif tamper == "receipt":
        s["design_review"][0]["unvalidated_model_candidate"]["option"] = 1
    elif tamper == "option":
        prop["options"][0]["permission"] = "permission[files.view]"
    elif tamper == "instruction":
        prop["instruction"] = "改写原文"
    else:
        prop["version"] = 2
    with pytest.raises(ValueError):
        offline["verify_role_collection"](s, s["plan"])
