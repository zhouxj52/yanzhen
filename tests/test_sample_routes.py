"""A sample narrows a path variable, never grants a privilege or a business verdict."""

import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import entrances, pilot, route_review

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
PATH = "workspace/<slug:collection>/items/"
DIRECT = "/workspace/desk/items/"


def subject(*routes):
    page = {"path": "/desk/", "status": 200, "response_sha256": "d" * 64}
    row = {
        "call": 4,
        "selection": {"choice": 1},
        "state": "seeded",
        "options": [{"kind": "declared_sample", "entity": "collections"}],
        "before_table": {"model": "core.collection", "count": 0},
        "after_table": {"model": "core.collection", "count": 1, "slug": "desk"},
        "before_home": {"paths": []},
        "after_home": {"paths": ["/desk/"]},
        "result": {"exit_code": 0},
        "observed": {"snapshot": "a" * 64},
        "landing": page,
    }
    env = {
        "state": {"sample_entries": ["/desk/"], "paths": list(routes)},
        "environment": "isolated",
        "snapshot": "a" * 64,
        "recovery": [row],
    }
    inv = {"routes": ["desk/", *routes]}
    return {"discovery": {"inventory": inv}, "environment": env}


def prepare(a):
    d = a["discovery"]
    entrances.bind_samples(d, a["environment"])
    return pilot.mandate(d, SimpleNamespace(id="demo", identities=[]), detailed=True)


def test_source_policy_and_execution_are_different():
    a = subject(PATH, "pending/", "<str:collection>/history")
    policy = prepare(a)
    discovery = a["discovery"]
    inventory = discovery["inventory"]
    assert len(inventory["routes"]) == 4
    assert [r["route"] for r in inventory["bindings"]] == [1, 3]
    assert not any(
        "sample_route" in x for x in entrances.Directory(discovery, str).rank("anonymous")
    )
    menu = entrances.Directory(discovery, str, allow_samples=True)
    act = next(x for x in menu.rank("anonymous") if x["path"] == DIRECT)
    assert act["kind"] == "open" and act["sample_route"]["call"] == 4
    assert REVIEW["review_sample_menu"](a, policy)[1] == act["sample_route"]
    state = {"automation": a, "pilot": {"steps": []}}

    def read():
        return route_review.review(state)["framework"]["rows"][1]

    assert read()["reason"] == "样本已绑定，尚未选择此入口"
    step = {
        "actor": "author",
        "action": act,
        "status": "executed",
        "call": 12,
        "http": 200,
        "after": {"path": "/login/"},
    }
    state["pilot"]["steps"].append(step)
    assert read()["reason"] == "样本入口未能确认到达"
    step["after"] = {"path": DIRECT, "identity_prompt": True}
    assert not read()["visits"][0]["reached"]
    step["after"] = {"path": DIRECT}
    row = read()
    assert row["visits"][0]["reached"] and not row["cases"] and not row["evidence"]


@pytest.mark.parametrize(
    "change",
    [
        "old",
        "missing",
        "duplicate",
        "exit",
        "prior",
        "untied",
        "count",
        "snapshot",
        "entity",
        "foreign",
        "repeated",
    ],
)
def test_refuse_ambiguous_or_untrusted_bindings(change):
    a = subject(PATH)
    e = a["environment"]
    row = e["recovery"][0]
    if change == "old":
        row["before_home"]["paths"] = ["/desk/"]
    if change == "missing":
        e["state"]["paths"] = []
    if change == "duplicate":
        e["recovery"].append(deepcopy(row))
    if change == "exit":
        row["result"]["exit_code"] = 1
    if change == "prior":
        row["before_table"]["count"] = 1
    if change == "untied":
        row["after_table"]["slug"] = "stranger"
    if change == "count":
        row["after_table"]["count"] = 2
    if change == "snapshot":
        row["observed"]["snapshot"] = "b" * 64
    if change == "entity":
        row["options"][0]["entity"] = "attachment"
    if change == "foreign":
        a = subject(PATH, DIRECT)
    if change == "repeated":
        a = subject(PATH, PATH.replace("slug:", "str:"))
    assert "sample_bindings" not in prepare(a)


@pytest.mark.parametrize(
    "template",
    [
        "workspace/<int:collection>/",
        "<str:other>/",
        "entry/<slug:collection>/<slug:item>/",
        "api/<slug:collection>/",
        "admin/<slug:collection>/",
        "test-mail/<slug:collection>/",
        "mail/<slug:collection>/",
        "checkout/<slug:collection>/pay/",
        "<str:collection>/roles/",
        "<str:collection>/remove/",
        "<str:collection>/settings/",
        "<str:collection>/send/",
        "<str:collection>/access-codes/",
        "<str:collection>/../",
        "<str:collection>/export/",
        "<str:collection>/anything?x=",
        "<str:collection>/orders/confirm/",
        "//evil/<str:collection>/",
        "https://example.org/<str:collection>/",
        "<str:collection>/change/",
        "<str:collection>/invoices/",
        "<str:collection>/actions/",
        "<str:collection>/__debug__/",
        "<str:collection>/profile/",
    ],
)
def test_no_extra_parameters_or_side_effects(template):
    a = subject(template)
    assert "sample_bindings" not in prepare(a)


@pytest.mark.parametrize("key", ["call", "parameter", "route", "witness", "path"])
def test_even_resigned_claim_needs_original_inputs(key):
    a = subject(PATH)
    policy = prepare(a)
    values = a["discovery"]["inventory"]["bindings"]
    values[0][key] = "other"
    policy["sample_bindings"] = REVIEW["digest"](values)
    with pytest.raises(ValueError):
        REVIEW["review_sample_menu"](a, policy)


def test_action_ids_cannot_cross_contracts():
    s = {
        "automation": {"discovery": {"inventory": {"routes": ["one", "two", "third"]}}},
        "actions": [
            {
                "contract_id": n,
                "action": {"id": "go", "kind": "navigate"},
                "ok": True,
                "observed_value": {"url": "http://localhost/" + n},
                "evidence_id": "proof-" + n,
            }
            for n in ["one", "two"]
        ],
        "network": [
            {
                "id": "network",
                "method": "POST",
                "url": "http://localhost/third",
                "action": "go",
            }
        ],
        "results": [
            {"contract_id": n, "verdict": "inconclusive"} for n in ["one", "two"]
        ],
    }
    x, y, z = route_review.review(s)["framework"]["rows"]
    assert (
        list(x["cases"]) == ["one"] and list(y["cases"]) == ["two"] and not z["cases"]
    )
    s["network"][0].update(contract_id="two")
    assert list(route_review.review(s)["framework"]["rows"][-1]["cases"]) == ["two"]
