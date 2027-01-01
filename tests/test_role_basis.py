"""Traceability rules for differential observations in a disposable role matrix."""

import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from yanzhen.acceptanything import role_collection as rc

reader = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def setup():
    shared = "Multiple collections per workspace.\nMembers can access archived reports.\nCreate two projects in a workspace."
    opts = {
        "permission": "permission[projects.view]",
        "collection": "/projects",
        "roles": ["archive", "reader"],
        "domain": ["projects", "reader"],
        "form": {},
    }
    setup = {
        "observed": {
            "claims": [
                {
                    "blueprint": "archive",
                    "title": "归档查看",
                    "expected": "仅限指定人",
                    "refs": ["S"],
                    "basis": [shared],
                },
                {
                    "blueprint": "projects",
                    "title": "新建两个项目",
                    "expected": "两项可区分",
                    "refs": ["S"],
                    "basis": [shared],
                },
                {
                    "blueprint": "reader",
                    "title": "项目权限",
                    "expected": "可查看项目",
                    "refs": ["P"],
                    "basis": ["Roles with access to projects may view their names."],
                },
            ]
        },
        "result": {"operation": "fresh"},
    }
    answer = {
        "choice": 1,
        "roles": 0,
        "domain": 1,
        "records": 2,
        "witness": 1,
        "order": ["reader", "control"],
        "title": "新建与复查",
        "expected": "可见两个不同名称",
        "counterexample": "仅剩最后的名称",
        "reason": "文档描述项目共存",
    }
    return opts, setup, answer


def test_assumption_has_only_domain_and_exact_quote():
    opt, s, data = setup()
    req = rc.request([opt], s)
    assert req["witnesses"]["1"]["1"] == {
        "ref": "S",
        "line": 3,
        "quote": "Create two projects in a workspace.",
        "domains": [1],
    }
    value = rc.RoleSample.model_validate(data)
    contract = rc.contract(opt, value.model_dump(), s)
    assert contract == reader["role_basis"](opt, data, s)
    assert contract["domain"] == "projects" and contract["roles"] is None
    assert (
        contract["basis"] == "assumption"
        and contract["role_basis"] == "observation_only"
    )
    assert contract["source"]["line"] == 3
    assert "archive" not in str(contract)
    assert len(list(rc.sequence(contract))) == 14
    other = deepcopy(s)
    other["result"]["operation"] = "other"
    assert rc.contract(opt, data, other)["binding"] != contract["binding"]


def test_role_reference_needs_own_subject_and_rule():
    opt, s, answer = setup()
    answer.update(roles=2, domain=2, witness=2)
    for design in [rc.role_basis, reader["role_basis"]]:
        output = design(opt, answer, s)
        assert output["roles"] == "reader"
        assert output["role_basis"] == "role_hypothesis"
        assert output["basis"] == "assumption"
        unrelated = deepcopy(s)
        unrelated["observed"]["claims"][-1]["basis"] = [
            "Readers can view reports.\nSeveral projects may coexist."
        ]
        with pytest.raises(ValueError):
            design(opt, answer, unrelated)


@pytest.mark.parametrize(
    "patch",
    [
        {"roles": 1},
        {"roles": True},
        {"roles": 2},
        {"roles": -1},
        {"roles": 8},
        {"domain": 3},
        {"domain": False},
        {"domain": 0},
        {"witness": 0},
        {"witness": 2},
        {"witness": True},
        {"records": True},
        {"records": 0},
        {"records": 3},
        {"order": ["reader"]},
        {"order": ["reader", "reader"]},
        {"order": ["reader", "seed_admin"]},
        {"counterexample": "可见两个不同名称"},
    ],
)
def test_invalid_choice_rejected_locally_and_offline(patch):
    opt, s, data = setup()
    for design in [rc.role_basis, reader["role_basis"]]:
        with pytest.raises(ValueError):
            design(opt, dict(data, **patch), s)


def test_scope_is_bound_to_evidence_even_if_operator_reorders_rows():
    opt, s, data = setup()
    plan = rc.role_basis(opt, data, s)
    s["observed"]["claims"][1]["basis"][0] = (
        "Header\n" + s["observed"]["claims"][1]["basis"][0]
    )
    new = rc.role_basis(opt, data, s)
    assert plan["binding"] != new["binding"]
    assert new["source"]["line"] == 4


def test_legacy_contract_does_not_grant_new_protocol():
    opt, s, data = setup()
    del data["witness"]
    with pytest.raises(ValueError):
        rc.contract(opt, data, s)
    with pytest.raises(ValueError):
        rc.RoleSample.model_validate(data)


def test_identical_grammar():
    def block(f):
        return (
            Path(f)
            .read_text()
            .split("# BEGIN ROLE BASIS", 1)[1]
            .split("# END ROLE BASIS", 1)[0]
        )

    assert block(rc.__file__) == block(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
