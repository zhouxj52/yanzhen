import pytest
from yanzhen.acceptanything.workflow import (
    environment_issue,
    independent_checks,
    missing_catalog,
)


@pytest.mark.parametrize(
    "key", ["command", "visibility", "lookup", "publication", "transfers"]
)
def test_non_catalog_coverage_is_distinct_from_missing_basis(key):
    a = {key: {"options": [{}], "selection": {"choice": 1}}}
    assert not independent_checks(a)
    assert missing_catalog(a)[0] == "basis"
    a["discovery"] = {"blueprints": [{"title": "x"}]}
    assert "1 条业务草案" in missing_catalog(a)[1]
    a[key].update(
        {"cases": [{"id": "C1"}]}
        if key in ("visibility", "transfers")
        else {"contract": {"binding": "abc"}}
    )
    assert independent_checks(a)
    assert independent_checks(a, include_command=False) is (key != "command")
    kind, message = missing_catalog(a)
    assert kind == "coverage" and "分项用例" in message and "未绑定" in message


def test_recovered_deployment_keeps_parity_gap_and_unrelated_failures():
    msg = "服务编排未解析 ValueError"
    info = {"ready": {"status": 200}}
    assert environment_issue(info, msg) == msg
    info["recovered"] = {"kind": "alternative"}
    assert "一致性" in environment_issue(info, msg)
    assert environment_issue(info, "前端构建失败") == "前端构建失败"
    del info["ready"]
    assert environment_issue(info, msg) == msg


def test_prior_gap_does_not_render_unbound_stages_as_completed():
    from yanzhen.acceptanything.workflow import no_bound_case

    state = dict(
        gaps=[dict(source="basis", kind="coverage")],
        automation={"discovery": {"blueprints": [{}]}},
    )
    for name in ("design", "business"):
        assert no_bound_case(name, state, has_contracts=False)
        assert not no_bound_case(name, state, has_contracts=True)
    assert not no_bound_case("native", state, has_contracts=False)
    state["plan"] = {"automation": {"transfers": {"cases": [{"contract": "x"}]}}}
    assert not no_bound_case("business", state, has_contracts=False)
