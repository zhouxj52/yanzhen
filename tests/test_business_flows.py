import pytest

from yanzhen.acceptanything.business import Strategy, sharing
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import (
    Journey,
    JourneyPlan,
    check_bindings,
    compile_journeys,
)
from yanzhen.acceptanything.publishing import collections, editorial, settings
from yanzhen.verifyagent.bindings import materialize
from yanzhen.verifyagent.schema import Action, Target


@pytest.fixture
def target(monkeypatch):
    origin = "http://127.0.0.1:8891"
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", origin)
    return Target(
        name="unit",
        base_url=origin + "/",
        authorized=True,
        environment="test",
        identities={
            r: {} for r in ["user", "owner", "editor", "admin", "author", "contributor"]
        },
    )


def test_all_state_transitions(tmp_path, target):
    (tmp_path / "README.md").write_text(
        "Publishing platform\nA notebook can be public with a link or private to the owner."
    )
    s = Scope(tmp_path)
    api = {
        "roles": ["author", "contributor", "editor"],
        "root": "index.php?rest_route=/",
        "resources": [
            {"path": "/api/v1/notes", "hierarchical": False},
            {"path": "/api/v1/docs", "hierarchical": True},
        ],
    }
    sharing_graph = sharing(
        "profile/notebooks/new/",
        "owner",
        ["profile/notebooks/<slug:id>/edit/", "notebooks/<slug:id>/"],
        s,
        target,
    )
    flows = [sharing_graph, *editorial(s, api)]
    assert len(flows) == 4
    for graph in flows:
        for goal in graph.goals:
            with pytest.raises(ValueError):
                graph.expand(
                    goal,
                    Strategy(title="跨角色测试", counterexample="反例", route="bad"),
                )
            assert len(graph.paths(goal)) >= 2
            for route in graph.paths(goal):
                steps, checks = graph.expand(
                    goal,
                    Strategy(title="跨角色测试", counterexample="反例", route=route),
                )
                case = Scope(tmp_path)
                case.add([graph.basis], "跨角色测试", steps, checks)
                text, catalog = case.finish()
                journey = Journey(
                    title="跨角色测试",
                    requirement="req-1",
                    steps=case.report["cases"][0]["steps"],
                    counterexample="失效",
                )
                b = compile_journeys(
                    text, catalog, target, JourneyPlan(cases=[journey])
                )
                assert len(b.contracts[0].probes) >= 3


@pytest.mark.parametrize(
    "pointer,actor,success,marker,key,ok",
    [
        ("id", "user", True, "share_id", "13", True),
        ("id", "user", False, "share_id", "13", False),
        ("id", "user", True, None, "13", False),
        ("other", "user", True, "share_id", "foo", False),
        ("id", "user", True, "share_id", "../", False),
        ("id", "user", True, "share_id", True, False),
    ],
)
def test_resource_scope(pointer, actor, success, marker, key, ok):
    trace = [
        {
            "contract_id": "case",
            "action": {
                "actor": "owner",
                "kind": "http_request",
                "id": "step",
                "value": marker,
                "method": "POST",
            },
            "ok": success,
            "observed_value": {"status": 201, "body": {"id": key, "other": key}},
        }
    ]
    url = "objects/{{step:/" + pointer + "}}"
    if ok:
        assert materialize(url, trace, "case", actor) == "objects/13"
    else:
        with pytest.raises(ValueError):
            materialize(url, trace, "case", actor)
    with pytest.raises(ValueError):
        materialize(url, trace, "other", actor)


def test_rest_context():
    assert settings(
        '{"root":"https://other/","nonce":"abcdef"};', "http://127.0.0.1:55"
    ) == (None, None)
    assert collections({}) == (None, [])
    prev = Action(
        id="x",
        kind="http_request",
        actor="owner",
        url="notes",
        method="POST",
        value="share_id",
    )
    for path in [
        "foo?redirect={{x:/id}}",
        "foo?rest_route=/notes/{{x:/id}}&a=b",
        "foo?rest_route=/notes/{{x:/other}}",
    ]:
        with pytest.raises(ValueError):
            check_bindings(Action(id="b", kind="http_request", url=path), {"x": prev})


def test_model_composition_is_not_a_route_number(tmp_path, target):
    from yanzhen.acceptanything.business import Composition

    (tmp_path / "README.md").write_text(
        "A notebook can be public with a link or private to the owner."
    )
    g = sharing(
        "profile/notebooks/new/",
        "owner",
        ["profile/notebooks/<slug:id>/edit/", "notebooks/<slug:id>/"],
        Scope(tmp_path),
        target,
    )

    def make(*keys):
        return Composition(title="自主业务", steps=list(keys), counterexample="反例")

    for sequence in [
        ("create_Private", "anonymous_read_public"),
        ("create_Public", "user_read_public", "user_verify_link"),
        ("create_Public", "invalid"),
    ]:
        with pytest.raises(ValueError):
            g.compose(make(*sequence))
    keys = g.compose(make("create_Public", "user_read_public", "anonymous_verify_link"))
    steps, checks = g.render(keys)
    assert steps[-1][1]["actor"] == "anonymous" and checks[-1][-1] is None


def test_route_ledger_no_invented_coverage():
    from yanzhen.acceptanything.route_review import review

    s = {
        "automation": {
            "discovery": {
                "inventory": {
                    "routes": [
                        "objects/",
                        "objects/<int:id>/",
                        "objects/<int:id>/delete/",
                        "admin/",
                    ]
                },
                "cases": [{"id": "case", "kind": "model-flow"}],
            }
        },
        "actions": [
            {
                "action": {"kind": "navigate", "id": "nav"},
                "contract_id": "case",
                "ok": True,
                "evidence_id": "proof",
                "observed_value": {"url": "http://localhost/objects/9/"},
            }
        ],
        "results": [{"contract_id": "case", "verdict": "fail"}],
    }
    lane = review(s)["framework"]
    assert sum(lane["summary"].values()) == 4
    assert lane["rows"][1]["candidates"] == ["objects/9"]
    assert all(not row["cases"] for row in lane["rows"])
    assert "副作用" in lane["rows"][2]["reason"]


def test_structured_decision_proof(tmp_path, target):
    from yanzhen.acceptanything.business import decision_schema

    (tmp_path / "README.md").write_text(
        "A notebook can be public with a link or private to the owner."
    )
    graph = sharing(
        "profile/notebooks/new/",
        "owner",
        ["profile/notebooks/<slug:id>/edit/", "notebooks/<slug:id>/"],
        Scope(tmp_path),
        target,
    )
    allowed = {}
    for key in graph.reachable():
        allowed.setdefault(graph.edges[key][0], []).append(key)
    schema = decision_schema(allowed)
    choices = {
        "empty": "create_Public",
        "public": "anonymous_read_public",
        "seen": "user_verify_link",
        "initial_private": "user_private_baseline",
        "unseen": "change_to_Public",
    }

    def plan(**kwargs):
        return graph.from_decisions(
            schema(
                title="共享校验",
                counterexample="读者不同",
                decisions={**choices, **kwargs},
            )
        )

    assert plan() == ["create_Public", "anonymous_read_public", "user_verify_link"]
    with pytest.raises(ValueError):
        plan(seen="anonymous_verify_link")
    with pytest.raises(ValueError):
        plan(public="change_to_Private")
    with pytest.raises(ValueError):
        plan(extra="unauthorized")


def test_reject_transcript_without_approval_or_matching_response(tmp_path, target):
    from yanzhen.acceptanything.business import decision_schema
    from yanzhen.acceptanything.publishing import editorial

    (tmp_path / "README.md").write_text("Publishing platform")
    g = next(
        editorial(
            Scope(tmp_path),
            {
                "root": "api/",
                "resources": [{"path": "/docs", "hierarchical": False}],
                "roles": ["author", "editor"],
            },
        )
    )
    states = {}
    for key in g.reachable():
        states.setdefault(g.edges[key][0], []).append(key)
    schema = decision_schema(states)
    plan = schema(
        title="跨身份核对",
        counterexample="编辑后仍然读到旧值",
        decisions={
            "empty": "author_create_draft",
            "draft": "visitor_before_draft",
            "unlisted": "editor_publish_published",
            "published": "visitor_read",
            "observed": "editor_revise_revised",
            "revised": "visitor_verify_revision",
        },
    )
    steps, checks = g.render(g.from_decisions(plan))
    assert len(steps) == 6 and checks[-1][2] is None
    assert any(expected == [] and at == "before_draft" for _, expected, at in checks)
    assert checks[-1][1].endswith("-edited")
    with pytest.raises(ValueError):
        schema.model_validate(
            {**plan.model_dump(), "decisions": {"empty": "author_create_draft"}}
        )
