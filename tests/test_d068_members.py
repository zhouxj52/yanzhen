"""A paired read is a constrained sample, not an unrestricted grant."""

import runpy
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import first_run, role_fixture, workflow
from yanzhen.acceptanything import matrix_fixture as matrix
from yanzhen.acceptanything import role_collection as collection
from yanzhen.verifyagent.schema import digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
ROOT = "http://127.0.0.1:33131"
READ = "permission[projects.view]"


def installed():
    start = "/wizard"
    service = start + "/tables"
    admin = start + "/account"
    opt = dict(
        kind="first_run",
        protocol=1,
        path=start,
        destination=service,
        method="POST",
        database="isolated_new_database",
        actor="seed_admin",
        mail=False,
        strategy="schema_then_account",
    )
    obs = dict(
        path=start,
        snapshot="c" * 64,
        view_sha256="a" * 64,
        form="create_database_tables",
        has_identity=False,
        mail="local_log",
        status=200,
    )
    log = lambda path: dict(method="POST", path=path, status=302, count=1)
    wizard = dict(
        path=start,
        view_sha256="a" * 64,
        before="b" * 64,
        link="create_administrator",
        submission=log(service),
        account=admin,
    )
    row = dict(
        observed=obs,
        options=[opt],
        binding=digest([obs, [opt]]),
        selection=dict(choice=1),
        wizard=wizard,
        state="opened",
    )
    setup = dict(
        method="first_run",
        state="verified",
        actor="seed_admin",
        api_session="cookies",
        steps=[
            dict(
                operation="database",
                path=start,
                definition=service,
                before="a" * 64,
                completed=True,
            ),
            dict(
                operation="continue",
                path=service,
                definition=admin,
                before="b" * 64,
                completed=True,
            ),
            dict(
                operation="account",
                path=admin,
                definition=admin,
                completed=True,
                submission=log(admin),
                fields=["email", "account", "password", "password"],
            ),
        ],
        comparison=[
            dict(
                actor="member",
                status=200,
                signals=["account"],
                sign_in=False,
                view_sha256="f" * 64,
            ),
            dict(
                actor="anonymous",
                status=200,
                signals=[],
                sign_in=True,
                view_sha256="d" * 64,
            ),
        ],
        requests={
            f"GET {start} 200": 1,
            f"GET {admin} 200": 1,
            f"POST {service} 302": 1,
            f"POST {admin} 302": 1,
        },
    )
    return dict(
        environment="isolated",
        snapshot="c" * 64,
        onboarding=setup,
        recovery=[row],
        php_initialization=dict(
            state="service_responded",
            profile=dict(kind="artisan_migrate", mode="isolated_new_database"),
        ),
    )


def test_wizard_is_not_cli_and_needs_real_separate_guest():
    env = installed()
    assert first_run.verified_admin(env)
    assert REVIEW["initial_actor"](env) == "seed_admin"
    for change in (
        lambda v: v.update(identity_artisan={}),
        lambda v: v.update(environment="production"),
        lambda v: v["php_initialization"]["profile"].update(mode="existing"),
        lambda v: v["onboarding"].update(api_session="unknown"),
        lambda v: v["onboarding"]["comparison"][1].update(signals=["account"]),
        lambda v: v["onboarding"]["comparison"][1].update(view_sha256="f" * 64),
        lambda v: v["onboarding"]["comparison"][1].update(status=500),
        lambda v: v["onboarding"]["steps"][2]["submission"].update(count=True),
        lambda v: v["onboarding"]["requests"].update({"POST /wizard/account 302": 2}),
        lambda v: v["recovery"].append(v["recovery"][0]),
        lambda v: v["recovery"][0].update(state="selected"),
        lambda v: v["recovery"][0]["wizard"].update(account="/wizard/reset"),
        lambda v: v["recovery"][0]["selection"].update(choice=True),
        lambda v: v["recovery"][0]["observed"].update(snapshot="f" * 64),
    ):
        fresh = deepcopy(env)
        change(fresh)
        assert not first_run.verified_admin(fresh)
    for bad in (None, {}, False, {"recovery": []}, dict(env, onboarding=None)):
        assert not first_run.verified_admin(bad)


def field(key, kind="text", value="", **kw):
    return dict(
        dict(
            type=kind,
            name=key,
            value=value,
            checked=False,
            preset=False,
            empty=True,
            visible=True,
            disabled=False,
            required=False,
            label="",
            title="",
            option="",
            choices=[],
        ),
        **kw,
    )


def blank(group):
    path = "/groups" if group else "/members"
    controls = [
        field("_csrf", "hidden", "proof"),
        field("name"),
        field("", "submit", label="Save"),
    ]
    pairs = [["_csrf", "proof"], ["name", ""]]
    if not group:
        controls.extend(
            [
                field("username", "hidden"),
                field("username"),
                field("email", "email"),
                field("password", "password"),
                field("password_confirm", "password"),
                field("active", "checkbox", "1", label="Allow login"),
                field(
                    "send_invite", "checkbox", "1", label="Send invite", disabled=True
                ),
            ]
        )
        pairs.extend(
            [
                [k, ""]
                for k in [
                    "username",
                    "username",
                    "email",
                    "password",
                    "password_confirm",
                ]
            ]
        )
    for perm in [READ, "permission[admin]", "permission[projects.edit]"]:
        controls.extend(
            [
                field(perm, "radio", "1", title="Allow read records"),
                field(perm, "radio", "-1", title="Deny read records"),
            ]
        )
        if not group:
            controls.append(
                field(
                    perm,
                    "radio",
                    "0",
                    checked=True,
                    preset=True,
                    title="Inherit from group",
                )
            )
            pairs.append([perm, "0"])
    return dict(
        action=ROOT + path,
        method="post",
        enc=matrix.ENCODING,
        plain=True,
        controls=controls,
        pairs=pairs,
    )


def shape(group):
    return matrix.plan(
        blank(group), ROOT, "/groups/create" if group else "/members/new", group
    )


def test_matrix_initially_neutral_no_grants_for_control():
    assert shape(True)["permissions"] == [READ]
    assert shape(False)["activate"] == "active"
    for value in (
        "permission[users.view]",
        "permission[admin.view]",
        "permission[projects.view.private]",
        "permission[admin]",
        "permission[projects.edit]",
        "permission[projects]",
        "role",
        "permission[api_tokens.read]",
    ):
        assert not matrix.allows(value)


@pytest.mark.parametrize(
    "change",
    [
        lambda f: f.update(plain=False),
        lambda f: f.update(method="get"),
        lambda f: f.update(action=ROOT + "/members/2"),
        lambda f: f.update(action="https://invalid.example/members"),
        lambda f: f["controls"][3].update(value="present"),
        lambda f: f["controls"][6].update(value="pre-filled"),
        lambda f: f["controls"][8].update(checked=True),
        lambda f: f["controls"][9].update(checked=True, preset=True),
        lambda f: f["controls"][-1].update(checked=False, preset=False),
        lambda f: f["controls"][-1].update(title="Grant"),
        lambda f: f["controls"].append(field("roles[]", "hidden", "9")),
        lambda f: f["controls"].append(field("avatar", "file", empty=False)),
        lambda f: f["controls"].append(
            field("active", "checkbox", "1", label="Allow login")
        ),
        lambda f: f["pairs"].append(["permission[admin]", "1"]),
        lambda f: f["pairs"].append(["webhook", "https://invalid.example"]),
    ],
)
def test_reject_prefill_or_extra_grant(change):
    data = blank(False)
    change(data)
    with pytest.raises(ValueError):
        matrix.plan(data, ROOT, "/members/new", False)


def test_member_assignment_needs_only_one_matching_synthetic_group():
    data = blank(False)
    after = deepcopy(data)
    values = dict(
        name="synthetic", email="synthetic@example.test", password="placeholder"
    )
    expected = [
        ["_csrf", "proof"],
        ["name", "synthetic"],
        ["username", ""],
        ["username", "synthetic"],
        ["email", values["email"]],
        ["active", "1"],
        ["password", "placeholder"],
        ["password_confirm", "placeholder"],
        ["groups[]", "2"],
        *data["pairs"][-3:],
    ]
    after["pairs"] = expected
    assert matrix.check_member(data, after, shape(False), values, "2") == (
        expected,
        "groups[]",
    )
    for bad in [
        expected[:-1],
        expected + [["groups[]", "3"]],
        expected + [["send_invite", "1"]],
        expected + [["active", "1"]],
        expected + [["permission[admin]", "1"]],
        list(reversed(expected)),
    ]:
        with pytest.raises(ValueError):
            matrix.check_member(
                data, after | dict(pairs=bad), shape(False), values, "2"
            )


def test_lease_one_use_and_ordered_shadow_username(monkeypatch):
    pairs = [["username", ""], ["username", "demo"]]
    monkeypatch.setattr(
        "yanzhen.acceptanything.blank_forms.posted_fields", lambda h, r: r
    )
    req = NS(
        method="POST",
        url=ROOT + "/members",
        frame="top",
        resource_type="document",
        redirected_from=None,
        is_navigation_request=lambda: True,
        headers={"content-type": matrix.ENCODING},
        post_data_buffer=pairs,
    )
    permit = dict(matrix=True, pairs=pairs, url=req.url, frame=req.frame, sent=False)
    assert role_fixture.authorizes(permit, req)
    assert not role_fixture.authorizes(permit, req)
    req.post_data_buffer = list(reversed(pairs))
    assert not role_fixture.authorizes(permit | dict(sent=False), req)


def test_new_business_order_is_explicit_and_unrelated_jobs_still_go_through_both_lanes():
    assert set(workflow.MANAGED_STAGES) == set(workflow.STAGES)
    assert workflow.MANAGED_STAGES[2:6] == ("confirm", "business", "native", "verify")
    assert workflow.STAGES[2:6] == ("confirm", "native", "business", "verify")
    assert not workflow.independent_checks({"role_collection": {"options": [{}]}})
    assert workflow.independent_checks(
        {"role_collection": {"contract": {"actors": ["reader", "control"]}}}
    )


def test_domain_and_role_both_need_grounding():
    base = dict(
        obligations=[
            dict(id="s", text="A member group controls read permissions."),
            dict(id="q", text="A workspace supports multiple projects."),
        ],
        blueprints=[
            dict(
                id="b",
                refs=["s"],
                flow=dict(title="验证权限", expected="读取不同", roles=["a", "b"]),
            ),
            dict(
                id="d", refs=["q"], flow=dict(title="新建两个项目", expected="同时出现")
            ),
        ],
    )
    options, claims = matrix.grounding(
        base, role_fixture.claims(base), shape(False), shape(True)
    )
    assert [op["permission"] for op in options] == [READ]
    assert {c["blueprint"] for c in claims} == {"b", "d"}
    assert options[0]["domain_goals"] == ["d"] and options[0]["role_goals"] == ["b"]
    base["obligations"][1]["conflict"] = True
    assert matrix.grounding(
        base, role_fixture.claims(base), shape(False), shape(True)
    ) == ([], [])


def example():
    case = dict(actors=["seed_admin", "reader", "control"], records=2)
    option = dict(collection="/projects", form=dict(field="name"))
    ops = {
        k: dict(marker=digest(k), login=dict(comparison=[dict(path="/")]))
        for k in ("reader", "control")
    }
    markers = ["qa-" + str(i) * 16 for i in (1, 2)]
    events = []
    for kind, actor, n in collection.sequence(case):
        event = dict(kind=kind, actor=actor, after=n, ms=54, posts={})
        if kind == "create":
            event.update(
                marker=markers[n - 1],
                shape=digest(option["form"]),
                sent=True,
                status=302,
                posts={"POST /projects 302": 1},
            )
        else:
            if actor != "seed_admin":
                event.update(
                    identity=dict(path="/", status=200, marker=ops[actor]["marker"])
                )
            public = actor != "control"
            event.update(
                visible=([1] * n + [0] * (2 - n)) if public else [0, 0],
                status=200 if public else 403,
                matches=[[i] for i in range(n)] if public else [],
                response=digest([actor, n]),
            )
            if public:
                event["table"] = dict(heads=3, empty=n == 0)
        event["result"] = collection.assessment(event, 2)
        events.append(event)
    return (
        case,
        option,
        ops,
        dict(
            events=events,
            markers=markers,
            chain=digest(events),
            contract=digest(case),
            state=collection.classify(events, case),
        ),
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v["events"].pop(),
        lambda v: v["events"][3].update(sent=False),
        lambda v: v["events"][3].update(posts={"POST /projects 302": 2}),
        lambda v: v["events"][3].update(marker=v["markers"][1]),
        lambda v: v["events"][4].update(matches=[[0], [0]]),
        lambda v: v["events"][4].update(posts={"POST /projects 302": 1}),
        lambda v: v["events"][5]["identity"].update(marker=digest("control")),
        lambda v: v["events"][-1].update(status=401),
        lambda v: v["events"][-1].update(status=404),
        lambda v: v["events"][-1].update(
            status=200, visible=[1, 0], table=dict(heads=3)
        ),
        lambda v: v["events"][-2].update(visible=[1, 0], matches=[[0]]),
        lambda v: v["events"][-2].update(matches=[[1, 0]]),
        lambda v: v.update(contract="a" * 64),
        lambda v: v.update(state="delivered"),
    ],
)
def test_three_sessions_and_independent_readbacks(change):
    plan, option, ops, out = example()
    assert out["state"] == "consistent" and len(out["events"]) == 14
    check = REVIEW["check_collection_events"]
    check(plan, option, ops, out)
    change(out)
    out["chain"] = digest(out["events"])
    with pytest.raises(ValueError):
        check(plan, option, ops, out)


@pytest.mark.parametrize(
    "http,visible,outcome",
    [
        (404, 0, "inconclusive"),
        (401, 0, "inconclusive"),
        (200, 0, "inconclusive"),
        (200, 1, "unexpected_visibility"),
        (403, 0, "denied"),
        (403, 1, "inconclusive"),
    ],
)
def test_observed_denial_is_not_auth_failure(http, visible, outcome):
    assert (
        collection.assessment(
            dict(
                kind="read",
                after=1,
                actor="control",
                status=http,
                visible=[visible, 0],
                matches=[],
            ),
            2,
        )
        == outcome
    )


def test_draft_observation_refuses_stale_or_partial_role_trials():
    contract, _, _, result = example()
    plan = dict(automation={"role_collection": {"contract": contract}})
    parent = digest(plan)
    result["parent"] = parent
    sample = dict(plan=plan, automation=deepcopy(plan["automation"]), sha256="1"*64,
                  workflow_state="COMPLETED", status="blocked", digest=parent,
                  role_collection_result=result)
    assert collection.bound_observation(sample)
    for changes in (dict(interruption=True), dict(workflow_state="RUNNING"),
                    dict(sha256=None), dict(status="interrupted"), dict(digest="a"*64),
                    dict(automation={}), dict(role_collection_result={"events": []})):
        assert not collection.bound_observation({**sample, **changes})
    for mutate in (lambda events: events.pop(),
                   lambda events: events[3].update(sent=False),
                   lambda events: events[2].update(status=404),
                   lambda events: events[9].update(visible=[0, 0])):
        bad = deepcopy(sample)
        row = bad["role_collection_result"]
        mutate(row["events"])
        row["chain"] = digest(row["events"])
        assert not collection.bound_observation(bad)
