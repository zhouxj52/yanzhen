"""Negative controls on role-sensitive readbacks; no target applications required."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import role_contrast as rc
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
verify = review["verify_role_contrasts"]


def fixture(status=404, n=0):
    marker = "qa-0123456789abcdef"
    path = "/publications/" + marker
    origin = {"goal": "story", "refs": ["rule"], "status": "executed"}
    steps = [
        dict(
            origin,
            actor="writer",
            call=1,
            marker=marker,
            form_proof={"payload_checked": True},
            action={"kind": "create", "source": "blank_form", "slot": "R1"},
            after={"path": path, "counts": {"R1": 1}},
        )
    ]
    roles = ["reader", "control"]
    result = {"operations": [], "actors": roles}
    for i, role in enumerate(roles, 2):
        result["operations"].append(
            {"actor": role, "marker": digest(role), "login": {"comparison_path": "/"}}
        )
        code = status if i == 3 else 200
        state = {200: "observed", 403: "refused", 404: "not_found", 401: "refused"}[
            code
        ]
        steps.append(
            dict(
                origin,
                actor=role,
                call=i,
                action={
                    "kind": "open",
                    "source": "created_record",
                    "created": 1,
                    "ref": "R1",
                    "path": path,
                },
                record_read={
                    "slot": "R1",
                    "status": code,
                    "location": path,
                    "state": state,
                    "matches": n if i == 3 else 1,
                },
            )
        )
    ids = {
        "actors": roles,
        "mode": "paired_read",
        "source": "writer",
        "references": ["story"],
        "binding": digest(result),
    }
    policy = {
        "test_identities": ids,
        "role_recheck": 1,
        "record_version": 1,
        "form_version": 1,
    }
    d = {
        "test_identities": ids,
        "obligations": [{"id": "rule"}],
        "blueprints": [{"id": "story", "refs": ["rule"]}],
    }
    env = {"recovery": [{"state": "provisioned", "result": result}]}
    return policy, d, env, {"steps": steps, "parent": digest(policy)}


def run(monkeypatch, status=404, n=0, change=None):
    p, d, e, j = fixture(status, n)
    controller = SimpleNamespace(
        discovery=d, policy=p, lease=lambda: None, save=lambda: None
    )
    count = []

    async def observe(controller, op, path, marker, control):
        actor = op["actor"]
        count.append(actor)
        who = {"marker": op["marker"], "status": 200, "path": "/"}
        if change == "failure" and len(count) == 2:
            raise TimeoutError()
        return {
            "actor": actor,
            "before": who,
            "after": who.copy(),
            "status": status if actor == "control" else 200,
            "bytes": 256,
            "sha256": digest(actor),
            "path": path,
            "absent": int(change == "ambiguous"),
            "matches": n
            if actor == "control"
            else (0 if change == "change" and len(count) == 3 else 1),
        }

    monkeypatch.setattr(rc, "inspect", observe)
    asyncio.run(rc.run(controller, j, e))
    verify(p, d, e, j)
    assert count == ["reader", "control", "reader"][: len(count)]
    return p, d, e, j


@pytest.mark.parametrize(
    ("status", "n", "change", "expected"),
    [
        (404, 0, None, "control_missing"),
        (403, 0, None, "control_forbidden"),
        (200, 1, None, "both_visible"),
        (401, 0, None, "unverified"),
        (404, 0, "change", "unstable"),
        (404, 0, "failure", "unverified"),
        (404, 0, "ambiguous", "unverified"),
        (200, 2, None, "unverified"),
    ],
)
def test_only_exact_repeated_results(monkeypatch, status, n, change, expected):
    _, _, _, j = run(monkeypatch, status, n, change)
    assert j["role_contrasts"][0]["state"] == expected


@pytest.mark.parametrize(
    "field",
    [
        "goal",
        "marker",
        "slot",
        "ref",
        "plan",
        "conflict",
        "role",
        "source",
        "different",
        "skipped",
        "payload",
    ],
)
def test_prerequisites(field):
    p, d, _, j = fixture()
    w, a, b = j["steps"]
    assert len(list(rc.candidates(j["steps"], d))) == 1
    if field == "goal":
        a.update(goal="other")
    elif field == "marker":
        w["marker"] = "qa-1111111111111111"
    elif field == "slot":
        a["action"].update(ref="R2")
    elif field == "ref":
        b.update(refs=[])
    elif field == "plan":
        p["test_identities"]["references"] = []
    elif field == "conflict":
        d["obligations"][0]["conflict"] = True
    elif field == "role":
        b.update(actor="reader")
    elif field == "source":
        b["action"].update(source="catalog")
    elif field == "different":
        a["action"].update(path="/other")
    elif field == "skipped":
        b["status"] = "blocked"
    elif field == "payload":
        w["form_proof"]["payload_checked"] = False
    assert not list(rc.candidates(j["steps"], d))


@pytest.mark.parametrize(
    "field",
    [
        "count",
        "absent",
        "profile",
        "path",
        "truncated",
        "state",
        "bytes",
        "sha256",
        "control",
        "identity",
        "order",
        "error",
        "source",
        "admin",
        "removed",
        "extra",
        "version",
        "refs",
        "status",
    ],
)
def test_reviewer_rejects_even_after_rehash(monkeypatch, field):
    p, d, e, j = run(monkeypatch)
    t = j["role_contrasts"][0]
    series = t["observations"]
    mid = series[1]
    if field == "count":
        mid["matches"] = 1
    elif field == "absent":
        mid["absent"] = 1
    elif field == "profile":
        mid["after"]["marker"] = series[0]["after"]["marker"]
    elif field == "path":
        mid["path"] = "/different"
    elif field == "truncated":
        series.pop()
    elif field == "bytes":
        mid["bytes"] = False
    elif field == "status":
        mid["status"] = 403
    elif field == "sha256":
        mid["sha256"] = "M" * 64
    elif field == "order":
        series[0], series[1] = series[1], series[0]
    elif field == "error":
        t["error"] = "TimeoutError"
    elif field == "identity":
        mid["actor"] = "reader"
    elif field == "source":
        e["recovery"][0]["state"] = "unknown"
    elif field == "admin":
        t["edge"]["actor"] = "control"
    elif field == "removed":
        j["role_contrasts"] = []
    elif field == "extra":
        j["role_contrasts"].append(deepcopy(t))
    elif field == "version":
        p["role_recheck"] = True
    elif field == "refs":
        t["edge"]["refs"] = ["other"]
    elif field == "state":
        t["state"] = "accepted"
    elif field == "control":
        t["control"] = j["steps"][0]["marker"]
    t.pop("chain")
    t["chain"] = digest([j["parent"], t])
    with pytest.raises(ValueError):
        verify(p, d, e, j)


def test_only_visible_navigation_account_is_evidence():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as api:
        browser = api.chromium.launch()
        try:
            page = browser.new_page()
            page.set_content("""<div><img alt="qa111111111111" width=30 height=30></div>
            <header><img alt="Profile qa222222222222" width=30 height=30></header>
            <button hidden>qa333333333333</button>
            <a href="/">qa444444444444</a>
            <nav><a href="/">qa222222222222</a></nav>""")
            assert page.locator(
                "img[alt]:visible,button:visible,a:visible,[role=button]:visible"
            ).evaluate_all(rc.NAMES) == ["qa222222222222"]
        finally:
            browser.close()
