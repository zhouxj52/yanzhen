import asyncio
import hashlib

import pytest

from yanzhen.acceptanything import interactive as ui
from yanzhen.acceptanything import obligations
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.acceptanything.restoration import flask_entry, inferred_apps, inventory
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.schema import Action, Run, Target
from yanzhen.verifyagent.security import TargetPolicy


def test_git_tree(tmp_path):
    blob = hashlib.sha1(b"blob 2\0x\n", usedforsecurity=False).hexdigest()
    tree = (
        f"100755 blob {blob}\ta\000120000 blob {blob}\tb\000160000 commit {blob}\tc\0"
    )
    files = {"a": b"x\r\n"}
    row = inventory(tmp_path, tree, files, False)
    assert (
        files["a"] == b"x\n"
        and row["eol"][0]["oid"] == blob
        and row["executable"] == ["a"]
    )
    assert [o["reason"] for o in row["omitted"]] == ["link", "submodule"]
    with pytest.raises(ValueError):
        inventory(tmp_path, tree, {"a": b"y\r\n"}, False)
    with pytest.raises(ValueError):
        inventory(tmp_path, tree, {**files, "b": b"x\n"}, False)


def test_manifest_pair(tmp_path):
    api = tmp_path / "svc"
    ui = tmp_path / "web"
    api.mkdir()
    ui.mkdir()
    (api / "requirements.txt").write_text("Flask")
    (api / "foo.py").write_text(
        "from flask import Flask as F\ndef create_app(cfg=None):\n return F(__name__)"
    )
    assert flask_entry(api) == "foo:create_app()"
    (ui / "package.json").write_text('{"scripts":{"dev":"vite"}}')
    assert [p for _, p, _ in inferred_apps(tmp_path)] == [api, ui]
    (api / "other.py").write_text("import flask\napp = flask.Flask('ex')")
    assert flask_entry(api) is None


FORM = '<form method="post" action="/items"><input name="title"><button>Create</button></form>'


@pytest.mark.parametrize(
    "html",
    [
        FORM.replace("Create", "Delete"),
        FORM.replace("title", "password"),
        FORM.replace("/items", "//other.example/"),
        FORM.replace("button>", 'button formaction="/other">'),
        FORM + FORM,
    ],
)
def test_reject_unsafe(html):
    assert not ui.candidates(html, "http://localhost/")


@pytest.mark.parametrize("mode", ["save", "discard", "stale"])
def test_submit_and_read(tmp_path, monkeypatch, mode):
    from aiohttp import web

    async def run():
        writes = []
        gets = []

        async def home(req):
            if writes:
                gets.append(True)
            values = (
                writes if mode == "save" or mode == "stale" and len(gets) == 1 else []
            )
            return web.Response(
                content_type="text/html",
                text="<main>"
                + FORM
                + "<ul>"
                + "".join("<li>" + v + "</li>" for v in values)
                + "</ul></main>",
            )

        async def submit(req):
            writes.append((await req.post())["title"])
            return web.Response(content_type="text/html", text="Saved!")

        app = web.Application()
        app.add_routes([web.get("/", home), web.post("/items", submit)])
        srv = web.AppRunner(app)
        await srv.setup()
        site = web.TCPSite(srv, "127.0.0.1", 0)
        await site.start()
        origin = "http://127.0.0.1:" + str(srv.addresses[0][1])
        monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", origin)
        target = Target(
            name="example",
            base_url=origin + "/",
            authorized=True,
            environment="test",
            identities={"reader": {}},
        )
        sc = Scope(tmp_path)
        items = obligations.external(
            "Create an item shared with a reader and display it in the list after reload."
        )
        obligations.register(sc, items)
        assert ui.goals(sc.report)
        assert ui.build(
            sc,
            items[0],
            ui.candidates(FORM, origin + "/")[0],
            "anonymous",
            "reader",
            "/",
            1,
        )
        text, cat = sc.finish()
        c = sc.report["cases"][0]
        b = compile_journeys(
            text,
            cat,
            target,
            JourneyPlan(
                cases=[
                    dict(
                        requirement=c["id"],
                        title="创建并从其他身份读回",
                        steps=c["steps"],
                        counterexample="数据未保存",
                    )
                ]
            ),
        )
        ex = ToolExecutor(
            target,
            Run(
                bundle_id=b.id,
                target_id=target.id,
                contract_digest="test",
                planner="manual",
            ),
            TargetPolicy(target),
        )
        ex.bindings = ex.guarded_form = True
        ex.current_contract = c["id"]
        try:
            values = []
            for op in sc.operations:
                a = Action(**op["action"])
                row = await ex.act(a, approved=ex.needs_approval(a))
                assert row["ok"], row["error"]
                for p in b.contracts[0].probes:
                    if (
                        p.after_action_id == a.id
                        or p.phase == "after"
                        and a.kind == "reload"
                    ):
                        e = await ex.probe(p)
                        assert e.provenance["ok"], e
                        values.append(e.observed_value)
            assert len(writes) == 1
            assert values == [False, False, mode != "discard", mode == "save", False]
        finally:
            await ex.close()
            await srv.cleanup()

    asyncio.run(run())


def test_batch_does_not_borrow_steps(tmp_path, monkeypatch):
    from yanzhen.acceptanything.journey import design_journeys
    from yanzhen.verifyagent.planning import ModelClient

    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8811")
    target = Target(
        name="test",
        base_url="http://127.0.0.1:8811/",
        authorized=True,
        environment="test",
    )
    sc = Scope(tmp_path)
    obligations.register(
        sc, obligations.external("GET /a 返回 201\nGET /b 返回 202\nGET /c 返回 403")
    )
    obligations.literals(sc)
    text, cat = sc.finish()
    calls = []

    async def complete(self, task, data, schema):
        calls.append(task)

        def row(k, op):
            return dict(
                requirement=k,
                title="检查状态",
                counterexample="返回未约定状态",
                steps=[op],
            )

        if task == "specification_batch":
            a, b, c = data["items"]
            return schema(
                cases=[row(t["requirement"], t["operation"]["id"]) for t in (a, c)]
                + [row(b["requirement"], a["operation"]["id"])]
            )
        assert data["requirement"] == "req-2"
        return schema(**row(data["requirement"], data["operations"][0]["id"]))

    monkeypatch.setattr(ModelClient, "complete", complete)
    b = asyncio.run(design_journeys(text, cat, target, grouped=True))
    assert calls == ["specification_batch", "specification"]
    assert [c.id for c in b.contracts] == ["req-1", "req-2", "req-3"]


def test_node_declared():
    from yanzhen.acceptanything.restoration import node_suites

    assert node_suites(
        {
            "test": "npm run test:x && npm run lint",
            "test:x": "node --test --test-reporter=spec tests/*.js",
        }
    ) == ({"node-suite-1": ["tests/*.js"]}, True)
    assert node_suites({"test": "node --test ../tests/a.js"}) == ({}, True)


def test_controls_and_reviewer():
    import runpy
    from types import SimpleNamespace
    from yanzhen.acceptanything.effects import controls, supervise
    from yanzhen.verifyagent.schema import digest

    verify = runpy.run_path(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )["verify_feedback"]
    probes = [
        dict(
            id=str(i),
            actor=actor,
            source_type="http_json",
            pointer="/name",
            url=url,
            locator=None,
        )
        for i, (actor, url) in enumerate(
            [("a", "items/1"), ("a", "items/2"), ("b", "items/1"), ("a", "items/1")]
        )
    ]
    c = dict(id="one", probes=probes)
    r = dict(
        contract_id="one",
        assertions=[
            dict(
                assertion_id=str(i),
                expected=i,
                actual=0 if i == 3 else i,
                operator="eq",
                verdict="fail" if i == 3 else "pass",
                evidence_ids=[str(i)],
            )
            for i in range(4)
        ],
    )
    ctrl = controls({"one": c}, [r])
    assert len(ctrl) == 1 and ctrl[0]["stale_rejected"] and not ctrl[0]["changed"]
    act = Action(id="post", kind="http_request", method="POST", url="items")
    a = act.model_dump()
    row = dict(contract_id="one", action=a, evidence_id="e1", ok=False)
    d = {"cases": [dict(id="one", kind="interactive")]}
    p = dict(
        feedback_version=1,
        target=dict(base_url="http://127.0.0.1:8888/"),
        contracts=[c],
        automation=dict(discovery=d),
        scenarios={"one": dict(actions=[a])},
    )
    s = dict(actions=[row], results=[r], business_controls=ctrl, digest=digest(p))
    job = SimpleNamespace(
        scope=SimpleNamespace(report=d), state=s, check_lease=lambda: None
    )
    asyncio.run(supervise(job, None, SimpleNamespace(id="one"), [act], row))
    verify(s, p, {}, {})
    ctrl[0]["changed"] = True
    with pytest.raises(ValueError):
        verify(s, p, {}, {})
    ctrl[0]["changed"] = False
    s["live_decisions"][0]["ok"] = True
    with pytest.raises(ValueError):
        verify(s, p, {}, {})


def test_setup_not_leaked(tmp_path):
    from yanzhen.acceptanything.examples import py_examples

    (tmp_path / "module.py").write_text("")
    data = """>>> import module
>>> _ = module.config.activate("fr_FR")
>>> module.format(2)
'deux'
>>> module.config.deactivate()
>>> module.format(2)
'two'
>>> module.set_locale(path)
>>> module.format(2)
'unknown'"""
    rows = list(py_examples(tmp_path, data.splitlines()))
    assert (
        len(rows) == 2
        and rows[0][1] == 1
        and rows[0][3]["setup"] == [dict(path=["config", "activate"], argument="fr_FR")]
    )
    assert "setup" not in rows[1][3]
