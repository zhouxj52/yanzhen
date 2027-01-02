"""Property and counterexample tests for a repository-independent acceptance job."""

import asyncio
import io
import json
import runpy
import tarfile
from copy import deepcopy
from pathlib import Path

import pytest

from yanzhen.acceptanything import (
    assets,
    bootstrap,
    configuration,
    effects,
    exploration,
    fixtures,
    locked_python,
    native,
    obligations,
)
from yanzhen.acceptanything import collections_api as api
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.journey import JourneyPlan, compile_journeys
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.fair_slot import turn
from yanzhen.verifyagent.pointers import count_rows
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Action, Run, Target, Probe
from yanzhen.verifyagent.security import Redactor, TargetPolicy


REVIEW = runpy.run_path(
    str(
        Path(__file__).parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
)


def go(events, exit_code=1):
    raw = b"\n".join(
        json.dumps(
            dict(
                Package="suite",
                Action=k,
                **({"Test": name} if name else {}),
                **({"Output": msg[0]} if msg else {}),
            )
        ).encode()
        for k, name, *msg in events
    )
    report = native.go_report(raw, exit_code, [], "go")
    REVIEW["verify_go_events"](report)
    return report


def test_parent_summaries_and_independent_diagnostics():
    events = [
        ("run", "test"),
        ("run", "test/sub"),
        ("run", "test/sub/leaf"),
        ("fail", "test/sub/leaf"),
        ("fail", "test/sub"),
        ("fail", "test"),
        ("fail", None),
    ]
    r = go(events)
    assert (
        r["complete"] and len(r["parents"]) == 2 and r["metrics"]["tests.failed"] == 1
    )
    r["parents"][0]["children"] = ["go-2"]
    with pytest.raises(ValueError):
        REVIEW["verify_go_events"](r)
    events.insert(-2, ("output", "test", "independent cleanup failed"))
    r = go(events)
    assert r["metrics"]["tests.failed"] == 2
    assert not go(events + [("fail", "test")])["complete"]
    assert not go(events + [("run", "other")])["complete"]


def test_slashes_inside_go_parameters():
    r = go(
        [
            ("run", "Test"),
            ("run", "Test/path"),
            ("pass", "Test/path"),
            ("run", "Test/path/a"),
            ("pass", "Test/path/a"),
            ("pass", "Test"),
            ("pass", None),
        ],
        0,
    )
    assert (
        r["complete"]
        and len(r["tests"]) == 2
        and r["parents"][0]["children"] == ["go-1", "go-2"]
    )


def test_unattributed_go_failure():
    r = go([("output", None, "Could not resolve host: private.test"), ("fail", None)])
    assert not r["complete"] and not r["tests"] and "private.test" not in str(r)
    assert r["package_errors"][0]["detail"] == "DNS 或网络不可用"
    r["package_errors"].clear()
    with pytest.raises(ValueError):
        REVIEW["verify_go_events"](r)


def test_pnpm_settings_do_not_grant_build_authority(tmp_path):
    assert assets.workspace_settings(
        {"packages": ["."], "allowBuilds": {"bad": True}}, {}
    ) == {"packages": ["."]}
    for value in (
        {"overrides": {"pkg": "file:bad"}},
        {"registry": "other"},
        {"autoInstallPeers": "false"},
        {"minimumReleaseAge": False},
    ):
        with pytest.raises(ValueError):
            assets.workspace_settings(value, {})
    (tmp_path / "pnpm-workspace.yaml").write_text("packages: ['apps/*']\n")
    (tmp_path / "pnpm-lock.yaml").touch()
    assert assets.member(tmp_path, "apps/ui")
    assert not assets.member(tmp_path, "other/ui")
    assert not assets.member(tmp_path, "apps/../ui")


def tar(names):
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w") as archive:
        for name in names:
            row = tarfile.TarInfo(name)
            row.size = 2
            archive.addfile(row, io.BytesIO(b"ok"))
    return f.getvalue()


@pytest.mark.parametrize(
    "name", ["../escaped.js", "/abs.js", ".env", "index.html", "a\\b.js"]
)
def test_no_partial_asset_extraction(tmp_path, name):
    dest = tmp_path / "out"
    with pytest.raises(ValueError):
        assets.unpack(tar(["index.html", name]), dest)
    assert not dest.exists() and not (tmp_path / "escaped.js").exists()
    saved = assets.unpack(tar(["index.html", "assets/file.js", "build.py"]), dest)
    assert len(saved) == 2 and not (dest / "build.py").exists()
    with pytest.raises(ValueError):
        assets.unpack(tar(["index.html"]), dest)


def test_immutable_python_dependency_resolution():
    lock = b"""[[package]]
name="lib"
version="1.2"
source={registry="https://pypi.org/simple"}
wheels=[{url="https://unused"}]
resolution-markers=["platform_machine == 'aarch64'"]
"""
    assert locked_python.resolve(lock, b"Lib>=1", "3.12", "arm64") == (
        {"lib": "1.2"},
        [],
    )
    assert locked_python.resolve(lock, b"lib", "3.12", "amd64") == ({}, [])
    with pytest.raises(ValueError):
        locked_python.resolve(lock + lock, b"lib", "3.12", "arm64")
    known = dict(
        url="https://files.pythonhosted.org/packages/aa/bb/cc/lib-1.2.tar.gz",
        hash="sha256:" + "a" * 64,
    )
    f = locked_python.verified_file("lib", "1.2", known, "aarch64", "3.12", True)
    assert f["source"]
    for k, v in (
        ("url", known["url"].replace("lib-", "other-")),
        ("hash", "unknown"),
        ("url", "http://other.invalid/lib-1.2.tar.gz"),
    ):
        with pytest.raises(ValueError):
            locked_python.verified_file(
                "lib", "1.2", {**known, k: v}, "aarch64", "3.12", True
            )


def test_configuration_does_not_copy_example_values(tmp_path):
    (tmp_path / "README.md").write_text("Create overrides at private/instance.ini\n")
    (tmp_path / "instance.ini").write_text(
        "[database]\n; may use sqlite3\ntype=postgres\npath=original.db\n[server]\nport=3000\nsecret_key=original\n"
    )
    overlay = configuration.declaration(tmp_path)
    assert overlay and "original" not in str(overlay.public()) + overlay.render(
        "temp", 8040
    )
    assert "sqlite3" in overlay.render("temp", 8040)
    (tmp_path / "Dockerfile").write_text(
        "# RUN apt install git\nRUN apt-get install -y gettext custom-script && exit 0"
    )
    assert set(configuration.system_packages(tmp_path)) == {"gettext"}
    (tmp_path / "settings.py").write_text(
        'os.environ["ABC_SECRET_KEY"]\nos.getenv("PASSWORD")'
    )
    assert configuration.django_variables(tmp_path, "settings") == {
        "ABC_SECRET_KEY": "secret"
    }


def test_synthetic_fixture_requires_independent_declarations(tmp_path):
    app = tmp_path / "app"
    (app / "db/seeds").mkdir(parents=True)
    (app / "db/init.js").write_text("await db.seed.run()")
    (app / "db/seeds/setup.js").write_text(
        "process.env.ADMIN_EMAIL; process.env.ADMIN_PASSWORD"
    )
    assert fixtures.admin_seed(tmp_path, app, "db/init.js") is None
    (tmp_path / "compose.yaml").write_text(
        "# - ADMIN_PASSWORD=ignored\n# - ADMIN_EMAIL=ignored"
    )
    seed = fixtures.admin_seed(tmp_path, app, "db/init.js")
    assert set(seed["bindings"]) == {
        "ADMIN_EMAIL",
        "ADMIN_PASSWORD",
    } and "ignored" not in str(seed)
    (tmp_path / "README.md").write_text(
        "app user add \\\n --username existing \\\n --email nobody@example.test --password unused --admin"
    )
    command = fixtures.cli_schema(tmp_path, "app")
    assert command["flags"] == ["--username", "--email", "--password"]
    assert "unused" not in str(command) and not fixtures.cli_schema(tmp_path, "unknown")
    (tmp_path / "README.md").write_text(
        "app user add --email a --username b --password c --activate"
    )
    assert not fixtures.cli_schema(tmp_path, "app")


def test_browser_session_domain_path_expiry(monkeypatch):
    base = "http://127.0.0.1:45672"
    t = Target(
        name="临时隔离部署",
        base_url=base + "/",
        authorized=True,
        environment="test",
        identities={"actor": {}},
    )
    source = dict(domain="127.0.0.1", path="/api", name="sid", value="fake-test-data")
    jar = sessions.BrowserSession.capture(
        [source, dict(source, domain="test.invalid"), dict(source, path="/..;")],
        "Bearer generated-fixture",
    )
    assert len(jar.records) == 1 and source["value"] not in repr(jar)
    with pytest.raises(ValueError):
        sessions.bind(t, {"actor": jar})
    MANAGED_ORIGINS.add(base)
    try:
        sessions.bind(t, {"actor": jar})
        assert sessions.browser_cookies(t, "actor")[0]["path"] == "/api"
        assert sessions.scoped_api_auth(t, "actor") == {
            "Authorization": "Bearer generated-fixture"
        }
        assert not sessions.scoped_api_auth(t, "anonymous")
        ex = ToolExecutor(
            t,
            Run(bundle_id="a", target_id=t.id, contract_digest="b", planner="manual"),
            TargetPolicy(t),
        )
        assert "generated-fixture" not in ex.redact("generated-fixture")
        assert source["value"] not in ex.redact(source["value"])
        with pytest.raises(ValueError):
            sessions.bind(t, {"actor": jar})
    finally:
        sessions.expire(t.id)
        MANAGED_ORIGINS.discard(base)
    with pytest.raises(ValueError):
        sessions.cookies(t, "actor")


def test_anonymous_control_must_be_independent():
    member = dict(
        actor="member",
        status=200,
        path="/home",
        view_sha256="b" * 64,
        sign_in=False,
        signals=["logout"],
    )
    other = dict(
        member, actor="anonymous", view_sha256="a" * 64, signals=[], sign_in=True
    )
    setup = dict(
        version=1,
        state="verified",
        actor="member",
        api_session="cookies",
        steps=[dict(operation="account", completed=True, before="d" * 64)],
        comparison=[member, other],
    )
    plan = dict(
        automation=dict(
            environment=dict(onboarding=setup, state=dict(roles=["member"]))
        ),
        target=dict(identities={"member": {}}),
    )
    REVIEW["verify_onboarding"](plan)
    other["signals"] = ["logout"]
    with pytest.raises(ValueError):
        REVIEW["verify_onboarding"](plan)
    assert (
        bootstrap.strategy(
            "/signup", "Captcha", [], started=False, created=False, join=True
        )
        is None
    )


def test_fair_host_admission_and_cancel(tmp_path):
    async def run():
        path = tmp_path / "model.lock"
        queue = path.with_suffix(".queue")
        queue.mkdir()
        (queue / "00000.waiting").touch()
        seen = []

        async def worker(num):
            async with turn(path):
                seen.append(num)
                await asyncio.sleep(0.03)

        async with turn(path):
            jobs = [asyncio.create_task(worker(n)) for n in range(4)]
            await asyncio.sleep(0.02)
            jobs[1].cancel()
        await asyncio.wait_for(asyncio.gather(*jobs, return_exceptions=True), 2)
        assert seen == [0, 2, 3] and not list(queue.iterdir())

    asyncio.run(run())


def model(task, response):
    leaf = dict(status="completed", request_sent=True)
    return dict(
        model=dict(
            calls=[
                dict(
                    task=task,
                    status="completed",
                    underlying_call=leaf,
                    runtime=dict(framework="openjiuwen"),
                )
            ]
        ),
        design_review=[dict(metadata=leaf, unvalidated_model_candidate=response)],
    )


def test_numbered_sources_meet_independent_review(tmp_path):
    (tmp_path / "docs/src/content/docs").mkdir(parents=True)
    (tmp_path / "docs/src/content/docs/usage.md").write_text(
        "# Notes\n\nUsers can add notes.\nAnd view them later."
    )
    (tmp_path / "docs/design").mkdir()
    (tmp_path / "docs/design/plan.md").write_text("Users can add speculative features.")
    scope = Scope(tmp_path)
    obligations.register(scope, [])
    answer = {
        "claims": [
            dict(
                source=1,
                quote="",
                role="用户",
                entity="记录",
                condition="已注册",
                action="写入",
                effect="可查看",
                polarity="allow",
                counterexample="记录丢失",
            )
        ]
    }

    class Client:
        max_calls = 0

        async def complete(self, key, body, schema):
            assert list(body["passages"]) == [1]
            return schema(**answer)

    observations = asyncio.run(exploration.interpret(scope, Client()))
    assert len(observations) == 1
    assert observations[0]["line"] == 3 and observations[0]["end"] == 4
    assert scope.report["design_context"]
    receipt = model("interpret_requirements", answer)
    REVIEW["verify_reading"](receipt, scope.report)
    for key, val in [("line", 1), ("quote", "fabricated"), ("effect", "不可见")]:
        copy = deepcopy(scope.report)
        copy["semantics"][0][key] = val
        with pytest.raises(ValueError):
            REVIEW["verify_reading"](receipt, copy)
    copy = deepcopy(scope.report)
    copy["reading"][0]["sources"][0]["text"] = "changed"
    with pytest.raises(ValueError):
        REVIEW["verify_reading"](receipt, copy)


def test_continuation_page_cannot_prove_absence():
    marker = "qa-" + "1" * 16
    probe = Probe(
        id="a",
        source_type="response",
        pointer="/body/items",
        row_count=dict(field="text", marker=marker),
    )
    for key, val in [("nextPageToken", ""), ("next_page_token", None), ("count", 1)]:
        reply = Redactor()(
            {
                "body": {"items": [{"text": marker}], key: val},
                "method": "GET",
                "status": 200,
            }
        )
        assert count_rows(reply, probe) == 1
        assert (
            REVIEW["count_evidence"](
                reply, probe.model_dump(), {"row_count": probe.row_count.model_dump()}
            )
            == 1
        )
    for key, val in [
        ("count", True),
        ("nextPageToken", "opaque"),
        ("meta", {"next": 1}),
        ("total", 2),
        ("has_more", True),
    ]:
        reply = Redactor()(
            {
                "body": {"items": [{"text": marker}], key: val},
                "method": "GET",
                "status": 200,
            }
        )
        assert "opaque" not in str(reply)
        with pytest.raises(ValueError):
            count_rows(reply, probe)
        with pytest.raises(ValueError):
            REVIEW["count_evidence"](
                reply, probe.model_dump(), {"row_count": probe.row_count.model_dump()}
            )


def api_doc():
    obj = dict(
        type="object", properties={"title": {"type": "string"}}, required=["title"]
    )

    def media(schema):
        return {"content": {"application/json": {"schema": schema}}}

    listing = media(
        dict(type="object", properties={"entries": {"type": "array", "items": obj}})
    )
    return dict(
        openapi="3.0.3",
        paths={
            "/api/entries": {
                "get": dict(responses={"200": listing}),
                "post": dict(requestBody=media(obj), responses={"201": media(obj)}),
            }
        },
    )


@pytest.mark.parametrize(
    "variant",
    [
        "duplicate",
        "alias",
        "missing_read",
        "foreign",
        "conflict",
        "multiple",
        "private",
    ],
)
def test_api_contract_without_unambiguous_source(tmp_path, variant):
    doc = api_doc()
    path = doc["paths"]["/api/entries"]
    if variant == "missing_read":
        del path["get"]
    if variant == "foreign":
        path["post"]["requestBody"]["content"]["application/json"]["schema"][
            "properties"
        ]["project_id"] = dict(type="integer")
    if variant == "conflict":
        path["get"]["responses"]["201"] = path["get"]["responses"]["200"]
    if variant == "multiple":
        (tmp_path / "swagger.json").write_text(json.dumps(doc))
    if variant == "private":
        doc["paths"] = {"/api/admin": path}
    text = json.dumps(doc)
    if variant == "duplicate":
        text = text.replace('"/api/entries":', '"/api/entries":{}, "/api/entries":')
    if variant == "alias":
        text = "example: &x 3.0.3\nopenapi: *x\npaths: " + json.dumps(doc["paths"])
    (tmp_path / "openapi.yaml").write_text(text)
    assert not api.declarations(Scope(tmp_path))


def legacy_spec():
    reference={"$ref":"#/definitions/Record"}
    return {"swagger":"2.0","basePath":"/api","consumes":["application/json"],
        "produces":["application/json"],"definitions":{"Record":{
          "type":"object","properties":{"title":{"type":"string","minLength":1}},
          "required":["title"]}},
        "paths":{"/entries":{
            "get":{"responses":{"200":{"schema":{"type":"object","properties":{
                 "entries":{"type":"array","items":reference}}}}}},
            "put":{"summary":"Create a new entry","parameters":[{
                "name":"record","in":"body","required":True,"schema":dict(reference)}],
                "responses":{"201":{"schema":dict(reference)}}}}}}


@pytest.mark.parametrize("change",["replace","upsert","partial","path","ambiguous","mixed",
                                    "required","extra","schema","unresolved","different","external","state"])
def test_ambiguous_creation_does_not_generate_a_write(tmp_path,change):
    spec=legacy_spec()
    route=spec["paths"]["/entries"]
    op=route["put"]
    if change=="replace":op["summary"]="Replace an entry"
    if change=="upsert":op["description"]="Creates or updates an entry"
    if change=="partial":op["responses"]["202"]=op["responses"]["201"]
    if change=="path":spec["paths"]={"/entries/{id}":route}
    if change=="ambiguous":route["post"]=op
    if change=="mixed":spec["openapi"]="3.0.2"
    if change=="required":op["parameters"].append(dict(name="role",required=True,**{"in":"query"}))
    if change=="extra":op["parameters"].append(op["parameters"][0])
    if change=="schema":op["parameters"][0]["schema"]["$ref"]="#/definitions/Other"
    if change=="unresolved":route["get"]["parameters"]=[{"$ref":"#/parameters/team"}]
    if change=="different":
        (tmp_path/"swagger.yaml").write_text(json.dumps(spec))
        op["summary"]="Create an entry"
    if change=="external":spec["basePath"]="https://invalid.example/api"
    if change=="state":spec["definitions"]["Record"]["properties"]["tenant_id"]={"type":"integer"}
    (tmp_path/"swagger.json").write_text(json.dumps(spec,indent=2))
    assert not api.declarations(Scope(tmp_path))


@pytest.mark.parametrize(
    "mode", ["save", "lost", "twice", "partial", "tamper", "wrong_actor"]
)
@pytest.mark.parametrize("variant",["openapi","swagger"])
def test_cross_role_collection_trials(tmp_path, mode, variant):
    from aiohttp import web
    from yanzhen.acceptanything.forms import permission

    async def trial():
        saved = []
        writers = []
        request_log = []
        method = "PUT" if variant=="swagger" else "POST"

        async def handle(req):
            actor = req.cookies.get("actor", "").removeprefix("synthetic-cookie-for-")
            if variant=="swagger":
                actor=req.headers.get("Authorization","").removeprefix("Bearer synthetic-header-for-")
            request_log.append(actor)
            if req.method == method:
                record = await req.json()
                writers.append(actor)
                if mode != "lost":
                    saved.extend([record] * (2 if mode == "twice" else 1))
                return web.json_response(record, status=201)
            return web.json_response(
                dict(
                    entries=saved, nextPageToken="another" if mode == "partial" else ""
                )
            )

        app = web.Application()
        app.add_routes(
            [web.get("/api/entries", handle), web.route(method,"/api/entries", handle)]
        )
        server = web.AppRunner(app)
        await server.setup()
        site = web.TCPSite(server, "127.0.0.1", 0)
        await site.start()
        base = "http://127.0.0.1:" + str(server.addresses[0][1])
        if variant=="swagger":
            import yaml
            (tmp_path/"swagger.json").write_text(json.dumps(legacy_spec(),indent=2))
            (tmp_path/"swagger.yaml").write_text(yaml.safe_dump(legacy_spec()))
        else:
            (tmp_path / "openapi.json").write_text(json.dumps(api_doc()))
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs/usage.md").write_text("Reviewers may view entries.\n")
        target = Target(
            name="临时隔离部署",
            base_url=base + "/",
            authorized=True,
            environment="test",
            identities={"author": {}, "observer": {}},
        )
        MANAGED_ORIGINS.add(base)
        sessions.bind(
            target,
            {k:(sessions.BrowserSession.capture([],"Bearer synthetic-header-for-"+k)
             if variant=="swagger" else {"actor": "synthetic-cookie-for-" + k}) for k in target.identities},
        )
        ex = None
        try:
            scope = Scope(tmp_path)
            obligations.register(scope, [])
            option, = api.declarations(scope)
            REVIEW["verify_creation_option"](option,tmp_path)
            if variant=="swagger":
                assert option["write"]=="PUT" and option["equivalent"]["source"]=="swagger.yaml"
            refs = {"observer": permission(scope, "Reviewers", option["path"])}
            design = api.Design(
                resource=1,
                writer="author",
                reader="observer",
                field="title",
                title="新增记录并交接读回",
                counterexample="重复或遗漏",
                verification=api.phases("author", "observer"),
            )
            with pytest.raises(ValueError):
                api.compile_case(scope, target, design, option, {}, 1, None)
            with pytest.raises(ValueError):
                api.compile_case(
                    scope,
                    target,
                    design.model_copy(update={"verification": ["create"] * 4}),
                    option,
                    refs,
                    1,
                    None,
                )
            assert not scope.report["cases"]
            item = api.compile_case(scope, target, design, option, refs, 1, None)
            obligations.attach(scope)
            text, cat = scope.finish()
            bundle = compile_journeys(
                text, cat, target, JourneyPlan(cases=[item]), [item.requirement]
            )
            obligations.qualify(bundle, scope)
            scenario = bundle.discovery["design"]["scenarios"][0]
            raw = {"cases": [design.model_dump()]}
            journal = scope.report["collections"]
            journal["probes"] = [
                dict(actor=w, resource=1, status=200, observed_collection=True)
                for w in target.identities
            ]
            journal["rounds"] = [
                dict(
                    offers=[
                        dict(
                            resource=1,
                            actors=list(target.identities),
                            reader_refs=refs,
                            source=None,
                        )
                    ],
                    decision=raw,
                    call=1,
                    accepted=[dict(index=0, case=item.requirement)],
                    skipped=[],
                )
            ]
            contract = bundle.contracts[0]
            receipt = model("collection_plan", raw)
            plan = dict(
                target=target.model_dump(),
                contracts=[contract.model_dump()],
                scenarios={item.requirement: scenario},
                automation=dict(
                    environment=dict(
                        state=dict(group_roles={"observer": {"label": "Reviewers"}})
                    )
                ),
            )
            REVIEW["verify_collections"](receipt, plan, scope.report)
            exercise_scope_receipt(receipt, plan, scope, bundle, contract, target)
            manipulated = deepcopy(plan)
            manipulated["scenarios"][item.requirement]["actions"][-1]["actor"] = (
                "author"
            )
            with pytest.raises(ValueError):
                REVIEW["verify_collections"](receipt, manipulated, scope.report)
            assert all(
                rule.source.basis == "assumption" for rule in contract.postconditions
            )
            ex = ToolExecutor(
                target,
                Run(
                    bundle_id=bundle.id,
                    target_id=target.id,
                    contract_digest=bundle.digest,
                    planner="manual",
                ),
                TargetPolicy(target),
            )
            ex.bindings = True
            ex.current_contract = item.requirement
            values = []
            for op in scope.operations:
                a = Action(**op["action"])
                if a.method == method and mode == "tamper":
                    ex.run.evidence[-1].provenance["resolved_url"] = base + "/elsewhere"
                if a.method == method and mode == "wrong_actor":
                    a.actor = "anonymous"
                result = await ex.act(a, approved=True)
                if a.method == method and mode in {"tamper", "partial", "wrong_actor"}:
                    assert not result["ok"] and not writers
                    return
                assert result["ok"], result["error"]
                for p in contract.probes:
                    if (
                        p.after_action_id == a.id
                        or p.phase == "after"
                        and a.id == item.steps[-1]
                    ):
                        evidence = await ex.probe(p)
                        if p.row_count and evidence.provenance.get("ok"):
                            values.append(evidence.observed_value)
                            assert (
                                REVIEW["count_evidence"](
                                    result["observed_value"],
                                    p.model_dump(),
                                    evidence.provenance,
                                )
                                == evidence.observed_value
                            )
            expected = {"save": 1, "lost": 0, "twice": 2}[mode]
            assert writers == ["author"] and request_log == [
                "author",
                "observer",
                "author",
                "observer",
                "observer",
            ]
            assert values == [0, 0, expected, expected, 0]
        finally:
            if ex:
                await ex.close()
            sessions.expire(target.id)
            MANAGED_ORIGINS.discard(base)
            await server.cleanup()

    asyncio.run(trial())


def test_counterexample_only_compares_same_record():
    cids = ["before", "stored", "negative"]
    probes = [
        dict(
            id=key,
            actor="owner",
            pointer="/body",
            locator=None,
            source_type="response",
            row_count=dict(field="name", marker="q" if key != "negative" else "x"),
        )
        for key in cids
    ]
    rows = [
        dict(
            assertion_id=k,
            operator="number_eq",
            actual=x,
            expected=x,
            verdict="pass",
            evidence_ids=[k],
        )
        for k, x in zip(cids, [0, 1, 0])
    ]
    result = effects.controls(
        {"c": {"probes": probes}}, [dict(contract_id="c", assertions=rows)]
    )
    assert (
        len(result) == 1
        and result[0]["current"] == "stored"
        and result[0]["changed"]
        and result[0]["stale_rejected"]
    )


def test_go_show_safe_assertion_without_raw_output():
    r = go(
        [
            ("run", "case"),
            ("output", "case", "expected: true\n"),
            ("output", "case", "actual : false\n"),
            ("output", "case", "expected: confidential\n"),
            ("output", "case", "actual: 429"),
            ("fail", "case"),
            ("fail", None),
        ]
    )
    assert r["tests"][0]["observed_deltas"] == [["true", "false"]]
    assert "confidential" not in str(r)


def test_portable_django_fixtures(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[dependency-groups]\ntesting=["pytest-env>=1","pytest_mock", "pytest-httpx", "pytest-sugar","pytest-rerunfailures"]\n'
    )
    assert native.fixture_plugins(tmp_path) == [
        "pytest_env.plugin",
        "pytest_mock",
        "pytest_httpx",
    ]
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies="pytest-env"')
    assert native.fixture_plugins(tmp_path) == []


def test_clean_redirect_and_explicit_login():
    from yanzhen.acceptanything import interactive

    origin = "http://127.0.0.1:48129"
    t = Target(
        name="临时隔离部署", base_url=origin + "/", authorized=True, environment="test"
    )
    MANAGED_ORIGINS.add(origin)
    try:
        p = TargetPolicy(t)
        assert interactive.landed(p, "/", origin + "/notes/") == "/notes/"
        for url in [
            origin + "/notes/?a=1",
            origin + "/login",
            origin + "/notes/#sensitive",
            origin + "/feeds/" + "a3" * 20,
            origin + "/user/logout",
            "http://localhost:48129/notes/",
            origin + "/notes/../notes",
        ]:
            assert interactive.landed(p, "/", url) is None
        assert not interactive.candidates(
            '<a href="/feeds/' + "1d" * 20 + '/notes">文档</a>', origin
        )
    finally:
        MANAGED_ORIGINS.discard(origin)
    f = [
        dict(type=k, name=v, visible=True, disabled=False, required=True, empty=True)
        for k, v in (("text", "emailOrUsername   "), ("password", "password"))
    ]
    assert not bootstrap.strategy(
        "/login", "Login", f, started=False, created=False, join=False
    )
    assert (
        bootstrap.strategy(
            "/login", "Login", f, started=False, created=True, join=False
        )[0]
        == "login"
    )
    assert bootstrap.PASSWORD_CHOICE.fullmatch("sign in with password")
    assert not bootstrap.PASSWORD_CHOICE.fullmatch("reset password")


def test_credentials_are_not_passed_to_host_cli(monkeypatch):
    import subprocess
    from types import SimpleNamespace

    capture = {}

    def run(argv, **kw):
        capture.update(argv=argv, stdin=kw["input"])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", run)
    origin = "http://127.0.0.1:48129"
    sb = SimpleNamespace(
        origin=origin,
        primary=("live", 8080),
        pending_overlay=True,
        fixture=None,
        services={"live": "worker"},
        info=dict(
            identity_cli=dict(
                flags=["--name", "--email", "--password"], command=["user", "add"]
            )
        ),
    )
    assert not fixtures.bootstrap_cli(sb) and not capture
    MANAGED_ORIGINS.add(origin)
    try:
        user = fixtures.bootstrap_cli(sb)
        for key in ["account", "password", "email"]:
            assert user[key] not in str(capture["argv"]) + str(sb.info)
            assert user[key].encode() in capture["stdin"]
        assert not fixtures.bootstrap_cli(sb)
    finally:
        MANAGED_ORIGINS.discard(origin)


def test_explicit_reporter_wrapper_is_not_arbitrary_shell():
    from yanzhen.acceptanything.restoration import node_suites

    script = "cross-env TEST_BACKEND=1 node scripts/test-backend.mjs --experimental-test-coverage --test-reporter=spec"

    def get(v):
        return node_suites(
            {
                "test": "node --run test-backend && pnpm run test:e2e",
                "test-backend": v,
                "test:e2e": "playwright test",
            }
        )

    suites, gap = get(script)
    assert gap and suites["node-suite-1"]["executable"] == "scripts/test-backend.mjs"
    for bad in [
        script + "; echo bad",
        script.replace("TEST_BACKEND=1", "PATH=/tmp"),
        script.replace("scripts/", "../"),
        script + " --import=other",
        script.replace("=spec", "=plugin"),
        script.replace("test-backend", "helper"),
    ]:
        assert get(bad) == ({}, True)


def test_node_nested_stage_closure_and_independent_counts():
    from yanzhen.acceptanything.node_report import node_reports

    raw = b"""<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite tests="1"><testsuite tests="2"><testcase name="A"/><testcase name="B"><failure type="testCodeFailure">ECONNREFUSED</failure></testcase></testsuite></testsuite>
<!-- tests 2 --><!-- suites 2 --><!-- pass 1 --><!-- fail 1 --><!-- cancelled 0 --><!-- skipped 0 --><!-- todo 0 --></testsuites>"""
    r = node_reports(b"running...\n" + raw + b"\nphase 2\n" + raw, 1)
    r.update(complete=False, exit_code=1)
    assert len(r["tests"]) == 4 and r["tests"][1]["status"] == "error"
    REVIEW["verify_node_phases"](r)
    r["tests"][1]["status"] = "passed"
    with pytest.raises(ValueError):
        REVIEW["verify_node_phases"](r)
    for incomplete in (
        raw[:-8],
        raw + raw[:45],
        raw.replace(b"tests 2", b"tests 3"),
        raw.replace(b"fail 1", b"fail 0"),
    ):
        with pytest.raises(ValueError):
            node_reports(incomplete, 1)


@pytest.mark.parametrize("mode", ["invalid", "abstain", "unknown", "partial"])
def test_plan_before_mutation_and_only_repair_known_invalid(tmp_path, mode):
    from aiohttp import web

    async def trial():
        requests = []

        async def handle(req):
            requests.append(req.method)
            return web.json_response({"entries": []})

        app = web.Application()
        app.router.add_get("/api/entries", handle)
        app.router.add_get("/api/books", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = "http://127.0.0.1:" + str(runner.addresses[0][1])
        doc = api_doc()
        doc["paths"]["/api/books"] = deepcopy(doc["paths"]["/api/entries"])
        (tmp_path / "openapi.json").write_text(json.dumps(doc, indent=2))
        target = Target(
            name="临时隔离部署",
            base_url=base + "/",
            authorized=True,
            environment="test",
            identities={"writer": {}},
        )
        MANAGED_ORIGINS.add(base)
        sessions.bind(target, {"writer": ("sid", "synthetic-cookie-test")})
        try:
            scope = Scope(tmp_path)
            obligations.register(scope, [])
            assert len(api.declarations(scope)) == 2

            class Client:
                max_calls = 0

                def __init__(self):
                    self.calls = []
                    self.records = []

                async def complete(self, name, body, schema):
                    assert name == "collection_plan"
                    valid = dict(
                        writer="writer",
                        reader="writer",
                        field="title",
                        title="核对新增资料",
                        counterexample="未保存记录",
                        verification=api.phases("writer", "writer"),
                    )
                    if not self.calls:
                        assert list(body["resources"]) == [1, 2]
                        raw = {
                            "cases": [
                                dict(valid, resource=1),
                                dict(valid, resource=2, field="other"),
                            ]
                        }
                        if mode == "unknown":
                            self.calls.append(
                                dict(
                                    task=name,
                                    underlying_call=dict(
                                        outcome="unknown", request_sent=True
                                    ),
                                )
                            )
                            raise TimeoutError()
                        if mode == "abstain":
                            raw = {"cases": []}
                        if mode == "partial":
                            raw = {"cases": [dict(valid, resource=1)]}
                    else:
                        assert list(body["resources"]) == [2] and mode == "invalid"
                        raw = {"cases": [dict(valid, resource=2)]}
                    response = model(name, raw)
                    self.calls.extend(response["model"]["calls"])
                    self.records.extend(response["design_review"])
                    return schema.model_validate(raw)

            client = Client()
            plans = await api.plan(scope, target, {}, client, lambda: None)
            assert requests == ["GET", "GET"]
            assert (
                len(plans)
                == {"invalid": 2, "unknown": 0, "abstain": 0, "partial": 1}[mode]
            )
            assert len(client.calls) == (2 if mode == "invalid" else 1)
            if mode == "invalid":
                assert scope.report["collections"]["rounds"][-1]["repair_of"] == 1
                REVIEW["verify_collections"](
                    dict(model=dict(calls=client.calls), design_review=client.records),
                    dict(target=target.model_dump(), contracts=[]),
                    scope.report,
                )
                modified = deepcopy(scope.report)
                modified["collections"]["rounds"][-1]["offers"] = modified[
                    "collections"
                ]["rounds"][0]["offers"]
                with pytest.raises(ValueError):
                    REVIEW["verify_collections"](
                        dict(
                            model=dict(calls=client.calls), design_review=client.records
                        ),
                        dict(target=target.model_dump(), contracts=[]),
                        modified,
                    )
        finally:
            sessions.expire(target.id)
            MANAGED_ORIGINS.discard(base)
            await runner.cleanup()

    asyncio.run(trial())


def exercise_scope_receipt(receipt, plan, scope, bundle, contract, target):
    # Test the outer reviewer as well as the contract-specific reviewer.
    record = deepcopy(receipt)
    plan = deepcopy(plan)
    uri = "https://example.invalid/unpublished/fixture"
    provenance = {"repository": uri, "commit": "a" * 40}
    docs = {
        r["path"]: {"sha256": r["sha256"]}
        for case in scope.report["cases"]
        for r in case["basis"]
    }
    plan["automation"].update(
        baseline=[],
        scope="documented_subset",
        provenance=provenance,
        policy="isolated-snapshot-v1",
        discovery=deepcopy(scope.report),
    )
    plan["automation"]["environment"].update(
        snapshot="fixture", files=len(docs), services=[dict(source_readonly=True)]
    )
    plan["automation"]["environment"]["state"]["roles"] = list(target.identities)
    plan.update(
        input=dict(repository=uri, url=target.base_url),
        project=dict(
            id=target.project_id,
            files=len(docs),
            source_sha256="fixture",
            provenance=provenance,
        ),
    )
    record.update(
        request=dict(authorized=True, url="", catalog=None, repository=uri),
        cleanup=[],
        automation=plan["automation"],
    )
    b = bundle.model_dump(mode="json")
    b["discovery"]["basis"] = plan["automation"]["discovery"]["cases"]
    plan["batches"] = b["discovery"]["batches"] = [
        dict(number=1, requirements=[contract.id], planned=[contract.id], unplanned=[])
    ]
    REVIEW["verify_scope"](record, plan, b, docs)
    broken = deepcopy(record)
    broken["design_review"] = []
    with pytest.raises(ValueError):
        REVIEW["verify_scope"](broken, plan, b, docs)


def test_keyboard_search_is_scoped_to_declared_readonly_form(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "yanzhen.verifyagent.executor.path", lambda *args: tmp_path.joinpath(*args)
    )
    from aiohttp import web
    from yanzhen.acceptanything.interactive import candidates

    async def trial():
        seen = []
        markup = '<form action="/lookup" method="GET"><input name="q" type="search"><input style="display:none" type="submit" value="Search"></form>'

        async def page(req):
            seen.append(dict(req.query))
            return web.Response(text=markup, content_type="text/html")

        app = web.Application()
        app.router.add_get("/lookup", page)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = "http://127.0.0.1:" + str(runner.addresses[0][1])
        target = Target(
            name="临时隔离部署",
            base_url=base + "/",
            authorized=True,
            environment="test",
        )
        MANAGED_ORIGINS.add(base)
        ex = ToolExecutor(
            target,
            Run(
                bundle_id="keyboard",
                target_id=target.id,
                contract_digest="test",
                planner="manual",
            ),
            TargetPolicy(target),
        )
        ex.current_contract = "keyboard"
        ex.bindings = True
        try:
            opt = next(v for v in candidates(markup, base) if v["kind"] == "search")
            rule = {
                key: opt[key] for key in ["edit", "submit", "label", "path", "method"]
            }
            actions = [
                Action(kind="navigate", id="open", url="lookup", value="exact_page"),
                Action(
                    kind="fill",
                    id="edit",
                    value="qa-sample",
                    locator={"by": "css", "value": opt["edit"]},
                ),
                Action(
                    kind="click",
                    id="send",
                    value={"form": rule, "activation": "visible-submit-or-enter"},
                    locator={"by": "css", "value": opt["submit"]},
                ),
                Action(
                    kind="reload",
                    id="read",
                    value=dict(query="q", expected="qa-sample"),
                ),
            ]
            for a in actions:
                r = await ex.act(a, approved=True)
                assert r["ok"], r["error"]
                if a.id == "send":
                    assert r["observed_value"]["activation"] == "enter"
            assert seen == [{}, {"q": "qa-sample"}, {"q": "qa-sample"}]
            await (
                ex.pages["anonymous"]
                .locator(opt["submit"])
                .evaluate("s=>s.disabled=true")
            )
            refused = await ex.act(actions[2], approved=True)
            assert not refused["ok"] and "键盘提交" in refused["error"]["message"]
            assert len(seen) == 3
        finally:
            await ex.close()
            MANAGED_ORIGINS.discard(base)
            await runner.cleanup()

    asyncio.run(trial())


def test_missing_business_cannot_hide_mismatched_native_counts():
    outcome = "inconclusive"
    key = "native-synthetic"
    report = dict(
        complete=True, tests=[dict(status="failed")], metrics={"tests.failed": 1}
    )
    task = dict(id=key, state="completed", report=report, report_ref="native.json")
    s = dict(
        native=[task],
        digest="frozen",
        decision=outcome,
        result=dict(gate=dict(decision=outcome)),
    )
    plan = dict(rules=[dict(tasks=[key])])
    record = dict(tasks=[task], rules_config=plan["rules"], decision=outcome, rules=[])
    gate = dict(
        scope_digest="frozen",
        rules=[],
        tasks=[
            dict(
                id=key,
                state="completed",
                report=deepcopy(report),
                source_report_ref="native.json",
            )
        ],
    )
    f = {
        "native.json": {"tasks": [task]},
        "record.json": record,
        "gate-input.json": gate,
        "gate-result.json": dict(result=[dict(expressions=[dict(value=outcome)])]),
    }
    assert REVIEW["verify_native_only"](s, plan, f)["outcomes"] == {"failed": 1}
    gate["tasks"][0]["report"]["metrics"]["tests.failed"] = 0
    with pytest.raises(ValueError):
        REVIEW["verify_native_only"](s, plan, f)
    gate["tasks"][0]["report"]["metrics"]["tests.failed"] = 1
    s["project_decision"] = "allow"
    with pytest.raises(ValueError):
        REVIEW["verify_native_only"](s, plan, f)


def test_rest_hyperlink_index_does_not_replace_browser_workflows():
    from yanzhen.acceptanything.interactive import separate_links

    base = "http://127.0.0.1:8111/api/"
    index = [dict(kind="open", path="/api/orders/", label=base + "orders/")]
    forms = [
        dict(kind="open", path="/api/orders/", label="查看订单"),
        dict(kind="create", path="/api/orders/"),
    ]
    assert separate_links(index + forms, base) == (forms, ["/api/orders/"])
    assert separate_links(index + forms, base + "orders/") == (index + forms, [])


def test_authored_multiline_operation_notes_bind_whole_method(tmp_path):
    from copy import deepcopy
    import yaml

    spec = api_doc()
    route = spec["paths"]["/api/entries"]
    route["get"]["description"] = "LIST_TEXT"
    route["post"]["description"] = "CREATE_TEXT"
    file = tmp_path / "openapi.yaml"
    text = yaml.safe_dump(json.loads(json.dumps(spec)),sort_keys=False).replace(
        "LIST_TEXT","|-\n        List entries.\n        Only the caller's entries are visible."
    ).replace("CREATE_TEXT",">-\n        Create an entry.\n        The caller must sign in.")
    file.write_text(text)
    option, = api.declarations(Scope(tmp_path))
    notes = option["operation_notes"]
    assert set(notes) == {"get","post"}
    assert "Only the caller" in notes["get"]["quote"]
    assert "sign in" in notes["post"]["quote"]
    REVIEW["verify_creation_option"](option,tmp_path)
    for key in ("end","method_line","quote"):
        changed = deepcopy(option)
        candidate = changed["operation_notes"]["post"]
        if key == "end":
            candidate["end"] -= 1
            candidate["quote"] = candidate["quote"].splitlines()[0]
        elif key=="method_line":
            candidate[key]=notes["get"][key]
        else:
            candidate[key]=candidate[key].replace("must","need not")
        with pytest.raises(ValueError):
            REVIEW["verify_creation_option"](changed,tmp_path)
