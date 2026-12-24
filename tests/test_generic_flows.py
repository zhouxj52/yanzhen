import asyncio
import json
from pathlib import Path
import runpy
import pytest
from yanzhen.acceptanything import forms, blueprints, interactive, obligations, runtime
from yanzhen.acceptanything.discovery import Scope
from yanzhen.acceptanything.sandbox import dependency_files
from yanzhen.verifyagent.schema import digest

review = runpy.run_path(
    str(Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py"))
)


def test_django_fallback(tmp_path):
    (tmp_path / "manage.py").write_text(
        "from django.core.management import execute_from_command_line"
    )
    (tmp_path / "env").mkdir()
    (tmp_path / "env/settings.py").touch()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nrequires-python=">=3.14"\n[tool.pytest.ini_options]\nDJANGO_SETTINGS_MODULE="env.settings"'
    )
    assert runtime.settings_module(tmp_path) == "env.settings"
    assert runtime.python_tag(tmp_path) == "3.14"
    (tmp_path / "env/alternate.py").touch()
    (tmp_path / "pytest.ini").write_text("DJANGO_SETTINGS_MODULE=env.alternate")
    assert runtime.settings_module(tmp_path) is None


def test_go_declarations(tmp_path):
    (tmp_path / "go.mod").write_text("module local/other\ngo 1.27.4\n")
    (tmp_path / "Makefile").write_text(
        "date +%Y-%m-%d\nprintf '%s-alpha.%s' $v ${hash:0:9}"
    )
    (tmp_path / "Dockerfile").write_text(
        "RUN go build -X local/other/info.Version=$VERSION -X external/pkg.Commit=$COMMIT"
    )
    assert runtime.link_flags(tmp_path, dict(commit="a" * 40, committed_at=86400)) == {
        "local/other/info.Version": "1970-01-02-alpha.aaaaaaaaa"
    }
    assert not runtime.link_flags(tmp_path, {})


def test_locked_js(tmp_path):
    (tmp_path / "package.json").write_text('{"packageManager":"pnpm@10.1.0"}')
    p = tmp_path / "pnpm-lock.yaml"
    import base64
    import hashlib

    digest = "sha512-" + base64.b64encode(hashlib.sha512(b"fixture").digest()).decode()
    p.write_text(
        "lockfileVersion: '9.0'\nimporters: {.: {}}\npackages: {x@1.0.0: {resolution: {integrity: "
        + digest
        + "}}}"
    )
    assert p.name in dependency_files(tmp_path, "js")[1]
    p.write_text(p.read_text().replace("integrity: " + digest, "tarball: file:test"))
    with pytest.raises(ValueError):
        dependency_files(tmp_path, "js")


def test_reject_runtime_hooks(tmp_path):
    (tmp_path / "app.js").write_text("listen(process.env.PORT)")
    with pytest.raises(ValueError):
        runtime.node_entry(
            tmp_path,
            {"scripts": {"start": "node app.js", "db:init": "node app.js && sh other"}},
        )


def test_form_and_authority(tmp_path):
    html = "<form method=post><input name=title><input type=date required name=date><button>Save</button></form>"
    option = interactive.candidates(html, "http://localhost/reports/new")[0]
    assert option["extra"][0]["type"] == "date"
    assert not interactive.candidates(
        html.replace("type=date", "type=password"), "http://localhost/"
    )
    option.update(listing="/reports", entry="/reports/new")
    assert not forms.evidence_matches(
        option, {"text": "Options for POST and filters for GET reports"}
    )
    item = obligations.external("Create a new report and read it back.")[0]
    sc = Scope(tmp_path)
    obligations.register(sc, [item])
    assert forms.evidence_matches(option, item)
    assert not interactive.build(sc, item, option, "user", "staff", option["entry"], 1)
    assert interactive.build(sc, item, option, "user", "user", option["entry"], 1)
    assert [r["action"]["kind"] for r in sc.operations] == [
        "navigate",
        "navigate",
        "fill",
        "fill",
        "click",
        "navigate",
        "reload",
    ]


@pytest.mark.parametrize("unknown", [True, False])
def test_draft_receipt_and_no_unknown_replay(tmp_path, unknown):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor/README.md").write_text("Create a new account.")
    sc = Scope(tmp_path)
    assert not sc.docs
    obligations.register(sc, obligations.external("创建并查看记录"))
    value = dict(
        sources=[1],
        title="创建记录",
        preconditions=[],
        steps=["写入", "读回"],
        roles=["用户"],
        expected="记录存在",
        counterexample="查无此记录",
    )
    payload = {"flows": [value, dict(value, sources=[0])]}

    class Model:
        calls = []
        max_calls = 0

        async def complete(self, task, data, schema):
            leaf = dict(request_sent=True, status="completed")
            self.calls.append(
                dict(
                    task=task,
                    status="completed",
                    underlying_call=leaf,
                    runtime={"framework": "openjiuwen"},
                )
            )
            if len(self.calls) == 1:
                leaf.update(
                    status="error", outcome="unknown" if unknown else "malformed"
                )
                self.calls[-1].update(status="error")
                raise json.JSONDecodeError("invalid", "", 0)
            return schema.model_validate(payload)

    m = Model()
    asyncio.run(blueprints.plan(sc, m, lambda: None))
    # A failed environment can prevent bind from being called.
    assert all(b["state"] == "unbound" for b in sc.report["blueprints"])
    blueprints.bind(sc.report)
    assert len(m.calls) == (1 if unknown else 2)
    assert sc.report["cases"] == []
    if unknown:
        assert not sc.report["blueprints"]
        return
    assert len(sc.report["blueprints"]) == 1
    b = sc.report["blueprints"][0]
    assert b["state"] == "unbound" and b["id"] == digest(
        [digest(payload), 0, b["refs"]]
    )
    s = dict(
        model=dict(calls=m.calls),
        design_review=[
            dict(
                metadata=m.calls[-1]["underlying_call"],
                unvalidated_model_candidate=payload,
            )
        ],
    )
    review["verify_drafts"](s, sc.report)
    b["cases"] = ["fabricated"]
    with pytest.raises(ValueError):
        review["verify_drafts"](s, sc.report)


def test_role_scope(tmp_path):
    (tmp_path / "README.md").write_text(
        "An editor can view reports.\nA reviewer can only see their own reports."
    )
    sc = Scope(tmp_path)
    assert forms.permission(sc, "editor", "/reports/")["line"] == 1
    assert not forms.permission(sc, "reviewer", "/reports/")
    assert not forms.permission(sc, "editor", "/accounts/")


def test_liveness(monkeypatch):
    from yanzhen.acceptanything import sandbox
    from types import SimpleNamespace

    sb = SimpleNamespace(services={"ui": "u", "api": "a", "queue": "q"})
    monkeypatch.setattr(
        sandbox,
        "call",
        lambda *a, **k: {"u": "false true 137", "a": "true false 0", "q": ""}[a[-1]],
    )
    ui, api, queue = sandbox.Sandbox.liveness(sb)
    assert (
        ui["oom"] and not ui["running"] and api["running"] and queue["running"] is None
    )


def test_go_offline_error():
    from yanzhen.acceptanything.native import go_report

    events = [
        dict(
            Action="output",
            Package="pkg",
            Test="t",
            Output="dial tcp: lookup example.invalid: no such host",
        ),
        dict(Action="fail", Package="pkg", Test="t"),
        dict(Action="fail", Package="pkg"),
    ]
    r = go_report(b"\n".join(json.dumps(i).encode() for i in events), 1, [], "test")
    assert not r["complete"] and not r["metrics"]["tests.failed"]
    assert (
        r["tests"][0]["raw_status"] == "failed" and r["tests"][0]["status"] == "error"
    )
    assert "example.invalid" not in str(r)


def test_list_inside_bulk_form():
    from playwright.sync_api import sync_playwright

    value = "qa-0123456789abcdef"
    selector = interactive.record_selector(value)
    assert len(selector) <= 250
    with sync_playwright() as driver:
        browser = driver.chromium.launch()
        try:
            page = browser.new_page()
            for s, expect in [
                ("<form><ul><li><a><span>@</span></a></li></ul></form>", 1),
                ("<form><input value='@'><p>@</p></form>", 0),
                ("<section role='status'><p>@</p></section>", 0),
                ("<nav><ul><li><a>@</a></li></ul></nav>", 0),
                ("<ul><li>@</li></ul>", 1),
            ]:
                page.set_content("<main>" + s.replace("@", value) + "</main>")
                assert page.locator(selector).count() == expect
        finally:
            browser.close()


def test_proposal_is_not_a_requirement(tmp_path):
    (tmp_path / "spec.md").write_text("Status: Proposed\nGET /beta must return 200.")
    sc = Scope(tmp_path)
    obligations.register(sc, [])
    assert not sc.refs and not sc.routes and not sc.report["obligations"]
    assert sc.report["proposals"][0]["path"] == "spec.md"


def test_exclusive_host_until_archive_even_on_error(tmp_path, monkeypatch):
    from yanzhen.acceptanything import workflow

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(workflow, "save", lambda _: None)

    def job():
        j = object.__new__(workflow.Job)
        j.state = {}
        j.host_slot = None
        return j

    async def run():
        one, waiting, two = job(), job(), job()

        async def failed():
            await one.acquire_host()
            contending = asyncio.create_task(waiting.acquire_host())
            await asyncio.sleep(0.02)
            assert waiting.state["host_slot"]["state"] == "waiting"
            contending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await contending
            assert one.host_slot.is_locked
            raise ValueError("archive")

        one.run_to_archive = failed
        with pytest.raises(ValueError, match="archive"):
            await one.work()
        assert one.host_slot is None
        two.run_to_archive = two.acquire_host
        await asyncio.wait_for(two.work(), 2)
        assert two.host_slot is None
        assert "acquired" in two.state["host_slot"]

    asyncio.run(run())


def test_cleanup_continues_after_timeout_and_unknown_identity(monkeypatch):
    from yanzhen.acceptanything import sandbox
    from types import SimpleNamespace

    removed = []

    def fake(*args, **kwargs):
        if args[-1] == "slow":
            raise ValueError("timeout")
        if args[-1] == "wrong":
            return "different"
        if "rm" in args:
            removed.append(args[-1])
        return args[-1]

    monkeypatch.setattr(sandbox, "call", fake)
    obj = SimpleNamespace(
        services={"a": "app", "b": "wrong", "c": "slow"},
        sessions={},
        networks=["n", "slow"],
        origin=None,
        temp=SimpleNamespace(cleanup=lambda: removed.append("temp")),
    )
    assert sandbox.Sandbox.close(obj) == ["c", "b", "slow"]
    assert removed == ["app", "n", "temp"]


def test_model_backpressure(tmp_path, monkeypatch):
    from yanzhen.verifyagent import jiuwen
    from types import SimpleNamespace

    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    calls = []

    async def complete(parent, task, data, schema):
        calls.append(task)
        await asyncio.sleep(0.04)
        if task == "first":
            raise TimeoutError
        return task

    monkeypatch.setattr(jiuwen, "_complete", complete)

    async def main():
        parents = [SimpleNamespace(calls=[{}]) for i in range(2)]
        results = await asyncio.gather(
            *(
                jiuwen.complete(p, t, {}, None)
                for p, t in zip(parents, ["first", "next"])
            ),
            return_exceptions=True,
        )
        assert isinstance(results[0], TimeoutError) and results[1] == "next"
        assert calls == ["first", "next"] and parents[1].calls[0]["queue_ms"] >= 30

    asyncio.run(main())


def test_diagnostics_timeout_preserves_failure(monkeypatch):
    from yanzhen.acceptanything import sandbox
    from types import SimpleNamespace

    def fail(*a, **k):
        raise sandbox.subprocess.TimeoutExpired("logs", 5)

    monkeypatch.setattr(sandbox.subprocess, "run", fail)
    obj = SimpleNamespace(
        info={"services": [dict(source_readonly=True, name="unit", container="id")]}
    )
    assert sandbox.Sandbox.diagnostics(obj) == [
        dict(service="unit", issue="诊断日志不可用")
    ]


def test_reacquisition_cannot_starve_another_project(tmp_path, monkeypatch):
    from yanzhen.verifyagent import jiuwen, planning
    from yanzhen import store

    monkeypatch.setattr(store, "ARTIFACTS", tmp_path)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    observed = []

    async def fake(parent, task, data, schema):
        observed.append(task)
        await asyncio.sleep(0.03)
        return {}, {}

    monkeypatch.setattr(jiuwen, "_complete", fake)

    async def main():
        class Result(planning.Action):
            pass

        a, b, c = [planning.ModelClient("openjiuwen") for _ in range(3)]

        async def bulk():
            for i in range(4):
                a.calls.append({})
                await jiuwen.complete(a, str(i), {}, Result)

        task = asyncio.create_task(bulk())
        await asyncio.sleep(0.005)
        cancel = asyncio.create_task(c.complete("cancelled", {}, Result))
        b.calls.append({})
        run = asyncio.create_task(jiuwen.complete(b, "waiting", {}, Result))
        await asyncio.sleep(0.005)
        cancel.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancel
        assert c.calls[-1]["outcome"] == "not_sent" and c.dispatched_call_count() == 0
        await asyncio.gather(task, run)
        assert observed == ["0", "waiting", "1", "2", "3"]

    asyncio.run(main())
