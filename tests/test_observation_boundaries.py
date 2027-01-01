from __future__ import annotations

import asyncio
import html
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import exploration, interactive
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Action, Run, Target, Probe
from yanzhen.verifyagent.security import TargetPolicy


@pytest.mark.parametrize(
    "variant", ["hidden", "duplicate", "wrong_hidden", "old_value", "not_visible"]
)
def test_visible_input_probe_after_real_query_navigation(
    tmp_path, monkeypatch, variant
):
    monkeypatch.setattr(
        "yanzhen.verifyagent.executor.path", lambda *parts: tmp_path.joinpath(*parts)
    )
    markup = '<form action="/lookup" method="get"><input name="term" type="search" value="{}"><button type="submit">Search</button></form>'
    calls = []

    async def page(request):
        value = html.escape(request.query.get("term", ""))
        calls.append(value)
        content = markup.format("old" if value and variant == "old_value" else value)
        if value:
            typ = "text" if variant == "duplicate" else "hidden"
            other = "stale" if variant == "wrong_hidden" else value
            display = "style='display:none'" if variant == "not_visible" else ""
            if variant == "not_visible":
                typ = "text"
            content += f'<form {display}><input name="term" value="{other}" type="{typ}"></form>'
        return web.Response(text=content, content_type="text/html")

    async def run():
        app = web.Application()
        app.router.add_get("/lookup", page)
        server = web.AppRunner(app)
        await server.setup()
        await web.TCPSite(server, "127.0.0.1", 0).start()
        base = "http://127.0.0.1:" + str(server.addresses[0][1])
        MANAGED_ORIGINS.add(base)
        target = Target(
            name="搜索结果核对",
            base_url=base + "/",
            authorized=True,
            environment="test",
        )
        ex = ToolExecutor(
            target,
            Run(
                bundle_id="query",
                target_id=target.id,
                contract_digest="test",
                planner="manual",
            ),
            TargetPolicy(target),
        )
        ex.current_contract = "search"
        ex.bindings = True
        try:
            option = interactive.candidates(markup.format(""), base)[0]
            form = {k: option[k] for k in ("label", "path", "method", "submit", "edit")}
            control = dict(by="css", value=form["edit"])
            for action in [
                Action(kind="navigate", id="open", url="lookup", value="exact_page"),
                Action(kind="fill", id="enter", value="qa-trial", locator=control),
                Action(
                    kind="click",
                    id="send",
                    value=dict(form=form, activation="visible-submit-or-enter"),
                    locator=dict(by="css", value=form["submit"]),
                ),
                Action(
                    kind="reload",
                    id="again",
                    value=dict(query="term", expected="qa-trial"),
                ),
            ]:
                result = await ex.act(action, approved=True)
                assert result["ok"], result.get("error")
            probe = Probe(id="visible_query", source_type="dom_text", locator=control)
            actual = await ex.probe(probe)
            if variant == "duplicate":
                assert (
                    actual.provenance["ok"] is False and actual.observed_value is None
                )
                assert "strict mode" in actual.provenance["error"]["message"]
            else:
                assert actual.provenance["ok"] is True
                assert actual.observed_value == (
                    "old" if variant == "old_value" else "qa-trial"
                )
            assert calls == ["", "qa-trial", "qa-trial"]
        finally:
            await ex.close()
            MANAGED_ORIGINS.discard(base)
            await server.cleanup()

    asyncio.run(run())


def test_do_not_bind_duplicate_visible_inputs():
    markup = '<form><input name="term" type="search"><button>Search</button></form>'
    assert not interactive.candidates(markup * 2, "http://localhost/lookup")


def test_loss_of_first_passage_keeps_remaining_sections(monkeypatch, tmp_path):
    scope = Scope(tmp_path)
    scope.report.update(obligations=[])
    first = dict(path="guide.md", line=1, text="A first passage.")
    second = dict(path="guide.md", line=100, text="Another related action.")
    monkeypatch.setattr(
        exploration, "packs", lambda *a, **kw: [{1: first}, {1: first}, {1: second}]
    )
    model = SimpleNamespace(max_calls=0, calls=[])

    async def complete(*args):
        if not model.calls:
            model.calls.append(
                dict(underlying_call=dict(outcome="unknown", request_sent=True))
            )
            raise RuntimeError("no response")
        model.calls.append(dict(status="completed"))
        return exploration.Interpretation(claims=[])

    model.complete = complete
    asyncio.run(exploration.interpret(scope, model))
    assert [v["state"] for v in scope.report["reading"]] == [
        "unavailable",
        "deferred",
        "read",
    ]
    assert len(model.calls) == 2
