"""A UI-only gateway does not demonstrate that its own live reads work."""

import asyncio
import copy
import json
import runpy
from types import SimpleNamespace

import pytest
from aiohttp import web

from yanzhen.acceptanything import frontend_pair as pair
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import digest

CLI = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
PATH = "/api/library/books"


@pytest.mark.parametrize(
    "name",
    [
        "/api/books?x=1",
        "/api/auth/find",
        "/api/keys/reset",
        "/api/../books",
        "/api/export/csv",
        "/api/logOut",
        "https://localhost/api/rows",
        "/billing",
        "/api/12",
        "/api/users/pay",
        "/api/token-id",
        "/api/books#x",
        "/api/books/2",
        "/api/%2e",
    ],
)
def test_only_read_paths(name):
    assert not pair.pair_path(name)
    assert not CLI["pair_path"](name)


@pytest.mark.parametrize(
    "body,media,kind",
    [
        (b"[]", "application/json", "array"),
        (b"{}", "application/json", "unknown"),
        (b'{"books":[]}', "application/json", "object"),
        (b'{"response":1,"response":2}', "application/json", "unknown"),
        (b'{"error":false}', "application/json", "unknown"),
        (b'{"message":NaN}', "application/json", "unknown"),
        (b"not-json", "application/json", "unknown"),
        (b'{"books":[]}', "text/plain", "unknown"),
        (b"<html/>", "text/html", "html"),
    ],
)
def test_media_and_body_agree(body, media, kind):
    assert pair.response_kind(body, 200, media) == kind


def test_browser_initial_html_and_independent_json():
    asyncio.run(browser_pair())


async def browser_pair():
    history = []
    mode = ["html"]

    async def handler(request):
        history.append((request.path, request.method))
        if request.path == "/":
            return web.Response(
                content_type="text/html",
                text="""<!doctype html><title>Library</title>
              <script>
              fetch('/api/library/books')
              fetch('/api/account')
              fetch('/api/library/books?page=1')
              fetch('/api/fixed',{method:'POST'})
              </script>""",
            )
        if mode[0] == "html":
            return web.Response(content_type="text/html", text="<p>Not found</p>")
        return web.json_response({"books": [{"title": "Example"}]})

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    sb = SimpleNamespace(origin=origin)
    MANAGED_ORIGINS.add(origin)
    try:
        result = await pair.observe(sb)
        assert list(result) == [PATH]
        initial = result[PATH]
        assert len(initial["reads"]) == 1 and initial["reads"][0]["kind"] == "html"
        mode[0] = "json"
        reads = [(await pair.observe(sb, selected=PATH))[PATH] for _ in range(2)]
        assert pair.pair_final(initial, reads, PATH) and CLI["pair_final"](
            initial, reads, PATH
        )
        assert all(m == "GET" for _, m in history)
        assert "Example" not in json.dumps(reads)
    finally:
        MANAGED_ORIGINS.discard(origin)
        await runner.cleanup()


def snapshot(root):
    ui = root / "ui"
    ui.mkdir()
    pkg = {"scripts": {"dev": "vite"}, "devDependencies": {"vite": "7.3.6"}}
    (ui / "package.json").write_text(json.dumps(pkg))
    (ui / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {"": pkg, "node_modules/vite": {"version": "7.3.6"}},
            }
        )
    )
    (ui / "index.html").write_text("<title>Library</title>")
    api = root / "api"
    api.mkdir()
    (api / "main.ts").write_text('app.listen(Number(process.env.PORT),"0.0.0.0")')
    app = {"scripts": {"start": "tsx main.ts"}, "dependencies": {"tsx": "4.20.0"}}
    (api / "package.json").write_text(json.dumps(app))
    (api / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": app}})
    )
    return pair.pair_ui(root, "ui")


def observation(n):
    return {
        "phase": "paired" if n else "initial",
        "contexts": str(n) * 32,
        "path": PATH,
        "http": 200,
        "reads": [
            {
                "kind": "array" if n else "missing",
                "status": 200 if n else 404,
                "digest": str(n) * 64,
                "size": 20,
            }
        ],
    }


def receipt(root):
    ui = snapshot(root)
    assert ui and CLI["pair_ui"](root, "ui") == ui
    (api,) = pair.options(SimpleNamespace(root=root), ui)
    opt = {"kind": "pair_frontend", "backend": api, "probe": PATH, "ui": ui}
    before = [
        {
            "name": "site",
            "entry": "Vite dev",
            "source_readonly": True,
            "port": 5173,
            "container": "old",
        }
    ]
    after = [
        {
            "name": "paired-ui",
            "entry": "Vite dev",
            "source_readonly": True,
            "port": 5173,
            "container": "new",
            "image": "frontend",
            "workdir": "ui",
            "declaration": digest(ui),
        },
        {
            "name": "application",
            "entry": " ".join(api["argv"]),
            "source_readonly": True,
            "port": 8080,
            "mode": "ts-service",
            "parity": "unverified",
            "image": "service",
            "container": "server",
            "workdir": "api",
            "declaration": digest(api),
        },
        {"name": "yz-edge", "container": "new-edge"},
    ]
    old = {"ui": "site", "application": None, "status": 200, "probe": "/"}
    ready = {
        "ui": "paired-ui",
        "application": "application",
        "status": 200,
        "probe": PATH,
    }
    row = {
        "trial": {
            "started": "1",
            "ended": "2",
            "duration_ms": 20,
            "dep_start": 1,
            "dep_end": 3,
            "services": digest(after),
        },
        "before": before,
        "observed": {"ready": old, "snapshot": "v1", "missing": {PATH: observation(0)}},
        "state": "ready",
        "response": ready,
        "pair_reads": [observation(1), observation(2)],
        "processes": [
            {"service": s["name"], "running": True, "oom": False, "exit_code": 0}
            for s in after
        ],
    }
    retired = {
        "services": before,
        "issues": [],
        "reason": "pair_frontend",
        "cleanup": "clean",
        "ready": old,
    }
    env = {
        "inferred_apps": [{"name": "site", "root": "ui"}],
        "snapshot": "v1",
        "services": after,
        "ready": ready,
        "recovery": [row],
        "retired_deployments": [copy.deepcopy(retired)],
        "recovered": {"kind": "pair_frontend", "parity": "unverified"},
        "dependencies": [
            {"stack": "js", "files": ["package.json", "package-lock.json"], "image": k}
            for k in ("frontend", "service", "frontend")
        ],
        "readiness_history": [{"404": 3}],
        "fallback_probes": [{"path": PATH, "status": 200, "usable": True}],
    }
    return env, row, opt


@pytest.mark.parametrize(
    "field",
    [
        "ok",
        "path",
        "ui",
        "status",
        "context",
        "html",
        "media",
        "digest",
        "receipt",
        "files",
        "retirement",
        "fresh",
        "probe",
        "trial",
        "image",
        "served",
        "initial",
        "rollback",
        "failed",
    ],
)
def test_offline_pair_contract(tmp_path, field):
    env, row, opt = receipt(tmp_path)
    current = row["pair_reads"][-1]
    event = current["reads"][0]

    def verify():
        CLI["replaced_application"](env)
        CLI["verify_recovery_trial"](env, row, opt)
        CLI["verify_pair_receipt"](env, row, opt, tmp_path)

    if field == "ok":
        return verify()
    if field == "failed":
        row.update(
            state="blocked",
            error="ValueError",
            rollback={"ready": row["observed"]["ready"], "cleanup": []},
        )
        row.pop("response")
        env.update(
            services=row["before"],
            ready=row["observed"]["ready"],
            retired_deployments=[],
        )
        env.pop("recovered")
        verify()
        del row["rollback"]["ready"]
    if field == "path":
        current["path"] = "/api/library/movies"
    if field == "ui":
        env["ready"]["ui"] = None
    if field == "status":
        event["status"] = 404
    if field == "context":
        current["contexts"] = row["pair_reads"][0]["contexts"]
    if field == "html":
        event["kind"] = "html"
    if field == "media":
        event["kind"] = "object"
    if field == "digest":
        event["digest"] = "0" * 64
    if field == "receipt":
        row["pair_reads"].pop()
    if field == "files":
        (tmp_path / "ui/index.html").write_text("changed")
    if field == "retirement":
        env["retired_deployments"][0]["services"].clear()
    if field == "fresh":
        env["services"][0]["container"] = "old"
    if field == "probe":
        env["fallback_probes"][0]["usable"] = False
    if field == "trial":
        row["trial"]["dep_end"] = 2
    if field == "image":
        env["services"][0]["image"] = "other"
    if field == "served":
        row["processes"][-1]["running"] = False
    if field == "initial":
        row["observed"]["missing"][PATH]["reads"][0]["status"] = 200
    if field == "rollback":
        row["rollback"] = {}
    with pytest.raises((KeyError, ValueError)):
        verify()


OTHER = "/api/library/branches"
QUIET = "/api/library/shelves"


def path_sample(path, index):
    return {**observation(index), "path": path}


def multi_receipt(tmp_path):
    env, row, opt = receipt(tmp_path)
    row["observed"].update(
        pair_protocol=2, missing={p: path_sample(p, 0) for p in (PATH, OTHER, QUIET)}
    )
    row["pair_visits"] = [
        {p: path_sample(p, n) for p in (PATH, OTHER, QUIET)} for n in (1, 2)
    ]
    row["options"] = [opt]
    row["selection"] = {"choice": 1}
    row["pair_visits"][1][OTHER]["reads"][0].update(status=404, kind="missing")
    row["pair_visits"][1][QUIET] = None
    return env, row, opt


def register(row):
    expected = pair.pair_outcomes(row["observed"]["missing"], row["pair_visits"], PATH)
    row["pair_outcomes"] = expected
    return {
        "gaps": [
            {"source": "environment", "kind": "environment", "reason": m}
            for m in pair.pair_issues(expected)
        ]
    }


@pytest.mark.parametrize("complete", [True, False])
def test_multiroute_coverage_and_independent_recomputation(tmp_path, complete):
    env, row, opt = multi_receipt(tmp_path)
    if complete:
        row["pair_visits"][1].update({p: path_sample(p, 2) for p in (OTHER, QUIET)})
    s = register(row)
    assert row["pair_outcomes"] == {
        PATH: "restored",
        OTHER: "restored" if complete else "unverified",
        QUIET: "restored" if complete else "not_observed",
    }
    assert len(s["gaps"]) == (0 if complete else 2)
    CLI["verify_pair_receipt"](env, row, opt, tmp_path)
    CLI["verify_recovery_trial"](env, row, opt)
    CLI["verify_pair_gaps"](s, [row])


@pytest.mark.parametrize(
    "bad",
    [
        "deleted_path",
        "deleted_visit",
        "extra_visit",
        "extra_path",
        "changed_summary",
        "deleted_summary",
        "unobserved",
        "swapped_context",
        "duplicated_context",
        "wrong_initial_context",
        "wrong_path",
        "wrong_phase",
        "unreadable_shape",
        "unbound_selected",
        "silent_pass",
        "payload_logged",
        "retyped_status",
        "same_body",
        "downgraded",
        "noversion",
        "gap_missing",
        "gap_extra",
        "gap_kind",
        "gap_source",
    ],
)
def test_multiroute_reviewer_rejects_claims_lost_paths_and_downgrades(tmp_path, bad):
    env, row, opt = multi_receipt(tmp_path)
    s = register(row)
    visits = row["pair_visits"]
    missing = row["observed"]["missing"]
    if bad == "deleted_path":
        del visits[1][OTHER]
    if bad == "deleted_visit":
        visits.pop()
    if bad == "extra_visit":
        visits.append(copy.deepcopy(visits[-1]))
    if bad == "extra_path":
        visits[0]["/api/fake"] = None
    if bad == "changed_summary":
        row["pair_outcomes"][OTHER] = "restored"
    if bad == "deleted_summary":
        del row["pair_outcomes"][QUIET]
    if bad == "unobserved":
        visits[1][OTHER] = None
    if bad == "swapped_context":
        visits[0][OTHER]["contexts"] = visits[1][PATH]["contexts"]
    if bad == "duplicated_context":
        visits[1] = copy.deepcopy(visits[0])
        row["pair_reads"][1] = copy.deepcopy(row["pair_reads"][0])
    if bad == "wrong_initial_context":
        missing[QUIET]["contexts"] = "a" * 32
    if bad == "wrong_path":
        visits[0][OTHER]["path"] = QUIET
    if bad == "wrong_phase":
        visits[0][QUIET]["phase"] = "initial"
    if bad == "unreadable_shape":
        visits[0][OTHER]["reads"].clear()
    if bad == "unbound_selected":
        row["pair_reads"][0]["reads"][0]["digest"] = "a" * 64
    if bad == "silent_pass":
        row["pair_outcomes"][QUIET] = "restored"
    if bad == "payload_logged":
        visits[1][OTHER]["reads"][0]["content"] = "private"
    if bad == "retyped_status":
        visits[1][OTHER]["reads"][0]["status"] = 200
    if bad == "same_body":
        row["pair_reads"][1]["reads"][0]["digest"] = "0" * 64
        visits[1][PATH]["reads"][0]["digest"] = "0" * 64
    if bad == "downgraded":
        row["observed"]["pair_protocol"] = 1
    if bad == "noversion":
        row["observed"].pop("pair_protocol")
    if bad == "gap_missing":
        s["gaps"].pop()
    if bad == "gap_extra":
        s["gaps"].append(copy.deepcopy(s["gaps"][0]))
    if bad == "gap_kind":
        s["gaps"][0]["kind"] = "coverage"
    if bad == "gap_source":
        s["gaps"][0]["source"] = "api"
    with pytest.raises(ValueError):
        CLI["verify_pair_receipt"](env, row, opt, tmp_path)
        CLI["verify_pair_gaps"](s, [row])


@pytest.mark.parametrize("reached", [0, 1, 2])
def test_blocked_candidate_does_not_claim_partial_recovery(tmp_path, reached):
    env, row, opt = multi_receipt(tmp_path)
    row.update(
        state="blocked",
        error="ValueError",
        rollback={"ready": row["observed"]["ready"], "cleanup": []},
    )
    row.pop("response")
    row["pair_visits"] = row["pair_visits"][:reached]
    row["pair_reads"] = row["pair_reads"][:reached]
    CLI["verify_pair_receipt"](env, row, opt, tmp_path)
    row["pair_outcomes"] = {PATH: "restored"}
    with pytest.raises(ValueError):
        CLI["verify_pair_receipt"](env, row, opt, tmp_path)


def test_browser_partial_adoption_keeps_unresolved_paths(monkeypatch):
    """Real browser requests, fake launcher and model. No new routes may be requested."""
    from yanzhen.acceptanything import recovery, sandbox

    async def run():
        page_visits = []
        network = []

        async def serve(candidate):
            async def endpoint(request):
                network.append((candidate, request.method, request.path))
                if request.path == "/":
                    page_visits.append(candidate)
                    calls = (PATH, OTHER) if candidate else (PATH, OTHER, QUIET)
                    return web.Response(
                        content_type="text/html",
                        text="<!doctype html><title>Read</title><script>"
                        + ";".join("fetch(" + json.dumps(p) + ")" for p in calls)
                        + "</script>",
                    )
                if not candidate:
                    return web.Response(
                        content_type="text/html", text="<!doctype html>Missing"
                    )
                if request.path == OTHER:
                    return web.json_response({"error": "Not available"}, status=404)
                return web.json_response([{"title": "never journal this text"}])

            server = web.Application()
            server.router.add_route("*", "/{path:.*}", endpoint)
            runner = web.AppRunner(server)
            await runner.setup()
            await web.TCPSite(runner, "127.0.0.1", 0).start()
            origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
            MANAGED_ORIGINS.add(origin)
            return runner, origin

        before, old = await serve(False)
        after, new = await serve(True)
        try:

            class Lease:
                def __init__(self, url):
                    self.origin = url
                    self.ui = ("original", 5173)
                    self.primary = None
                    self.project = {}
                    self.sessions = {}
                    self.issues = []
                    self.temp = object()
                    self.info = {
                        "ready": {"ui": "paired-ui" if url == new else "original"},
                        "recovery": [],
                        "snapshot": "local",
                        "services": [],
                        "dependencies": [],
                    }

                def liveness(self):
                    return []

                def close(self):
                    return []

            sb = Lease(old)

            def fake_launch(fresh, original, row, option):
                row["processes"] = []

            async def choose(model, history, observed, options, save):
                selected = next(o for o in options if o["probe"] == PATH)
                history.append(
                    {
                        "observed": observed,
                        "options": options,
                        "selection": {"choice": options.index(selected) + 1},
                    }
                )
                return selected

            monkeypatch.setattr(sandbox, "Sandbox", lambda *args: Lease(new))
            monkeypatch.setattr(pair, "launch", fake_launch)
            monkeypatch.setattr(pair, "ui_entry", lambda sb: {"directory": "ui"})
            monkeypatch.setattr(pair, "options", lambda sb, ui: [{"directory": "api"}])
            monkeypatch.setattr(recovery, "choose", choose)
            await pair.recover(sb, None, asyncio.to_thread, lambda: None)
            assert sb.origin == new
            trial = sb.info["recovery"][0]
            assert trial["state"] == "ready"
            assert trial["pair_outcomes"] == {
                PATH: "restored",
                OTHER: "unverified",
                QUIET: "not_observed",
            }
            assert trial["pair_visits"][0][OTHER]["reads"][0]["status"] == 404
            assert trial["pair_visits"][0][QUIET] is None
            assert (
                sb.issues == pair.pair_issues(trial["pair_outcomes"])
                and len(sb.issues) == 2
            )
            assert "never journal this" not in json.dumps(trial)
            assert page_visits == [False, True, True]
            assert all(method == "GET" for _, method, _ in network)
            assert not any(
                candidate and path == QUIET for candidate, _, path in network
            )
            CLI["verify_pair_paths"](trial, PATH)
        finally:
            MANAGED_ORIGINS.discard(old)
            MANAGED_ORIGINS.discard(new)
            await before.cleanup()
            await after.cleanup()

    asyncio.run(run())
