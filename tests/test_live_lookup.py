"""A real, nested reactive list. No site-specific selectors or actual provider."""

import asyncio
import json
import runpy
import threading
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import lookup
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target, digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


class Library(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        if self.path == "/":
            html = '<a href="/latest/">Explore</a>'
        elif self.path == "/latest/":
            html = """
            <button id="toggle" onclick="document.getElementById('filter').hidden=false">Filter</button>
            <main>
            <section id="filter" hidden><input placeholder="Search" /></section>
            <div><a href="/sheet/B1/"><span>2</span><b class="title">Lemon pie</b></a></div>
            <div><a href="/sheet/B2/"><span>5</span><b class="title">Berry pie</b></a></div>
            <aside><a href="/sheet/B3/"><b class="title">Ignore me</b></a></aside>
            <output id="echo"></output>
            </main>
            <script>document.querySelector("input").oninput = e=>{
            const value=e.target.value;
            document.querySelector("output").innerText=value;
            for (const link of document.querySelectorAll('main div a'))
              setTimeout(()=>{link.hidden=!link.innerText.includes(value)},140)
            }</script>"""
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(html.encode())


class Choices:
    def __init__(self):
        self.max_calls = 0
        self.calls = []
        self.reviews = []

    async def complete(self, task, data, schema):
        assert list(data["options"]) == ["1"]
        assert data["options"]["1"]["entry"] == "/latest/"
        assert data["options"]["1"]["count"] == 2
        assert "Berry pie" not in str(data)
        answer = schema(
            choice=1,
            first=2,
            title="标题唯一命中",
            rationale="标题过滤后应保留原详情链接",
            counterexample="随机词应无匹配",
        )
        meta = {
            "status": "completed",
            "request_sent": True,
            "input_digest": digest(data),
        }
        self.calls.append(
            {
                "task": task,
                "status": "completed",
                "input_digest": digest(data),
                "underlying_call": meta,
                "runtime": {"framework": "openjiuwen"},
            }
        )
        self.reviews.append(
            {"metadata": meta, "unvalidated_model_candidate": answer.model_dump()}
        )
        return answer


async def trial(host, base):
    brief = "Search by title in the browser reader."
    (base / "Guide.md").write_text(brief)
    scope = NS(
        report={"linked_views": {"pairs": [{"listing": "/latest/"}]}},
        root=base,
        refs=[("Guide.md", 1, brief)],
    )
    model = Choices()
    target = Target(
        name="Book list", environment="test", authorized=True, base_url=host + "/"
    )
    plan = {
        "automation": {"discovery": scope.report},
        "project": {"source_sha256": "a" * 64},
        "target": target.model_dump(),
    }
    s = {"automation": plan["automation"]}
    job = NS(
        state=s,
        target=target,
        scope=scope,
        flow_model=model,
        check_lease=lambda: None,
        project=plan["project"],
        gap=lambda *args, **kwargs: pytest.fail(str(args)),
    )
    await lookup.plan(job, lambda: None)
    s.update(
        plan=plan,
        model={"calls": model.calls},
        design_review=model.reviews,
        digest=digest(plan),
        approval={"digest": digest(plan), "approved": True},
    )
    await lookup.run(job, lambda: None)
    assert s["lookup_result"]["verdict"] == "pass"
    REVIEW["verify_lookup"](s, plan)
    return s


@pytest.fixture(scope="module")
def reactive(tmp_path_factory):
    with ThreadingHTTPServer(("127.0.0.1", 0), Library) as site:
        thread = threading.Thread(target=site.serve_forever, daemon=True)
        thread.start()
        host = f"http://127.0.0.1:{site.server_port}"
        MANAGED_ORIGINS.add(host)
        try:
            return asyncio.run(trial(host, tmp_path_factory.mktemp("list")))
        finally:
            MANAGED_ORIGINS.discard(host)
            site.shutdown()
            thread.join()


def test_holds_a_real_detail_and_restores(reactive):
    r = reactive["lookup_result"]
    assert [len(x["after"]) for x in r["reads"]] == [0, 1, 1]
    assert all(x["restored"] for x in r["reads"])
    assert len({x["context"] for x in r["reads"]}) == 3
    assert "Lemon pie" not in json.dumps(reactive)


@pytest.mark.parametrize(
    "issue",
    [
        "same_context",
        "changed_link",
        "navigation",
        "blocked",
        "changed_result",
        "reordered",
        "not_restored",
        "shadow",
        "unknown",
        "empty",
        "unstable",
        "id",
        "another_user",
        "offer",
        "wrong_route",
        "unseen",
        "injected",
    ],
)
def test_review_rejects_false_claims_even_when_rehashed(reactive, issue):
    s = deepcopy(reactive)
    plan = s["plan"]
    survey = s["automation"]["search_survey"]
    r = s["lookup_result"]
    m, h, p = r["reads"]
    if issue == "same_context":
        p["context"] = m["context"]
    if issue == "changed_link":
        h["links"] = m["before_links"][1:]
    if issue == "navigation":
        p["same_page"] = False
    if issue == "blocked":
        m["denied"] = 1
    if issue == "changed_result":
        h["after"] = ["f" * 64]
    if issue == "reordered":
        r["reads"].reverse()
    if issue == "not_restored":
        p["cleared"].pop()
    if issue == "shadow":
        p["retained"] = False
    if issue == "unknown":
        p["error"] = "TimeoutError"
    if issue == "empty":
        h["after"].clear()
        h["links"].clear()
        h["after_count"] = 0
    if issue == "unstable":
        h["after"] += h["before"][1:]
        h["links"] += h["before_links"][1:]
        h["after_count"] = 2
    if issue == "id":
        m["field_signature"] = "b" * 64
    if issue == "another_user":
        m["actor"] = "someone"
    if issue == "offer":
        survey["observed"][-1]["offered"] = "d" * 64
    if issue == "wrong_route":
        survey["observed"][-1]["entry"] = "/foreign/"
    if issue == "unseen":
        plan["automation"]["discovery"]["linked_views"]["pairs"] = []
    if issue == "injected":
        survey["observed"][-1]["state"] = "not_ready"
    s["digest"] = r["parent"] = digest(plan)
    with pytest.raises((KeyError, ValueError, IndexError)):
        REVIEW["verify_lookup"](s, plan)


def test_eligible_paths_come_from_that_role():
    events = [
        {"actor": "viewer", "status": 200, "path": "/recent/"},
        {"actor": "viewer", "status": 403, "path": "/old/"},
        {"actor": "owner", "status": 200, "path": "/recent/admin"},
        {"actor": "anon", "status": 200, "path": "/books/"},
    ]
    assert lookup.lookup_entries(
        {"interaction": {"steps": events}}, ["viewer", "owner"]
    ) == [("anonymous", "/"), ("viewer", "/"), ("owner", "/"), ("viewer", "/recent/")]


def test_titles_cannot_come_from_api_or_issue_report(tmp_path):
    line = "Search by title"
    doc = Path("docs/api/Usage.md")
    (tmp_path / doc).parent.mkdir(parents=True)
    (tmp_path / doc).write_text(line)
    assert not list(lookup.sources(NS(root=tmp_path, refs=[(doc.as_posix(), 1, line)])))
    assert not list(
        lookup.sources(
            NS(root=tmp_path, refs=[("News.md", 1, ":security: search by title")])
        )
    )
