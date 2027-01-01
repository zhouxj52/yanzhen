"""Counterexamples use synthetic text, no repository-specific exceptions."""

import asyncio
import json
import pytest
from yanzhen.acceptanything import remote, sandbox
from yanzhen.acceptanything.discovery import (
    Scope,
    operations,
    paired,
    reference_pages,
    discover,
)
from yanzhen.acceptanything.journey import choose_sample, design_journeys
from yanzhen.acceptanything.examples import examples
from yanzhen.acceptanything.formats import junit
from yanzhen.acceptanything.native import go_report
from yanzhen.acceptanything.workflow import Submission, Job
from yanzhen.verifyagent.schema import Target
from yanzhen.verifyagent.coverage import requirement_spans
from yanzhen.verifyagent.planning import ModelClient

REPO = "https://github.com/example/tool"


@pytest.mark.parametrize(
    "extra",
    [
        dict(ref_kind="commit", ref="main"),
        dict(authorized=False),
        dict(mode="sample"),
        dict(requirements="use this"),
        dict(schema_url="api"),
        dict(parent="a" * 32),
        dict(isolated=True),
        dict(repository="/tmp"),
        dict(repository="https://user@github.com/org/repo"),
        dict(repository="https://127.0.0.1/example/project"),
        dict(external_keys=["KEY"]),
    ],
)
def test_auto_only_public_input(extra):
    with pytest.raises(ValueError):
        Submission(**{**dict(repository=REPO, authorized=True), **extra})


def test_anonymous(monkeypatch):
    def fake(args, *, provider):
        assert provider is None
        return "ref: refs/heads/main\tHEAD\n" + "a" * 40 + "\trefs/heads/main\n"

    monkeypatch.setattr(remote, "git", fake)
    assert remote.refs(REPO, anonymous=True)["default_branch"] == "main"


def test_unleased_job_cannot_approve(monkeypatch, tmp_path):
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    monkeypatch.setattr("yanzhen.acceptanything.workflow.root", lambda uid: tmp_path)
    job = Job(Submission(repository=REPO, authorized=True), None)
    with pytest.raises(ValueError):
        job.check_lease()


def test_no_source_oracle(tmp_path):
    (tmp_path / "logic.py").write_text("# POST /records 创建记录")
    (tmp_path / "test_logic.py").write_text("assert True")
    s = Scope(tmp_path)
    assert operations(s, {"paths": {"/records": {"post": {}}}}) == {}
    assert s.report["operations"][0]["documented"] is False
    assert s.finish() == ("", None)


def test_library_does_not_execute_documents(tmp_path):
    (tmp_path / "m.py").write_text("raise Exception('must never import')")
    (tmp_path / "README.md").write_text(
        ">>> import m\n>>> m._hidden(1)\n2\n>>> m.eval(open('secret'))\n3\n>>> m.f('a; b')\n'c'\n>>> m.f('password=bad')\n'x'\n>>> m.f('hello')\n# result unknown"
    )
    ex = examples(tmp_path, "py")
    assert len(ex) == 1 and ex[0]["call"]["args"] == ["a; b"]
    scope = Scope(tmp_path)
    text, catalog = asyncio.run(discover(scope, None, False, ex))
    assert len(requirement_spans(text)) == 1
    assert "a; b" in scope.report["cases"][0]["basis"][0]["quote"]
    assert catalog.operations[0].action.json_body == {"id": 0}
    assert "expected" not in ex[0]["call"]
    assert catalog.checks[0].expected == "c"


def test_node_public_examples(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"numbers"}')
    (tmp_path / "README.md").write_text(
        "const x = require('numbers')\nx.check(2) // false\nx.sub.fn(3) // 1\nx.eval(process.env) // 'na'\nx.check(0) // null"
    )
    assert [row["expected"] for row in examples(tmp_path, "js")] == [False, "null"]


def test_reference_status(tmp_path):
    (tmp_path / "index.html").write_text(
        "<code>/example/:value</code> Returns given HTTP Status code.\n"
    )
    s = Scope(tmp_path)
    reference_pages(s)
    _, cat = s.finish()
    assert [(c.probe.pointer, c.expected) for c in cat.checks] == [
        ("/status", 201),
        ("/status", 404),
    ]


def test_unknown_route_is_coverage_gap(tmp_path):
    (tmp_path / "README.md").write_text("GET /items/{id} read")
    s = Scope(tmp_path)
    s.add(
        s.refs,
        "read",
        [("test", dict(id="read", kind="http_request", url="items/{id}"))],
        [(dict(source_type="response", pointer="/body/name"), "a", None)],
    )
    assert s.report["limits"] and s.finish() == ("", None)


def test_sample_cannot_change_oracle(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text("POST /widgets create\nGET /widgets/{id} read")
    scope = Scope(tmp_path)
    schema = lambda field: {"properties": {field: {"type": "string"}}}
    rows = {
        ("POST", "/widgets"): dict(
            src=scope.refs[0], body=schema("name"), out=schema("id")
        ),
        ("GET", "/widgets/{id}"): dict(src=scope.refs[1], out=schema("name")),
    }
    paired(scope, rows, "seed")
    text, cat = scope.finish()
    options = scope.samples["req-1"]
    with pytest.raises(ValueError):
        choose_sample(cat, "【验收01】", options, "override")
    c = choose_sample(cat, "【验收01】", options, "B")
    assert (
        c.checks[0].expected == c.operations[0].action.json_body["name"] == options["B"]
    )
    assert (
        cat.checks[0].expected == options["A"]
        and c.operations[0].action.url == "widgets"
    )

    async def generate(self, task, data, schema):
        return schema(
            title="核对名称",
            requirement="req-1",
            steps=["c1_create"],
            counterexample="读到其他名称",
            sample="C",
        )

    monkeypatch.setattr(ModelClient, "complete", generate)
    monkeypatch.setenv("YZ_VERIFY_ALLOWED_ORIGINS", "http://127.0.0.1:8891")
    target = Target(
        name="widget",
        base_url="http://127.0.0.1:8891/",
        environment="test",
        authorized=True,
    )
    result = asyncio.run(design_journeys(text, cat, target, samples=scope.samples))
    assert result.contracts[0].postconditions[0].expected == options["C"]


def test_go_execution_errors_do_not_become_defects():
    tests = [dict(Package="pkg", Action="fail")]
    raw = lambda: b"\n".join(json.dumps(r).encode() for r in tests)
    report = go_report(raw(), 1, [], "go")
    assert not report["complete"] and report["metrics"]["tests.failed"] == 0
    tests.append(dict(Package="pkg", Test="unit", Action="fail"))
    report = go_report(raw(), 1, [], "go")
    assert report["complete"] and report["metrics"]["tests.failed"] == 1
    tests.extend(
        [
            dict(
                Package="pkg",
                Test="optional",
                Action="output",
                Output="set OPT_IN=1 to run integration tests",
            ),
            dict(Package="pkg", Test="optional", Action="skip"),
        ]
    )
    report = go_report(raw(), 1, [], "go")
    assert not report["complete"] and "OPT_IN" in report["tests"][-1]["detail"]


def test_expected_failure_not_passed():
    r = junit(
        b'<testsuite><testcase name="x"><skipped type="pytest.xfail"/></testcase></testsuite>'
    )
    assert r["tests"][0]["expected_failure"] and r["tests"][0]["status"] == "skipped"


def test_dependency_boundaries(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "lib @ https://example.invalid/archive\n"
    )
    with pytest.raises(ValueError):
        sandbox.dependency_files(tmp_path, "py")
    (tmp_path / "package.json").write_text('{"dependencies":{"core":"file:../abc"}}')
    with pytest.raises(ValueError):
        sandbox.dependency_files(tmp_path, "js")
    with pytest.raises(ValueError):
        sandbox.safe_path(tmp_path, "../app")
    env = sandbox.services_env(
        {
            "environment": {
                "API_URL": "http://outside/",
                "TOKEN": "x",
                "DATABASE_URL": "postgres://user:password@db/name",
            }
        },
        {"db": 1},
        "temp",
    )
    assert env == {"DATABASE_URL": "postgresql://runner:temp@db:5432/test"}


def test_subtest_counts_must_match_events_and_output():
    from yanzhen.acceptanything.native import checked_junit

    raw = b'<testsuite name="pytest" tests="3"><testcase name="one"/></testsuite>'
    good = b"1 passed, 2 subtests passed"
    assert checked_junit(raw, b'{"passed": 2}', good, 0)["junit_total"] == 3
    for events, summary in [
        (b"{}", good),
        (b'{"passed": 1}', good),
        (b'{"passed": 2}', b""),
        (b'{"failed": 2}', good),
    ]:
        with pytest.raises(ValueError):
            checked_junit(raw, events, summary, 0)


def test_console_requires_a_transcript_and_rejects_shell(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/__init__.py").write_text("raise Exception()")
    md = tmp_path / "README.md"
    doc = """```python
import tools
@tools.command()
def main():
    tools.echo('Value')
if __name__ == '__main__':
    main()
```
```
$ python main.py
Value
```
"""
    md.write_text(doc)
    candidates = examples(tmp_path, "py")
    assert len(candidates) == 1 and candidates[0]["expected"] == "Value"
    for modified in (
        doc.replace("main.py", "main.py | cat"),
        doc.replace("import tools", "import tools\nimport sys"),
        doc.split("$ python")[0],
    ):
        md.write_text(modified)
        assert not examples(tmp_path, "py")


def test_no_treating_parent_failure_as_subtests_passing():
    from yanzhen.acceptanything.native import checked_junit

    report = checked_junit(
        b'<testsuite name="pytest" tests="3"><testcase name="parent"><failure/></testcase></testsuite>',
        b'{"passed": 2}',
        b"1 failed, 2 subtests passed",
        1,
    )
    assert report["tests"][0]["status"] == "failed"


def test_piped_input_keeps_prompt_and_does_not_echo(tmp_path):
    (tmp_path / "shellkit").mkdir()
    (tmp_path / "shellkit/__init__.py").write_text("")
    fence = chr(96) * 3
    text = f"""{fence}python
import shellkit
@shellkit.option("--label",prompt="Label")
def show(label):
    shellkit.echo(label)
if __name__ == '__main__':
    show()
{fence}
{fence}
$ python show.py
Label: blue
blue
{fence}
"""
    (tmp_path / "README.md").write_text(text)
    row = examples(tmp_path, "py")[0]
    assert row["call"]["stdin"] == "blue\n"
    assert row["expected"] == "Label: blue"


def test_managed_invocation_error_is_not_a_business_response(monkeypatch):
    from types import SimpleNamespace
    import httpx
    from yanzhen.verifyagent.executor import ToolExecutor
    from yanzhen.verifyagent import projects

    base = "http://127.0.0.1:32871"
    monkeypatch.setattr(projects, "MANAGED_ORIGINS", {base})

    async def probe():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    422,
                    headers={"X-YZ-Invocation-Error": "1"},
                    json={"error": "ImportError"},
                )
            )
        ) as client:
            obj = SimpleNamespace(
                allow_mutations=True,
                clients={"observer": client},
                network_budget=5,
                policy=SimpleNamespace(base_origin=base, validate=lambda x: x),
            )
            with pytest.raises(ValueError, match="隔离调用器"):
                await ToolExecutor.request(obj, "observer", "POST", base + "/invoke")
            response = await ToolExecutor.request(
                obj, "observer", "POST", base + "/orders"
            )
            assert response["status"] == 422
            projects.MANAGED_ORIGINS.clear()
            assert (
                await ToolExecutor.request(obj, "observer", "POST", base + "/invoke")
            )["status"] == 422

    asyncio.run(probe())


def test_terminal_image_change_rejected(monkeypatch):
    monkeypatch.setattr(
        sandbox, "local", lambda tag: "changed" if ":py-" in tag else None
    )
    with pytest.raises(ValueError, match="基础镜像"):
        sandbox.terminal_deps(
            "base", [dict(stack="py", image="base", manifest="1" * 64)]
        )


def test_exact_source_citations_and_snapshot(tmp_path):
    import runpy
    from pathlib import Path
    import hashlib

    verify = runpy.run_path(
        str(
            Path(__file__).resolve().parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )["verify_source"]
    data = "\ufeffheader\r\n保存\r\n回读".encode()
    (tmp_path / "a.md").write_bytes(data)
    token = hashlib.sha256(data).hexdigest()
    manifest = {"a.md": dict(sha256=token, size=len(data))}
    ref = dict(path="a.md", line=2, end=3, sha256=token, quote="保存\n回读")

    def run(**overrides):
        return verify(tmp_path, manifest, [dict(basis=[{**ref, **overrides}])])

    assert run() == dict(files=1, citations=1)
    for bad in [
        dict(quote="保存\n删除"),
        dict(end=9),
        dict(path="../unlisted"),
        dict(line=True),
    ]:
        with pytest.raises(ValueError):
            run(**bad)
    (tmp_path / "a.md").write_bytes(data + b"x")
    with pytest.raises(ValueError):
        run()


@pytest.mark.parametrize("available", [True, False])
def test_exact_provider_before_any_compatibility_fallback(monkeypatch, available):
    from types import SimpleNamespace

    requested = "minio/minio:RELEASE.2025-02-01T00-00-00Z"
    fallback = "minio/minio:RELEASE.2025-01-01T00-00-00Z"
    seen = []

    def obtain(tag, aliases=()):
        seen.append(tag)
        if tag == requested and not available:
            raise ValueError("not available")
        return "image", tag

    monkeypatch.setattr(sandbox, "obtain", obtain)
    monkeypatch.setattr(sandbox, "call", lambda *a, **k: fallback)
    env = SimpleNamespace(
        secret="temp",
        info={"services": [{}], "warnings": []},
        start=lambda *a, **k: "id",
    )
    sandbox.Sandbox.infrastructure(env, "store", sandbox.role(requested))
    assert seen == ([requested] if available else [requested, fallback])
    assert env.info["services"][0] == {"provider": seen[-1], "requested": requested}
    assert bool(env.info["warnings"]) != available
