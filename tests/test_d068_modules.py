"""Independent module ownership, non-executable CI metadata and local probe bindings."""

import hashlib
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import go_ci, restoration, sandbox
from yanzhen.acceptanything import module_suites as mod
from yanzhen.verifyagent.schema import digest

VERIFY = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
IMAGE = "sha256:" + "4" * 64
TOOL = "sha256:" + "9" * 64
KEY = mod.key("tools")
WORKFLOW = """
name: integration
jobs:
  check:
    steps:
      - name: full tests
        env:
          SITE_PUBLIC_URL: http://localhost:7100/
          SITE_DB_TYPE: sqlite3
          SITE_DB_PATH: ":memory:"
          SITE_RATE_LIMIT: "600"
          SITE_LISTEN: ":7100"
          SITE_MAILER_ENABLED: "false"
          SITE_TEST_TOKEN: data-for-tests-only
          CLIENT_ENDPOINT: http://127.0.0.1:7100
          CLIENT_TEST_TOKEN: data-for-tests-only
        run: |
          ./service serve &
          curl -f http://localhost:7100/status
          cd tools && go test ./...
"""


def make(folder, name, text):
    f = folder / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    return f


def init(folder, patch):
    make(folder, "main.go", "package main\nfunc main() {}\n")
    make(folder, "go.mod", "module example.org/core\ngo 1.23\n")
    make(folder, "root_test.go", "package main")
    make(folder, "tools/go.mod", "module example.org/tools\ngo 1.23\n")
    make(folder, "tools/go.sum", "")
    make(
        folder,
        "tools/e2e/runner_test.go",
        'package run\nfunc TestRun(){os.Getenv("CLIENT_ENDPOINT");os.LookupEnv("CLIENT_TEST_TOKEN")}',
    )
    make(folder, "tools/testdata/bogus_test.go", "ignored")
    make(folder, "tools/domain/vendor/watch_test.go", "ignored")
    make(folder, ".github/workflows/test.yml", WORKFLOW)
    p = dict(
        runners={"go-test": IMAGE}, workdirs={"go-test": "."}, source_sha256="a" * 64
    )
    logs = []

    def fake(*a, **kw):
        logs.append(dict(stack="go", source="cached", image=TOOL))
        return TOOL

    patch.setattr(sandbox, "deps", fake)
    mod.register(folder, p, logs)
    service = dict(
        name="app", image=IMAGE, source_readonly=True, port=7100, entry="go build ./."
    )
    return p, service, logs


def test_ci_probe_schema_and_independent_readback(tmp_path, monkeypatch):
    p, s, logs = init(tmp_path, monkeypatch)
    item = p["go_modules"][KEY]
    assert item["test_files"] == 1
    mod.verify(tmp_path, KEY, item, "tools", TOOL)
    original = deepcopy(logs)
    mod.register(tmp_path, p, logs)
    assert logs == original
    (choice,) = go_ci.proposals(tmp_path, p, KEY, s)
    assert "data-for-tests-only" not in str(choice)
    assert choice["bindings"]["server"]["SITE_RATE_LIMIT"] == "600"
    server, client = go_ci.render(choice["bindings"], 7100)
    first = next(x.split("=", 1)[1] for x in server if x.startswith("SITE_TEST_TOKEN="))
    assert first != "data-for-tests-only" and "CLIENT_TEST_TOKEN=" + first in client
    assert "SITE_RATE_LIMIT=600" in server and "SITE_LISTEN=127.0.0.1:7100" in server
    proof = dict(
        state="ready",
        network="none",
        shared=[],
        binding=digest(choice),
        snapshot=p["source_sha256"],
        protocol=1,
        container="f" * 64,
        build_exit=0,
        before=dict(path="/status", response="7" * 64),
    )
    steps = [dict(command=["local", "service"], exit_code=0, record=proof)]
    task = dict(
        id="native-" + KEY,
        state="completed",
        report=dict(
            format="go-test-json",
            module=item,
            image=TOOL,
            workdir="tools",
            command=["go", "test", "-p=1", "-json", "-mod=readonly", "./..."],
        ),
    )
    seen = set()

    def review(options=choice, who=seen):
        VERIFY["verify_go_ci"](
            p, dict(services=[s]), task, KEY, options, steps, tmp_path, who
        )

    review()
    with pytest.raises(ValueError):
        review()
    VERIFY["verify_module_scopes"]([task], p, logs, tmp_path)
    for field, other in [
        ("port", 7200),
        ("snapshot", "b" * 64),
        ("workdir", "other"),
        ("probe", "/elsewhere/ping"),
    ]:
        bad = {**choice, field: other}
        proof["binding"] = digest(bad)
        with pytest.raises(ValueError):
            review(bad, set())
    for name, v in [
        ("SITE_RATE_LIMIT", "100"),
        ("SITE_TEST_TOKEN", "not-a-placeholder"),
        ("SITE_DB_TYPE", "external"),
    ]:
        bad = deepcopy(choice)
        bad["bindings"]["server"][name] = v
        proof["binding"] = digest(bad)
        with pytest.raises(ValueError):
            review(bad, set())
    proof["binding"] = digest(choice)
    make(tmp_path, "tools/e2e/new_test.go", "package run")
    with pytest.raises(ValueError):
        VERIFY["verify_module_scopes"]([task], p, logs, tmp_path)
    with pytest.raises(ValueError):
        mod.verify(tmp_path, KEY, item, "tools", TOOL)
    make(tmp_path, ".github/workflows/test.yml", WORKFLOW.replace("600", "780"))
    with pytest.raises(ValueError):
        review(choice, set())


@pytest.mark.parametrize(
    "old,new",
    [
        ("http://127.0.0.1:7100", "https://external.invalid"),
        ('SITE_RATE_LIMIT: "600"', "OTHER_LIMIT: 500"),
        ('SITE_RATE_LIMIT: "600"', "SITE_RATE_LIMIT: 0"),
        ("data-for-tests-only", "$" + "{{ secrets.TEST }}"),
        (
            "CLIENT_TEST_TOKEN: data-for-tests-only",
            "CLIENT_TEST_TOKEN: another-input-test",
        ),
        ('":memory:"', '"/tmp/existing.db"'),
        ("cd tools", "cd other"),
        ('SITE_MAILER_ENABLED: "false"', "SITE_MAILER_ENABLED: true"),
        ("./service serve &", "./service serve --unsafe &"),
        ("curl -f", "echo curl -f"),
    ],
)
def test_ci_cannot_expand_scope(tmp_path, monkeypatch, old, new):
    p, s, _ = init(tmp_path, monkeypatch)
    make(tmp_path, ".github/workflows/test.yml", WORKFLOW.replace(old, new))
    assert not go_ci.proposals(tmp_path, p, KEY, s)


def test_no_silent_workspace_fallback(tmp_path, monkeypatch):
    make(tmp_path, "go.work", "go 1.24\nuse ./tools\n")
    p, s, logs = init(tmp_path, monkeypatch)
    assert not go_ci.proposals(tmp_path, p, KEY, s)
    assert p["runners"][KEY] is None and logs[0]["reason"] == "workspace"
    task = dict(id="native-" + KEY, state="blocked")
    VERIFY["verify_module_scopes"]([task], p, logs, tmp_path)
    with pytest.raises(ValueError):
        VERIFY["verify_module_scopes"](
            [{**task, "state": "completed", "report": {"tests": [{}]}}],
            p,
            logs,
            tmp_path,
        )


def test_public_module_source_restore_only_for_exact_committed_bytes(tmp_path):
    names = [
        "lib/credentials/value.go",
        "lib/credentials/notes.md",
        "lib/credentials/id_rsa",
        "credentials",
        "lib/credentials/config.json",
    ]
    inputs = {
        name: make(tmp_path, name, "package tools").read_bytes() for name in names
    }

    def blob(data):
        return hashlib.sha1(
            b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
        ).hexdigest()

    raw = "".join(f"100644 blob {blob(v)}\t{k}\0" for k, v in inputs.items())
    files = {}
    restoration.inventory(tmp_path, raw, files, False)
    assert not files
    restoration.inventory(tmp_path, raw, files, True)
    assert list(files) == [names[0]]
    make(tmp_path, names[0], "modified")
    with pytest.raises(ValueError):
        restoration.inventory(tmp_path, raw, {}, True)


def test_reviewer_does_not_borrow_another_ci_step():
    parser = VERIFY["selected_ci_step"]
    combined = (
        WORKFLOW
        + """
      - name: later trial
        env:
          SITE_RATE_LIMIT: "7"
        run: |
          echo later
  other:
    steps:
      - name: other suite
        env:
          SITE_RATE_LIMIT: "250"
        run: |
          echo example
"""
    )
    assert parser(combined, "check", 1)[0]["SITE_RATE_LIMIT"] == "600"
    assert "echo later" not in parser(combined, "check", 1)[1]
    assert parser(combined, "check", 2)[0]["SITE_RATE_LIMIT"] == "7"
    assert parser(combined, "other", 1)[0]["SITE_RATE_LIMIT"] == "250"
    with pytest.raises(ValueError):
        parser(combined, "check", 3)
    with pytest.raises(ValueError):
        parser(
            combined.replace("env:", "env:\n          SITE_RATE_LIMIT: 2"), "check", 1
        )


def test_attestation_for_go_embed_uses_exact_build(tmp_path):
    src = "ui/public.go"
    make(tmp_path, src, "package ui\n//go:embed dist\nvar data embed.FS\n")
    files = [{"path": "index.html", "sha256": "3" * 64, "size": 42}]
    evidence = dict(directory="ui/dist", source=src, tag="", workdir="ui")
    build = dict(output="ui/dist", state="ready", workdir="ui", files=files, exit_code=0,
                 output_sha256="8" * 64)
    env = {"embed_protocol": 1, "embedded": evidence, "static_builds": [build]}
    report = dict(embedded=dict(**evidence, protocol=1, count=1, manifest=digest(files),
                                source_sha256=hashlib.sha256((tmp_path/src).read_bytes()).hexdigest(),
                                build=build["output_sha256"]))
    validate = VERIFY["verify_embedded"]
    validate(env, report, tmp_path)
    validate(env, {}, tmp_path)  # Blocked before any report.
    for bad in [{"tests": [{}]}, {"embedded": {**report["embedded"], "build": "f" * 64}},
                {"embedded": {**report["embedded"], "count": 0}}]:
        with pytest.raises(ValueError):
            validate(env, bad, tmp_path)
