"""Fixtures drive planner decisions only. No external model or repository is used."""

import asyncio
import json
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import command_flow as cf
from yanzhen.acceptanything import recovery
from yanzhen.verifyagent.schema import digest

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


class Planner:
    def __init__(self):
        self.calls = []
        self.receipts = []
        self.max_calls = 0

    async def complete(self, task, context, schema):
        answer = (
            schema(
                choice=1,
                title="按名称查询",
                counterexample="查询不存在的对象却得到命中",
                steps=["baseline", "create", "list", "miss", "find"],
            )
            if schema is cf.CommandPlan
            else schema(choice=1, purpose="选择有部署声明的入口")
        )
        meta = {
            "request_sent": True,
            "status": "completed",
            "call_record": str(len(self.calls)),
        }
        self.calls.append(
            {
                "task": task,
                "status": "completed",
                "runtime": {"framework": "openjiuwen"},
                "underlying_call": meta,
            }
        )
        self.receipts.append(
            {"metadata": meta, "unvalidated_model_candidate": answer.model_dump()}
        )
        return answer


async def inline(fn, *args):
    return fn(*args)


def cli_trial(root, monkeypatch, condition="ok"):
    guide = ["basket create sample", "Use list --query to find an entry by name."]
    (root / "manual.md").write_text("\n".join(guide))
    scope = SimpleNamespace(
        root=root, refs=[("manual.md", i + 1, v) for i, v in enumerate(guide)]
    )
    datasets = {}

    def command(cid, home, *args):
        records = datasets.setdefault(home, [])
        out = b""
        if args[-1] == "--help":
            out = {
                1: b"  create  Save entry\n  list  List records",
                2: b"basket create name [flags]"
                if args[0] == "create"
                else b"  --json   Serialize entries\n  --query string  Filter entries",
            }[len(args)]
        elif args[0] == "create":
            records.append({"label": args[1], "payload": "must-not-be-exported"})
        else:
            out = json.dumps(
                [
                    r
                    for r in records
                    if condition == "ignored"
                    or len(args) == 2
                    or args[-1] == r["label"]
                ]
            ).encode()
            if condition == "error" and len(args) > 2:
                out = b"No matching credentials found"
        return SimpleNamespace(returncode=0, stdout=out, stderr=b"")

    monkeypatch.setattr(cf, "invoke", command)
    model = Planner()
    sb = SimpleNamespace(
        primary=("backend", 9011),
        info={"services": [{"name": "backend", "entry": "go build ./cmd"}]},
        services={"backend": "0" * 64},
    )
    state = {"automation": {}}
    job = SimpleNamespace(
        sandbox=sb,
        thread=inline,
        scope=scope,
        flow_model=model,
        state=state,
        project={"source_sha256": "a" * 64},
        check_lease=lambda: None,
        gap=lambda *a, **kw: None,
    )
    asyncio.run(cf.plan(job, lambda: None))
    plan = {"project": job.project, "automation": state["automation"]}
    state.update(
        plan=plan,
        approval={"approved": True, "digest": digest(plan)},
        digest=digest(plan),
        model={"calls": model.calls},
        design_review=model.receipts,
    )
    asyncio.run(cf.run(job, lambda: None))
    assert "must-not-be-exported" not in str(state)
    verify["verify_recovery"](state, plan)
    return state


@pytest.mark.parametrize(
    "mode,expected", [("ok", "pass"), ("ignored", "review"), ("error", "blocked")]
)
def test_command_flow(tmp_path, monkeypatch, mode, expected):
    state = cli_trial(tmp_path, monkeypatch, mode)
    assert state["command_result"]["verdict"] == expected


@pytest.mark.parametrize(
    "mutation", ["args", "receipt", "field", "absent", "home", "contract", "source"]
)
def test_tampered_trial(tmp_path, monkeypatch, mutation):
    s = cli_trial(tmp_path, monkeypatch)
    trial, second = s["command_result"]["trials"]
    record = trial["records"][-1]
    if mutation == "args":
        record["args"][-1] = trial["absent"]
    if mutation == "receipt":
        s["design_review"] = []
    if mutation == "field":
        record["observation"]["fields"][0]["label"] = "unrelated"
    if mutation == "absent":
        trial["absent"] = second["marker"]
    if mutation == "home":
        trial["home"] = second["home"]
    if mutation == "contract":
        s["command_result"]["contract"] = "f" * 64
    if mutation == "source":
        s["plan"]["project"]["source_sha256"] = "c" * 64
    with pytest.raises(ValueError):
        verify["verify_recovery"](s, s["plan"])


def test_decoder_rejects_ambiguous_data():
    for raw in [
        b'[{"key":"a","key":"b"}]',
        b'{"rows":[]}',
        b"No access available",
        b"",
    ]:
        assert cf.observation(raw, "b") == {"kind": "unreadable"}


def test_profile_corroboration(tmp_path):
    file = tmp_path / "Dockerfile"
    file.write_text(
        "FROM go AS build\nRUN cp settings.sample.yml settings.yml\nFROM alpine\nENV SITE_BIND_ADDRESS=127.0.0.1\n"
    )
    (tmp_path / "settings.sample.yml").write_text("bind_address: 127.0.0.1\n")
    assert recovery.go_profile(tmp_path) is None
    (tmp_path / "model.go").write_text(
        'package main\ntype server struct { Host string `env:"SITE_BIND_ADDRESS" yaml:"bind_address"` }'
    )
    assert recovery.go_profile(tmp_path)["fields"] == {"SITE_BIND_ADDRESS": "listener"}
    (tmp_path / "settings.yml").write_text("bind_address: localhost\n")
    assert recovery.go_profile(tmp_path) is None


@pytest.mark.parametrize(
    "cmd",
    [
        "cd api && exec node --import=tsx serve.ts",
        "cd api && exec node --import=tsx serve.ts || echo",
        "cd ../api && exec node --import=tsx serve.ts",
        "cd api && exec node --require other serve.ts",
    ],
)
def test_declared_workspace(cmd, tmp_path, monkeypatch):
    (tmp_path / "api").mkdir()
    for fn in ["pnpm-workspace.yaml", "pnpm-lock.yaml", "api/serve.ts"]:
        (tmp_path / fn).touch()
    (tmp_path / "Dockerfile").write_text(
        "FROM node:24\nEXPOSE 7070\nCMD " + json.dumps(["sh", "-c", cmd])
    )
    from yanzhen.acceptanything import sandbox

    monkeypatch.setattr(
        sandbox,
        "dependency_files",
        lambda *_: (
            None,
            {
                "pnpm-lock.yaml": b"lock",
                "api/package.json": b'{"dependencies":{"tsx":"4"}}',
            },
        ),
    )
    assert bool(recovery.node_workspaces(tmp_path)) == (
        cmd == "cd api && exec node --import=tsx serve.ts"
    )


def test_expired_model_request():
    class Unavailable(Planner):
        async def complete(self, *args):
            raise TimeoutError()

    rows = []
    assert (
        asyncio.run(
            recovery.choose(Unavailable(), rows, {}, [{"kind": "wizard"}], lambda: None)
        )
        is None
    )
    assert rows[0]["state"] == "unavailable" and "selection" not in rows[0]


def test_staged_manifest(tmp_path):
    package = tmp_path / "distribution"
    package.mkdir()
    (tmp_path / "main.cjs").touch()
    (tmp_path / "Dockerfile").write_text(
        "FROM node\nWORKDIR /app\nRUN cp /app/distribution/package.json /app/\nEXPOSE 4568"
    )
    for cmd in (
        "node main.cjs",
        "node main.cjs && echo not-a-command",
        "node ../../main.cjs",
        "node missing.js",
    ):
        (package / "package.json").write_text(json.dumps({"scripts": {"start": cmd}}))
        assert bool(recovery.staged_nodes(tmp_path)) == (cmd == "node main.cjs")


def test_source_release_requires_exact_pinned_archive(tmp_path):
    from yanzhen.acceptanything.source_wheels import missing, select

    (tmp_path / "requirements.txt").write_text("Example==1.2\n")
    assert (
        missing(tmp_path, [{"reason": "框架构建未完成 缺少可安装发行包 Example==1.2"}])[
            0
        ]["requirement"]
        == "Example==1.2"
    )
    assert not missing(
        tmp_path, [{"reason": "框架构建未完成 缺少可安装发行包 Example==1.3"}]
    )
    record = {
        "packagetype": "sdist",
        "filename": "example-1.2.tar.gz",
        "url": "https://files.pythonhosted.org/packages/a/example-1.2.tar.gz",
        "digests": {"sha256": "a" * 64},
    }
    data = {"info": {"name": "Example", "version": "1.2"}, "urls": [record]}
    assert select(data, "Example==1.2") == record
    for patch in (
        {"yanked": True},
        {"url": "https://example.org/a.tar.gz"},
        {"digests": {}},
        {"digests": {"sha256": "x"}},
    ):
        with pytest.raises((ValueError, KeyError)):
            select(dict(data, urls=[dict(record, **patch)]), "Example==1.2")


def test_replay_rejects_missing_negative_and_wrong_actor():
    edge = {"slot": "R1", "read": 2, "write": 1, "reader": "reader"}
    step = {"action": {"kind": "search", "slot": "R1"}, "after": {"path": "/"}}
    record = {
        "edge": edge,
        "control": "qa-" + "1" * 16,
        "channel": "browser",
        "path": "/",
        "state": "reobserved",
        "observations": [
            {
                "actor": "reader",
                "path": "/",
                "query": q,
                "counts": {"R1": n, "absent": 0},
            }
            for n, q in [(1, ""), (1, "value"), (0, "qa-" + "1" * 16), (1, "")]
        ],
    }
    log = {
        "readbacks": [edge],
        "steps": [{"marker": "value"}, step],
        "replays": [record],
    }
    verify["verify_replays"](log)
    for key, value in [
        ("actor", "writer"),
        ("query", "value"),
        ("counts", {"R1": 1, "absent": 0}),
    ]:
        changed = json.loads(json.dumps(log))
        changed["replays"][0]["observations"][2][key] = value
        with pytest.raises(ValueError):
            verify["verify_replays"](changed)


def test_immutable_source_retry_only_advances_on_new_declared_pins(
    tmp_path, monkeypatch
):
    import pytest
    from yanzhen.acceptanything import environments, source_wheels

    (tmp_path / "requirements.txt").write_text("First==1.0\nSecond==2.0\n")

    def failure(pin):
        return {"reason": "缺少可安装发行包 " + pin}

    (option,) = source_wheels.missing(tmp_path, [failure("First==1.0")])
    calls = []

    def compile_image(root, stack, record, *, runtime, pin):
        calls.append(pin)
        record.append(failure("Second==2.0"))
        raise ValueError("still unavailable")

    monkeypatch.setattr(environments, "framework_image", compile_image)
    builds = []
    with pytest.raises(ValueError, match="still unavailable"):
        source_wheels.resolve_image(tmp_path, [], option, builds)
    assert calls == [["First==1.0"], ["First==1.0", "Second==2.0"]]
    assert [x["state"] for x in builds] == ["next", "blocked"]
    (tmp_path / "requirements.txt").write_text("Second==2.0\n")
    with pytest.raises(ValueError, match="still unavailable"):
        source_wheels.resolve_image(tmp_path, [], option, [])
    assert len(calls) == 3


def test_only_declared_default_database_can_receive_temporary_url(tmp_path):
    from yanzhen.acceptanything.configuration import django_postgres

    path = tmp_path / "settings.py"
    for value, yes in [
        ('default=f"postgres://{user}@{host}"', True),
        ('default="sqlite:///file"', False),
        ('env="OTHER",default="postgres://localhost"', False),
    ]:
        path.write_text(
            f"import dj_database_url\nDATABASES['default']=dj_database_url.config({value})"
        )
        assert django_postgres(tmp_path, "settings") is yes


def test_listener_observation_only_classifies_declared_port():
    rows = """sl local_address rem_address st
      0: 0100007F:1F90 00000000:0000 0A
      1: 00000000:1F90 00000000:0000 01
      2: 00000000:1F91 00000000:0000 0A"""
    assert recovery.declared_binding(rows, 8080) == ["loopback"]
    assert recovery.declared_binding(rows, 8081) == ["wildcard"]
    assert recovery.declared_binding(rows, 80) == []


def test_dependency_failure_is_visible_before_service_exists():
    record = dict(
        state="blocked",
        source="composer-lock",
        series="82",
        reason="运行时版本或扩展不满足",
        diagnostic_sha256="a" * 64,
        distributions=["private"],
        output="private",
    )
    evidence = recovery.dependency_evidence(
        [record, dict(record, state="ready"), dict(record, reason="private")]
    )
    assert len(evidence) == 1 and evidence[0]["attempted_php"] == "8.2"
    assert "private" not in str(evidence)
