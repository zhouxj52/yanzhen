"""Cross-stack recovery invariants using synthetic manifests and disposable state."""

import asyncio
import base64
import hashlib
import io
import json
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest

from yanzhen.acceptanything import (
    build_profiles,
    build_steps,
    classic_yarn,
    console_identity,
    environments,
    native_features,
    native_progress,
    node_tools,
    provider_readiness as db,
    sandbox,
    service_profiles,
    static_delivery,
    workflow,
)


def put(root, path, data):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return p


@pytest.mark.parametrize(
    ("kind", "expected"),
    [("mysql", b"1"), ("postgres", b"1"), ("mariadb", b"1"), ("redis", b"PONG")],
)
def test_require_successful_query_not_local_process(kind, expected, monkeypatch):
    service = dict(container="db", name="svc", password="never-recorded")
    calls = []
    answers = iter(
        [
            (1, expected),
            (0, b"running false"),
            (0, b""),
            (0, b"running false"),
            (0, expected + b"\n"),
        ]
    )

    def docker(*args, **kw):
        calls.append(args)
        rc, output = next(answers)
        return NS(returncode=rc, stdout=output)

    monkeypatch.setattr(db, "docker", docker)
    monkeypatch.setattr(db.time, "sleep", lambda *_: None)
    db.wait_for_provider(service, kind)
    assert service["probe"]["state"] == "ready"
    assert service["probe"]["attempts"] == 3
    assert "never-recorded" not in str(calls)
    if kind != "redis":
        assert "SELECT 1" in calls[0][-1] and "127.0.0.1" in calls[0][-1]


@pytest.mark.parametrize(
    ("status", "code", "reason"),
    [
        (b"dead true", 0, "oom"),
        (b"exited false", 0, "exited"),
        (b"running false", 0, "timeout"),
        (b"", 1, "detached"),
    ],
)
def test_provider_exit_does_not_leak_env(monkeypatch, status, code, reason):
    def docker(*args, **kw):
        return (
            NS(returncode=1, stdout=b"")
            if args[0] == "exec"
            else NS(returncode=code, stdout=status)
        )

    monkeypatch.setattr(db, "docker", docker)
    with pytest.raises(db.ServiceUnavailable) as exc:
        db.wait_for_provider(
            dict(container="db", name="svc", env={"password": "never-recorded"}),
            "postgres",
            timeout=0,
        )
    assert exc.value.service["probe"]["state"] == reason
    assert "env" not in exc.value.service


def test_stage_progress_is_monotonic_and_does_not_establish_readiness():
    p = sandbox.StartupProgress(["copy", "compile", "migrate", "serve"])
    assert p.observe("copy")
    assert not p.observe("copy", "2")
    assert p.observe("compile", "15") == {"stage": "compile", "units": 15}
    assert not p.observe("compile", "13")
    assert not p.observe("compile", "15")
    assert not p.observe("compile", "3e8")
    assert p.observe("compile", "16")
    assert p.observe("migrate", "2")
    assert not p.observe("compile", "21")
    assert not p.observe("READY")


def test_go_live_refresh_only_once_per_new_complete_record():
    record = b'{"Action":"pass","Package":"mod","Test":"A"}'
    seen = set()
    stream = io.BytesIO(b'{"Action":"output"}\nnull\nnot-json\n' + record)
    assert not native_progress.go_milestones(stream, seen)
    pos = stream.tell()
    stream.seek(0, 2)
    stream.write(b"\n" + record + b'\n{"Action":"fail","Package":"mod","Test":"A"}\n')
    stream.seek(pos)
    assert native_progress.go_milestones(stream, seen)
    assert seen == {("mod", "A")}
    assert not native_progress.go_milestones(io.BytesIO(record + b"\n"), seen)
    assert native_progress.go_milestones(
        io.BytesIO(b'{"Action":"skip","Package":"mod"}\n'), seen
    )


def test_derive_go_choices_from_build_and_http_evidence(tmp_path):
    put(
        tmp_path,
        "go.mod",
        "module example.test/app\nrequire github.com/mattn/go-sqlite3 v1.4.1\n",
    )
    put(
        tmp_path,
        "Dockerfile",
        "FROM alpine\nRUN apk add --no-cache shell-other ffmpeg git\nEXPOSE 7801 8256\n",
    )
    put(tmp_path, "README.md", "The web dashboard is at http://localhost:8256/app")
    d = service_profiles.declarations(tmp_path, tmp_path, [7801, 8256])
    assert d["cgo"] and d["http_examples"] == [8256]
    assert set(d["tools"]) == {"ffmpeg", "git", "gcc", "musl-dev"}


def test_authorized_offline_build_dependency_is_attributed_to_exact_step():
    archives = [dict(source=True, file="lib-1.tar.gz", name="lib", sha256="a" * 64)]
    cmd = b"#8 [wheels 2/2] RUN --network=none python -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /tmp/built /tmp/lib-1.tar.gz\n"
    error = b"#8 0.33 ModuleNotFoundError: No module named 'setuptools_scm'\n"
    assert build_profiles.missing(cmd + error, archives) == dict(
        tool="setuptools-scm", package="lib", archive="a" * 64
    )
    assert not build_profiles.missing(cmd + error.replace(b"#8", b"#9"), archives)
    assert not build_profiles.missing(
        cmd + error.replace(b"setuptools_scm", b"unknown"), archives
    )
    assert not build_profiles.missing(
        cmd + error, [dict(**archives[0]) | {"source": False}]
    )


def test_declared_test_suite_does_not_select_partial_or_arbitrary_commands(tmp_path):
    app = tmp_path / "src"
    spec = put(
        tmp_path,
        "src/pyproject.toml",
        "[tool.taskipy.tasks]\ntest='python manage.py test --pattern=\"test*.py\"'\n",
    )
    assert (
        environments.django_command(tmp_path, app)
        == "src/pyproject.toml#tool.taskipy.tasks.test"
    )
    readme = put(
        app, "README.md", "Avoid python manage.py test\npython manage.py test billing\n"
    )
    for text in (
        "tool='invalid'",
        "tool.taskipy=true",
        "bad TOML",
        "tool.poe.tasks.test='python manage.py test && extra'",
    ):
        spec.write_text(text)
        assert environments.django_command(tmp_path, app) is None
    readme.write_text("$ python3 manage.py test --noinput\n")
    assert environments.django_command(tmp_path, app) == "src/README.md"


def test_ci_switch_must_be_consumed_local_boolean_with_consensus(tmp_path):
    put(
        tmp_path,
        "backend/app/settings.py",
        'PLUGINS_ENABLED = env.bool("APP_PLUGINS_ENABLED",False)\nENABLE_LOGIN = env.bool("ENABLE_LOGIN")\n',
    )
    ci = put(
        tmp_path,
        ".github/workflows/a.yaml",
        """jobs:
  tests:
    env: {APP_PLUGINS_ENABLED: true, ENABLE_LOGIN: true, APP_DB_ENGINE: sqlite3}
    steps:
      - run: python manage.py test
      - run: inv tasks.test --migrations
        env: {APP_PLUGINS_ENABLED: false}
""",
    )

    def read(engine="sqlite3"):
        return native_features.features(
            tmp_path, tmp_path / "backend", "app.settings", {"APP_DB_ENGINE": engine}
        )

    (profile,) = read()
    assert profile["variable"] == "APP_PLUGINS_ENABLED"
    assert profile["scope"] == "native-only" and profile["parity"] == "unverified"
    assert not read("postgresql")
    ci.write_text(
        ci.read_text()
        + "      - run: python -m pytest\n        env: {APP_PLUGINS_ENABLED: false}\n"
    )
    assert not read()


def test_yarn_tarball_has_two_independent_lock_bindings_and_no_foreign_fallback():
    raw = b"example archive"
    old = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
    integrity = base64.b64encode(hashlib.sha512(raw).digest()).decode()
    data = f"""# THIS IS AN AUTOGENERATED FILE.
# yarn lockfile v1

"@org/unit@1":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@org/unit/-/unit-1.0.0.tgz#{old}"
  integrity sha512-{integrity}
""".encode()
    (entry,) = classic_yarn.sources(data).values()
    assert classic_yarn.verify(entry, raw)
    assert not classic_yarn.verify(entry, b"other")
    assert not classic_yarn.verify((*entry[:-1], "0" * 40), raw)
    for wrong in [
        b"registry.example.test",
        b"user@registry.yarnpkg.com",
        b"registry.npmjs.org:8080",
    ]:
        with pytest.raises(ValueError):
            classic_yarn.sources(data.replace(b"registry.yarnpkg.com", wrong))


def test_pnpm_respects_explicit_manifest_and_conflicting_ci_is_not_a_pin(tmp_path):
    s = """jobs:
  web:
    steps:
      - uses: pnpm/action-setup@v5
        with: {version: "^12.0.0"}
      - uses: actions/setup-node@v6
        with: {node-version: 26}
      - run: pnpm install
"""
    put(tmp_path, ".github/workflows/js.yml", s)
    manager, source = node_tools.selected(tmp_path, {})
    assert manager == "pnpm@12.31.0" and source["constraint"] == "^12.0.0"
    assert node_tools.selected(tmp_path, {"packageManager": "pnpm@9.12.1"}) == (
        "pnpm@9.12.1",
        None,
    )
    put(tmp_path, ".github/workflows/js2.yml", s.replace("^12.0.0", "10.15.0"))
    assert not node_tools.ci(tmp_path)
    assert node_tools.npm_pin({"engines": {"npm": "11.2.4"}}) == "npm@11.2.4"
    assert not node_tools.npm_pin({"engines": {"npm": "^11.2.4"}})


def test_local_precompiler_must_have_matching_ci_order_workdir_and_dependency(tmp_path):
    def pkg(command, dep=True):
        put(
            tmp_path,
            "ui/package.json",
            json.dumps(
                dict(
                    scripts={"translate": command, "build": "vite build"},
                    devDependencies={"@lingui/cli": "6"} if dep else {},
                )
            ),
        )

    pkg("lingui compile --typescript")
    ci = put(
        tmp_path,
        ".github/workflows/static.yml",
        "- run: cd other && npm run translate && npm run build",
    )
    assert not build_steps.sequence(tmp_path, "ui")
    ci.write_text(ci.read_text().replace("other", "ui"))
    assert build_steps.sequence(tmp_path, "ui")[0]["command"] == [
        "./node_modules/.bin/lingui",
        "compile",
        "--typescript",
    ]
    pkg("lingui compile && other")
    assert not build_steps.sequence(tmp_path, "ui")
    pkg("lingui compile", False)
    assert not build_steps.sequence(tmp_path, "ui")


def test_static_staging_checks_byte_identity_and_unpublished_files(tmp_path):
    root = tmp_path / "app"
    target = tmp_path / "served"
    settings = put(root, "settings.py", "STATIC_URL='/shop/static/'\n")
    assert static_delivery.static_prefix(settings) == "/shop/static/"
    settings.write_text("STATIC_URL='/static/'\nSTATIC_URL='/other/static/'\n")
    assert not static_delivery.static_prefix(settings)
    dest = "app/static/release"
    files = []
    for key, raw in (
        (".vite/manifest.json", b'{"app":{"file":"index.js","isEntry":true}}'),
        ("index.js", b"void 0"),
        ("key.txt", b"private"),
        (".hidden.css", b"ignored"),
    ):
        name = dest + "/" + key
        put(root, name, raw)
        files.append(
            dict(path=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        )
    build = dict(output=dest, vite=dict(destination=dest), files=files)
    (item,) = static_delivery.collect(root, build, "/shop/static/", target)
    assert item["entry"] and item["url"] == "/shop/static/release/index.js"
    assert [x.name for x in target.rglob("*") if x.is_file()] == ["index.js"]
    (root / dest / "index.js").write_bytes(b"void 1")
    with pytest.raises(ValueError, match="不一致"):
        static_delivery.collect(root, build, "/static/", tmp_path / "retry")


def test_console_supports_only_a_unique_ordinary_account_declaration():
    args = {
        name: dict(
            name=name,
            is_array=False,
            is_required=name in ("username", "email"),
            default="ROLE_USER" if name == "role" else None,
        )
        for name in ("username", "email", "role", "password")
    }
    opts = {
        k: dict(
            name="--" + k,
            is_multiple=False,
            accept_value=False,
            is_value_required=False,
            default=False,
        )
        for k in ("no-interaction", "no-ansi")
    }
    row = dict(
        name="app:user:create",
        description="Create a new user",
        hidden=False,
        definition=dict(arguments=args, options=opts),
    )

    def select(*rows):
        return console_identity.select(json.dumps(dict(commands=rows)))

    assert select(row)["default_role"] == "ROLE_USER"
    assert not select(row, row)
    assert not select(dict(row, description="Create an administrator"))
    assert not select(dict(row, hidden=True))
    args["role"]["default"] = "ROLE_ADMIN"
    assert not select(row)


@pytest.mark.parametrize(
    ("residue", "active", "released"),
    [("", False, True), ("id", False, False), ("", True, False), (None, False, False)],
)
def test_empty_deployment_may_yield_worker_to_other_jobs_only_after_independent_check(
    residue, active, released
):
    sb = object.__new__(sandbox.Sandbox)
    sb.origin = None
    sb.services = []
    sb.sessions = {"a": "active"} if active else {}
    sb.prefix = "temporary"
    turn = NS(__aexit__=AsyncMock())
    job = NS(
        sandbox=sb,
        state={"host_slot": {}},
        host_slot=1,
        host_turn=turn,
        thread=AsyncMock(
            return_value=residue, side_effect=ValueError if residue is None else None
        ),
    )
    asyncio.run(workflow.Job.yield_idle_host(job))
    assert bool(turn.__aexit__.await_count) == released
    if released:
        assert (
            job.host_slot is None
            and job.state["host_history"][0]["reason"] == "idle_during_design"
        )


def test_font_delivery_requires_declared_unique_application_and_binary_type(tmp_path):
    root = tmp_path / "checkout"
    module = root / "backend"
    settings = put(
        module,
        "store/settings.py",
        "INSTALLED_APPS=['store.apps.StoreConfig','django.contrib.staticfiles','blog']\n",
    )
    put(module, "store/static/icons/text.woff2", b"not a font")
    put(module, "store/static/icons/main.woff2", b"wOF2example")
    put(module, "store/static/.hidden/file.ttf", b"trueexample")
    put(module, "store/static/redirect.js", b"script")
    put(module, "unused/static/extra.woff2", b"wOF2other")
    (item,) = static_delivery.app_assets(
        root, module, settings, "/static/", tmp_path / "gateway", set()
    )
    assert item["url"] == "/static/icons/main.woff2"
    put(module, "blog/static/icons/main.woff2", b"wOF2other")
    assert not static_delivery.app_assets(
        root, module, settings, "/static/", tmp_path / "conflict", set()
    )


@pytest.mark.parametrize(
    "sequence,expected",
    [
        (["", "yes"], None),
        (["", "", ""], "状态未能确认"),
        (["created 0 false", "yes"], None),
        (["exited 137 true"], "内存不足"),
        (["exited 1 false"], "退出码 1"),
        (["exited 137 false"], "退出码 137"),
    ],
)
def test_startup_probe_unknown_is_not_an_exit(monkeypatch, sequence, expected):
    from yanzhen.acceptanything import sandbox

    items = iter(sequence)
    monkeypatch.setattr(sandbox, "call", lambda *args, **kwargs: next(items))
    monkeypatch.setattr(sandbox.time, "sleep", lambda _: None)
    info = {}
    if expected:
        with pytest.raises(ValueError, match=expected):
            sandbox.startup_status({"backend": "owned"}, "backend", info)
    else:
        sandbox.startup_status({"backend": "owned"}, "backend", info)
    assert len(info["startup_probes"]) == len(sequence) - (expected is None)


def test_only_declared_binary_assets_are_mapped(tmp_path):
    root = tmp_path / "source"
    module = root / "src"
    settings = put(
        module,
        "store/settings.py",
        "INSTALLED_APPS=['store.apps.StoreConfig','django.contrib.staticfiles', lookup('other')]\n",
    )
    image = b"\x89PNG\r\n\x1a\n" + b"example"
    put(module, "store/static/img/main.png", image)
    put(module, "store/static/img/unverified.png", b"not a PNG")
    put(module, "store/static/img/active.svg", b"<svg/>")
    put(module, "other/static/bin.png", image)
    (r,) = static_delivery.app_assets(
        root, module, settings, "/static/", tmp_path / "assets", set()
    )
    assert (tmp_path / "assets" / r["url"][1:]).read_bytes() == image and r[
        "url"
    ] == "/static/img/main.png"
    assert not static_delivery.app_assets(
        root, module, settings, "/static/", tmp_path / "assets", {r["url"]}
    )


def test_directory_objects_restore_only_reachable_commit_metadata(
    tmp_path, monkeypatch
):
    import subprocess
    from yanzhen.acceptanything import revision, remote

    incoming = tmp_path / "original"
    incoming.mkdir()

    def git(*args, cwd=incoming):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=cwd,
        ).strip()

    git("init", "--quiet", "--template=")
    raw = b"deliberately absent payload"
    put(incoming, "dir/subdir/file.txt", raw)
    put(incoming, "dir/other/file.txt", raw)
    git("add", "dir")
    git("commit", "--quiet", "-m", "A new commit")
    sha = git("rev-parse", "HEAD").decode()
    timestamp = int(git("show", "-s", "--format=%ct"))
    data = dict(commit=sha, committed_at=timestamp, anonymous=True)

    def read(kind):
        return remote._git(["cat-file", kind, "HEAD"], cwd=incoming, binary=True)

    payload, tree = read("commit"), read("tree")
    ids = sorted(
        set(git("ls-tree", "-rd", "--format=%(objectname)", "HEAD").splitlines())
    )
    batch = remote._git(
        ["cat-file", "--batch"], cwd=incoming, object_ids=ids, binary=True
    )
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.setattr(revision, "folder", lambda _: private)
    project = dict(id="snap", provenance=data)
    with pytest.raises(ValueError):
        revision.capture(project, dict(data, anonymous=False), payload, tree, batch)
    with pytest.raises(ValueError):
        revision.capture(project, data, payload, tree, batch[:-7])
    with pytest.raises(ValueError):
        revision.capture(project, data, payload, tree + b"bad", batch)
    with pytest.raises(ValueError):
        revision.capture(project, data, payload, tree, batch + batch)
    project["revision"] = revision.capture(project, data, payload, tree, batch)
    scratch = tmp_path / "restore"
    put(scratch, "dir/subdir/readme", "test")
    revision.restore(project, scratch)
    assert not (scratch / ".git/config").exists()
    assert (
        git("show", "-s", "--format=%ct", cwd=scratch / "dir/subdir")
        == str(timestamp).encode()
    )
    assert git("rev-parse", "HEAD", cwd=scratch) == sha.encode()
    assert not list((scratch / ".git").rglob("*.pack"))
    assert len(list((scratch / ".git/objects").glob("*/*"))) == len(ids) + 2
    assert all(raw not in p.read_bytes() for p in private.iterdir())
    with pytest.raises(ValueError):
        revision.restore(project, scratch)
    put(private, "directories", batch + b"changed")
    scratch = tmp_path / "corrupted"
    scratch.mkdir()
    with pytest.raises(ValueError):
        revision.restore(project, scratch)
    assert not (scratch / ".git").exists()


@pytest.mark.parametrize("wrong", [None, "nonce", "job", "image", "id", "name"])
def test_launch_receipt_timeout_can_only_reattach_to_own_process(monkeypatch, wrong):
    import subprocess
    from yanzhen.acceptanything import launch

    monkeypatch.setattr(launch.time, "sleep", lambda _: None)
    sb = NS(prefix="job-one", pending_launches=[], info={})
    cid = "c" * 64
    nonce = "a" * 32
    image = "sha256:" + "4" * 64
    start = []

    def call(*args, **kw):
        if args[0] == "start":
            start.append(args)
            raise ValueError("delayed") from subprocess.TimeoutExpired("docker", 1)
        assert args[:2] == ("container", "inspect")
        fields = dict(
            id=cid,
            name="/sandbox",
            job=sb.prefix,
            nonce=nonce,
            image=image,
            status="running",
        )
        if wrong:
            fields[wrong] = "b" * 64
        return "|".join(fields.values())

    if wrong:
        with pytest.raises(ValueError):
            launch.launch(sb, cid, nonce, "sandbox", image, call)
    else:
        launch.launch(sb, cid, nonce, "sandbox", image, call)
    assert len(start) == 1
    assert sb.info["launch_history"][0]["outcome"] == (
        "unknown" if wrong else "recovered"
    )


def test_unknown_creation_receipt_not_replayed_or_cleaned_up_by_name(monkeypatch):
    import subprocess
    from yanzhen.acceptanything import launch

    monkeypatch.setattr(launch.time, "sleep", lambda _: None)
    sb = NS(prefix="job", pending_launches=[], info={})
    calls = []
    state = [""]

    def call(*args, **kw):
        calls.append(args)
        if args[0] == "create":
            raise ValueError("timeout") from subprocess.TimeoutExpired("docker", 4)
        return state[0] if args[0] == "container" else "ok"

    with pytest.raises(ValueError):
        launch.acquire(sb, "container", "sandbox", "image", (), call)
    assert len(sb.pending_launches) == 1 and sum(v[0] == "create" for v in calls) == 1
    assert launch.reconcile(sb, call) == ["sandbox"]
    cid = "e" * 64
    state[0] = cid + "|/sandbox|job|unrelated|image|created"
    assert launch.reconcile(sb, call) == ["sandbox"]
    assert not any(v[0] == "rm" for v in calls)
    state[0] = state[0].replace("unrelated", sb.pending_launches[0]["nonce"])
    assert launch.reconcile(sb, call) == []
    assert calls[-1] == ("rm", "-fv", cid)
    assert sb.pending_launches == []
    receipt = sb.info["launch_history"][0]
    assert receipt["outcome"] == "unknown" and receipt["cleanup"] == "removed"


def test_migrations_never_contribute_to_test_totals_or_invent_progress(monkeypatch):
    valid = dict(
        completed=3,
        events=dict(passed=2, failed=1),
        migrations=56,
        active="e" * 64,
        phase="call",
    )

    def measure(report):
        result = NS(returncode=0, stdout=json.dumps(report).encode())
        monkeypatch.setattr(native_progress, "docker", lambda *a, **kw: result)
        return native_progress.milestone("temporary")

    assert measure(valid) == valid
    for change in (
        dict(phase=None),
        dict(completed=4),
        dict(migrations=True),
        dict(events=dict(done=3)),
        dict(migrations=-3),
        dict(active="attempts"),
        dict(unknown="done"),
        dict(active="c" * 1200),
    ):
        assert measure(dict(valid, **change)) is None


@pytest.mark.parametrize("code", [False, True, -1, 1, None, "0"])
def test_unknown_prerequisite_never_passes(code):
    from yanzhen.acceptanything.native import preparation_succeeded

    assert not preparation_succeeded({"exit_code": code})
    assert not preparation_succeeded(
        {"exit_code": 0, "record": {"observed_directory": False}}
    )
    assert preparation_succeeded({"exit_code": 0})


def test_go_build_wait_uses_idle_limit_not_poll_interval(monkeypatch):
    from types import SimpleNamespace
    class Process:
        returncode=None
        def __init__(self,*args,stdout,**kwargs):
            stdout.write(b'{"Action":"pass","Package":"p","Test":"TestOne"}\n')
            stdout.flush()
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def poll(self):return self.returncode
        def wait(self,timeout=None):
            if self.returncode is None:raise native_progress.subprocess.TimeoutExpired("poll",timeout)
        def kill(self):self.returncode=-9
    ticks=iter([0,12,23,34,198,210,211])
    samples=iter([13,14,11,14])
    monkeypatch.setattr(native_progress.subprocess,"Popen",Process)
    monkeypatch.setattr(native_progress,"time",SimpleNamespace(monotonic=lambda:next(ticks)))
    monkeypatch.setattr(native_progress,"go_compile_units",lambda _:next(samples))
    monkeypatch.setattr(native_progress,"docker",lambda *a,**kw: None)
    with pytest.raises(ValueError) as err:
        native_progress.go_execute("go",[],[],"image",idle=120,interval=5)
    cause=err.value.__cause__
    assert cause.timeout==120 and cause.completed_tests==1
    assert cause.elapsed==210 and cause.partial=={"terminal_events":1,"compile_units":14}
