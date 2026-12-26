"""Generic restoration, incomplete execution, and provenance checks; no remote services."""

import base64
import hashlib
import io
import json
from pathlib import Path
import runpy
import stat
from types import SimpleNamespace
import zipfile

import pytest
import yaml

from yanzhen.acceptanything import (
    bootstrap,
    composer,
    native,
    pnpm,
    runtime,
    service_bindings as bind,
)
from yanzhen.acceptanything.runtime_observation import compare
from yanzhen.verifyagent import source_runner

REF = "a" * 40
SHA = "sha512-" + base64.b64encode(hashlib.sha512(b"test").digest()).decode()
review = runpy.run_path(
    str(
        Path(__file__).resolve().parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
)


def php(root, spec=None, **pkg):
    (root / "composer.json").write_text(
        json.dumps(spec or {"require": {"php": "~8.4.1"}})
    )
    dist = dict(
        type="zip", reference=REF, url="https://api.github.com/repos/a/b/zipball/" + REF
    )
    p = {"name": "a/b", "dist": dist, "source": {"reference": REF}, **pkg}
    (root / "composer.lock").write_text(
        json.dumps({"content-hash": "b" * 32, "packages": [p]})
    )


def test_php_vendor_selection(tmp_path):
    php(tmp_path)
    vendor, series, packs = composer.inspect(tmp_path)
    assert (vendor, series) == ("vendor", "84")
    assert packs["a/b"][1] == "https://codeload.github.com/a/b/legacy.zip/" + REF
    php(tmp_path, {"config": {"vendor-dir": "lib/vendor"}})
    assert composer.inspect(tmp_path)[0] == "lib/vendor"
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/vendor").symlink_to(tmp_path / "missing")
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)
    php(tmp_path, {"config": {"vendor-dir": "../lib"}})
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)


@pytest.mark.parametrize(
    "patch",
    [
        {"type": "composer-plugin"},
        {"target-dir": "outside"},
        {"source": {"reference": "b" * 40}},
        {"dist": {"type": "zip", "reference": REF, "url": "https://example.org/a.zip"}},
        {
            "dist": {
                "type": "zip",
                "reference": REF,
                "url": "https://api.github.com/repos/a/b/zipball/main",
            }
        },
        {"spec": {"config": {"platform": {"php": "8.0"}}}},
        {"spec": {"repositories": [{"type": "path", "url": "other"}]}},
    ],
)
def test_wrong_composer_sources(tmp_path, patch):
    php(tmp_path, **patch)
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)


def release(path="a/vendor.php", mode=stat.S_IFREG):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as a:
        a.comment = REF.encode()
        info = zipfile.ZipInfo(path)
        info.external_attr = (mode | 0o644) << 16
        a.writestr(info, b"fixture")
    return stream.getvalue()


def test_release_identity():
    data = release()
    composer.validate_archive(
        data, REF, hashlib.sha1(data, usedforsecurity=False).hexdigest()
    )
    with pytest.raises(ValueError):
        composer.validate_archive(data, "b" * 40)
    with pytest.raises(ValueError):
        composer.validate_archive(data, REF, "b" * 40)
    for data in (
        release("/file"),
        release("a/../file"),
        release("x", stat.S_IFLNK),
        release("a\\b"),
    ):
        with pytest.raises(ValueError):
            composer.validate_archive(data, REF)


def test_doc_only_sample(tmp_path):
    (tmp_path / "config-dist.php").write_text("example")
    doc = tmp_path / "INSTALL.md"
    for s in (
        "",
        "config-dist.php is optional",
        "cp ../config-dist.php config.php",
        "cp config-dist.php other.php",
    ):
        doc.write_text(s)
        assert composer.sample_copy(tmp_path) is None
    doc.write_text("Install\n- Copy config-dist.php to config.php")
    assert composer.sample_copy(tmp_path) == dict(
        source="config-dist.php",
        destination="config.php",
        line=2,
        document="INSTALL.md",
    )
    assert not (tmp_path / "config.php").exists()
    (tmp_path / "config.php").write_text("old")
    assert not composer.sample_copy(tmp_path)
    assert (tmp_path / "config.php").read_text() == "old"


def mock_sb():
    s = SimpleNamespace(
        info={"services": []}, services={}, fixture=None, secret="generated"
    )
    s.infrastructure = lambda provider, dep: s.services.update({provider: dep})
    return s


def project(root):
    (root / "go.mod").write_text(
        "module localhost/app\nrequire github.com/jackc/pgx/v5 v5.2.0\n"
    )
    d = root / ".devcontainer"
    d.mkdir()
    keys = [
        "DATABASE_URL",
        "ADMIN_USERNAME",
        "CREATE_ADMIN",
        "ADMIN_PASSWORD",
        "RUN_MIGRATIONS",
    ]
    app = {"environment": {k: "private_value" for k in keys}}
    (d / "compose.yml").write_text(
        yaml.safe_dump(
            {"services": {"app": app, "db": {"image": "postgres:16-alpine"}}}
        )
    )
    (root / "main.go").write_text(
        'package main // import "localhost/app"\nfunc main() {\n'
        + "".join('v:=os.Getenv("' + k + '")\n' for k in keys)
        + "}\n"
    )


def test_role_from_matching_provisioner(tmp_path):
    project(tmp_path)
    s = mock_sb()
    env = bind.go_database(s, tmp_path)
    assert env["CREATE_ADMIN"] == env["RUN_MIGRATIONS"] == "1"
    assert env["DATABASE_URL"].endswith("@db:5432/test?sslmode=disable")
    assert "private_value" not in str(env)
    assert not any(
        x in str(s.info)
        for x in [
            s.secret,
            env["ADMIN_PASSWORD"],
            env["ADMIN_USERNAME"],
            "private_value",
        ]
    )
    assert s.services == {"db": ("postgres", "16-alpine")}
    assert runtime.go_program(tmp_path)
    d = tmp_path / "packaging/docker/ci"
    d.mkdir(parents=True)
    recipe = d / "Dockerfile"
    recipe.write_text("EXPOSE 7099/tcp\nENV BIND_ADDR=127.0.0.1:7099")
    assert runtime.port_hints(tmp_path) == [7099]
    assert bind.listener([recipe], 7099) == {"BIND_ADDR": "0.0.0.0:7099"}
    assert not bind.listener([recipe], 1234)
    (tmp_path / "Containerfile").write_text("EXPOSE 7100")
    assert runtime.port_hints(tmp_path) == [7099, 7100]


@pytest.mark.parametrize(
    "fault",
    ["driver", "test-only", "ambiguous_url", "multi", "floating", "declared_twice"],
)
def test_no_guessing_database(fault, tmp_path):
    project(tmp_path)
    d = tmp_path / ".devcontainer/compose.yml"
    s = mock_sb()
    if fault == "driver":
        (tmp_path / "go.mod").write_text("")
    if fault == "test-only":
        (tmp_path / "main.go").rename(tmp_path / "main_test.go")
    if fault == "ambiguous_url":
        (tmp_path / "db.go").write_text('d:=os.Getenv("POSTGRES_URL")')
    if fault == "multi":
        d.write_text(d.read_text() + "  more:\n    image: postgres:14\n")
    if fault == "floating":
        d.write_text(d.read_text().replace("16-alpine", "latest"))
    if fault == "declared_twice":
        s.info["services"] = [dict(name=x, requested="postgres:14") for x in ("a", "b")]
    assert not bind.go_database(s, tmp_path)
    assert not s.services and s.fixture is None


@pytest.mark.parametrize(
    "path,labels,expected",
    [
        ("/", ["Log in"], True),
        ("/auth/login", ["Continue"], True),
        ("/setup", ["Log in"], False),
        ("/signup", ["Register"], False),
        ("/login", ["Create Account"], False),
        ("/login", ["one", "two"], False),
        ("/", ["Next"], False),
        ("/logout", ["Sign in"], False),
    ],
)
def test_explicit_login(path, labels, expected):
    assert bootstrap.root_sign_in(path, labels) is expected


def pnpm_file():
    pkg = dict(devEngines=dict(packageManager=dict(name="pnpm", version="11.1.2")))
    base = {
        "lockfileVersion": "9.0",
        "importers": {".": {}},
        "packages": {"pnpm@11.1.2": {"resolution": {"integrity": SHA}}},
    }
    first = {
        **base,
        "importers": {
            ".": {
                "packageManagerDependencies": {
                    "pnpm": {"version": "11.1.2", "specifier": "11.1.2"}
                }
            }
        },
    }
    return yaml.safe_dump_all([first, base]).encode(), pkg


def test_manager_replay():
    data, pkg = pnpm_file()
    assert pnpm.load(data, pkg)["importers"] == {".": {}}
    with pytest.raises(ValueError):
        pnpm.manager(dict(pkg, packageManager="pnpm@9.2.0"))
    for bad in (
        data.replace(b"11.1.2", b"11.0.0"),
        data.replace(SHA.encode(), b"sha512-abc"),
        data.replace(b"integrity:", b"tarball:"),
        data.replace(b"pnpm@11.1.2", b"url"),
        data + b"\n---\n",
        data + b"\nextra: &one x\n",
    ):
        with pytest.raises(ValueError):
            pnpm.load(bad, pkg)


def test_workspace_restore_and_patch(tmp_path):
    child = tmp_path / "app/lib"
    child.mkdir(parents=True)
    (child / "package.json").write_text('{"name":"lib"}')
    spec = {"dependencies": {"lib": "workspace:*", "x": "npm:y@2.3.4"}}
    ws = {"packages": ["app/*"], "patchedDependencies": {"x@1.0.0": "patches/x.patch"}}
    (tmp_path / "patches").mkdir()
    dep = dict(specifier="workspace:*", version="link:app/lib")
    alias = dict(specifier="npm:y@2.3.4", version="y@2.3.4")
    lock = {
        "importers": {".": {"dependencies": {"lib": dep, "x": alias}}, "app/lib": {}}
    }

    def patch(b):
        (tmp_path / "patches/x.patch").write_bytes(b)
        lock["patchedDependencies"] = {"x@1.0.0": hashlib.sha256(b).hexdigest()}

    def apply():
        return pnpm.assemble(
            tmp_path,
            ws,
            lock,
            {"package.json": json.dumps(spec).encode(), "pnpm-lock.yaml": b"lock"},
            spec,
        )

    patch(b"diff --git a/file b/file\n--- a/file\n+++ b/file\n")
    assert "app/lib/package.json" in apply()[1]
    dep["version"] = "link:app/bad"
    with pytest.raises(ValueError):
        apply()
    dep["version"] = "link:app/lib"
    alias["specifier"] = "npm:z@2.3.4"
    with pytest.raises(ValueError):
        apply()
    alias["specifier"] = "npm:y@2.3.4"
    (tmp_path / "patches/x.patch").write_bytes(b"changed")
    with pytest.raises(ValueError):
        apply()
    patch(b"diff --git a/../x b/x\n")
    with pytest.raises(ValueError):
        apply()
    for path in ("../sibling", "./", "vendor/ui", "/root", "abc//def"):
        assert not pnpm.safe_member(path)


def test_measure_kill_only_from_delta():
    before = dict(oom=4, oom_kill=1)
    assert compare(before, before)["oom_kill_delta"] == 0
    assert compare(before, dict(before, oom_kill=2))["oom_kill_delta"] == 1
    for v in (None, {}, dict(oom_kill=0, oom=4), dict(oom_kill=True, oom=4)):
        assert compare(before, v)["state"] == "unavailable"


def test_anonymous_volume_lifetime(monkeypatch, tmp_path):
    calls = []

    def docker(*args, **kw):
        calls.append(args)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(source_runner, "docker", docker)
    with source_runner.workspace(
        tmp_path, "img", compile_tools=True, node_compile=True, large_build=True
    ) as cid:
        assert "--memory=5000m" in calls[0]
        assert "type=volume,destination=/tmp" in calls[0] and "--tmpfs" not in calls[0]
        assert "--network=none" in calls[0] and "--read-only" in calls[0]
    assert calls[-1] == ("rm", "-f", "-v", cid)


def test_partial_jest():
    doc = dict(
        testResults=[
            dict(
                status="passed",
                name="ok",
                assertionResults=[dict(fullName="works", status="passed")],
            ),
            dict(
                status="failed",
                name="bad",
                message="Cannot find module SECRET",
                assertionResults=[],
            ),
        ],
        numPassedTests=1,
        numTotalTests=1,
        numFailedTests=0,
        numRuntimeErrorTestSuites=1,
        success=False,
    )
    rep = native.jest_report(json.dumps(doc))
    assert len(rep["tests"]) == 1 and not rep["complete"] and "SECRET" not in str(rep)
    assert rep["jest_suites"]["issues"][0]["reason"] == "module_resolution"
    review["verify_jest_suites"](rep)
    rep["complete"] = True
    with pytest.raises(ValueError):
        review["verify_jest_suites"](rep)
    with pytest.raises(ValueError):
        native.jest_report(json.dumps(dict(doc, numTotalTests=2)))
    with pytest.raises(ValueError):
        native.jest_report(json.dumps(dict(doc, numTotalTestSuites=3)))
    clear = dict(
        doc,
        numRuntimeErrorTestSuites=0,
        success=True,
        testResults=doc["testResults"][:1],
    )
    assert native.jest_report(json.dumps(clear))["complete"]


def test_member_order_and_isolation():
    def pack(name, *deps):
        return json.dumps(
            dict(
                name=name,
                scripts=dict(build="compile"),
                dependencies={k: "workspace:*" for k in deps},
            )
        ).encode()

    f = {
        "a/package.json": pack("a", "b", "d"),
        "b/package.json": pack("b", "c"),
        "c/package.json": pack("c"),
        "d/package.json": pack("d", "c"),
        "unused/package.json": pack("unused"),
    }
    assert pnpm.build_order(f, "a") == ["c", "b", "d"]
    f["c/package.json"] = pack("c", "a")
    with pytest.raises(ValueError, match="循环"):
        pnpm.build_order(f, "a")


def test_detect_oom_contradiction():
    r = dict(
        resources=compare(dict(oom_kill=4), dict(oom_kill=6)),
        complete=False,
        tests=[dict(status="error")],
    )
    review["verify_resource_events"](r)
    with pytest.raises(ValueError):
        review["verify_resource_events"](dict(r, complete=True))
    r["resources"]["oom_kill_delta"] = 0
    with pytest.raises(ValueError):
        review["verify_resource_events"](r)


def test_preserve_version_wildcard():
    assert runtime.diagnostic(
        b"No matching distribution found for mypkg==2.3.*"
    ).endswith("mypkg==2.3.*")


def test_php_resolution_profile_needs_exact_lock_and_real_runtime(tmp_path):
    profile = {"php": "8.3.12"}
    php(tmp_path, {"config": {"platform": profile}, "require": {"php": ">=8.3"}})
    lock = tmp_path / "composer.lock"
    with pytest.raises(ValueError, match="平台版本"):
        composer.inspect(tmp_path)
    data = json.loads(lock.read_text())
    data["platform-overrides"] = profile
    lock.write_text(json.dumps(data))
    assert composer.inspect(tmp_path)[:2] == ("vendor", "85")
    for override in ({"php": "8.3.11"}, {"ext-curl": False, "php": "8.3.12"}):
        data["platform-overrides"] = override
        lock.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            composer.inspect(tmp_path)


def test_php_alternatives_use_runtime_bounds_not_simulated_version(tmp_path):
    php(tmp_path, {"require": {"php": ">=8.2"}}, require={"php": ">=7.4 <8.4"})
    opts = composer.runtimes(tmp_path)
    assert [o["series"] for o in opts] == ["83"]
    assert opts[0]["default"] == "85"
    with pytest.raises(ValueError, match="未核实"):
        composer.replay(tmp_path, [], runtime={**opts[0], "series": "82"})
    php(tmp_path, {"require": {"php": ">=8.4"}}, require={"php": ">=7.4 <8.4"})
    assert composer.runtimes(tmp_path) == []


def test_only_imported_development_declarations(tmp_path):
    from yanzhen.acceptanything.environments import django_deps

    (tmp_path / "pyproject.toml").write_text("""[project]
dependencies = ["Django>=4", "pillow==11"]
[dependency-groups]
dev = ["mock-data==1.1", "formatter==2", "local==1", "pillow==8", "remote @ https://example.org/archive.zip"]
""")
    (tmp_path / "sample.py").write_text(
        "from mock_data import Sample\nimport local, pillow, remote\n# import formatter"
    )
    (tmp_path / "local.py").touch()
    manifest = django_deps(tmp_path, runtime=True).decode()
    assert "mock-data==1.1" in manifest and "pillow==11" in manifest
    assert all(
        s not in manifest for s in ("local==", "pillow==8", "formatter", "remote")
    )


def test_public_byline_alone_never_proves_identity():
    member = dict(signals=["account"], sign_in=False)
    anon = dict(signals=["account"], sign_in=True)
    bootstrap.separate_public_account(member, anon)
    assert member["signals"] == anon["signals"] == ["account"]
    member["signals"].extend(["logout", "logout-button"])
    bootstrap.separate_public_account(member, anon)
    assert not anon["signals"] and member["signals"] == ["logout", "logout-button"]
    assert member["shared_signals"] == anon["shared_signals"] == ["account"]


def test_login_with_no_continuation_preferred_only_if_other_fields_identical():
    def form(path, token="a"):
        return (
            "http://127.0.0.1:1200/login",
            [["next", "hidden", path], ["token", "hidden", token]],
            ["account", "password"],
        )

    select = bootstrap.equivalent_logins
    assert select([form("http://127.0.0.1:1200/home"), form("")]) == 1
    assert select([form("//somewhere.invalid"), form("")]) is None
    assert select([form("/", token="different"), form("")]) is None
    assert select([form("/path"), None]) is None


def test_database_scope_and_teardown_on_exception(tmp_path, monkeypatch):
    from yanzhen.acceptanything import native_services as n, sandbox

    events = []

    class Sb:
        def __init__(self, *args):
            self.networks = ["f" * 64]
            self.info = {
                "services": [dict(provider="postgres:16", image="database-image")]
            }
            self.secret = "fake"

        def network(self, internal):
            assert internal
            return "private"

        def infrastructure(self, name, provider):
            events.append((name, provider[0]))
            # Match Sandbox.infrastructure's successful database query receipt.
            self.info["services"][-1]["probe"] = dict(
                method="database-query", state="ready", attempts=1, timeouts=0, duration_ms=5
            )

        def close(self):
            events.append("closed")
            return []

    monkeypatch.setattr(sandbox, "Sandbox", Sb)
    monkeypatch.setattr(sandbox, "call", lambda *a: "true")
    monkeypatch.setattr(n, "django_postgres", lambda *a: True)
    with pytest.raises(RuntimeError):
        with n.isolated_database({"django_settings": "module"}, tmp_path, True) as db:
            assert db["evidence"]["network"] == "internal" and "fake" not in str(
                db["evidence"]
            )
            assert db["evidence"]["probe"]["state"] == "ready"
            raise RuntimeError("worker failure")
    assert events == [("database", "postgres"), "closed"]


def test_staged_assets_are_hash_bound_never_overwrite(tmp_path):
    from yanzhen.acceptanything.native_services import copy_assets

    root = tmp_path / "app"
    dest = tmp_path / "native"
    (root / "static").mkdir(parents=True)
    (root / "static/a.jpg").write_bytes(b"file")
    asset = dict(path="static/a.jpg", sha256=hashlib.sha256(b"file").hexdigest())
    rows = [dict(state="ready", files=[asset])]
    assert copy_assets(root, rows, dest) == [asset]
    (root / "static/a.jpg").write_bytes(b"changed")
    assert not copy_assets(root, rows, dest)
    assert (dest / "static/a.jpg").read_bytes() == b"file"
    with pytest.raises(ValueError):
        copy_assets(root, rows, tmp_path / "other")


def test_ci_requires_bound_name_and_consistent_test_settings(tmp_path):
    from yanzhen.acceptanything.configuration import django_ci_flags

    app = tmp_path
    mod = app / "settings.py"
    mod.write_text("import os\nDEBUG=os.getenv('SITE_DEBUG',False)")
    workflows = app / ".github/workflows"
    workflows.mkdir(parents=True)
    a = workflows / "suite.yml"
    a.write_text(
        "jobs:\n  smoke:\n    steps:\n      - run: py.test --cov\n        env:\n          SITE_DEBUG: 'True'\n          OTHER: never-read"
    )
    flag = django_ci_flags(app, "settings")
    assert (
        flag["variable"] == "SITE_DEBUG"
        and flag["value"] == "True"
        and "never-read" not in str(flag)
    )
    b = workflows / "conflict.yml"
    b.write_text(a.read_text().replace("True", "False"))
    assert not django_ci_flags(app, "settings")
    b.unlink()
    mod.write_text("DEBUG=False")
    assert not django_ci_flags(app, "settings")


def test_requirements_plugins_are_explicit_and_exclude_arbitrary_modules(tmp_path):
    from yanzhen.acceptanything.native import fixture_plugins

    (tmp_path / "requirements.txt").write_text(
        "pytest-mock==3.14.1\npytest==8.2.0\npytest-unknown==2.3.0\n"
    )
    assert fixture_plugins(tmp_path) == ["pytest_mock"]


def test_local_asset_target_requires_both_ci_and_documentation(tmp_path):
    from yanzhen.acceptanything.environments import declared_asset_build

    (tmp_path / "manage.py").write_text(
        "from django.core.management import execute_from_command_line\nos.environ.setdefault('DJANGO_SETTINGS_MODULE','pkg.settings')"
    )
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/settings.py").write_text("DEBUG=os.getenv('DEBUG')")
    (tmp_path / "package.json").write_text(
        '{"scripts":{"build":"normal","build:dev":"dev"}}'
    )
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(
        "jobs:\n  suite:\n    steps:\n      - run: pytest\n        env:\n          DEBUG: '1'"
    )
    assert declared_asset_build(tmp_path) == "build"
    (tmp_path / "README.md").write_text("Use `npm run build:dev`.")
    assert declared_asset_build(tmp_path) == "build:dev"


def test_shell_launch_failure_preserves_uncertainty_and_omits_log_text():
    text = b"sh: 1: custom-build-helper: not found\n"
    diagnostic = native.build_issue(text, 127, {})
    assert "构建命令未找到" in diagnostic and "custom" not in diagnostic
    assert "待核对" in native.build_issue(b"", 127, {})
    assert "待核对" in native.build_issue(text, 126, {})
    assert "内存不足" in native.build_issue(text, 127, {"oom_kill_delta": 1})
    assert "构建命令未找到" not in native.build_issue(text, 1, {})
