"""Native offline SQLite declarations, independent evidence and fail-fast handling."""

import json
import runpy
import shutil
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import (
    composer,
    environments,
    native,
    native_evidence,
    php_runtime,
    runtime_observation,
)
from yanzhen.acceptanything import laravel_tests as suite

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
review = verify["verify_php_receipt"]
IMAGE = "sha256:" + "1" * 64
MOUNT = f"{IMAGE} none true false tmpfs\n"
XML = """<phpunit bootstrap="vendor/autoload.php" stopOnFailure="true">
 <php>
  <env name="APP_ENV" value="testing"/>
  <env name="DB_CONNECTION" value="sqlite"/>
  <env name="DB_DATABASE" value=""/>
 </php>
 <testsuites><testsuite name="sample"><directory suffix="Test.php">./tests/Feature</directory></testsuite></testsuites>
</phpunit>"""
CONFIG = """<?php
return [
    'default' => fallback(env('DB_CONNECTION'), 'mysql'),
    'connections' => [
        'sqlite' => [
            'driver' => 'sqlite',
            'database' => fallback(env('DB_DATABASE'), storage_path('db/data.sqlite')),
        ],
        'mysql' => [
            'driver' => 'mysql',
            'database' => env('DB_DATABASE', 'application'),
        ],
    ],
];"""
TEST = r"""<?php
use Illuminate\Foundation\Testing\RefreshDatabase;
final class UserTest extends TestCase
{
    use RefreshDatabase;
    public function testIndex(): void {}
}
"""
OWNER = "tests/Feature/UserTest.php"
COMMON = ("exec", "-w", "/tmp/project", "worker")


def package(name):
    ref = "a" * 40
    return {
        "name": name,
        "dist": {
            "type": "zip",
            "url": f"https://api.github.com/repos/{name}/zipball/{ref}",
            "reference": ref,
        },
    }


def write(root, name, data):
    dest = root / name
    dest.parent.mkdir(exist_ok=True, parents=True)
    dest.write_text(data)


@pytest.fixture
def project(tmp_path):
    spec = {
        "require": {"laravel/framework": "^12"},
        "require-dev": {"phpunit/phpunit": "^12"},
    }
    lock = {
        "content-hash": "a" * 32,
        "packages": [package("laravel/framework")],
        "packages-dev": [package("phpunit/phpunit")],
    }
    for name, data in {
        "phpunit.xml": XML,
        "config/database.php": CONFIG,
        "composer.json": json.dumps(spec),
        "composer.lock": json.dumps(lock),
        "bootstrap/app.php": "<?php",
        "artisan": "<?php",
        "public/index.php": "<?php",
        "database/migrations/001.php": "<?php",
        OWNER: TEST,
        ".env.example": "APP_KEY=unused\nAPP_ENV=production\nDB_CONNECTION=mysql\nDB_DATABASE=production\n"
        "DB_HOST=private.invalid\nDB_USERNAME=app\nDB_PASSWORD=unused\n",
    }.items():
        write(tmp_path, name, data)
    return tmp_path


def identify(root):
    return suite.identify(root, environments.php_suites(root))


def register(root, monkeypatch):
    suites = environments.php_suites(root)
    project = {
        "runners": {"undetected": None},
        "source_sha256": "a" * 64,
        "id": "f" * 32,
    }
    sb = NS(project=project, info={"dependencies": []}, root=root, issues=[])

    def replay(path, deps, *, framework, development):
        assert framework is True and development is True and path == root
        return IMAGE, "vendor"

    monkeypatch.setattr(composer, "replay", replay)
    assert php_runtime.options(root)[0]["database"] == "mysql"
    assert suite.register(sb, suites) and not sb.issues
    return project, next(iter(suites))


def mock_worker(monkeypatch, source, *, status="passed"):
    calls = []

    @contextmanager
    def workspace(root, image, **opts):
        assert root != source and image == IMAGE and opts["private_network"] is None
        assert opts["compile_tools"] and opts["long_tests"]
        assert not opts.get("loopback") and not opts.get("shared")
        yield "worker"

    def runner(*args, **opts):
        calls.append(args)
        assert opts["check"] is False
        if args[0] == "inspect":
            assert args[-1] == "worker" and ".HostConfig.Tmpfs" in args[2]
            return NS(returncode=0, stdout=MOUNT.encode())
        if "-ec" in args:
            assert args[-3:] == ("php", "-r", suite.SQLITE_PROBE)
            assert "PRAGMA database_list" in args[-1] and "SELECT 1" in args[-1]
            assert (
                "--no-plugins --no-scripts dump-autoload --no-interaction"
                in args[args.index("-ec") + 1]
            )
            assert all(
                token not in str(args)
                for token in (
                    "production",
                    "private.invalid",
                    "migrate:fresh",
                    "db:seed",
                )
            )
            return NS(returncode=0, stdout=suite.SQLITE_READY)
        if "vendor/bin/phpunit" in args:
            assert (
                calls[-2][: args.index("vendor/bin/phpunit")]
                == args[: args.index("vendor/bin/phpunit")]
            )
            assert "--configuration" in args
            return NS(returncode=int(status != "passed"))
        assert "cat /tmp/result.xml" in args[-1]
        outcome = {
            "passed": "",
            "failed": "<failure>Failed asserting that 2 is identical to 1.</failure>",
            "error": "<error>Missing framework</error>",
        }[status]
        xml = f'<testsuite name="suite" tests="1"><testcase name="testIndex">{outcome}</testcase></testsuite>'
        return NS(returncode=0, stdout=xml.encode())

    monkeypatch.setattr(native, "workspace", workspace)
    monkeypatch.setattr(
        native,
        "copy_snapshot",
        lambda p, d: shutil.copytree(source, d, dirs_exist_ok=True),
    )
    monkeypatch.setattr(native, "docker", runner)
    monkeypatch.setattr(native_evidence, "snapshot", lambda p: ({}, None))
    monkeypatch.setattr(runtime_observation, "memory_events", lambda c: None)
    return calls


@pytest.mark.parametrize("memory", [True, False])
@pytest.mark.parametrize("status", ["passed", "failed", "error"])
def test_native_offline_probe_and_fail_fast(project, monkeypatch, memory, status):
    if memory:
        write(project, "phpunit.xml", XML.replace('value=""', 'value=":memory:"'))
        write(
            project,
            "config/database.php",
            CONFIG.replace(
                "fallback(env('DB_DATABASE'), storage_path('db/data.sqlite'))",
                "env('DB_DATABASE', database_path('store.sqlite'))",
            ).replace(
                "'driver' => 'sqlite',", "'driver' => 'sqlite', 'url' => env('DB_URL'),"
            ),
        )
        write(project, OWNER, TEST.replace("RefreshDatabase", "DatabaseMigrations"))
    app = php_runtime.options(project)
    p, key = register(project, monkeypatch)
    profile = p["php_profile"]
    assert profile["database"] == "sqlite" and profile["sqlite"]["source"] == OWNER
    assert profile["sqlite"]["trait"] == (
        "DatabaseMigrations" if memory else "RefreshDatabase"
    )
    assert profile["sqlite"]["storage"] == ("memory" if memory else "tmpfs")
    calls = mock_worker(monkeypatch, project, status=status)
    report = native.execute(p, key)
    assert len(calls) == 4
    assert (
        "DB_DATABASE=:memory:" if memory else "DB_DATABASE=/tmp/yz-phpunit.sqlite"
    ) in calls[2]
    assert "APP_ENV=testing" in calls[2] and "DB_CONNECTION=sqlite" in calls[2]
    assert not any(
        x.startswith(("DB_PASSWORD=", "DB_HOST=", "DB_PORT=", "DB_USERNAME="))
        for x in calls[2]
    )
    assert "APP_KEY=" not in str(report) and "base64:" not in str(report)
    assert report["complete"] is (status == "passed")
    assert report["metrics"]["tests.failed"] == int(status == "failed")
    assert report["tests"][0]["status"] == status
    assert report["preparation"][0]["record"]["schema"] == "suite"
    assert php_runtime.options(project) == app and not (project / ".env").exists()
    for source in (None, project):
        review(p, key, report, source)
        verify["verify_native_signals"](report, p, source)
        if status != "passed":
            with pytest.raises(ValueError):
                review(p, key, {**report, "complete": True}, source)


@pytest.mark.parametrize(
    "name,data",
    [
        ("phpunit.xml", XML.replace("sqlite", "mysql")),
        ("phpunit.xml", XML.replace("testing", "production")),
        ("phpunit.xml", XML.replace('<env name="DB_CONNECTION" value="sqlite"/>', "")),
        ("phpunit.xml", XML.replace('<env name="DB_DATABASE" value=""/>', "")),
        (
            "phpunit.xml",
            XML.replace('name="DB_DATABASE" value=""', 'name="DB_DATABASE"'),
        ),
        (
            "phpunit.xml",
            XML.replace('name="DB_DATABASE"', 'name="DB_DATABASE" verbatim="true"'),
        ),
        ("phpunit.xml", XML.replace('value=""', 'value="db/production.sqlite"')),
        ("phpunit.xml", XML.replace('value=""', 'value="" force="true"')),
        (
            "phpunit.xml",
            XML.replace('env name="DB_DATABASE"', 'server name="DB_DATABASE"'),
        ),
        (
            "phpunit.xml",
            XML.replace("</php>", '<env name="DB_URL" value="remote"/></php>'),
        ),
        (
            "phpunit.xml",
            XML.replace("</php>", '<env name="DB_CONNECTION" value="sqlite"/></php>'),
        ),
        (
            "phpunit.xml",
            XML.replace("</php>", '<env name="APP_CONFIG_CACHE" value="prior"/></php>'),
        ),
        (
            "phpunit.xml",
            XML.replace(
                "</php>", '<ini name="auto_prepend_file" value="other.php"/></php>'
            ),
        ),
        ("phpunit.xml", XML.replace("tests/Feature", "other")),
        (
            "phpunit.xml",
            XML.replace(
                "</testsuite>", "<exclude>./tests/Feature</exclude></testsuite>"
            ),
        ),
        (
            "phpunit.xml",
            XML.replace(
                "</phpunit>",
                '<extensions><bootstrap class="Other"/></extensions></phpunit>',
            ),
        ),
        ("phpunit.xml", XML.replace("stopOnFailure", "stopOnWarning")),
        ("phpunit.xml", XML.replace('suffix="Test.php"', 'suffix="Spec.php"')),
        ("phpunit.xml", XML.replace("vendor/autoload.php", "tests/bootstrap.php")),
        (
            "config/database.php",
            CONFIG.replace("'driver' => 'sqlite'", "'driver' => 'mysql'"),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "'driver' => 'sqlite'", "/*'driver' => 'sqlite'*/ 'driver' => 'pgsql'"
            ),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "'driver' => 'sqlite'", "'driver' => 'sqlite', 'driver' => 'mysql'"
            ),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "'driver' => 'sqlite'", "'driver' => 'sqlite', 'url' => 'remote'"
            ),
        ),
        ("config/database.php", CONFIG.replace("DB_DATABASE", "DATABASE_URL")),
        (
            "config/database.php",
            CONFIG.replace("storage_path('db/data.sqlite')", "':memory:'"),
        ),
        (
            "config/database.php",
            CONFIG.replace("storage_path('db/data.sqlite')", "'/tmp/data.sqlite'"),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "storage_path('db/data.sqlite')", "storage_path('../app.sqlite')"
            ),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "fallback(env('DB_DATABASE'), storage_path('db/data.sqlite'))",
                "env('DB_DATABASE')",
            ),
        ),
        ("config/database.php", CONFIG.replace("DB_CONNECTION", "ACTIVE_CONNECTION")),
        (
            "config/database.php",
            CONFIG.replace("'connections' => [", "'connections' => [], 'archive' => ["),
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "'connections' => [", "'default' => 'mysql', 'connections' => ["
            ),
        ),
        (
            "config/database.php",
            CONFIG.replace("return [", "$unreferenced = [") + "\nreturn [];",
        ),
        (
            "config/database.php",
            CONFIG.replace(
                "'driver' => 'sqlite'", "'driver' => 'sqlite', 'read' => 'alternate'"
            ),
        ),
        ("bootstrap/cache/config.php", "<?php"),
        (".env", "APP_ENV=production"),
        (".env.testing", "DB_CONNECTION=mysql"),
        (OWNER, TEST.replace("use RefreshDatabase;", "// use RefreshDatabase;")),
        (OWNER, TEST.replace("RefreshDatabase", "DatabaseTransactions")),
        (OWNER, TEST.replace("Illuminate", "Unrelated")),
        (OWNER, TEST.replace("public function testIndex(): void {}", "")),
        (OWNER, TEST.replace("testIndex", "helperFunction")),
    ],
)
def test_declarations_require_agreement_even_with_rehashed_records(
    project, monkeypatch, name, data
):
    p, key = register(project, monkeypatch)
    write(project, name, data)
    assert identify(project) is None
    inputs = p["php_profile"]["inputs"]
    if name in inputs:
        inputs[name] = sha256((project / name).read_bytes()).hexdigest()
    with pytest.raises(ValueError):
        review(p, key, {}, project)


@pytest.mark.parametrize(
    "path",
    ["bootstrap/app.php", "config/database.php", OWNER, "artisan", "phpunit.xml"],
)
def test_no_link_or_missing_input(project, path):
    file = project / path
    dst = project / "other"
    file.rename(dst)
    assert identify(project) is None
    file.symlink_to(dst)
    assert identify(project) is None


@pytest.mark.parametrize(
    "state,code,output",
    [
        (MOUNT.replace("none", "internal"), 0, suite.SQLITE_READY),
        (MOUNT.replace("false", "true"), 0, suite.SQLITE_READY),
        (MOUNT.replace("true", "false"), 0, suite.SQLITE_READY),
        (MOUNT.replace("tmpfs", "volume"), 0, suite.SQLITE_READY),
        (MOUNT.replace("1", "a"), 0, suite.SQLITE_READY),
        (MOUNT, 0, b""),
        (MOUNT, 1, suite.SQLITE_READY),
        (MOUNT, 13, b"untrusted application data"),
        (MOUNT, 15, b"untrusted application data"),
        (MOUNT, 0, suite.SQLITE_READY + b"extra"),
    ],
)
def test_no_test_or_success_on_missing_isolation_or_probe(project, state, code, output):
    profile = identify(project)
    calls = []

    def simulate(*args, **kwargs):
        calls.append(args)
        if args[0] == "inspect":
            return NS(returncode=0, stdout=state.encode())
        return NS(returncode=code, stdout=output)

    with pytest.raises(ValueError) as error:
        suite.prepare(COMMON, profile, None, simulate, image=IMAGE)
    assert "untrusted" not in str(error.value)
    if code == 13:
        assert "连接与测试声明不一致" in str(error.value)
    if code == 15:
        assert "查询结果不匹配" in str(error.value)
    assert len(calls) == (2 if state == MOUNT else 1)
    with pytest.raises(ValueError):
        suite.prepare(COMMON, profile, {"network": "private"}, simulate, image=IMAGE)
    assert len(calls) == (2 if state == MOUNT else 1)


def test_receipt_cannot_claim_other_scope_driver_or_unproven_inputs(
    project, monkeypatch
):
    p, key = register(project, monkeypatch)
    mock_worker(monkeypatch, project)
    report = native.execute(p, key)
    for update in (
        {"scope": "application"},
        {"network": "internal"},
        {"schema": "migrated"},
        {"connection": "mysql"},
        {"driver": "mysql"},
        {"probe": "file"},
        {"inputs": {}},
        {"storage": "memory"},
        {"output_sha256": "e" * 64},
        {"readonly_source": 1},
        {"clients": {"image": IMAGE}},
        {"image": "sha256:" + "e" * 64},
    ):
        altered = deepcopy(report)
        altered["preparation"][0]["record"].update(update)
        with pytest.raises(ValueError):
            review(p, key, altered, None)
    for modify in (
        lambda r: r["preparation"].clear(),
        lambda r: r["command"].append("--force"),
        lambda r: r.update(exit_code=False),
        lambda r: r.update(exit_code=1),
        lambda r: r["metrics"].update({"tests.failed": False}),
        lambda r: r["preparation"][0]["command"].pop(),
        lambda r: r["preparation"][0].update(exit_code=False),
        lambda r: r["preparation"][0].update(command=["php", "artisan", "migrate"]),
    ):
        altered = deepcopy(report)
        modify(altered)
        with pytest.raises(ValueError):
            review(p, key, altered, project)
    with pytest.raises(ValueError):
        review({**p, "php_profile": {}}, key, report, None)
    with pytest.raises(ValueError):
        review({**p, "db_clients": {}}, key, report, None)
    with pytest.raises(ValueError):
        review({**p, "local_suites": {key: {}}}, key, report, None)
    write(project, OWNER, TEST + "\n")
    with pytest.raises(ValueError):
        review(p, key, report, project)
    with pytest.raises(ValueError, match="快照"):
        native.execute(p, key)


def test_development_dependency_binding(project, monkeypatch):
    p, key = register(project, monkeypatch)
    profile = p["php_profile"]
    row = {
        "source": "composer-lock",
        "state": "installed",
        "stack": "php",
        "framework": "laravel",
        "runtime_check": "check-platform-reqs",
        "vendor": "vendor",
        "dev": True,
        "scripts": False,
        "plugins": False,
        "image": p["runners"][key],
        "inputs": {k: profile["inputs"][k] for k in ("composer.json", "composer.lock")},
    }
    check = verify["verify_materials"]
    check({"dependencies": [row]}, p, project)
    for override in (
        {"dev": False},
        {"plugins": True},
        {"scripts": True},
        {"image": "sha256:" + "2" * 64},
        {"state": "blocked"},
        {"inputs": {}},
        {"runtime_check": "check-platform-reqs --no-dev"},
    ):
        with pytest.raises(ValueError, match="开发依赖"):
            check({"dependencies": [{**row, **override}]}, p, project)
    with pytest.raises(ValueError, match="开发依赖"):
        check({"dependencies": []}, p, project)


def test_completed_failure_is_not_silently_discarded(project, monkeypatch):
    write(
        project,
        "phpunit.xml",
        XML.replace('stopOnFailure="true"', 'stopOnFailure="false"'),
    )
    p, key = register(project, monkeypatch)
    mock_worker(monkeypatch, project, status="failed")
    report = native.execute(p, key)
    assert report["complete"] is True and report["exit_code"] == 1
    assert report["metrics"] == {"tests.failed": 1}
    review(p, key, report, project)
    p["php_profile"]["sqlite"]["stop_early"] = True
    with pytest.raises(ValueError):
        review(p, key, report, project)


def test_unreadable_or_conditional_schema_evidence_cannot_prepare(project):
    (project / OWNER).write_bytes(b"\xff\xfe")
    assert identify(project) is None
    (project / OWNER).write_text(TEST)
    write(
        project,
        "phpunit.xml",
        XML.replace("<directory suffix=", '<directory phpVersion="8.4" suffix='),
    )
    assert identify(project) is None
