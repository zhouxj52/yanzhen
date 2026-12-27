"""Test-only scoped database replay, independent of any particular PHP site."""

from copy import deepcopy
from hashlib import sha256
import json
import runpy
import subprocess
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import composer, environments, laravel_tests as suite

verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
MIGRATE = "@php artisan migrate:fresh --database=a_test"
SEED = "@php artisan db:seed --force --class=CatalogSeeder --database=a_test"
CONFIG = """<?php
    'a_test' => [
        'driver' => 'mysql',
        'url' => env('DB_TEST_URL'),
    ],
"""
PHPUNIT = """<phpunit bootstrap="./vendor/autoload.php">
<php><server name="DB_CONNECTION" value="a_test"/><env name="APP_ENV" value="testing"/></php>
</phpunit>"""


def declared(tmp_path, monkeypatch, script=None, xml=PHPUNIT):
    spec = {
        "require-dev": {"phpunit/phpunit": "^11", "ext-ldap": "*"},
        "scripts": script if script is not None else {"setup-tests": [MIGRATE, SEED]},
    }
    (tmp_path / "config").mkdir()
    (tmp_path / "config/database.php").write_text(CONFIG)
    (tmp_path / "composer.json").write_text(json.dumps(spec))
    (tmp_path / "composer.lock").write_text(
        '{"packages-dev":[{"require":{"ext-ldap":"*","ext-unsafe":"*"}}]}'
    )
    (tmp_path / "phpunit.xml").write_text(xml)
    folder = tmp_path / "database/seeders"
    folder.mkdir(parents=True)
    (folder / "CatalogSeeder.php").write_text(
        "<?php\nfinal class CatalogSeeder extends Seeder {}"
    )

    def inspect(path, *, framework, development):
        assert path == tmp_path and framework is True and development is True
        return "vendor", "8.3", {"phpunit/phpunit": {}, "laravel/framework": {}}

    monkeypatch.setattr(composer, "inspect", inspect)
    return environments.php_suites(tmp_path)


def prepared(tmp_path, monkeypatch):
    suites = declared(tmp_path, monkeypatch)
    profile = suite.identify(tmp_path, suites)
    assert (
        profile["key"] == "DB_TEST_URL"
        and profile["fixture"]["name"] == "CatalogSeeder"
    )
    assert composer.development_extensions(tmp_path) == {
        "ext-ldap": ["composer.json", "composer.lock"]
    }
    args = []

    def run(*argv, **kw):
        args.append(argv)
        assert kw["capture"] is True
        return SimpleNamespace(returncode=0, stdout=b"ok")

    secret = "ab" * 18
    db = dict(
        network="1" * 64,
        secret=secret,
        evidence=dict(
            scope="native-only",
            network="internal",
            provider="mysql:8.0",
            probe=dict(method="database-query", state="ready"),
            image="sha256:" + "a" * 64,
        ),
    )
    common, receipt = suite.prepare(
        ("exec", "-w", "/tmp/project", "temporary"), profile, db, run
    )
    assert (
        "DB_HOST=database" in common
        and "DB_TEST_URL=mysql://runner:" + secret + "@database:3306/test" in common
    )
    assert len(args) == 2 and not any(
        "--force" in cmd or "migrate:fresh" in cmd for row in args for cmd in row
    )
    assert secret not in json.dumps(receipt)
    assert receipt["record"]["output_sha256"] == sha256(b"ok").hexdigest()
    image = "sha256:" + "e" * 64
    key = next(iter(suites))
    project = dict(php_suites=suites, php_profile=profile, runners={key: image})
    report = dict(
        format="junit",
        workdir=".",
        image=image,
        command=[
            "vendor/bin/phpunit",
            "--do-not-cache-result",
            "--configuration",
            "phpunit.xml",
            "--log-junit",
            "/tmp/result.xml",
        ],
        preparation=[
            dict(command=["database", "temporary"], exit_code=0, record=db["evidence"]),
            receipt,
        ],
    )
    return project, key, report


def test_native_setup_reconstructed_and_bound_to_inputs(tmp_path, monkeypatch):
    project, key, original = prepared(tmp_path, monkeypatch)
    review = verify["verify_php_receipt"]
    review(project, key, original, tmp_path)
    for transform in (
        lambda p: p[0]["record"].update(scope="application"),
        lambda p: p[0]["record"].update(network="public"),
        lambda p: p[0]["record"]["probe"].update(method="port"),
        lambda p: p[0]["record"].update(provider="custom"),
        lambda p: p[1]["record"].pop("fixture"),
        lambda p: p[1]["record"]["fixture"].update(exit_code=False),
        lambda p: p[1]["record"]["fixture"]["command"].append("--force"),
        lambda p: p[1]["record"]["fixture"].update(sources={}),
        lambda p: p[1].update(exit_code=None),
        lambda p: p[1]["command"].append("--all"),
        lambda p: p.pop(0),
    ):
        r = deepcopy(original)
        transform(r["preparation"])
        with pytest.raises(ValueError):
            review(project, key, r, tmp_path)
    (tmp_path / "database/seeders/CatalogSeeder.php").write_text("<?php")
    with pytest.raises(ValueError):
        review(project, key, original, tmp_path)


@pytest.mark.parametrize(
    "cmd",
    [
        {"setup-prod": [MIGRATE, SEED]},
        {"test": [SEED]},
        {"test": [MIGRATE, "sleep 1", SEED]},
        {"test": [MIGRATE, SEED + " ; another-command"]},
        {"test": [MIGRATE, SEED + " --database=production"]},
        {"test": [MIGRATE, SEED + " --class=OtherSeeder"]},
        {"test": [MIGRATE, SEED + " --all"]},
        {
            "test": [
                MIGRATE,
                SEED,
                MIGRATE,
                SEED.replace("CatalogSeeder", "OtherSeeder"),
            ]
        },
        {"test": [MIGRATE, SEED.replace("a_test", "production")]},
    ],
)
def test_reject_ambiguous_fixtures(tmp_path, monkeypatch, cmd):
    v = declared(tmp_path, monkeypatch, cmd)
    assert suite.identify(tmp_path, v)["fixture"] is None


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.replace('value="testing"', 'value="production"'),
        lambda s: s.replace("a_test", "main"),
        lambda s: s.replace("</php>", '<env name="DB_HOST" value="remote"/></php>'),
        lambda s: s.replace("</php>", '<env name="DB_CONNECTION" value="main"/></php>'),
        lambda s: s.replace(
            "</php>", '<server name="DB_TEST_URL" value="other"/></php>'
        ),
        lambda s: s.replace("vendor/autoload.php", "other.php"),
    ],
)
def test_reject_unscoped_or_ambiguous_test_config(tmp_path, monkeypatch, change):
    suites = declared(tmp_path, monkeypatch, xml=change(PHPUNIT))
    assert suite.identify(tmp_path, suites) is None


@pytest.mark.parametrize(
    "skip", ["", "if: false", "if: conditional", "working-directory: child"]
)
def test_ci_seed_requires_same_unconditional_job(tmp_path, monkeypatch, skip):
    suites = declared(tmp_path, monkeypatch, script={})
    f = tmp_path / ".github/workflows/test.yml"
    f.parent.mkdir(parents=True)
    f.write_text(
        "jobs:\n  runner:\n    steps:\n      - name: db\n        "
        + skip
        + "\n        run: |\n          "
        + MIGRATE[1:]
        + "\n          "
        + SEED[1:]
        + "\n      - run: php ./vendor/bin/phpunit\n"
    )
    fixture = suite.identify(tmp_path, suites)["fixture"]
    assert bool(fixture) == (not skip)
    if fixture:
        assert ".github/workflows/test.yml" in fixture["sources"]
    f.write_text(
        f.read_text().replace("php ./vendor/bin/phpunit", "echo ./vendor/bin/phpunit")
    )
    assert suite.identify(tmp_path, suites)["fixture"] is None


def test_database_seed_error_and_dependency_timeout_are_not_native_failures(
    monkeypatch, tmp_path
):
    suites = declared(tmp_path, monkeypatch)
    profile = suite.identify(tmp_path, suites)
    calls = []

    def fail_seed(*args, **kw):
        calls.append(args)
        return SimpleNamespace(returncode=int(len(calls) == 2), stdout=b"not disclosed")

    with pytest.raises(ValueError, match="初始化未完成"):
        suite.prepare(
            ("exec", "cid"),
            profile,
            dict(network="1" * 64, secret="a" * 48, evidence=dict(scope="native-only")),
            fail_seed,
        )
    assert len(calls) == 2
    from yanzhen.acceptanything import php_runtime

    monkeypatch.setattr(php_runtime, "options", lambda r: [{}])

    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired(["composer"], 1)

    monkeypatch.setattr(composer, "replay", timeout)
    sb = SimpleNamespace(
        root=tmp_path,
        info=dict(dependencies=[]),
        issues=[],
        project=dict(runners={"check": "sha"}),
    )
    assert (
        not suite.register(sb, suites)
        and sb.issues
        and sb.project == dict(runners={"check": "sha"})
    )


def test_no_connection_guess():
    assert not suite.connection(CONFIG + CONFIG, "a_test")
    assert not suite.connection(CONFIG.replace("DB_TEST_URL", "HOME"), "a_test")
    assert not suite.connection(CONFIG, ".*")
    assert not suite.connection(CONFIG.replace("mysql", "sqlite"), "a_test")
    assert (
        suite.connection(CONFIG.replace("mysql", "pgsql"), "a_test")["database"]
        == "pgsql"
    )
