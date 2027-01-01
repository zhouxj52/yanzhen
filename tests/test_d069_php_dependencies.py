"""Offline contract tests. Container commands are captured, never executed."""

import json
import runpy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from yanzhen.acceptanything import composer, environments, php_runtime, recovery, sandbox

ROOT = Path(__file__).resolve().parents[1]
REVIEW = runpy.run_path(str(ROOT / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"))[
    "verify_materials"
]
BASE, IMAGE = ("sha256:" + digit * 64 for digit in "ab")
META = '<meta http-equiv="refresh" content="5; url=./public/">'
CLIENT = '<script>setTimeout(function(){ window.location.href = "./public/"; }, 5000);</script>'
ECHO = "<?php\n/* license */\n// entry\ndeclare(strict_types=1);\necho '" + META + CLIENT + "';"
HEADER = '<?php header("Location: /public/"); exit;'


def library(name, kind="library", **kwargs):
    ref = sha256(name.encode()).hexdigest()[:40]
    return dict(
        name=name,
        type=kind,
        version="1.0.0",
        source=dict(type="git", url=f"https://github.com/{name}.git", reference=ref),
        dist=dict(type="zip", url=f"https://api.github.com/repos/{name}/zipball/{ref}", reference=ref),
        **kwargs,
    )


def bridge(parent="notifier"):
    return library(
        "vendor/adapter",
        f"symfony-{parent}-bridge",
        require={"symfony/" + parent: "^1.0", "ext-sockets": "*"},
        autoload={"psr-4": {"Vendor\\Adapter\\": ""}, "exclude-from-classmap": ["/Tests/"]},
    )


def rector():
    return library(
        "vendor/rewrite-rules",
        "rector-extension",
        require={"rector/rector": "^1", "ext-ldap": "*"},
        autoload={"psr-4": {"Vendor\\Extension\\": ["src"]}},
        extra={"rector": {"includes": ["config/defaults.php"]}},
    )


def manifest(root, runtime, dev=(), **options):
    root.mkdir(parents=True, exist_ok=True)
    spec = {
        "require": {"php": ">=8.5", "laravel/framework": "^1"},
        "config": {"platform": {"php": "8.5"}},
        **options,
    }
    lock = {
        "content-hash": "1" * 32,
        "platform-overrides": {"php": "8.5"},
        "packages": [library("laravel/framework"), *runtime],
        "packages-dev": list(dev),
    }
    (root / "composer.json").write_text(json.dumps(spec))
    (root / "composer.lock").write_text(json.dumps(lock))


@pytest.mark.parametrize("parent", ["notifier", "mailer", "messenger", "http-client"])
def test_ordinary_bridges_and_dev_rules_are_scoped(tmp_path, parent):
    item = bridge(parent)
    manifest(
        tmp_path,
        [library("symfony/" + parent), item, {"name": "vendor/group", "type": "metapackage"}],
        [library("rector/rector"), rector()],
    )
    vendor, series, runtime = composer.inspect(tmp_path)
    assert vendor == "vendor" and series == "85" and runtime["vendor/group"] is None
    assert runtime["vendor/adapter"][2] == item["source"]["reference"]
    assert "vendor/rewrite-rules" not in runtime
    assert composer.runtimes(tmp_path) == []
    dev = composer.inspect(tmp_path, framework=True, development=True)[2]
    assert dev == {
        **runtime,
        "rector/rector": composer._locked_distribution(library("rector/rector")),
        "vendor/rewrite-rules": composer._locked_distribution(rector()),
    }
    with pytest.raises(ValueError):
        composer.inspect(tmp_path, development=True)
    manifest(tmp_path, [library("rector/rector"), rector()])
    with pytest.raises(ValueError):
        composer.inspect(tmp_path, framework=True, development=True)


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(type="custom-installer"),
        lambda p: p.update(type="symfony-other-bridge"),
        lambda p: p.update(type="composer-plugin"),
        lambda p: p.update({"target-dir": "lib"}),
        lambda p: p.update({"dist-mirrors": ["https://host.invalid"]}),
        lambda p: p.update({"transport-options": {"http": {}}}),
        lambda p: p["source"].update(reference="0" * 40),
        lambda p: p["source"].update(url="https://github.com/other/source.git"),
        lambda p: p["source"].update(type="path"),
        lambda p: p["dist"].update(url="https://host.invalid/a.zip"),
        lambda p: p["dist"].update(reference="main"),
        lambda p: p["require"].update({"composer-plugin-api": "^2"}),
        lambda p: p.update(extra={"plugin-modifies-downloads": True}),
        lambda p: p.update(extra={"installer-paths": {"custom": ["*"]}}),
        lambda p: p.update(extra={"class": "Hook"}),
        lambda p: p.update(scripts={"pre-install-cmd": "custom"}),
        lambda p: p.update(bin=["program"]),
        lambda p: p["autoload"].update(files=["register.php"]),
        lambda p: p["autoload"].update({"psr-4": {"Vendor\\": ["src", "../other"]}}),
        lambda p: p.update(autoload={}),
    ],
)
def test_new_types_do_not_bypass_source_or_installer_constraints(tmp_path, change):
    item = bridge()
    change(item)
    manifest(tmp_path, [library("symfony/notifier"), item])
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)


def test_invalid_development_package_leaves_application_eligible(tmp_path):
    rule = rector()
    rule["autoload"]["files"] = ["register.php"]
    manifest(tmp_path, [library("symfony/notifier"), bridge()], [library("rector/rector"), rule])
    assert "vendor/adapter" in composer.inspect(tmp_path)[2]
    with pytest.raises(ValueError):
        composer.inspect(tmp_path, framework=True, development=True)


def cached_build(tmp_path, monkeypatch, *, dev=False, fail=False):
    # Prefill the interpreter's cache with synthetic immutable archives.
    tooling, root = tmp_path / "tool", tmp_path / "snapshot"
    dockerfile = Path("scripts/fusion-runner/Dockerfile.composer")
    (tooling / dockerfile).parent.mkdir(parents=True)
    (tooling / dockerfile).write_bytes((ROOT / dockerfile).read_bytes())
    plugin = library(
        "vendor/hook",
        "composer-plugin",
        require={"composer-plugin-api": "^2.0"},
        extra={"plugin-optional": True, "class": "Listener"},
    )
    manifest(
        root,
        [library("symfony/notifier"), bridge(), plugin],
        [library("rector/rector"), rector()],
        require={"php": ">=8.5", "ext-sockets": "^8", "ext-not-a-package": "*"},
        config={"allow-plugins": {"vendor/hook": True}, "platform": {"php": "8.5"}},
        **{"require-dev": {"ext-xsl": "^8"}, "scripts": {"post-install-cmd": "project-install"}},
    )
    packages = composer.inspect(root, framework=dev, development=dev)[2]
    cache = tooling / ".cache/runner-packages/composer"
    for _, url, ref, checksum in packages.values():
        blob = BytesIO()
        with ZipFile(blob, "w") as z:
            z.comment = ref.encode()
            z.writestr("package/src/Kernel.php", "<?php")
        token = sha256(json.dumps([url, ref, checksum]).encode()).hexdigest()
        composer.store_cache(cache, token, blob.getvalue())

    recipes = []

    def capture(argv, **kw):
        assert argv[:2] == ["docker", "build"] and "SERIES=85" in argv
        ctx = Path(argv[-1])
        assert {p.name for p in ctx.iterdir()} == {
            "composer.json",
            "composer.lock",
            "Dockerfile",
            "cache",
        }
        assert len(list((ctx / "cache/files").glob("*/*/*.zip"))) == len(packages)
        recipes.append((ctx / "Dockerfile").read_text())
        return SimpleNamespace(returncode=int(fail), stderr=b"requires ext-unknown")

    monkeypatch.setattr(composer, "ROOT", tooling)
    monkeypatch.setattr(composer, "subprocess", SimpleNamespace(run=capture))
    monkeypatch.setattr(
        composer, "httpx", SimpleNamespace(Client=lambda **kw: pytest.fail("network attempted"))
    )
    monkeypatch.setattr(sandbox, "obtain", lambda *a: (BASE, "composer:2"))
    monkeypatch.setattr(
        sandbox, "local", lambda tag: BASE if tag == "composer:2" else IMAGE if recipes else None
    )
    return root, recipes


@pytest.mark.parametrize("dev", [False, True])
def test_cached_recipe_checks_actual_platform_without_plugins(tmp_path, monkeypatch, dev):
    root, recipes = cached_build(tmp_path, monkeypatch, dev=dev)
    records = []
    assert composer.replay(root, records, framework=dev, development=dev) == (IMAGE, "vendor")
    (row,), (recipe,) = records, recipes
    assert row["declared_extensions"]["ext-sockets"] == ["composer.json", "composer.lock"]
    assert row["series"] == "85" and row["locked_php"] == "8.5"
    assert row["inactive_plugins"] == ["vendor/hook"] and row["plugin_behavior"] == "unverified"
    assert row["scripts"] is row["plugins"] is False
    assert row["recipe"] == sha256(recipe.encode()).hexdigest()
    assert row["runtime_check"] == "check-platform-reqs" + ("" if dev else " --no-dev")
    assert recipe.count('"php$SERIES-sockets"') == 1
    assert recipe.count('"php$SERIES-ldap"') == recipe.count('"php$SERIES-xsl"') == int(dev)
    assert ("--no-dev" in recipe) is not dev
    assert "project-install" not in recipe and "not-a-package" not in recipe
    assert "--ignore-platform" not in recipe
    assert "php$SERIES-pdo_sqlite" in recipe and "php$SERIES-pdo_mysql" in recipe
    for line in recipe.splitlines():
        if "/usr/bin/composer" in line:
            assert line.startswith("RUN --network=none ")
            assert line.count("/usr/bin/composer") == line.count("--no-plugins --no-scripts")
    REVIEW({"dependencies": records}, {}, root)
    row["plugins"] = True
    with pytest.raises(ValueError):
        REVIEW({"dependencies": records}, {}, root)


def test_unsupported_real_platform_stays_blocked(tmp_path, monkeypatch):
    root, recipes = cached_build(tmp_path, monkeypatch, fail=True)
    records = []
    with pytest.raises(ValueError, match="运行时版本或扩展不满足"):
        composer.replay(root, records)
    assert recipes and records[0]["state"] == "blocked" and "image" not in records[0]


def application(tmp_path, body=ECHO):
    root = tmp_path / "checkout"
    manifest(root, [library("symfony/notifier"), bridge()])
    for name, contents in {
        "index.php": body,
        "public/index.php": "<?php",
        "artisan": "<?php",
        "bootstrap/app.php": "<?php",
        "config/database.php": "<?php",
        "database/migrations/001.php": "<?php",
        ".env.example": "APP_KEY=template\nDB_CONNECTION=mysql\nDB_HOST=external.invalid\nDB_DATABASE=production\nDB_USERNAME=person\nDB_PASSWORD=template\n",
    }.items():
        file = root / name
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(contents)
    return root


@pytest.mark.parametrize("body", [ECHO, HEADER, META, META + CLIENT])
def test_landing_is_bound_into_approval(tmp_path, body):
    root = application(tmp_path, body)
    (option,) = php_runtime.options(root)
    assert environments.php_entry(root) == "public"
    assert option["database"] == "mysql" and option["mode"] == "isolated_new_database"
    sb = SimpleNamespace(
        root=root,
        info=dict(dependencies=[]),
        project=dict(runners={}),
        primary=None,
        ui=None,
        networks=["private"],
    )
    assert option in recovery.alternatives(sb)
    with pytest.raises(ValueError, match="需要选择"):
        environments.serve_php(sb)
    (root / "index.php").write_text(body + "\n")
    with pytest.raises(ValueError, match="已改变"):
        environments.serve_php(sb, profile=option)


@pytest.mark.parametrize(
    "body",
    [
        "",
        "<?php require './other.php';",
        '<?php header("Location: /public/"); work();',
        "<?php echo $location;",
        META + META,
        META + '<base href="https://external.invalid">',
        META + '<script src="/default.js"></script>',
        META + '<script>location.replace("/other/");</script>',
        META + '<script>location.href = "/admin/";</script>',
        META + "<script>location.href = value;</script>",
        META.replace("./public/", "//external.invalid/public/"),
        META.replace("./public/", "/public/../"),
        META.replace("./public/", "/Public/"),
        "<!--" + META + "-->",
        CLIENT,
    ],
)
def test_ambiguous_second_index_never_exposes_checkout(tmp_path, body):
    root = application(tmp_path, body)
    assert not php_runtime.options(root)
    assert environments.php_entry(root) is None


@pytest.mark.parametrize("which", ["index.php", "public/index.php", "public"])
def test_linked_entry_not_used(tmp_path, which):
    root = application(tmp_path)
    file = root / which
    real = file.rename(tmp_path / "outside")
    file.symlink_to(real)
    assert not php_runtime.options(root)
    assert environments.php_entry(root) is None


def test_temporary_migration_is_separate_from_test_or_template_data(tmp_path, monkeypatch):
    root = application(tmp_path)
    (option,) = php_runtime.options(root)
    setup, launches = [], []
    state = dict(dependencies=[], warnings=[], services=[])
    sb = SimpleNamespace(
        root=root,
        info=state,
        project=dict(runners={}),
        secret="f" * 40,
        services={},
        pending_overlay=None,
        gateway=lambda: None,
        infrastructure=lambda *args: setup.append(args),
    )

    def launch(name, image, argv, **kwargs):
        state["services"].append({})
        assert kwargs["source"] and kwargs["entry"] == "/bin/sh"
        overlay, dest, port = sb.pending_overlay
        assert dest.parent == root.parent and not dest.is_relative_to(root)
        assert kwargs["extras"][-1].endswith("target=/run/yz-config,readonly")
        values = overlay.render(sb.secret, port, 33339)
        assert "DB_HOST=database" in values and "DB_DATABASE=test" in values
        assert all(value not in values for value in ("template", "production", "external.invalid"))
        launches.append(argv)

    sb.start = launch
    monkeypatch.setattr(composer, "replay", lambda *a, **kw: (IMAGE, "vendor"))
    environments.serve_php(sb, profile=option)
    assert setup == [("database", ("mariadb", "10.6"))]
    assert "未确认 MySQL" in state["warnings"][0]
    assert not sb.pending_overlay and not (root / ".env").exists()
    (argv,) = launches
    assert argv[4] == "public" and state["services"][0]["entry"] == "public/index.php"
    assert "--no-plugins --no-scripts dump-autoload --no-dev" in argv[1]
    assert "cp -R /source /tmp/project" in argv[1] and "php artisan migrate --no-interaction" in argv[1]
    assert all(
        text not in argv[1] for text in ("--force", "--seed", "migrate:fresh", "migrate:refresh")
    )


@pytest.mark.parametrize(
    "key,value", [("php", []), ("ext-sockets", None), ("ext-curl", 123), ("ext-gd", "  ")]
)
def test_malformed_constraints_fail_before_requesting_tools(tmp_path, monkeypatch, key, value):
    manifest(tmp_path, [library("vendor/runtime", require={key: value})])
    monkeypatch.setattr(
        sandbox, "obtain", lambda *args: pytest.fail("must reject before obtaining image")
    )
    records = []
    with pytest.raises(ValueError, match="版本约束"):
        composer.replay(tmp_path, records)
    assert records[0]["state"] == "blocked" and "base" not in records[0]


@pytest.mark.parametrize(
    "body",
    [
        META + "<script>other();</script>",
        META + '<div onload="redirect()"></div>',
        "<template>" + META + "</template>",
        META.replace("http-equiv", 'http-equiv="expires" http-equiv'),
        '<?php /* comment */ include "fallback.php"; /* end */ echo \'' + META + "';",
    ],
)
def test_no_active_or_inert_secondary_destinations(tmp_path, body):
    root = application(tmp_path, body)
    assert not php_runtime.options(root) and environments.php_entry(root) is None


def test_unusable_public_or_undecodable_landing_does_not_expose_checkout(tmp_path):
    root = application(tmp_path)
    (root / "index.php").write_bytes(b"\xff")
    assert not php_runtime.options(root) and environments.php_entry(root) is None
    (root / "index.php").write_text(HEADER)
    (root / "public/index.php").unlink()
    assert not php_runtime.options(root) and environments.php_entry(root) is None


def test_alternative_forge_needs_matching_immutable_source(tmp_path):
    item = bridge()
    item["source"]["url"] = "https://codeberg.org/vendor/adapter.git"
    item["dist"]["url"] = "https://codeberg.org/api/v1/repos/vendor/adapter/archive/%reference%.zip"
    manifest(tmp_path, [library("symfony/notifier"), item])
    target = composer.inspect(tmp_path)[2]["vendor/adapter"][1]
    assert target.endswith("/archive/" + item["source"]["reference"] + ".zip")
    item["source"]["url"] = "https://codeberg.org/vendor/unrelated.git"
    manifest(tmp_path, [library("symfony/notifier"), item])
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)


def test_plugin_permission_cannot_cross_dev_boundary(tmp_path):
    item = library(
        "vendor/hook", "composer-plugin", require={"composer-plugin-api": "^2"}, extra={"class": "Hook"}
    )
    config = {"platform": {"php": "8.5"}, "allow-plugins": {"vendor/hook": True}}
    manifest(tmp_path, [item], config=config)
    for dev in (False, True):
        with pytest.raises(ValueError, match="安装插件"):
            composer.inspect(tmp_path, framework=True, development=dev)
    item["extra"]["plugin-optional"] = True
    manifest(tmp_path, [item])
    with pytest.raises(ValueError, match="安装插件"):
        composer.inspect(tmp_path, framework=True)


def test_interpreter_and_database_approval_are_bound_together(tmp_path, monkeypatch):
    root = application(tmp_path)
    manifest(
        root,
        [library("vendor/adapter", require={"php": ">=8.3 <8.5"})],
        [library("vendor/test-kit", require={"php": "<8.4"})],
        require={"php": ">=8.3", "laravel/framework": "^1"},
    )
    (approval,) = php_runtime.options(root)
    assert approval["runtime"] == composer.runtimes(root)[0]
    assert approval["runtime"]["series"] == "84"
    assert composer.inspect(root, framework=True)[1] == "84"
    assert composer.inspect(root, framework=True, development=True)[1] == "83"
    sb = SimpleNamespace(root=root, info=dict(dependencies=[]))

    def attempt(root, records, *, runtime):
        assert runtime == approval["runtime"]
        raise ValueError("stop before application")

    monkeypatch.setattr(composer, "replay", attempt)
    with pytest.raises(ValueError, match="stop before application"):
        environments.serve_php(sb, profile=approval)
    with pytest.raises(ValueError, match="审批不符"):
        environments.serve_php(sb, profile=approval, runtime=composer.runtimes(root)[1])
    with pytest.raises(ValueError, match="需要选择"):
        environments.serve_php(sb, runtime=approval["runtime"])
    with pytest.raises(ValueError, match="已改变"):
        environments.serve_php(sb, profile={**approval, "runtime": composer.runtimes(root)[1]})
    assert not sb.info["dependencies"]


@pytest.mark.parametrize("constraint", ["^8.1 || ^8.5", ">=8.1 <8.4 || >=8.5", ">=8.2", ">=8.3 <8.6"])
def test_no_guessing_from_ambiguous_or_compatible_bounds(tmp_path, constraint):
    root = application(tmp_path)
    manifest(root, [library("vendor/adapter", require={"php": constraint})])
    (approval,) = php_runtime.options(root)
    assert "runtime" not in approval and composer.inspect(root, framework=True)[1] == "85"
