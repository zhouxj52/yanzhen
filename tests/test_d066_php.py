"""Locked Composer sources and disposable PHP service startup."""

import io
import json
import os
import secrets
import tarfile
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import composer, environments, php_runtime
from yanzhen.acceptanything.exploration import safe

REF = "d" * 40


def locked():
    return {
        "name": "vendor/package",
        "version": "v1.4.2",
        "source": {
            "type": "git",
            "reference": REF,
            "url": "https://codeberg.org/group/library",
        },
        "dist": {
            "reference": REF,
            "type": "zip",
            "url": "https://codeberg.org/api/v1/repos/group/library/archive/%prettyVersion%.zip",
        },
    }


def sample(root, db="sqlite"):
    pkg = locked()
    pkg["name"] = "laravel/framework"
    pkg["dist"]["url"] = "https://api.github.com/repos/laravel/framework/zipball/" + REF
    pkg["source"]["url"] = "https://github.com/laravel/framework"
    payload = {
        "composer.json": json.dumps(
            {
                "require": {"laravel/framework": "^1"},
                "config": {"policy": {"cooldown": {"period": "2 days"}}},
            }
        ),
        "composer.lock": json.dumps({"content-hash": "e" * 32, "packages": [pkg]}),
        "artisan": "<?php",
        "public/index.php": "<?php",
        ".env.example": "APP_KEY=not-used\nAPP_URL=http://external.invalid\nDB_HOST=external.invalid\nDB_DATABASE=production\nDB_USERNAME=example\nDB_PASSWORD=template\n",
        "bootstrap/app.php": "<?php",
        "config/database.php": f"<?php return ['default' => env('DB_CONNECTION', '{db}')];",
        "database/migrations/001.php": "<?php",
    }
    for name, content in payload.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


@pytest.mark.parametrize("token", ["%prettyVersion%", "%reference%", REF])
def test_forge_archive_is_always_fetched_by_commit(token):
    item = locked()
    item["dist"]["url"] = item["dist"]["url"].replace("%prettyVersion%", token)
    cache, target, ref, checksum = composer._locked_distribution(item)
    assert ref == REF and checksum is None
    assert (
        target
        == "https://codeberg.org/api/v1/repos/group/library/archive/" + ref + ".zip"
    )
    assert cache == (
        target.replace(REF, "v1.4.2") if token == "%prettyVersion%" else target
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("source.url", "https://codeberg.org/group/other"),
        ("source.reference", "b" * 40),
        ("source.type", "path"),
        ("dist.reference", "v1.4.2"),
        (
            "dist.url",
            "https://codeberg.org/api/v1/repos/group/library/archive/main.zip",
        ),
        (
            "dist.url",
            "https://codeberg.org/api/v1/repos/group/library/archive/"
            + "c" * 40
            + ".zip",
        ),
        (
            "dist.url",
            "https://codeberg.org.example/api/v1/repos/group/library/archive/%prettyVersion%.zip",
        ),
        ("version", "../other"),
    ],
)
def test_invalid_forge_source_remains_blocked(field, value):
    item = locked()
    if "." in field:
        section, prop = field.split(".")
        item[section][prop] = value
    else:
        item[field] = value
    with pytest.raises(ValueError):
        composer._locked_distribution(item)


@pytest.mark.parametrize(
    "policy",
    [
        {"cooldown": {"period": "tomorrow"}},
        {"cooldown": {"period": True}},
        {"cooldown": {"period": "4 hours", "block": False}},
        {"cooldown": {"period": 1200}, "other": {}},
        {},
    ],
)
def test_do_not_accept_unknown_policy(tmp_path, policy):
    sample(tmp_path)
    assert composer.inspect(tmp_path)[0] == "vendor"
    spec = tmp_path / "composer.json"
    data = json.loads(spec.read_bytes())
    data["config"]["policy"] = policy
    spec.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        composer.inspect(tmp_path)


@pytest.mark.parametrize("driver", ["mysql", "pgsql", "sqlite"])
def test_profile_is_bound_and_keeps_template_out_of_runtime(tmp_path, driver):
    sample(tmp_path, driver)
    (option,) = php_runtime.options(tmp_path)
    assert option["kind"] == "artisan_migrate" and option["database"] == driver
    assert safe(str(option))
    assert "external.invalid" not in str(option)
    generated = php_runtime.Profile(driver).render("b" * 36, 8080, 33333)
    assert "APP_URL=http://127.0.0.1:33333" in generated
    assert "external.invalid" not in generated and "production" not in generated
    assert ("DB_HOST=database" in generated) == (driver != "sqlite")
    assert "APP_KEY=base64:" in generated
    sb = SimpleNamespace(root=tmp_path)
    with pytest.raises(ValueError, match="需要选择"):
        environments.serve_php(sb)
    (tmp_path / "database/migrations/001.php").write_text("<?php // changed")
    with pytest.raises(ValueError, match="依据已改变"):
        environments.serve_php(sb, profile=option)


def test_no_database_on_ambiguous_or_occupied_configuration(tmp_path):
    sample(tmp_path)
    path = tmp_path / ".env.example"
    before = path.read_bytes()
    path.write_bytes(before + b"DB_CONNECTION=sqlite\nDB_CONNECTION=mysql\n")
    assert not php_runtime.options(tmp_path)
    path.write_bytes(before)
    (tmp_path / ".env").write_text("APP_ENV=testing")
    assert not php_runtime.options(tmp_path)


def archive(*entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def test_bundle_selects_new_public_static_files(tmp_path):
    root, out = tmp_path / "root", tmp_path / "out"
    (root / "public/dist").mkdir(parents=True)
    blob = archive(
        ("index.php", b"x"),
        ("build/x.php", b"x"),
        ("dist/app.js", b"x"),
        ("build/assets/app.js", b"hello"),
    )
    rows = php_runtime._extract_assets(blob, out, root)
    assert [item["path"] for item in rows] == ["public/build/assets/app.js"]
    assert not (out / "build/x.php").exists()
    assert not (root / "public/build").exists()
    with pytest.raises(ValueError):
        php_runtime._extract_assets(archive(("build/../other.js", b"x")), out, root)


@pytest.mark.skipif(
    not os.getenv("YZ_PHP_TEST_IMAGE"), reason="needs local disposable Docker runtime"
)
@pytest.mark.parametrize("driver", ["sqlite", "mysql"])
def test_disposable_service(tmp_path, driver, monkeypatch):
    """Smoke-test only the PHP setup protocol, using a synthetic CLI and PDO."""
    import httpx
    from yanzhen.acceptanything.sandbox import Sandbox

    sb = Sandbox(
        secrets.token_hex(5), {"files": 8, "source_sha256": REF, "runners": {}}
    )
    try:
        sb.net = sb.network(True)
        sample(sb.root, driver)
        setup = """<?php
        $e = parse_ini_file('.env', false, INI_SCANNER_RAW);
        $db = $e['DB_CONNECTION'] === 'sqlite'
            ? new PDO('sqlite:' . $e['DB_DATABASE'])
            : new PDO('mysql:host=database;dbname=test', 'runner', $e['DB_PASSWORD']);
        """
        (sb.root / "artisan").write_text(
            setup
            + """
        if ($argv !== ['artisan','migrate','--no-interaction']) exit(1);
        $db->exec('CREATE TABLE tasks (id INT)');
        $db->exec('INSERT INTO tasks (id) VALUES (3)');
        """
        )
        (sb.root / "public/index.php").write_text(
            "<?php chdir('..'); ?>"
            + setup
            + """
        echo $e['APP_URL'] . '/' . $db->query('SELECT id FROM tasks')->fetchColumn();
        """
        )
        (option,) = php_runtime.options(sb.root)
        monkeypatch.setattr(
            composer,
            "replay",
            lambda *args: (os.environ["YZ_PHP_TEST_IMAGE"], "vendor"),
        )
        monkeypatch.setattr(composer, "MOUNT", "")
        environments.serve_php(sb, profile=option)
        assert sb.info["php_initialization"]["state"] == "service_responded"
        assert sb.secret not in json.dumps(sb.info)
        assert httpx.get(sb.origin, trust_env=False).text == sb.origin + "/3"
        assert not (sb.root / ".env").exists()
        assert not (sb.root / "storage").exists()
    finally:
        assert sb.close() == []
