"""Prepare the declared PHPUnit connection independently of the running PHP app."""

from __future__ import annotations
from defusedxml import ElementTree
import base64
import hashlib
import json
import re
import secrets
import subprocess
from .formats import require
from . import composer


def connection(source, name):
    """Resolve only explicit, unambiguous named PHP connection blocks."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name):
        return
    entries = re.findall(
        r"""(?ms)^[ \t]*['"]"""
        + re.escape(name)
        + r"""['"]\s*=>\s*\[(.*?)^[ \t]*\],?\s*$""",
        source,
    )
    if len(entries) != 1:
        return
    driver = re.findall(
        r"""(?m)^\s*['"]driver['"]\s*=>\s*['"](mysql|pgsql|sqlite)['"]""", entries[0]
    )
    url = re.findall(
        r"""(?m)^\s*['"]url['"]\s*=>\s*env\(\s*['"]([A-Z_]+)['"]\s*\)""", entries[0]
    )
    if len(driver) != 1 or driver[0] == "sqlite":
        return
    if len(url) == 1 and url[0] in (
        "DATABASE_URL",
        "DB_URL",
        "TEST_DATABASE_URL",
        "TEST_DB_URL",
        "DB_TEST_URL",
    ):
        return dict(database=driver[0], key=url[0])
    fields = ("DB_HOST", "DB_DATABASE", "DB_USERNAME", "DB_PASSWORD")
    if not url and all(
        re.search(r"""env\(\s*['"]""" + k + r"""['"]""", entries[0]) for k in fields
    ):
        return dict(database=driver[0], key="DB_HOST")


def declared_fixture(root, spec, connection_name):
    """Extract only the class and the test connection, never evaluate a script.

    Rebuild from a blank native DB. Ignore refresh/drop commands completely.
    """
    sources = {}

    def inspect(lines, location):
        migrated = False
        for n, line in enumerate(lines):
            if not isinstance(line, str):
                migrated = False
                continue
            line = re.sub(r"^php\$\{\{\s*matrix\.php\s*\}\} ", "php ", line.strip())
            action = re.fullmatch(
                r"@?php artisan (migrate(?::refresh|:fresh)?|db:seed)((?: [\w=-]+)+)",
                line,
            )
            if not action:
                migrated = False
                continue
            flags = action[2].strip().split()
            name = "--database=" + connection_name
            if flags.count(name) != 1 or len(set(flags)) != len(flags):
                migrated = False
                continue
            others = set(flags) - {
                name,
                "-n",
                "--force",
                "--no-interaction",
                "--no-ansi",
            }
            if action[1].startswith("migrate"):
                migrated = not others
                continue
            if (
                migrated
                and len(others) == 1
                and (
                    field := re.fullmatch(
                        r"--class=([A-Z][A-Za-z0-9]*Seeder)", next(iter(others))
                    )
                )
            ):
                sources.setdefault(field[1], set()).add(location)
            migrated = False

    scripts = spec.get("scripts")
    if isinstance(scripts, dict):
        for key, cmd in scripts.items():
            if (
                isinstance(cmd, list)
                and re.fullmatch(r"[\w:.-]+", key)
                and re.search(r"(?:^|[-_.:])test(?:s|ing)?(?:$|[-_.:])", key, re.I)
            ):
                inspect(cmd, "composer.json")
    # A CI job is relevant only if it also runs PHPUnit.
    import yaml

    for directory in (".github/workflows", ".forgejo/workflows", ".gitea/workflows"):
        for path in sorted((root / directory).glob("*.y*ml")):
            if (
                not path.is_file()
                or path.is_symlink()
                or not re.fullmatch(r"[\w.-]+\.ya?ml", path.name)
                or not path.resolve().is_relative_to(root.resolve())
            ):
                continue
            try:
                raw = yaml.safe_load(path.read_bytes())
            except (yaml.YAMLError, RecursionError, UnicodeError):
                continue
            if not isinstance(raw, dict) or not isinstance(raw.get("jobs"), dict):
                continue
            for job in raw["jobs"].values():
                if (
                    not isinstance(job, dict)
                    or not isinstance(job.get("steps"), list)
                    or "if" in job
                    or "defaults" in job
                    or "defaults" in raw
                ):
                    continue
                runs = [
                    x["run"]
                    for x in job["steps"]
                    if isinstance(x, dict)
                    and isinstance(x.get("run"), str)
                    and not any(
                        key in x
                        for key in ("if", "working-directory", "continue-on-error")
                    )
                ]
                if not any(
                    re.search(
                        r"(?m)^\s*(?:php(?:\$\{\{\s*matrix\.php\s*\}\})?\s+)?(?:\./)?vendor/bin/phpunit(?:\s|$)",
                        x,
                    )
                    for x in runs
                ):
                    continue
                for run in runs:
                    inspect(run.strip().splitlines(), path.relative_to(root).as_posix())
    if len(sources) != 1:
        return
    name, origins = next(iter(sources.items()))
    file = root / "database/seeders" / (name + ".php")
    if (
        not file.is_file()
        or file.is_symlink()
        or not file.resolve().is_relative_to(root.resolve())
    ):
        return
    text = file.read_text(errors="replace")
    if not re.search(
        r"(?m)^(?:final )?class " + re.escape(name) + r"\s+extends\s+Seeder\b", text
    ):
        return
    return dict(
        name=name,
        sources={
            k: hashlib.sha256((root / k).read_bytes()).hexdigest()
            for k in sorted(origins | {file.relative_to(root).as_posix()})
        },
    )


def identify(root, suites):
    """Never guess a shared test DB. No hostnames or credentials are imported."""
    if len(suites) != 1:
        return
    path = next(iter(suites.values()))
    if path not in ("phpunit.xml", "phpunit.xml.dist", "phpunit.dist.xml"):
        return
    locations = [
        root / f
        for f in ("config/database.php", "app/Config/database.php")
        if (root / f).is_file()
    ]
    if len(locations) != 1:
        return
    config = locations[0]
    files = [root / path, config, root / "composer.json", root / "composer.lock"]
    if any(
        p.is_symlink()
        or not p.is_file()
        or not p.resolve().is_relative_to(root.resolve())
        for p in files
    ):
        return
    vendor, _, libs = composer.inspect(root, framework=True, development=True)
    if vendor != "vendor" or not all(
        k in libs for k in ("phpunit/phpunit", "laravel/framework")
    ):
        return
    spec = json.loads((root / "composer.json").read_bytes())
    xml = ElementTree.fromstring((root / path).read_bytes())
    if xml.tag != "phpunit":
        return
    pest_info = {}
    if "pestphp/pest" in spec.get("require-dev", {}):
        from .pest import candidate
        pest_info = candidate(root, xml.get("bootstrap"), libs, spec, files)
        if not pest_info:
            return
    elif ("phpunit/phpunit" not in spec.get("require-dev", {})
          or xml.get("bootstrap") not in ("vendor/autoload.php", "./vendor/autoload.php")):
        return
    variables = {}
    for row in xml.findall("./php/env") + xml.findall("./php/server"):
        key = row.get("name", "")
        if key in variables:
            return
        variables[key] = row.get("value", "")
    if variables.get("APP_ENV") not in ("test", "testing"):
        return
    name = variables.get("DB_CONNECTION")
    if pest_info:
        if name and name != pest_info["ci"]["driver"]:
            return
        name = pest_info["ci"]["driver"]
    if not name or any(
        k.startswith(
            (
                "DATABASE_",
                "DB_",
                "MYSQL_",
                "PG",
                "TEST_DB_",
                "TEST_DATABASE_",
                "POSTGRES_",
            )
        )
        and k != "DB_CONNECTION"
        for k in variables
    ):
        return
    result = connection(config.read_text(), name)
    if result:
        return dict(
            kind="artisan_test",
            framework="laravel",
            connection=name,
            suite=path,
            server_key=bool(variables.get("APP_KEY")),
            app_env=variables["APP_ENV"],
            fixture=declared_fixture(root, spec, name),
            inputs={
                p.relative_to(root).as_posix(): hashlib.sha256(
                    p.read_bytes()
                ).hexdigest()
                for p in files
            },
            **({"pest": pest_info} if pest_info else {}),
            **result,
        )


def register(sb, suites):
    from . import php_runtime

    try:
        profile = identify(sb.root, suites)
        if not profile or not php_runtime.options(sb.root):
            return False
        test_image, vendor = composer.replay(
            sb.root, sb.info["dependencies"], framework=True, development=True
        )
        require(vendor == "vendor", "开发依赖路径不明确")
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        ElementTree.ParseError,
        subprocess.SubprocessError,
    ) as err:
        sb.issues.append("PHPUnit 测试依赖或数据库配置未就绪 " + type(err).__name__)
        return False
    from . import database_clients

    test_image = database_clients.attach(sb, test_image, profile)
    sb.project["php_suites"] = suites
    sb.project["php_profile"] = profile
    sb.project["runners"].pop("undetected", None)
    sb.project["runners"].update(dict.fromkeys(suites, test_image))
    return True


def environment(profile, password):
    require(re.fullmatch("[0-9a-f]{32,}", password), "缺少独立测试数据库")
    driver = profile["database"]
    require(driver in ("mysql", "pgsql"), "未知测试数据库")
    protocol, port = ("postgres", "5432") if driver == "pgsql" else ("mysql", "3306")
    values = dict(
        APP_ENV=profile.get("app_env", "testing"),
        DB_CONNECTION=profile["connection"],
        DB_HOST="database",
        DB_PORT=port,
        DB_DATABASE="test",
        DB_USERNAME="runner",
        DB_PASSWORD=password,
        MAIL_MAILER="array",
        MAIL_DRIVER="array",
        QUEUE_CONNECTION="sync",
        CACHE_STORE="array",
        SESSION_DRIVER="array",
        CACHE_DRIVER="array",
        PHP_INI_SCAN_DIR=":/tmp/yz-php",
    )
    if not profile["server_key"]:
        values["APP_KEY"] = (
            "base64:" + base64.b64encode(secrets.token_bytes(32)).decode()
        )
    if profile["key"] != "DB_HOST":
        require(
            profile["key"]
            in (
                "DATABASE_URL",
                "DB_URL",
                "TEST_DATABASE_URL",
                "TEST_DB_URL",
                "DB_TEST_URL",
            ),
            "未授权的连接项",
        )
        values[profile["key"]] = f"{protocol}://runner:{password}@database:{port}/test"
    return values


def prepare(common, profile, db, runner):
    require(
        db and db["network"] and db["evidence"]["scope"] == "native-only",
        "缺少隔离网络",
    )
    from . import pest

    values = environment(profile, db["secret"])
    common = (
        "exec",
        *(v for k, w in values.items() for v in ("-e", k + "=" + w)),
        *common[1:],
    )
    setup = (
        "mkdir -p /tmp/yz-php bootstrap/cache storage/framework/cache/data storage/framework/sessions "
        "storage/framework/views storage/logs; echo memory_limit=768M > /tmp/yz-php/runner.ini; "
        + ("test ! -e .env.testing; test ! -L .env.testing; "
           "(umask 077; set -C; printenv | grep -E "
           "'^(APP_ENV|APP_KEY|DB_CONNECTION|DB_DATABASE|DB_HOST|DB_PORT|DB_USERNAME|DB_PASSWORD|MAIL_MAILER|MAIL_DRIVER|QUEUE_CONNECTION|CACHE_DRIVER|CACHE_STORE|SESSION_DRIVER)=' "
           "> .env.testing); grep -q '^APP_ENV=test' .env.testing; "
           if profile.get("pest") else "")
        + composer.MOUNT.replace(" --no-dev", "")
        + "test -x vendor/bin/phpunit; "
        + pest.setup(profile)
    )
    name = profile["connection"]
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name), "测试连接名异常")
    cmd = ["php", "artisan", "migrate", "--no-interaction", "--database=" + name]
    process = runner(
        *common,
        "sh",
        "-ec",
        setup + 'shift 3; exec "$@"',
        "runner",
        "",
        "public",
        "vendor",
        *cmd,
        check=False,
        capture=True,
        timeout=240,
    )
    require(process.returncode == 0, "独立测试数据库迁移或自动加载器未就绪")
    fixture = profile.get("fixture")
    proof = {}
    if profile.get("pest"):
        proof["pest"] = pest.initialize(profile, common, runner)
    if fixture:
        require(
            re.fullmatch(r"[A-Z][A-Za-z0-9]*Seeder", fixture["name"]),
            "数据准备声明不明确",
        )
        seed = [
            "php",
            "artisan",
            "db:seed",
            "--no-interaction",
            "--database=" + name,
            "--class=" + fixture["name"],
        ]
        seeded = runner(*common, *seed, check=False, capture=True, timeout=240)
        require(seeded.returncode == 0, "测试数据初始化未完成，未执行测试套件")
        proof["fixture"] = dict(
            command=seed,
            exit_code=0,
            sources=fixture["sources"],
            output_sha256=hashlib.sha256(seeded.stdout).hexdigest(),
        )
    return common, dict(
        command=cmd,
        exit_code=0,
        record=dict(
            scope="native-only",
            driver=profile["database"],
            connection=profile["connection"],
            variable=profile["key"],
            **proof,
            suite=profile["suite"],
            inputs=profile["inputs"],
            output_sha256=hashlib.sha256(process.stdout).hexdigest(),
        ),
    )
