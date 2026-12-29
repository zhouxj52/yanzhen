"""Prepare the declared PHPUnit connection independently of the running PHP app."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import subprocess

from defusedxml import ElementTree

from . import composer
from .formats import require

SQLITE_FILE = "/tmp/yz-phpunit.sqlite"
SQLITE_READY = b"laravel-sqlite-ready\n"

# Execute only inside the existing read-only, network-disabled native worker.
# Validate the effective Laravel config before requesting any PDO connection.
# A separate process cannot prepare an in-memory schema for PHPUnit.
SQLITE_PROBE = r"""
$path = getenv('DB_DATABASE');
$environment = getenv('APP_ENV');
if (!in_array($environment, ['test','testing'], true)) exit(10);
if ($path !== ':memory:') {
    if ($path !== '/tmp/yz-phpunit.sqlite') exit(11);
    umask(0077);
    $file = fopen($path, 'x');
    if (!$file || !fclose($file)) exit(12);
}
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$app->make(\Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$config = $app['config'];
$conn = $config->get('database.connections.sqlite');
if ($app->environment() !== $environment
    || $config->get('database.default') !== 'sqlite'
    || ($conn['driver'] ?? null) !== 'sqlite'
    || ($conn['database'] ?? null) !== $path
    || !empty($conn['url']) || isset($conn['read']) || isset($conn['write'])
    || ($path !== ':memory:' && (is_link($path) || !is_file($path)))) exit(13);
$pdo = $app['db']->connection()->getPdo();
if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite') exit(14);
$dbs = $pdo->query('PRAGMA database_list')->fetchAll(PDO::FETCH_ASSOC);
if (count($dbs) !== 1 || $dbs[0]['name'] !== 'main'
    || $dbs[0]['file'] !== ($path === ':memory:' ? '' : $path)
    || (string)$pdo->query('SELECT 1')->fetchColumn() !== '1') exit(15);
echo "laravel-sqlite-ready\n";
"""


def _php_text(path):
    # Ignore commented examples and preserve quoted literals such as URLs.
    text = path.read_text(encoding="utf-8-sig")
    return re.sub(
        r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|/\*.*?\*/|(?://|#)[^\n]*""",
        lambda m: m[1] or " ",
        text,
        flags=re.DOTALL,
    )


def _sqlite_config(path, *, empty_database):
    """Only a candidate. Runtime must still prove the effective DB and PDO filename."""
    text = _php_text(path)
    if not text.startswith("<?php") or "<<<" in text or "?>" in text:
        return False
    returned = re.split(r"\breturn\s*\[", text)
    if len(returned) != 2:
        return False
    # Name resolution must come from the returned connections array, not
    # another service section, an unused variable, or a second default.
    fields = {}
    stack = []
    for token in re.finditer(
        r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")(\s*=>\s*(\[)?)?|[\[\]]""",
        returned[1],
    ):
        if token[2]:
            key = token[1][1:-1]
            route = (*stack, key)
            if route in (("default",), ("connections",), ("connections", "sqlite")):
                if route in fields:
                    return False
                fields[route] = token.start()
            if token[3]:
                stack.append(key)
        elif token[0] == "[":
            stack.append(None)
        elif token[0] == "]":
            if not stack:
                break
            stack.pop()
    if ("default",) not in fields or ("connections", "sqlite") not in fields:
        return False
    text = returned[1]
    blocks = re.findall(r"""['"]sqlite['"]\s*=>\s*\[([^\[\]]*)\]""", text)
    if (
        len(blocks) != 1
        or len(re.findall(r"""['"]sqlite['"]\s*=>""", text)) != 1
        or not re.search(r"""['"]connections['"]\s*=>\s*\[""", text)
        or not re.match(
            r"""['"]default['"]\s*=>\s*(?:\w+\s*\(\s*)?env\(\s*['"]DB_CONNECTION['"]\s*[,)]""",
            text[fields[("default",)] :],
        )
    ):
        return False
    block = blocks[0]
    keys = re.findall(r"""['"]([^'"]+)['"]\s*=>""", block)
    # A blank database name does not by itself distinguish file and memory.
    # Require a Laravel-local file fallback. Never copy or open that path.
    if empty_database and not re.search(
        r"""['"]database['"]\s*=>\s*(?:\w+\s*\(\s*)?env\(\s*['"]DB_DATABASE['"]\s*\)?\s*,\s*"""
        r"""(?:storage|database)_path\(\s*['"](?:[\w-]+/)*[\w-]+\.(?:sqlite3?|db)['"]\s*\)\s*\)\s*(?:,|$)""",
        block,
    ):
        return False
    # Laravel skeletons can use an optional, unset DB_URL. The runner checks
    # that no URL, alternate reader or writer is resolved before querying PDO.
    return bool(
        len(keys) == len(set(keys)) == block.count("=>")
        and not {"host", "read", "write", "port", "username", "password"} & set(keys)
        and "..." not in block
        and re.search(r"""['"]driver['"]\s*=>\s*['"]sqlite['"]\s*(?:,|$)""", block)
        and re.search(
            r"""['"]database['"]\s*=>\s*(?:\w+\s*\(\s*)?env\(\s*['"]DB_DATABASE['"]\s*[,)]""",
            block,
        )
        and (
            "url" not in keys
            or re.search(
                r"""['"]url['"]\s*=>\s*env\(\s*['"](?:DB_URL|DATABASE_URL)['"]\s*\)\s*(?:,|$)""",
                block,
            )
        )
    )


def _sqlite_setup(root, xml, variables, files, config):
    """Require an explicit test DB and evidence that the suite owns its schema."""
    if (
        variables.get("DB_DATABASE") not in ("", ":memory:")
        or len(xml.findall("./php")) != 1
        or xml.findall("./testsuites/testsuite/exclude")
        or xml.findall("./extensions/*")
        or any(
            k.startswith("stopOn")
            and k not in ("stopOnFailure", "stopOnError", "stopOnDefect")
            and v not in ("0", "false")
            for k, v in xml.attrib.items()
        )
        or any(r.tag not in ("env", "server") for r in xml.find("php"))
        or any(k in variables for k in ("APP_CONFIG_CACHE", "APP_BASE_PATH", "APP_KEY"))
        or any(
            (root / path).exists() or (root / path).is_symlink()
            for path in (
                ".env",
                ".env.testing",
                ".env.test",
                "bootstrap/cache/config.php",
            )
        )
    ):
        return
    for row in xml.find("php"):
        if (
            not re.fullmatch("[A-Z][A-Z0-9_]*", row.get("name", ""))
            or not {"name", "value"} <= row.attrib.keys() <= {"name", "value", "force"}
            or row.get("name") == "DB_DATABASE"
            and (row.tag != "env" or row.get("force", "false") not in ("false", "0"))
        ):
            return
    for path in ("bootstrap/app.php", "artisan"):
        f = root / path
        if not f.is_file() or f.resolve() != root.resolve() / path:
            return
        files.append(f)
    if any(
        f.resolve() != root.resolve() / f.relative_to(root) for f in files
    ) or not _sqlite_config(config, empty_database=variables["DB_DATABASE"] == ""):
        return
    # Require a test in a configured suite directory as the schema declaration.
    # This alone cannot prove that a particular test or migration has run.
    # No standalone migrate, seed or fresh command can prepare an in-memory DB.
    for directory in xml.findall("./testsuites/testsuite/directory"):
        folder = (directory.text or "").strip().removeprefix("./")
        suffix = directory.get("suffix", "Test.php")
        if (
            not re.fullmatch(r"tests?(?:/[\w-]+)*", folder)
            or not re.fullmatch(r"[\w-]*\.php", suffix)
            or directory.get("phpVersion")
        ):
            continue
        base = root / folder
        if not base.is_dir() or base.resolve() != root.resolve() / folder:
            continue
        for f in sorted(base.rglob("*" + suffix)):
            rel = f.relative_to(root)
            if (
                not re.fullmatch(r"tests?(?:/[\w-]+)+\.php", rel.as_posix())
                or f.resolve() != root.resolve() / rel
                or not f.is_file()
            ):
                continue
            text = _php_text(f)
            trait = re.search(
                r"(?m)^\s*use\s+Illuminate\\Foundation\\Testing\\(RefreshDatabase|DatabaseMigrations)\s*;",
                text,
            )
            if (
                trait
                and text.startswith("<?php")
                and "<<<" not in text
                and re.search(
                    r"\bclass\s+\w+\s+extends\s+[\w\\]+\s*\{[^}]*\buse\s+"
                    + trait[1]
                    + r"\s*;",
                    text,
                )
                and re.search(r"\bpublic\s+function\s+test\w*\s*\(", text)
            ):
                files.append(f)
                return {
                    "protocol": "laravel-sqlite/v1",
                    "storage": "memory"
                    if variables["DB_DATABASE"] == ":memory:"
                    else "tmpfs",
                    "schema": "suite",
                    "trait": trait[1],
                    "source": rel.as_posix(),
                    "stop_early": any(
                        k in ("stopOnFailure", "stopOnDefect")
                        and v not in ("false", "0")
                        for k, v in xml.attrib.items()
                    ),
                }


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
    xml = ElementTree.fromstring((root / path).read_bytes(), forbid_dtd=True)
    if xml.tag != "phpunit":
        return
    pest_info = {}
    if "pestphp/pest" in spec.get("require-dev", {}):
        from .pest import candidate

        pest_info = candidate(root, xml.get("bootstrap"), libs, spec, files)
        if not pest_info:
            return
    elif "phpunit/phpunit" not in spec.get("require-dev", {}) or xml.get(
        "bootstrap"
    ) not in ("vendor/autoload.php", "./vendor/autoload.php"):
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
        and not (name == "sqlite" and k == "DB_DATABASE" and not pest_info)
        for k in variables
    ):
        return
    if name == "sqlite":
        if (
            pest_info
            or "laravel/framework" not in spec.get("require", {})
            or not libs["laravel/framework"]
            or not libs["phpunit/phpunit"]
        ):
            return
        lock = json.loads((root / "composer.lock").read_bytes())
        if not any(
            p["name"] == "laravel/framework" for p in lock.get("packages", [])
        ) or not any(
            p["name"] == "phpunit/phpunit" for p in lock.get("packages-dev", [])
        ):
            return
        try:
            strategy = _sqlite_setup(root, xml, variables, files, config)
        except (OSError, RuntimeError, UnicodeError):
            return
        if not strategy:
            return
        result = {"database": "sqlite", "key": "DB_DATABASE", "sqlite": strategy}
    else:
        result = connection(config.read_text(), name)
    if result:
        return dict(
            kind="artisan_test",
            framework="laravel",
            connection=name,
            suite=path,
            server_key=bool(variables.get("APP_KEY")),
            app_env=variables["APP_ENV"],
            fixture=None if name == "sqlite" else declared_fixture(root, spec, name),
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
        scope = phpunit_scope(sb.root, profile)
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
    if scope:
        sb.project["phpunit_scope"] = scope
    else:
        sb.project.pop("phpunit_scope", None)
    sb.project["runners"].pop("undetected", None)
    sb.project["runners"].update(dict.fromkeys(suites, test_image))
    return True


def environment(profile, password):
    driver = profile["database"]
    values = dict(
        APP_ENV=profile.get("app_env", "testing"),
        DB_CONNECTION=profile["connection"],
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
    if driver == "sqlite":
        strategy = profile["sqlite"]
        require(
            password is None
            and values["APP_ENV"] in ("test", "testing")
            and values["DB_CONNECTION"] == "sqlite"
            and profile["key"] == "DB_DATABASE"
            and profile["server_key"] is False
            and profile["fixture"] is None
            and "pest" not in profile
            and strategy["protocol"] == "laravel-sqlite/v1"
            and strategy["schema"] == "suite"
            and strategy["storage"] in ("tmpfs", "memory"),
            "SQLite 测试模式与声明不符",
        )
        values["DB_DATABASE"] = (
            SQLITE_FILE if strategy["storage"] == "tmpfs" else ":memory:"
        )
        return values
    require(re.fullmatch("[0-9a-f]{32,}", password), "缺少独立测试数据库")
    require(driver in ("mysql", "pgsql"), "未知测试数据库")
    protocol, port = ("postgres", "5432") if driver == "pgsql" else ("mysql", "3306")
    values.update(
        DB_HOST="database",
        DB_PORT=port,
        DB_DATABASE="test",
        DB_USERNAME="runner",
        DB_PASSWORD=password,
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


def prepare(common, profile, db, runner, *, image=None):
    from . import pest

    sqlite = profile["database"] == "sqlite"
    if sqlite:
        require(
            db is None and re.fullmatch("sha256:[0-9a-f]{64}", image or ""),
            "原生 SQLite 需要独立执行镜像，禁止关联应用或数据库服务",
        )
        state = runner(
            "inspect",
            "--format",
            "{{.Image}} {{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} "
            '{{range .Mounts}}{{if eq .Destination "/source"}}{{.RW}}{{end}}{{end}} '
            '{{if index .HostConfig.Tmpfs "/tmp"}}tmpfs{{end}}',
            common[-1],
            check=False,
            capture=True,
            timeout=15,
        )
        require(
            state.returncode == 0
            and state.stdout.strip() == (image + " none true false tmpfs").encode(),
            "原生 SQLite 镜像、只读源码、临时目录或网络隔离未核实",
        )
    else:
        require(
            db and db["network"] and db["evidence"]["scope"] == "native-only",
            "缺少隔离网络",
        )
    values = environment(profile, None if sqlite else db["secret"])
    common = (
        "exec",
        *(v for k, w in values.items() for v in ("-e", k + "=" + w)),
        *common[1:],
    )
    setup = (
        "mkdir -p /tmp/yz-php bootstrap/cache storage/framework/cache/data storage/framework/sessions "
        "storage/framework/views storage/logs; echo memory_limit=768M > /tmp/yz-php/runner.ini; "
        + (
            "test ! -e .env.testing; test ! -L .env.testing; "
            "(umask 077; set -C; printenv | grep -E "
            "'^(APP_ENV|APP_KEY|DB_CONNECTION|DB_DATABASE|DB_HOST|DB_PORT|DB_USERNAME|DB_PASSWORD|MAIL_MAILER|MAIL_DRIVER|QUEUE_CONNECTION|CACHE_DRIVER|CACHE_STORE|SESSION_DRIVER)=' "
            "> .env.testing); grep -q '^APP_ENV=test' .env.testing; "
            if profile.get("pest")
            else ""
        )
        + composer.MOUNT.replace(" --no-dev", "")
        + "test -x vendor/bin/phpunit; "
        + pest.setup(profile)
    )
    name = profile["connection"]
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name), "测试连接名异常")
    cmd = (
        ["php", "-r", SQLITE_PROBE]
        if sqlite
        else ["php", "artisan", "migrate", "--no-interaction", "--database=" + name]
    )
    process = runner(
        *common,
        "sh",
        "-ec",
        (("{ " + setup + "} >&2; ") if sqlite else setup) + 'shift 3; exec "$@"',
        "runner",
        "",
        "public",
        "vendor",
        *cmd,
        check=False,
        capture=True,
        timeout=240,
    )
    if sqlite:
        if process.returncode != 0 or process.stdout != SQLITE_READY:
            reason = {
                10: "测试环境不匹配",
                11: "测试文件路径不匹配",
                12: "未能新建独立临时库",
                13: "Laravel 实际生效的连接与测试声明不一致",
                14: "实际 PDO 驱动并非 SQLite",
                15: "数据库清单或查询结果不匹配",
            }.get(process.returncode, "自动加载、框架启动或探测回执异常")
            raise ValueError("原生 SQLite 准备未完成，" + reason + "，未执行测试套件")
        return common, {
            "command": [
                "php",
                "-r",
                "sha256:" + hashlib.sha256(SQLITE_PROBE.encode()).hexdigest(),
            ],
            "exit_code": 0,
            "record": {
                "protocol": "laravel-sqlite/v1",
                "scope": "native-only",
                "network": "none",
                "readonly_source": True,
                "scratch": "tmpfs",
                "image": image,
                "driver": "sqlite",
                "connection": name,
                "variable": "DB_DATABASE",
                "suite": profile["suite"],
                "inputs": profile["inputs"],
                "storage": profile["sqlite"]["storage"],
                "schema": "suite",
                "probe": "laravel-pdo-database-list",
                "output_sha256": hashlib.sha256(process.stdout).hexdigest(),
            },
        }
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


# These are test arguments only. Never invoke a composer script or shell.
def _declared_suite(command, path):
    if not isinstance(command, str) or not re.fullmatch(r"[@A-Za-z0-9_./= \t-]+", command):
        return
    args = command.split()
    if args and args[0] in ("@php", "php"):
        args.pop(0)
    if not args or args.pop(0).removeprefix("./") != "vendor/bin/phpunit":
        return
    flags = {}
    while args:
        flag, sep, value = args.pop(0).partition("=")
        if flag == "-c":
            flag = "--configuration"
        if flag not in ("--configuration", "--no-coverage", "--testsuite") or flag in flags:
            return
        if flag == "--no-coverage":
            if sep:
                return
            flags[flag] = True
            continue
        if not sep:
            if not args:
                return
            value = args.pop(0)
        flags[flag] = value
    if flags.get("--no-coverage") and flags.get("--configuration", "").removeprefix("./") == path:
        return flags.get("--testsuite")


def phpunit_scope(root, profile):
    """Freeze the full test configuration before deriving optional, narrower invocations."""
    if (
        profile.get("database") != "sqlite"
        or profile.get("kind") != "artisan_test"
        or profile.get("pest")
    ):
        return
    path = profile["suite"]
    tree = ElementTree.fromstring((root / path).read_bytes(), forbid_dtd=True)
    cache = bool(
        set(x.strip() for x in tree.get("executionOrder", "").split(",")) & {"defects", "duration"}
    )
    coverage = tree.findall("./coverage")
    requested = bool(
        coverage
        and (coverage[0].findall("./report/*") or coverage[0].get("pathCoverage") in ("true", "1"))
    )
    if not cache and not requested:
        return
    lock = json.loads((root / "composer.lock").read_bytes(), object_pairs_hook=composer.unique)
    versions = [
        v.removeprefix("v")
        for pkg in lock["packages-dev"]
        if pkg["name"] == "phpunit/phpunit" and isinstance(v := pkg.get("version"), str)
    ]
    if len(versions) != 1 or not re.fullmatch(r"[1-9][0-9]+\.[0-9]+\.[0-9]+", versions[0]):
        return
    names = [row.get("name", "") for row in tree.findall("./testsuites/testsuite")]
    # Do not make a partial selection from ambiguous or invalid suite names.
    selectable = (
        len(tree.findall("testsuites")) == 1
        and len(set(names)) == len(names)
        and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", n) for n in names)
    )
    allowed = {}
    if selectable and requested and len(coverage) == 1:
        scripts = json.loads(
            (root / "composer.json").read_bytes(), object_pairs_hook=composer.unique
        ).get("scripts", {})
        for key, raw in sorted(scripts.items() if isinstance(scripts, dict) else ()):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", key):
                continue
            if isinstance(raw, list) and len(raw) == 1:
                raw = raw[0]
            name = _declared_suite(raw, path)
            if name in names:
                allowed.setdefault(
                    name, dict(suite=name, script=key, sha256=hashlib.sha256(raw.encode()).hexdigest())
                )
    return dict(
        protocol="phpunit-scope/v1",
        version=versions[0],
        cache=cache,
        config=path,
        inputs={k: profile["inputs"][k] for k in (path, "composer.json", "composer.lock")},
        coverage=requested,
        path_coverage=bool(coverage and coverage[0].get("pathCoverage") in ("true", "1")),
        suites=names if selectable else None,
        optional=[allowed[n] for n in names if n in allowed],
    )


def phpunit_command(scope, name=None):
    cache = (
        ("--cache-directory", "/tmp/private-phpunit-cache")
        if scope["cache"]
        else ("--do-not-cache-result",)
    )
    if name is not None:
        require(name in {row["suite"] for row in scope["optional"]}, "未声明允许无覆盖率的分套件")
    return (
        "vendor/bin/phpunit",
        *cache,
        "--configuration",
        scope["config"],
        *(("--testsuite", name, "--no-coverage") if name is not None else ()),
        "--log-junit",
        "/tmp/result.xml",
    )


def coverage_block(scope, proc):
    """Only an exact, zero-test PHPUnit diagnostic can start supplemental runs."""
    if not scope["coverage"] or proc.returncode != 1:
        return
    raw = getattr(proc, "stdout", None)
    if not raw:
        return
    text = raw.decode("ascii", errors="replace")
    # Store only a strictly recognized runner transcript. Arbitrary project
    # output, application credentials and stack frames stay out of the archive.
    grammar = (
        r"PHPUnit " + re.escape(scope["version"]) + r" by Sebastian Bergmann and contributors\.\s+"
        r"Runtime:\s+PHP \d+\.\d+\.\d+\s+Configuration:\s+/tmp/project/"
        + re.escape(scope["config"])
        + r"\s+"
        r"There was 1 PHPUnit test runner warning:\s+1\) "
        r"No code coverage driver available(?: that supports line, branch, and path coverage)?\s+"
        r"(?:\x1b\[[0-9;]+m)?No tests executed!(?:\x1b\[0m)?\s*"
    )
    if re.fullmatch(grammar, text):
        return dict(
            reason="coverage_driver_unavailable",
            tests=0,
            junit=None,
            output_sha256=hashlib.sha256(raw).hexdigest(),
            transcript=text,
        )


def supplement(report, scope, run):
    """Never replace the failed full invocation with a supplemental pass."""
    from ..verifyagent.schema import digest
    from .runtime_observation import SuiteInterrupted

    record = report["phpunit_partial"]
    workers = {report["phpunit_worker"]}
    record["scope_digest"] = digest(scope)
    allowed = {entry["suite"] for entry in scope["optional"]}
    merged = []
    for name in scope["suites"] or ():
        row = {"name": name, "state": "not_declared"}
        record["suites"].append(row)
        if name not in allowed:
            continue
        row["command"] = list(phpunit_command(scope, name))
        try:
            child = run(name)
        except SuiteInterrupted as exc:
            row.update(state="interrupted", termination=exc.evidence)
        except (ValueError, OSError, subprocess.SubprocessError, ElementTree.ParseError) as exc:
            timeout = isinstance(exc, subprocess.TimeoutExpired) or isinstance(
                exc.__cause__, subprocess.TimeoutExpired
            )
            row.update(state="timeout" if timeout else "blocked")
        else:
            if child["phpunit_worker"] in workers:
                row.update(state="blocked")
                continue
            workers.add(child["phpunit_worker"])
            row.update(state="observed", report=child)
            for ordinal, test in enumerate(child["tests"]):
                # One row per actual execution. Retain its original ID within
                # the child JUnit, including repeat identities across suites.
                merged.append(
                    dict(
                        test,
                        phpunit_suite=name,
                        source_test_id=test["id"],
                        id=digest([name, ordinal, test["id"]]),
                    )
                )
    report.update(tests=merged, metrics={"tests.failed": sum(t["status"] == "failed" for t in merged)})
    record["receipt"] = digest(
        [
            report["phpunit_worker"],
            report["image"],
            report["command"],
            report["exit_code"],
            report["preparation"],
            record["scope_digest"],
            record["full"],
            record["suites"],
        ]
    )


def coverage_gap(report):
    if report.get("phpunit_driver_warning"):
        return "PHPUnit 报告覆盖率驱动不可用，覆盖率未测，保留完整命令实际返回的用例结果。"
    record = report.get("phpunit_partial")
    if not record:
        return None
    rows = record["suites"]
    labels = {
        "not_declared": "未声明免覆盖率执行",
        "interrupted": "中断",
        "blocked": "执行受阻",
        "timeout": "超时",
    }
    parts = []
    for row in rows:
        if row["state"] == "observed":
            child = row["report"]
            size = len(child["tests"])
            outcome = "完整" if child["complete"] else "未完整"
            label = f"无覆盖率补测 {size} 项，{child['metrics']['tests.failed']} 失败，{outcome}"
        else:
            label = labels[row["state"]]
        parts.append(row["name"] + "（" + label + "）")
    return "PHPUnit 缺少匹配的覆盖率驱动，完整任务未执行用例，覆盖率未测。" + (
        "、".join(parts) or "没有可确认的分套件。"
    )
