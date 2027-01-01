"""Boot a locked Symfony front controller with a disposable Doctrine database.

This adapter does not run Composer plugins or scripts. It instantiates the
runtime's own template in the isolated vendor directory. Production state,
application code, services and the native test database are never shared.
"""

from __future__ import annotations

import hashlib
import json
import re

from . import composer
from .formats import require
from .sandbox import read

# All runtime configuration is synthetic and scoped to the app's private network.
DATABASES = {"mysql": ("mysql", "8.0"), "pgsql": ("postgres", "16-alpine")}


def options(root):
    paths = (
        "public/index.php",
        "bin/console",
        "composer.json",
        "composer.lock",
        "config/packages/doctrine.yaml",
        "config/packages/doctrine_migrations.yaml",
    )
    if any(not (root / p).is_file() or (root / p).is_symlink() for p in paths):
        return []
    if (root / "vendor").exists() or any(
        (root / p).is_file()
        for p in (".env.local", ".env.local.php", ".env.prod.local", ".env.test.local")
    ):
        return []
    if not all("vendor/autoload_runtime.php" in read(root / p) for p in paths[:2]):
        return []
    manifest = json.loads(
        (root / "composer.json").read_bytes(), object_pairs_hook=composer.unique
    )
    if not {
        "symfony/runtime",
        "symfony/framework-bundle",
        "doctrine/doctrine-migrations-bundle",
    } <= set(manifest.get("require", {})) or "runtime" in manifest.get("extra", {}):
        return []
    drivers = set()
    cfg = read(root / "config/packages/doctrine.yaml")
    if not re.search(r"%env\((?:resolve:)?DATABASE_URL\)%", cfg):
        return []
    for item in re.findall(
        r"""(?im)^\s*driver:\s*['"]?pdo_(mysql|pgsql|sqlite)['"]?\s*(?:#.*)?$""", cfg
    ):
        drivers.add(item.lower())
    if not drivers:
        for p in (root / ".env", root / ".env.example", root / "Dockerfile"):
            for scheme in re.findall(
                r"""(?im)^\s*(?:ENV\s+)?DATABASE_URL\s*=\s*['"]?(mysql|pgsql|postgresql|sqlite)://""",
                read(p),
            ):
                drivers.add(scheme.lower().replace("postgresql", "pgsql"))
    if len(drivers) != 1:
        return []
    vendor, series, packages = composer.inspect(root, framework=True)
    require(
        vendor == "vendor" and "symfony/runtime" in packages, "没有可验证的启动依赖"
    )
    reference = packages["symfony/runtime"][2]
    migrations = sorted(
        p
        for p in (root / "migrations").rglob("*.php")
        if p.is_file() and not p.is_symlink() and "AbstractMigration" in read(p)
    )
    if not migrations:
        return []
    return [
        dict(
            kind="doctrine_migrate",
            mode="isolated_new_database",
            entry=paths[0],
            series=series,
            database=drivers.pop(),
            files={
                p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in paths
            },
            runtime_commit=reference,
            scripts=False,
            plugins=False,
            migrations=len(migrations),
        )
    ]


def environment(profile, password, *, native=False):
    urls = dict(
        mysql=f"mysql://runner:{password}@database:3306/test?charset=utf8mb4",
        pgsql=f"postgresql://runner:{password}@database:5432/test",
        sqlite="sqlite:////tmp/yz.sqlite",
    )
    env = dict(
        APP_ENV="test" if native else "prod",
        APP_DEBUG="0",
        APP_SECRET=password,
        DATABASE_URL=urls[profile["database"]],
        MAILER_URL="null://null",
        MAILER_DSN="null://null",
        MAILER_FROM="qa@example.invalid",
        CORS_ALLOW_ORIGIN="^https?://localhost$",
        MESSENGER_TRANSPORT_DSN="in-memory://",
    )
    # CLI tests are not served through the sandbox HTTP gateway. Preserve
    # the router's test defaults (including absence of a public origin).
    if not native:
        env["DEFAULT_URI"] = "http://127.0.0.1"
    return env


# $3 is always "vendor". Only the two standard placeholders are resolved.
# PHP runs with dropped capabilities in a tmpfs. No user commands or network fetches.
RUNTIME = r"""test ! -e vendor/autoload_runtime.php; php -r '
$src = "vendor/symfony/runtime/Internal/autoload_runtime.template";
$content = file_get_contents($src);
foreach (["%runtime_options%", "%runtime_class%"] as $k) if (substr_count($content,$k) !== 1) exit(2);
$out = strtr($content, [
 "%runtime_class%" => "\\Symfony\\Component\\Runtime\\SymfonyRuntime::class",
 "%runtime_options%" => "[\"project_dir\" => dirname(__DIR__), \"disable_dotenv\" => true]"
]);
if (!file_put_contents("vendor/autoload_runtime.php",$out)) exit(3);
'; php -l vendor/autoload_runtime.php; mkdir -p var/cache var/log; """
MIGRATE = (
    "echo migrate > /tmp/.yz-stage; "
    "php bin/console doctrine:migrations:migrate --no-ansi -v --no-interaction --allow-no-migration "
    "> /tmp/.yz-migrations; echo serve > /tmp/.yz-stage; "
)


def install(dev=False):
    mount = composer.MOUNT
    if dev:
        mount = mount.replace(" --no-dev", " --dev")
    return mount + RUNTIME


def run(sb, profile):
    from .environments import php_suites

    require(profile in options(sb.root) and not sb.services, "部署依据变化或非空环境")
    deps = sb.info["dependencies"]
    info = sb.info["php_initialization"] = dict(
        profile=profile,
        state="installing",
        entry="bin/console doctrine:migrations:migrate",
    )
    suites = php_suites(sb.root)
    if suites and "phpunit/phpunit" in json.loads(read(sb.root / "composer.json")).get(
        "require-dev", {}
    ):
        try:
            test_image, _ = composer.replay(
                sb.root, deps, framework=True, development=True
            )
        except (ValueError, OSError) as exc:
            sb.issues.append("Composer 开发依赖未就绪 " + type(exc).__name__)
        else:
            sb.project["php_suites"] = suites
            sb.project["php_profile"] = profile
            sb.project["runners"].pop("undetected", None)
            sb.project["runners"].update(dict.fromkeys(suites, test_image))
    if suites and not sb.project.get("php_suites"):
        sb.issues.append("PHPUnit 缺少可复核的开发依赖，保留运行时验收")
    image, vendor = composer.replay(sb.root, deps, framework=True)
    require(vendor == "vendor", "不支持其他依赖路径")
    if profile["database"] in DATABASES:
        sb.infrastructure("database", DATABASES[profile["database"]])
    env = environment(profile, sb.secret)
    info.update(state="pending", runtime_image=image, configuration=sorted(env))
    sb.start(
        "application",
        image,
        [
            "-ec",
            "cp -R /source /tmp/project; cd /tmp/project; echo install > /tmp/.yz-stage; "
            + install()
            + MIGRATE
            + "exec php -d variables_order=EGPCS -S 0.0.0.0:8080 -t public",
            "runner",
            "",
            "public",
            "vendor",
        ],
        env=env,
        source=True,
        entry="/bin/sh",
    )
    sb.primary = ("application", 8080)
    sb.info["services"][-1].update(
        entry=profile["entry"], port=8080, stages=["install", "migrate", "serve"]
    )
    sb.gateway()
    info["state"] = "service_responded"
    sb.info["state"] = dict(framework="php", roles=[], paths=[])
