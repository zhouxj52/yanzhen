"""Read a Laravel/Pest test job without executing its workflow or Composer hooks."""

import hashlib
import json
import re

from .formats import require

RUN = re.compile(
    r"(?:php artisan test|(?:php )?(?:\./)?vendor/bin/pest)(?: --parallel)?"
)
MIGRATE = re.compile(r"php artisan migrate(?: --(?:force|no-interaction))*")
PASSPORT = re.compile(r"php artisan passport:(keys|install)(?: --no-interaction)?")
PLUGIN = re.compile(r"[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+")


def select(root, driver, dependencies):
    """Choose the CI job matching the declared deployment driver among actual test jobs."""
    from .sandbox import checked_yaml

    if driver not in {"mysql", "pgsql"}:
        return
    rows = []
    for directory in (".github/workflows", ".forgejo/workflows", ".gitea/workflows"):
        for file in sorted((root / directory).glob("*.y*ml")):
            if (
                not file.is_file()
                or file.is_symlink()
                or not re.fullmatch(r"[\w.-]+\.ya?ml", file.name)
                or not file.resolve().is_relative_to(root.resolve())
            ):
                continue
            try:
                doc = checked_yaml(file)
            except (ValueError, OSError, RecursionError, UnicodeError):
                continue
            if (
                not isinstance(doc, dict)
                or "defaults" in doc
                or not isinstance(doc.get("jobs"), dict)
            ):
                continue
            for name, job in doc["jobs"].items():
                if (
                    not isinstance(job, dict)
                    or not isinstance(name, str)
                    or not re.fullmatch(r"[\w.-]+", name)
                    or not isinstance(job.get("steps"), list)
                    or any(k in job for k in ("if", "defaults", "continue-on-error"))
                ):
                    continue
                migrate = False
                passport = None
                for step in job["steps"]:
                    if not isinstance(step, dict) or not isinstance(
                        step.get("run"), str
                    ):
                        continue
                    if (
                        not isinstance(step.get("env"), dict)
                        or step["env"].get("DB_CONNECTION") != driver
                        or any(
                            k in step
                            for k in (
                                "if",
                                "working-directory",
                                "continue-on-error",
                                "shell",
                            )
                        )
                    ):
                        migrate = False
                        continue
                    lines = [
                        s.strip()
                        for s in step["run"].splitlines()
                        if s.strip() and not s.strip().startswith("#")
                    ]
                    if len(lines) == 1 and RUN.fullmatch(lines[0]) and migrate:
                        rows.append(
                            dict(
                                source=file.relative_to(root).as_posix(),
                                job=name,
                                sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                                driver=driver,
                                trigger=lines[0],
                                passport=passport,
                                mode="serial",
                                parity="unverified",
                            )
                        )
                        migrate = False
                        continue
                    migrate = False
                    passport = None
                    valid = True
                    for line in lines:
                        if line == "php artisan key:generate" and not migrate:
                            continue
                        # A fresh writable tmpfs replaces CI's permission adjustments.
                        # Never execute chmod from a job or import its modes.
                        if (
                            migrate
                            and re.fullmatch(
                                r"chmod(?: -R)? [0-7]{3,4}(?: (?:storage|bootstrap/cache)(?:/[\w.-]+)*)+",
                                line,
                            )
                            and ".." not in line
                        ):
                            continue
                        if MIGRATE.fullmatch(line) and not migrate:
                            migrate = True
                        elif (
                            (match := PASSPORT.fullmatch(line))
                            and migrate
                            and not passport
                            and "laravel/passport" in dependencies
                        ):
                            passport = match[1]
                        else:
                            valid = False
                    migrate = migrate and valid
    if len(rows) == 1:
        return rows[0]


def plugins(lock, spec):
    """Derive Pest v3's declarative class index in installed package order."""
    packages = sorted(
        lock["packages"] + lock.get("packages-dev", []), key=lambda p: p["name"]
    )
    versions = {p["name"]: p.get("version", "") for p in packages}
    if not all(
        re.fullmatch(r"v?3\.\d+\.\d+", versions.get(k, ""))
        for k in ("pestphp/pest", "pestphp/pest-plugin")
    ):
        return
    entries = []
    for pkg in [*packages, spec]:
        extra = pkg.get("extra") or {}
        config = extra.get("pest", {}) if isinstance(extra, dict) else {}
        if not isinstance(config, dict):
            return
        items = config.get("plugins", [])
        if not isinstance(items, list) or any(
            not isinstance(k, str) or not PLUGIN.fullmatch(k) for k in items
        ):
            return
        entries.extend(items)
    if (
        len(set(entries)) == len(entries)
        and entries
        and any(x.startswith("Pest\\Plugins\\") for x in entries)
    ):
        return entries


def candidate(root, bootstrap, libs, spec, files):
    from .php_runtime import options

    if (
        "pestphp/pest" not in spec.get("require-dev", {})
        or "pestphp/pest" not in libs
        or not bootstrap
        or bootstrap.removeprefix("./")
        not in {"tests/bootstrap.php", "vendor/autoload.php"}
    ):
        return
    installer = options(root)
    if len(installer) != 1:
        return
    where = select(root, installer[0]["database"], libs)
    if not where:
        return
    for key in ("tests/Pest.php", bootstrap.removeprefix("./")):
        if key == "vendor/autoload.php":
            continue
        p = root / key
        if (
            not p.is_file()
            or p.is_symlink()
            or not p.resolve().is_relative_to(root.resolve())
        ):
            return
        files.append(p)
    classes = plugins(json.loads((root / "composer.lock").read_bytes()), spec)
    if not classes:
        return
    return dict(
        binary="vendor/bin/pest",
        ci=where,
        bootstrap=bootstrap,
        plugins=classes,
        strategy="pest3-lock",
        install_hooks=False,
    )


def setup(profile):
    info = profile.get("pest")
    if not info:
        return ""
    require(
        info["strategy"] == "pest3-lock"
        and info["install_hooks"] is False
        and info["plugins"]
        and all(PLUGIN.fullmatch(k) for k in info["plugins"]),
        "插件目录有误",
    )
    index = json.dumps(info["plugins"], ensure_ascii=True, separators=(",", ":"))
    # Pass data by hexadecimal bytes only. The actual Pest runner loads these classes.
    return (
        "test -x vendor/bin/pest; test ! -e vendor/pest-plugins.json; "
        "php -r 'file_put_contents(\"vendor/pest-plugins.json\",hex2bin($argv[1])) === false && exit(1);' "
        + index.encode().hex()
        + "; "
    )


def initialize(profile, common, runner):
    info = profile["pest"]
    proof = dict(
        strategy=info["strategy"],
        binary=info["binary"],
        mode="serial",
        settings="temporary .env.testing",
        install_hooks=False,
        ci_sha256=info["ci"]["sha256"],
        plugins_sha256=hashlib.sha256(
            json.dumps(info["plugins"], separators=(",", ":")).encode()
        ).hexdigest(),
    )
    task = info["ci"]["passport"]
    if task:
        require(task in {"keys", "install"}, "测试初始化动作未声明")
        command = ["php", "artisan", "passport:" + task, "--no-interaction"]
        outcome = runner(*common, *command, check=False, capture=True, timeout=120)
        require(outcome.returncode == 0, "独立测试服务初始化失败")
        proof["passport"] = dict(
            command=command,
            exit_code=0,
            output_sha256=hashlib.sha256(outcome.stdout).hexdigest(),
        )
    return proof
