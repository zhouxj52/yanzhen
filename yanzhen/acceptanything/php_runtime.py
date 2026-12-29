"""Ephemeral Laravel service options, derived from the input snapshot only."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import tempfile
from html.parser import HTMLParser
from pathlib import Path

from ..verifyagent.schema import digest
from . import composer
from .formats import require


def _connection(template: str, database: str):
    values = re.findall(r"(?m)^\s*DB_CONNECTION\s*=\s*([^\n#]*)", template)
    if values:
        if len(values) != 1:
            return None
        name = values[0].strip().strip("\"'")
    else:
        matches = re.findall(
            r"""['"]default['"]\s*=>\s*env\(\s*['"]DB_CONNECTION['"]\s*,\s*['"](mysql|mariadb|pgsql|sqlite)['"]\s*\)""",
            database,
        )
        if len(matches) != 1:
            return None
        name = matches[0]
    if name not in ("mysql", "mariadb", "pgsql", "sqlite"):
        return None
    if name != "sqlite" and not all(
        re.search(r"(?m)^\s*" + field + r"\s*=", template)
        for field in ("DB_HOST", "DB_DATABASE", "DB_USERNAME", "DB_PASSWORD")
    ):
        return None
    return name


class _LandingPage(HTMLParser):
    """Collect static document redirects without running PHP or browser code."""

    def __init__(self):
        super().__init__()
        self.targets = []
        self.ambiguous = False
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "script":
            self.in_script = True
        if (
            tag in {"base", "template", "noscript", "textarea"}
            or (tag == "script" and "src" in fields)
            or any(k.startswith("on") for k in fields)
        ):
            self.ambiguous = True
        if tag == "meta" and len(fields) != len(attrs):
            self.ambiguous = True
        if tag == "meta" and str(fields.get("http-equiv", "")).lower() == "refresh":
            match = re.fullmatch(
                r"\s*\d+\s*;\s*(?i:url)\s*=\s*(\S+)\s*", fields.get("content") or ""
            )
            if not match:
                self.ambiguous = True
            else:
                self.targets.append(match[1])

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if not self.in_script:
            return
        # A secondary client redirect may agree with the meta refresh. It
        # cannot independently select a root or override the static target.
        data = data.strip()
        delayed = re.fullmatch(
            r"(?s)setTimeout\s*\(\s*function\s*\(\s*\)\s*\{(.*?)\}\s*,\s*\d+\s*\)\s*;?",
            data,
        )
        if delayed:
            data = delayed[1].strip()
        if not re.fullmatch(
            r"""(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*(['"])(?:\./|/)?public/?\1\s*;?""",
            data,
        ):
            self.ambiguous = True


def public_landing(root: Path):
    """A second index is admissible only as a literal redirect to the public tree."""
    main, public = root / "index.php", root / "public/index.php"
    if any(p.is_symlink() or not p.is_file() for p in (main, public)) or public.parent.is_symlink():
        return False
    try:
        body = main.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeError):
        return False
    if body.startswith("<?"):
        # Only read the literal HTML payload or a fixed Location header. No
        # includes, dynamic destinations, interpolation, or PHP execution.
        body = re.sub(r"(?i)^<\?php\s+", "", body, count=1)
        while body.startswith(("/*", "//")):
            _, marker, rest = body.partition("*/" if body.startswith("/*") else "\n")
            if not marker:
                return False
            body = rest.lstrip()
        body = re.sub(r"(?i)^declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;\s*", "", body, count=1)
        if re.fullmatch(
            r"""(?i)header\s*\(\s*(['"])location:\s*(?:\./|/)?(?-i:public)/?\1\s*\)\s*;"""
            r"\s*(?:exit\s*(?:\(\s*\))?\s*;\s*)?(?:\?>)?",
            body,
        ):
            return True
        echo = re.fullmatch(r"(?is)echo\s+(['\"])(.*?)\1\s*;\s*(?:\?>)?", body)
        if not echo or echo[1] in echo[2] or (echo[1] == '"' and "$" in echo[2]):
            return False
        body = echo[2]
    if "<?" in body:
        return False
    page = _LandingPage()
    try:
        page.feed(body)
        page.close()
    except (ValueError, AssertionError):
        return False
    return (
        not page.ambiguous
        and not page.in_script
        and len(page.targets) == 1
        and bool(re.fullmatch(r"(?:\./|/)?public/?", page.targets[0]))
    )


def options(root: Path):
    """Keep invalid inputs local to this option, without suppressing other runtimes."""
    if not (root / "artisan").is_file():
        return []
    try:
        required = (
            "composer.json",
            "composer.lock",
            "artisan",
            "bootstrap/app.php",
            "public/index.php",
            ".env.example",
        )
        if (
            any(
                (root / name).exists() or (root / name).is_symlink()
                for name in (".env", "bootstrap/cache/config.php")
            )
            or (root / "public").is_symlink()
        ):
            return []
        landing = root / "index.php"
        if landing.exists() or landing.is_symlink():
            if not public_landing(root):
                return []
            required += ("index.php",)
        dbfiles = [
            p
            for p in (
                root / "config" / "database.php",
                root / "app" / "Config" / "database.php",
            )
            if p.is_file()
        ]
        if len(dbfiles) != 1:
            return []
        migrations = sorted((root / "database/migrations").glob("*.php"))
        files = [root / f for f in required] + dbfiles + migrations
        if not migrations or any(
            not f.is_file()
            or f.is_symlink()
            or not f.resolve().is_relative_to(root.resolve())
            for f in files
        ):
            return []
        manifest = json.loads((root / "composer.json").read_bytes())
        vendor, _, packages = composer.inspect(root)
        if (
            "laravel/framework" not in manifest.get("require", {})
            or not packages.get("laravel/framework")
            or vendor != "vendor"
        ):
            return []
        template = (root / ".env.example").read_text(encoding="utf-8-sig")
        if not re.search(r"(?m)^\s*APP_KEY\s*=", template):
            return []
        driver = _connection(template, dbfiles[0].read_text(encoding="utf-8-sig"))
        if not driver:
            return []
        evidence = {
            f.relative_to(root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in files
        }
        preferred = composer.runtimes(root, only_if_incompatible=True)
        return [
            dict(
                kind="artisan_migrate",
                framework="laravel",
                database=driver,
                mode="isolated_new_database",
                migrations=len(migrations),
                entry="public/index.php",
                template=".env.example",
                source=digest(evidence),
                **({"runtime": preferred[0]} if preferred else {}),
            )
        ]
    except (KeyError, TypeError, ValueError, OSError, AttributeError):
        return []


class Profile:
    def __init__(self, driver):
        self.driver = driver

    def render(self, secret, port, external=None):
        """No project values, endpoints or credentials are copied from the template."""
        require(type(external) is int and 0 < external < 65536, "缺少临时服务端口")
        values = dict(
            # A no-dev deployment cannot load development-only providers.
            # Use an isolated staging environment, never a production identity.
            APP_ENV="staging",
            APP_DEBUG="false",
            APP_KEY="base64:" + base64.b64encode(secrets.token_bytes(32)).decode(),
            APP_URL=f"http://127.0.0.1:{external}",
            DB_CONNECTION=self.driver,
            MAIL_MAILER="log",
            MAIL_DRIVER="log",
            SESSION_DRIVER="file",
            QUEUE_CONNECTION="sync",
            CACHE_STORE="file",
            CACHE_DRIVER="file",
        )
        if self.driver == "sqlite":
            values.update(DB_DATABASE="/tmp/yz-db.sqlite")
        else:
            require(re.fullmatch("[0-9a-f]+", secret), "缺少隔离服务凭据")
            values.update(
                DB_HOST="database",
                DB_PORT="5432" if self.driver == "pgsql" else "3306",
                DB_DATABASE="test",
                DB_USERNAME="runner",
                DB_PASSWORD=secret,
            )
        return "".join(f"{key}={value}\n" for key, value in values.items())


def prepare(sb, profile, extras):
    """Bind an empty provider; Laravel and its migrations run only in the disposable copy."""
    require(profile in options(sb.root), "PHP 启动依据已改变")
    require(not sb.pending_overlay and not sb.services, "PHP 需要独立临时网络")
    driver = profile["database"]
    if driver == "pgsql":
        sb.infrastructure("database", ("postgres", "16-alpine"))
    elif driver in ("mysql", "mariadb"):
        sb.infrastructure("database", ("mariadb", "10.6"))
        if driver == "mysql":
            sb.info["warnings"].append(
                "使用隔离 MariaDB 兼容服务，未确认 MySQL 部署等价性"
            )
    dest = Path(tempfile.mkdtemp(dir=sb.root.parent))
    dest.chmod(0o755)
    extras.extend(
        ["--mount", f"type=bind,source={dest},target=/run/yz-config,readonly"]
    )
    sb.pending_overlay = (Profile(driver), dest, 8080)
    sb.info["php_initialization"] = dict(
        profile=profile, state="pending", entry="artisan migrate --no-interaction", app_env="staging"
    )


# The destination is always a copy on an isolated tmpfs. PHP only starts after
# the migration command succeeds. No seed, refresh, plugin or Composer hooks.
SETUP = (
    "for i in $(seq 1 300); do test -f /run/yz-config/settings && break; sleep 0.2; done; "
    "test ! -e .env; cp /run/yz-config/settings .env; "
    "mkdir -p bootstrap/cache storage/framework/cache/data storage/framework/sessions storage/framework/views storage/logs; "
    "if grep -qx DB_CONNECTION=sqlite .env; then touch /tmp/yz-db.sqlite; fi; "
    "echo migrate > /tmp/.yz-stage; "
    "php artisan migrate --no-interaction > /tmp/.yz-migrations 2>&1; "
    "echo serve > /tmp/.yz-stage; "
)


def _extract_assets(raw: bytes, target: Path, root: Path):
    """Only newly generated browser files in conventional public bundle directories."""
    import io
    import tarfile

    allowed = {
        ".js",
        ".css",
        ".mjs",
        ".json",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".woff",
        ".woff2",
        ".ttf",
        ".ico",
        ".avif",
    }
    files = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as data:
        for entry in data:
            path = Path(entry.name)
            if entry.isdir() or not path.parts:
                continue
            if path.parts[0] not in {"build", "dist"}:
                continue
            require(
                entry.isfile()
                and not entry.issparse()
                and not path.is_absolute()
                and len(path.parts) >= 2
                and all(
                    re.fullmatch(r"[A-Za-z0-9_@+-][A-Za-z0-9_@+.-]*", x)
                    for x in path.parts
                ),
                "前端资源包含链接或无效路径",
            )
            if path.suffix.lower() not in allowed:
                continue
            original = root / "public" / path.parts[0]
            if original.exists() or original.is_symlink():
                continue
            content = data.extractfile(entry).read()
            destination = target / path
            destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(content)
            destination.chmod(0o444)
            files.append(
                dict(
                    path="public/" + path.as_posix(),
                    sha256=hashlib.sha256(content).hexdigest(),
                    size=len(content),
                )
            )
    return files


def bundle(sb, extras):
    """Build using the task's existing locked JS environment, independent of DB startup."""
    import tarfile
    from .assets import build_command, mount_modules
    from ..verifyagent.source_runner import workspace, docker

    from .laravel_vite import stage

    result = stage(sb, extras)
    if result is not None:
        return result
    image = sb.project.get("runners", {}).get("npm-build")
    if (
        not image
        or sb.project.get("workdirs", {}).get("npm-build") != "."
        or not (sb.root / "package-lock.json").is_file()
    ):
        return ""
    cmd = build_command(sb.root, ".")
    row = dict(workdir=".", image=image, command=cmd, files=[], state="blocked")
    sb.info.setdefault("static_builds", []).append(row)
    try:
        with workspace(sb.root, image, compile_tools=True, node_compile=True) as handle:
            args = ("exec", "-w", "/tmp/project", handle)
            mount_modules(sb.root, ".", args, shared=True)
            result = docker(*args, *cmd, capture=True, timeout=220, check=False)
            row.update(
                exit_code=result.returncode,
                output_sha256=hashlib.sha256(result.stdout).hexdigest(),
            )
            require(not result.returncode, "前端资源构建未成功")
            raw = docker(
                *args,
                "tar",
                "-cf",
                "-",
                "-C",
                "/tmp/project/public",
                ".",
                capture=True,
                timeout=60,
            ).stdout
            target = Path(tempfile.mkdtemp(dir=sb.root.parent))
            target.chmod(0o755)
            row["files"] = _extract_assets(raw, target, sb.root)
        if not row["files"]:
            row["state"] = "no_new_assets"
            return ""
        extras.extend(
            ["--mount", f"type=bind,source={target},target=/run/yz-assets,readonly"]
        )
        row["state"] = "ready"
        return (
            'for f in build dist; do if test -d "/run/yz-assets/$f"; then '
            'test ! -e "public/$f"; cp -R "/run/yz-assets/$f" "public/$f"; fi; done; '
        )
    except (ValueError, OSError, tarfile.TarError) as error:
        row.update(error=type(error).__name__)
        sb.issues.append("PHP 服务的离线前端构建产物未能交付")
        return ""
