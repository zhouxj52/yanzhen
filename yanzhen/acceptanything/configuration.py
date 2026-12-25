"""Generate ephemeral configuration from documented overlay paths and typed defaults.

Unknown keys, commands, hosts and literal secrets are never copied into the overlay.
"""

from dataclasses import dataclass
import configparser
import hashlib
import re
from pathlib import Path


@dataclass(frozen=True)
class Overlay:
    path: str
    source: str
    reference: str
    line: int
    schema_sha256: str
    values: tuple

    def public(self):
        return dict(
            path=self.path,
            source=self.source,
            reference=self.reference,
            line=self.line,
            schema_sha256=self.schema_sha256,
            bindings=[dict(section=s, key=k, kind=v) for s, k, v in self.values],
        )

    def render(self, secret, port, external=None):
        values = {
            "secret": secret,
            "sqlite": "sqlite",
            "sqlite3": "sqlite3",
            "port": str(port),
            "account": "nobody",
            "host": "127.0.0.1",
            "listen": "0.0.0.0",
            "data": "/tmp/acceptance.db",
            "endpoint": "http://127.0.0.1:" + str(external or port) + "/",
        }
        lines = []
        section = None
        for current, key, kind in self.values:
            if current != section and current:
                lines.append("[" + current + "]")
            lines.append(key + " = " + values[kind])
            section = current
        return "\n".join(lines) + "\n"


def django_variables(app, module):
    """Names are discovered in the settings module. Values come exclusively from this job."""
    from .sandbox import read

    path = app.joinpath(*module.split("."))
    sources = [path.with_suffix(".py"), *path.glob("*.py")]
    names = set()
    for file in sources:
        names.update(
            re.findall(
                r"""(?:\b(?:os\.)?(?:getenv|environ\.get|env)\s*\(\s*|\benviron\s*\[\s*)['"]([A-Z][A-Z0-9_]+)['"]""",
                read(file),
            )
        )
    variables = {}
    for name in sorted(names):
        if re.fullmatch(
            r"(?:[A-Z0-9]+_)*(?:SECRET_KEY|ALLOWED_HOSTS|REDIS_URL|REDIS|CACHE_REDIS_URL)",
            name,
        ):
            variables[name] = (
                "secret"
                if name.endswith("SECRET_KEY")
                else "hosts"
                if name.endswith("ALLOWED_HOSTS")
                else "redis"
            )
    return variables


def django_storage(app, module):
    """Bind required Django default storage variables only when a sibling
    configuration explicitly declares SQLite. Never reuse connection values."""
    import ast

    source = app.joinpath(*module.split(".")).with_suffix(".py")
    if not source.is_file() or source.is_symlink():
        return {}

    def databases(file):
        try:
            result = ast.parse(file.read_text(errors="replace"))
        except (OSError, SyntaxError, RecursionError):
            return
        for node in ast.walk(result):
            if not (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "DATABASES"
                and isinstance(node.value, ast.Dict)
            ):
                continue
            for key, v in zip(node.value.keys, node.value.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "default"
                    and isinstance(v, ast.Dict)
                ):
                    yield {
                        k.value: x
                        for k, x in zip(v.keys, v.values, strict=True)
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    }

    candidates = set()
    for row in databases(source):
        names = []
        for field in ["ENGINE", "NAME"]:
            value = row.get(field)
            if not (
                isinstance(value, ast.Call)
                and len(value.args) == 1
                and not value.keywords
                and isinstance(value.args[0], ast.Constant)
                and isinstance(value.args[0].value, str)
                and ast.unparse(value.func)
                in {"env", "env.str", "os.getenv", "os.environ.get"}
            ):
                break
            names.append(value.args[0].value)
        if len(names) != 2:
            continue
        prefix = re.fullmatch(r"((?:[A-Z0-9]+_)*(?:DB|DATABASE)_)ENGINE", names[0])
        if prefix and names[1] in (prefix[1] + "DATABASE", prefix[1] + "NAME"):
            candidates.add(tuple(names))
    if len(candidates) != 1:
        return {}
    for f in sorted(source.parent.glob("*.py")):
        if f.is_symlink():
            continue
        for row in databases(f):
            engine = row.get("ENGINE")
            if (
                isinstance(engine, ast.Constant)
                and engine.value == "django.db.backends.sqlite3"
            ):
                key, db = next(iter(candidates))
                return {
                    key: "django.db.backends.sqlite3",
                    db: "/tmp/acceptance.sqlite3",
                }
    return {}


def system_packages(root):
    """Use the platform's Debian package names only. A Dockerfile remains input data."""
    from .sandbox import read

    allow = {
        "poppler-utils",
        "ghostscript",
        "tesseract-ocr",
        "tesseract-ocr-eng",
        "unpaper",
        "pngquant",
        "qpdf",
        "imagemagick",
        "libmagic1",
        "libpq5",
        "gettext",
        "git",
        "libgomp1",
        "libjpeg62-turbo",
        "libxml2",
        "libxslt1.1",
        "gnupg",
        "tzdata",
        "zbar-tools",
        "libzbar0",
    }
    output = set()
    for f in (root / "Dockerfile", root / "docker/Dockerfile"):
        body = re.sub(r"(?m)^[ \t]*#[^\n]*\n?", "", read(f)).replace("\\\n", " ")
        # Only references in an actual package-install stanza count.
        variables = {
            key: vals
            for key, vals in re.findall(
                r"""(?m)^\s*(?:ARG|ENV)\s+([A-Z0-9_]+)=["']?([a-zA-Z0-9_.+ \t-]+)["']?\s*$""",
                body,
            )
        }
        for line in body.splitlines():
            if not re.match(r"^\s*RUN\s", line):
                continue
            for args in re.findall(
                r"(?:^|\s)apt(?:-get)?\s+(?:(?:--?[\w=-]+)\s+)*install\s+([^&;|#]+)",
                line,
            ):
                words = re.sub(
                    r"\$\{([A-Z0-9_]+)\}", lambda m: variables.get(m[1], ""), args
                ).split()
                output.update(allow.intersection(words))
    return sorted(output)


def declaration(root):
    """A settings file named in installation docs must overlay a *different*, shipped INI."""
    docs = sorted(
        p
        for p in root.rglob("*")
        if p.is_file()
        and p.suffix.lower() in {".md", ".mdx", ".rst", ".txt"}
        and re.search(
            "(?i)^(?:readme|install|deploy|getting.started|config|setup)", p.stem
        )
    )
    sources = {}
    for f in docs:
        for n, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
            if not re.search(
                r"(?i)\b(?:overla\w+|overrid\w+|requires?|creat\w+|cop(?:y|ied)|customize)\b|覆盖|新建|复制",
                line,
            ):
                continue
            for path in re.findall(
                r"(?<![/\\\w.-])(?:[\w-]+/)+[\w-]+\.ini(?![\w./-])", line
            ):
                if (
                    not path.isascii()
                    or (root / path).exists()
                    or any(x in Path(path).parts for x in ("test", "tests", "vendor"))
                ):
                    continue
                matches = [
                    name
                    for name in root.rglob(Path(path).name)
                    if name.is_file()
                    and not name.is_symlink()
                    and not set(name.relative_to(root).parts)
                    & {
                        "tests",
                        "test",
                        "vendor",
                        "docs",
                        "examples",
                        "fixtures",
                        "testdata",
                    }
                ]
                if len(matches) == 1:
                    sources.setdefault(path, (matches[0], f, n))
    if len(sources) != 1:
        return
    dest, (base, doc, line) = next(iter(sources.items()))
    body = base.read_bytes()
    text = body.decode("utf-8-sig", errors="replace")
    parser = configparser.ConfigParser(
        interpolation=None, strict=True, empty_lines_in_values=False
    )
    parser.optionxform = str
    try:
        parser.read_string("[__top__]\n" + text)
    except configparser.Error:
        return
    values = []
    for section in parser.sections():
        name = section.lower()
        if not re.fullmatch(r"[\w.-]+", name):
            continue
        for key, value in parser.items(section):
            label = key.lower()
            kind = None
            if name in {"database", "db", "storage"}:
                if label in {"type", "db_type", "driver", "backend", "engine"}:
                    body_section = re.search(
                        r"(?m)^\s*\[" + re.escape(section) + r"\]\s*$([^[]*)", text
                    )
                    if body_section and (
                        m := re.search(r"(?i)\bsqlite(3?)\b", body_section[1])
                    ):
                        kind = "sqlite" + m[1]
                elif label in {
                    "path",
                    "sqlite_path",
                    "sqlite_file",
                    "db_file",
                } and value.endswith((".db", ".sqlite", ".sqlite3")):
                    kind = "data"
            if name in {
                "__top__",
                "server",
                "http",
                "web",
                "app",
                "application",
                "core",
                "security",
                "session",
            }:
                if label in {
                    "secret_key",
                    "app_secret",
                    "session_secret",
                    "signing_secret",
                    "encryption_key",
                }:
                    kind = "secret"
                elif label in {"run_user", "system_user"}:
                    kind = "account"
                elif label in {"http_port", "listen_port", "port"} and value.isdigit():
                    kind = "port"
                elif label in {"listen_addr", "http_addr", "bind_address"}:
                    kind = "listen"
                elif label in {"domain", "hostname"}:
                    kind = "host"
                elif label in {"external_url", "base_url", "site_url", "public_url"}:
                    kind = "endpoint"
            if kind:
                values.append(("" if name == "__top__" else section, key, kind))
    if not any(kind in ("sqlite", "sqlite3") for _, _, kind in values):
        return
    return Overlay(
        dest,
        base.relative_to(root).as_posix(),
        doc.relative_to(root).as_posix(),
        line,
        hashlib.sha256(body).hexdigest(),
        tuple(values),
    )
