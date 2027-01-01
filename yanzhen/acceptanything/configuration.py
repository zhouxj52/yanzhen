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
    from .django_recovery import _read, wrapped_keys, cache_variables

    path = app.joinpath(*module.split("."))
    sources = [path.with_suffix(".py"), *path.glob("*.py")]
    names = set()
    for file in sources:
        data = _read(app, file)
        if not data:
            continue
        names.update(
            re.findall(
                r"""(?:\b(?:os\.)?(?:getenv|environ\.get|env)\s*\(\s*|\benviron\s*\[\s*)['"]([A-Z][A-Z0-9_]+)['"]""",
                data.decode(errors="replace"),
            )
        )
        names.update(wrapped_keys(app, module, data))
        names.update(cache_variables(app, module, data))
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


def _databases(file):
    import ast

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


def workflow_loader():
    import yaml

    class ProfileLoader(yaml.SafeLoader):
        # Unrelated workflow triggers may use aliases. Never merge keys,
        # expand alias graphs or silently overwrite conflicting declarations.
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                self.get_event()
                return yaml.ScalarNode("tag:yaml.org,2002:null", "")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            if any(k.tag == "tag:yaml.org,2002:merge" for k, _ in node.value):
                raise ValueError("merged keys")
            data = super().construct_mapping(node, deep=deep)
            if len(data) != len(node.value):
                raise ValueError("duplicate keys")
            return data

    return ProfileLoader


def django_test_profile(app):
    """Use a unique self-contained CI test profile, never any workflow commands."""
    import ast
    import yaml

    ProfileLoader = workflow_loader()
    choices = {}
    for workflow in sorted((app / ".github/workflows").glob("*.y*ml")):
        if workflow.is_symlink():
            continue
        try:
            obj = yaml.load(workflow.read_text(errors="replace"), Loader=ProfileLoader)
        except (yaml.YAMLError, ValueError, RecursionError):
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("jobs"), dict):
            continue
        for job in obj["jobs"].values():
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                continue
            for step in job["steps"]:
                if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                    continue
                if (
                    not re.search(
                        r"(?m)^\s*(?:[\w./-]+\s+)*(?:\./)?manage\.py\s+test(?:\s|$)",
                        step["run"],
                    )
                    or "--settings" in step["run"]
                    or "DJANGO_SETTINGS_MODULE" in step["run"]
                ):
                    continue
                contexts = [item.get("env", {}) for item in (obj, job, step)]
                if not all(isinstance(item, dict) for item in contexts):
                    continue
                module = {k: v for item in contexts for k, v in item.items()}.get(
                    "DJANGO_SETTINGS_MODULE"
                )
                if not isinstance(module, str) or not re.fullmatch(
                    r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", module
                ):
                    continue
                f = app.joinpath(*module.split(".")).with_suffix(".py")
                if (
                    not f.is_file()
                    or f.is_symlink()
                    or not f.resolve().is_relative_to(app.resolve())
                ):
                    continue
                rows = list(_databases(f))
                if (
                    len(rows) != 1
                    or not isinstance(rows[0].get("ENGINE"), ast.Constant)
                    or rows[0]["ENGINE"].value != "django.db.backends.sqlite3"
                ):
                    continue
                choices[module] = workflow.relative_to(app).as_posix()
    if len(choices) == 1:
        mod, src = next(iter(choices.items()))
        return {
            "module": mod,
            "source": src,
            "backend": "sqlite3",
            "scope": "native-only",
        }


def django_storage(app, module):
    """Bind required Django default storage variables only when a sibling
    configuration explicitly declares SQLite. Never reuse connection values."""
    import ast

    source = app.joinpath(*module.split(".")).with_suffix(".py")
    if not source.is_file() or source.is_symlink():
        return {}

    candidates = set()
    for row in _databases(source):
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
    if not candidates:
        from .django_recovery import delegated_sqlite

        return delegated_sqlite(app, module)
    if len(candidates) != 1:
        return {}
    for f in sorted(source.parent.glob("*.py")):
        if f.is_symlink():
            continue
        for row in _databases(f):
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
        "libpango-1.0-0",
        "libpangoft2-1.0-0",
        "libharfbuzz-subset0",
        "libcairo2",
    }
    output = set()
    from .runtime import container_recipes

    recipes = container_recipes(root)
    for folder in ("contrib", "infra", "deploy"):
        for name in ("container", "docker"):
            candidate = root / folder / name / "Dockerfile"
            if (
                candidate.is_file()
                and not candidate.is_symlink()
                and candidate.resolve().is_relative_to(root.resolve())
            ):
                recipes.append(candidate)
    for f in set(recipes):
        if not f.resolve().is_relative_to(root.resolve()):
            continue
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


def django_postgres(app, module):
    """Recognize the default dj_database_url binding without copying its values."""
    import ast

    source = app.joinpath(*module.split(".")).with_suffix(".py")
    if not source.is_file() or source.is_symlink():
        return False
    try:
        tree = ast.parse(source.read_bytes())
    except (SyntaxError, ValueError, RecursionError):
        return False
    if not any(
        isinstance(n, ast.Import)
        and any(a.name == "dj_database_url" and not a.asname for a in n.names)
        for n in tree.body
    ):
        return False
    for node in tree.body:
        if (
            not isinstance(node, ast.Assign)
            or len(node.targets) != 1
            or ast.unparse(node.targets[0]) != "DATABASES['default']"
        ):
            continue
        call = node.value
        if (
            not isinstance(call, ast.Call)
            or ast.unparse(call.func) != "dj_database_url.config"
            or call.args
            or len(call.keywords) != 1
            or call.keywords[0].arg != "default"
        ):
            continue
        val = call.keywords[0].value
        if isinstance(val, ast.JoinedStr) and val.values:
            val = val.values[0]
        return (
            isinstance(val, ast.Constant)
            and isinstance(val.value, str)
            and val.value.startswith(("postgres://", "postgresql://"))
        )
    return False


def django_ci_flags(app, module):
    """Only matching CI booleans for the actual DEBUG assignment, never CI commands or secrets."""
    import ast
    import yaml

    source = app.joinpath(*module.split(".")).with_suffix(".py")
    if not source.is_file() or source.is_symlink():
        return {}
    try:
        tree = ast.parse(source.read_bytes())
    except (ValueError, SyntaxError, RecursionError):
        return {}
    flags = set()
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and ast.unparse(node.targets[0]) == "DEBUG"
        ):
            for call in ast.walk(node.value):
                if (
                    isinstance(call, ast.Call)
                    and ast.unparse(call.func)
                    in {"os.getenv", "os.environ.get", "env.bool"}
                    and call.args
                    and isinstance(call.args[0], ast.Constant)
                ):
                    name = call.args[0].value
                    if isinstance(name, str) and re.fullmatch(
                        r"(?:[A-Z0-9]+_)*DEBUG", name
                    ):
                        flags.add(name)
    if len(flags) != 1:
        return {}
    (name,) = flags
    choices = set()
    refs = []
    for file in sorted((app / ".github/workflows").glob("*.y*ml")):
        if not file.is_file() or file.is_symlink():
            continue
        try:
            obj = yaml.load(file.read_text(errors="replace"), Loader=workflow_loader())
        except (yaml.YAMLError, ValueError, RecursionError):
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("jobs"), dict):
            continue
        for job in obj["jobs"].values():
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                continue
            for step in job["steps"]:
                if (
                    not isinstance(step, dict)
                    or not isinstance(step.get("run"), str)
                    or not re.search(
                        r"(?m)^\s*(?:python[.0-9]* +(?:-m +)?)?(?:py\.?test|manage\.py +test)(?:\s|$)",
                        step["run"],
                    )
                ):
                    continue
                for scope in (step, job, obj):
                    env = scope.get("env")
                    if isinstance(env, dict) and name in env:
                        value = str(env[name])
                        if value.lower() not in {"true", "false", "1", "0"}:
                            return {}
                        choices.add(value)
                        refs.append(
                            dict(
                                path=file.relative_to(app).as_posix(),
                                sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                            )
                        )
                        break
    if len(choices) == 1:
        return {
            "variable": name,
            "value": choices.pop(),
            "source": refs,
            "scope": "ci",
            "parity": "unverified",
        }
    return {}
