"""Opt-in runtime recovery for Flask applications with a declared configuration file.

Read config *structure*, never import the repository on the host. All data and the
database are ephemeral. The only target code executed is in the existing managed
application sandbox. This is a deployment trial, not a business assertion.
"""

from __future__ import annotations

import ast
import hashlib
import re
import tempfile
from pathlib import Path

from ..verifyagent.schema import digest
from .extensions import ci_jobs, detect_extensions, ensure_extensions, services
from .formats import require
from .python_flask import FlaskTree, flask_entry
from .python_package import local_file, local_module, metadata

MODULE = r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*"
IDENTIFIER = r"[a-zA-Z_]\w*"
DB = {"SQLALCHEMY_DATABASE_URI", "DATABASE_URL", "DATABASE_URI"}
CACHE = {"REDIS_URL", "REDIS_CACHE_URL", "CACHE_REDIS_URL"}
QUEUE = {"CELERY_BROKER_URL", "CELERY_BROKER", "BROKER_URL"}
SITE = {"BASE_URL", "PUBLIC_URL", "SITE_URL", "EXTERNAL_URL"}
DIRECTORIES = {
    "CACHE_DIR",
    "TEMP_DIR",
    "LOG_DIR",
    "UPLOAD_FOLDER",
    "DATA_DIR",
    "MEDIA_ROOT",
}
MAIL = {"NO_REPLY_EMAIL", "SUPPORT_EMAIL", "ADMIN_EMAIL", "DEFAULT_FROM_EMAIL"}
SCOPE = (
    DB
    | CACHE
    | QUEUE
    | SITE
    | DIRECTORIES
    | MAIL
    | {
        "SECRET_KEY",
        "DEFAULT_TIMEZONE",
        "DEFAULT_LOCALE",
        "ATTACHMENT_STORAGE",
        "STORAGE_BACKENDS",
    }
)


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _target(statement):
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
        return getattr(statement.targets[0], "id", "")
    return ""


def _setting_source(node):
    if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ":
        var = node.slice
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.args
        and ast.unparse(node.func) in ("os.getenv", "os.environ.get")
    ):
        var = node.args[0]
    else:
        return
    if (
        isinstance(var, ast.Constant)
        and isinstance(var.value, str)
        and re.fullmatch(
            r"[A-Z][A-Z0-9_]*_(?:CONFIG|SETTINGS)(?:_FILE|_PATH)?", var.value
        )
        and not var.value.startswith(("PYTHON", "LD_", "PIP_", "FLASK_"))
    ):
        return var.value


def _config(path):
    """Resolve a single documented schema. Unknown required options remain blockers."""
    try:
        body = ast.parse(path.read_bytes())
    except (SyntaxError, RecursionError, ValueError):
        return
    variables = {v for node in ast.walk(body) if (v := _setting_source(node))}
    declarations = [
        n.value
        for n in body.body
        if _target(n)
        in {
            "REQUIRED_KEYS",
            "REQUIRED_SETTINGS",
            "REQUIRED_CONFIG_KEYS",
            "REQUIRED_CONFIG",
        }
    ]
    if (
        len(variables) != 1
        or len(declarations) != 1
        or not isinstance(declarations[0], (ast.List, ast.Tuple, ast.Set))
    ):
        return
    literal = declarations[0].elts
    keys = {
        n.value
        for n in literal
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    if (
        len(keys) != len(literal)
        or not keys <= SCOPE
        or len(keys & DB) != 1
        or "SECRET_KEY" not in keys
    ):
        return
    raw = [
        n.value
        for n in body.body
        if _target(n) in ("DEFAULTS", "DEFAULT_SETTINGS", "DEFAULT_CONFIG")
        and isinstance(n.value, ast.Dict)
    ]
    rows = []
    for mapping in raw:
        for key, node in zip(mapping.keys, mapping.values):
            if isinstance(key, ast.Constant) and key.value in keys:
                rows.append((key.value, node))
    if len(rows) != len({k for k, _ in rows}):
        return
    by_name = dict(rows)
    choices = {}
    for name in keys & {"DEFAULT_TIMEZONE", "DEFAULT_LOCALE"}:
        node = by_name.get(name)
        if (
            not isinstance(node, ast.Constant)
            or not isinstance(node.value, str)
            or not re.fullmatch(
                r"[a-zA-Z][a-zA-Z0-9_+-]*(?:/[a-zA-Z][a-zA-Z0-9_+-]*)*", node.value
            )
        ):
            return
        choices[name] = node.value
    if keys & {"STORAGE_BACKENDS", "ATTACHMENT_STORAGE"}:
        storage = by_name.get("STORAGE_BACKENDS")
        backend = by_name.get("ATTACHMENT_STORAGE")
        if (
            not {"STORAGE_BACKENDS", "ATTACHMENT_STORAGE"} <= keys
            or not isinstance(storage, ast.Dict)
            or len(storage.keys) != 1
            or not isinstance(backend, ast.Constant)
            or backend.value != "default"
            or getattr(storage.keys[0], "value", "") != "default"
            or not isinstance(storage.values[0], ast.Constant)
            or not isinstance(storage.values[0].value, str)
            or not storage.values[0].value.startswith("fs:/")
        ):
            return
    return {
        "variable": next(iter(variables)),
        "fields": sorted(keys),
        "defaults": choices,
    }


def _command(root, module, cli, parts):
    """Match a documented db command to its registered, no-required-arg handler."""
    files = []
    path = local_module(root, module)
    if not path:
        return
    body = ast.parse(path.read_bytes()).body
    group, operation = parts
    choices = []
    for node in body:
        if isinstance(node, ast.FunctionDef) and node.name == group:
            for dec in node.decorator_list:
                if (
                    not isinstance(dec, ast.Call)
                    or ast.unparse(dec.func) != cli + ".group"
                ):
                    continue
                linked = [
                    k.value.value
                    for k in dec.keywords
                    if k.arg == "import_name" and isinstance(k.value, ast.Constant)
                ]
                if not linked:
                    choices.append((path, group))
                elif (
                    len(linked) == 1
                    and isinstance(linked[0], str)
                    and re.fullmatch(MODULE + ":" + IDENTIFIER, linked[0], re.ASCII)
                ):
                    mod, target = linked[0].split(":")
                    if mod.split(".")[0] != module.split(".")[0]:
                        return
                    sub = local_module(root, mod)
                    if sub:
                        choices.append((sub, target))
    if len(choices) != 1:
        return
    file, group_alias = choices[0]
    for node in ast.parse(file.read_bytes()).body:
        if not isinstance(node, ast.FunctionDef) or node.name != operation.replace(
            "-", "_"
        ):
            continue
        if (
            len(node.args.args) + len(node.args.posonlyargs) != len(node.args.defaults)
            or None in node.args.kw_defaults
        ):
            continue
        if any(
            isinstance(dec, ast.Call)
            and ast.unparse(dec.func) == group_alias + ".command"
            and not dec.args
            and not dec.keywords
            for dec in node.decorator_list
        ):
            files.append(file)
    return files[0] if len(files) == 1 else None


def _selection(root, entry):
    scripts = metadata(root).get("project", {}).get("scripts", {})
    tree = FlaskTree(root)
    matched = []
    for name, ref in scripts.items():
        if (
            not isinstance(ref, str)
            or not re.fullmatch(MODULE + ":" + IDENTIFIER, ref, re.ASCII)
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", name)
        ):
            continue
        if tree.group(ref.replace(":", ".")) == entry:
            matched.append((name, ref))
    if len(matched) != 1:
        return
    name, ref = matched[0]
    module, handler = ref.split(":")
    pkg = local_module(root, module.split(".")[0])
    if not pkg or pkg.name != "__init__.py":
        return
    # Tie the command to a literal invocation in top-level developer documentation.
    commands = {}
    tick = chr(96)
    pattern = re.compile(
        tick
        + re.escape(name)
        + r" (db|database) (prepare|init|init-db|create|create-all)"
        + tick
    )
    for doc in sorted(root.iterdir()):
        if not re.fullmatch(
            r"(?:readme|development|contributing|install|setup|getting[-_]started)(?:\.(?:md|rst|txt))?",
            doc.name,
            re.IGNORECASE,
        ) or not local_file(root, doc.name):
            continue
        for i, line in enumerate(doc.read_text(errors="replace").splitlines(), 1):
            if re.search(
                r"\b(?:never|avoid|not|deprecated|obsolete|reset|drop|destroy|delete)\b|不要|禁止|弃用",
                line,
                re.IGNORECASE,
            ):
                continue
            for match in pattern.finditer(line):
                target = _command(root, module, handler, match.groups())
                if target:
                    commands.setdefault(match.groups(), (doc, i, target))
    if len(commands) != 1:
        return
    ((parts, (doc, line, target)),) = commands.items()
    files = {doc, target, root / "pyproject.toml"}
    files.update(p for key in tree.modules if (p := local_module(root, key)))
    candidates = []
    for path in sorted(pkg.parent.rglob("*.py")):
        if path.stem not in {
            "config",
            "configuration",
            "settings",
            "defaults",
        } or not local_file(root, path.relative_to(root)):
            continue
        if set(path.relative_to(pkg.parent).parts) & {
            "vendor",
            "tests",
            "test",
            "fixtures",
            "examples",
        }:
            continue
        spec = _config(path)
        if spec:
            candidates.append((path, spec))
    if len(candidates) != 1:
        return
    config, spec = candidates[0]
    files.add(config)
    known = set()
    needs_cache = bool(set(spec["fields"]) & (CACHE | QUEUE))
    for rel, _, _, job, lines in ci_jobs(root):
        providers = services(job)
        if not providers.get("postgres") or not any(
            re.search(r"\bpytest\b", s) for s in lines
        ):
            continue
        if "redis" in providers:
            redis = providers["redis"]["version"]
        elif any(
            re.search(r"\b(?:apt-get|apt|apk)\s+(?:install|add)\b.*\bredis-server\b", s)
            for s in lines
        ):
            redis = "7.4-alpine"
        else:
            redis = None
        if needs_cache and not redis:
            continue
        files.add(root / rel)
        known.add((providers["postgres"]["version"], redis if needs_cache else None))
    if len(known) != 1:
        return
    pg, redis = known.pop()

    def relative(f):
        return f.relative_to(root).as_posix()

    return {
        "entry": entry,
        "cli": ref,
        "command": [name, *parts],
        "document": relative(doc),
        "line": line,
        "declaration": relative(target),
        "settings": relative(config),
        "config": spec,
        "postgres": pg,
        "redis": redis,
        "extensions": list(detect_extensions(root)),
        "sources": {relative(f): fingerprint(f) for f in sorted(files)},
    }


def options(sb):
    image = getattr(sb, "flask_image", None)
    if not image or not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        return []
    entry = flask_entry(sb.root)
    if not entry:
        return []
    try:
        plan = _selection(sb.root, entry)
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        AttributeError,
        SyntaxError,
        RecursionError,
    ):
        return []
    if not plan:
        return []
    return [
        dict(
            kind="flask_services",
            version=1,
            snapshot=sb.info["snapshot"],
            runtime=image,
            parity="unverified",
            **plan,
        )
    ]


class Overlay:
    """Produce only literal values from fixed runtime slots, never copy a template."""

    def __init__(self, config):
        self.config = config

    def render(self, secret, port, external):
        require(
            type(external) is int
            and 0 < external < 65536
            and type(port) is int
            and port == 8000
            and re.fullmatch("[a-f0-9]{36}", secret),
            "网关地址或临时凭据格式错误",
        )
        values = {}
        for name in self.config["fields"]:
            require(name in SCOPE, "未知应用配置项")
            if name in DB:
                value = f"postgresql://runner:{secret}@database:5432/test"
            elif name in CACHE:
                value = "redis://cache:6379/1"
            elif name in QUEUE:
                value = "redis://cache:6379/0"
            elif name in SITE:
                value = f"http://127.0.0.1:{external}"
            elif name in MAIL:
                value = "support@example.invalid"
            elif name in DIRECTORIES:
                value = "/tmp/private/" + name.lower()
            elif name == "STORAGE_BACKENDS":
                value = {"default": "fs:/tmp/private/archive"}
            elif name == "ATTACHMENT_STORAGE":
                value = "default"
            elif name == "SECRET_KEY":
                value = secret
            else:
                value = self.config["defaults"][name]
            values[name] = value
        return "".join(k + " = " + repr(v) + "\n" for k, v in sorted(values.items()))


# This program runs only in a fresh unprivileged container on the application's
# internal network. Target modules are loaded in child processes, after copying.
BOOT = r"""
import os,pathlib,time,shutil,subprocess,sys,re
P=pathlib.Path
root=P('/tmp/site')
config=P('/run/yz-profile/settings')
for _ in range(600):
    if config.is_file():break
    time.sleep(0.2)
if not config.is_file():sys.exit('missing gateway configuration')
shutil.copytree('/source',root,symlinks=True)
if P('/run/yz-static').is_dir():
    for f in P('/run/yz-static').rglob('*'):
        if f.is_symlink():sys.exit('unexpected link in static files')
        if not f.is_file():continue
        out=root/f.relative_to('/run/yz-static')
        if out.exists() or out.is_symlink() or out.resolve()!=out:
            sys.exit('static asset overlaps source')
        out.parent.mkdir(exist_ok=True,parents=True)
        with f.open('rb') as a,out.open('xb') as b:shutil.copyfileobj(a,b)
for sub in sys.argv[5:]:
    (P('/tmp/private')/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
os.chdir(root)
stage=P('/tmp/.yz-stage')
stage.write_text('migrate\n')
cmd=[sys.executable,'-P','-c',
     'import importlib,sys; ref=sys.argv.pop(1); sys.argv[0]=sys.argv.pop(1); mod,cmd=ref.split(":"); getattr(importlib.import_module(mod),cmd)()',
     sys.argv[1], *sys.argv[2:5]]
with open('/tmp/.yz-migrations','xb') as f:
    result=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT)
if result.returncode:
    # Emit only a fixed category, never a target-supplied message or credential.
    with open('/tmp/.yz-migrations','rb') as f:
        f.seek(max(0,os.fstat(f.fileno()).st_size-8192))
        text=f.read(8192).decode(errors="replace")
    category="Other"
    for key in ("ModuleNotFoundError","ImportError","PermissionError","KeyError",
                "TypeError","ValueError","PackageNotFoundError","FileNotFoundError",
                "OperationalError","ProgrammingError","UsageError","RuntimeError"):
        if re.search(r"(?m)^(?:[A-Za-z0-9_.]+\.)?"+key+r":",text):
            category=key
    sys.exit('declared database initialization failed '+category)
stage.write_text('serve\n')
os.execv(sys.executable,[sys.executable,'-P','-m','flask','--app',os.environ['YZ_FACTORY'],'run',
        '--host=0.0.0.0','--port=8000','--no-reload','--no-debugger'])
"""


def _tables(container):
    from .sandbox import call

    # Fixed query. Never send repository text to the service.
    sql = (
        "SELECT count(*) FROM pg_catalog.pg_tables "
        "WHERE schemaname NOT IN ('pg_catalog','information_schema') AND schemaname NOT LIKE 'pg_%'"
    )
    script = (
        'PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=4 exec psql -X -w -qAt '
        '-v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"'
    )
    result = call("exec", container, "sh", "-ec", script, "check-tables", sql)
    require(re.fullmatch("[0-9]+", result), "未能单独核验新建数据库表")
    return int(result)


def launch(sb, action):
    from ..verifyagent.projects import MANAGED_ORIGINS
    from .sandbox import call, local

    require(
        action in options(sb)
        and not sb.services
        and sb.pending_overlay is None
        and local(action["runtime"]) == action["runtime"],
        "服务初始化已过期或存在运行中的旧实例",
    )
    require(
        sb.net
        and call("network", "inspect", "--format", "{{.Internal}}", sb.net) == "true",
        "应用测试网络须为内部网络",
    )
    receipt = sb.info["flask_initialization"] = {
        "version": 1,
        "plan": digest(action),
        "state": "preparing",
        "network": "internal",
        "application": "application",
        "isolation": "fresh",
        "parity": "unverified",
        "runtime": action["runtime"],
    }
    extra = []
    # Front-end build helpers are optional. A missing bundle does not stop
    # server-side tests. Existing static resources remain read-only.
    if (sb.root / "package.json").is_file() and (sb.root / "pyproject.toml").is_file():
        from . import flask_assets

        try:
            extra = flask_assets.prepare(sb)
        except (
            ValueError,
            OSError,
            TimeoutError,
            KeyError,
            TypeError,
            AttributeError,
        ) as exc:
            sb.issues.append("独立前端资源准备失败 " + type(exc).__name__)
    sb.infrastructure("database", ("postgres", action["postgres"]))
    db = sb.services["database"]
    receipt.update(
        database=db, extensions=ensure_extensions(db, tuple(action["extensions"]))
    )
    if action["redis"]:
        sb.infrastructure("cache", ("redis", action["redis"]))
        receipt["cache"] = sb.services["cache"]
    stages = sb.info["services"]
    require(
        all((s.get("probe") or {}).get("state") == "ready" for s in stages),
        "配套服务未通过可用性检查",
    )
    dest = Path(tempfile.mkdtemp(dir=sb.root.parent))
    dest.chmod(0o755)
    cfg = action["config"]
    mounts = [
        "--mount",
        f"type=bind,source={dest},target=/run/yz-profile,readonly",
        *extra,
    ]
    sb.pending_overlay = (Overlay(cfg), dest, 8000)
    sb.info["flask_origin"] = {
        "state": "waiting",
        "kind": "flask_services",
        "plan": receipt["plan"],
    }
    env = {
        "PYTHONPATH": "/tmp/site:/tmp/site/src",
        "PYTHONDONTWRITEBYTECODE": "1",
        "FLASK_DEBUG": "0",
        "YZ_FACTORY": action["entry"],
        "XDG_CACHE_HOME": "/tmp/private/cache",
    }
    env[cfg["variable"]] = "/run/yz-profile/settings"
    directories = sorted(
        {"archive", "cache"} | {k.lower() for k in cfg["fields"] if k in DIRECTORIES}
    )
    receipt.update(before=_tables(db), assets_mounted=bool(extra), state="initializing")
    require(receipt["before"] == 0, "临时数据库已有业务表，禁止重复初始化")
    cid = sb.start(
        "application",
        action["runtime"],
        ["-I", "-B", "-c", BOOT, action["cli"], *action["command"], *directories],
        env,
        source=True,
        entry="python",
        extras=mounts,
    )
    stages[-1].update(
        entry=["python", "-m", "flask", "--app", action["entry"], "run"],
        port=8000,
        migration=action["command"],
        stages=["migrate", "serve"],
    )
    receipt.update(container=cid)
    sb.primary = ("application", 8000)
    try:
        sb.gateway()
        count = _tables(db)
        require(
            count > 0 and call("exec", cid, "cat", "/tmp/.yz-stage") == "serve",
            "服务响应但没有新表或初始化终态",
        )
        receipt.update(after=count, state="ready", response=sb.info["ready"])
    except Exception as exc:
        receipt.update(state="blocked", error=type(exc).__name__)
        MANAGED_ORIGINS.discard(sb.origin)
        sb.info.pop("ready", None)
        raise
