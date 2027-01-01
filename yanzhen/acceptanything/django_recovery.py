"""Reconstruct only declared Django configuration in the isolated workspace."""

import ast
import hashlib
import re
import tomllib

from .formats import require


def _read(app, file):
    if (
        file.is_symlink()
        or not file.is_file()
        or not file.resolve().is_relative_to(app.resolve())
    ):
        return b""
    return file.read_bytes()


def _tree(data):
    try:
        return ast.parse(data).body
    except (SyntaxError, ValueError, RecursionError):
        return []


def _settings(app, module):
    path = app.joinpath(*module.split("."))
    return (
        path.with_suffix(".py")
        if path.with_suffix(".py").is_file()
        else path / "__init__.py"
    )


def _modules(app, module, body):
    """One-hop local import resolution only. No importlib, no dynamic calls."""
    directory = _settings(app, module).parent
    for node in body:
        if not isinstance(node, ast.ImportFrom) or node.level > 1:
            continue
        base = directory if node.level else app
        if node.module:
            base = base.joinpath(*node.module.split("."))
        for alias in node.names:
            if alias.name != "*":
                path = (base / alias.name).with_suffix(".py")
                if _read(app, path):
                    yield alias.asname or alias.name, path


def _literal(node):
    return (
        node.value
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        else ""
    )


def _mapping(node):
    return (
        {_literal(k): v for k, v in zip(node.keys, node.values)}
        if isinstance(node, ast.Dict)
        else {}
    )


def _assigned(body):
    return {
        n.targets[0].id: n.value
        for n in body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
    }


def cache_variables(app, module, data):
    """Trace RedisCache.LOCATION through a local layered configuration factory.

    Only accept a literal mapping slot which is actually used by the settings.
    Neither default values nor configuration files are copied into the job.
    """
    body = _tree(data)
    assigned = _assigned(body)
    cache = _mapping(_mapping(assigned.get("CACHES")).get("default"))
    if _literal(cache.get("BACKEND")) not in {
        "django.core.cache.backends.redis.RedisCache", "django_redis.cache.RedisCache"
    }:
        return set()
    getter = cache.get("LOCATION")
    if isinstance(getter, ast.Name):
        getter = assigned.get(getter.id)
    return layered_variables(app,module,body,getter,r"(?:[A-Z][A-Z0-9_]*_)?REDIS(?:_URL)?")


def layered_variables(app,module,body,getter,syntax,*,method="get",sources=None):
    """One unambiguous environment binding via a statically referenced config table."""
    if not (isinstance(getter, ast.Call) and len(getter.args) == 2
            and all(kw.arg == "fallback" for kw in getter.keywords)
            and isinstance(getter.func, ast.Attribute) and getter.func.attr == method
            and isinstance(getter.func.value, ast.Name)):
        return set()
    section, key = map(_literal, getter.args)
    if not (section and key):
        return set()
    factories = set()
    for stmt in body:
        if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name)):
            continue
        target = stmt.targets[0]
        if isinstance(target, ast.Tuple) and target.elts:
            target = target.elts[0]
        if isinstance(target, ast.Name) and target.id == getter.func.value.id:
            factories.add(stmt.value.func.id)
    if len(factories) != 1:
        return set()
    names = set()
    for stmt in body:
        if not (isinstance(stmt, ast.ImportFrom) and stmt.module and stmt.level <= 1):
            continue
        root = _settings(app, module).parent if stmt.level else app
        file = root.joinpath(*stmt.module.split(".")).with_suffix(".py")
        for alias in stmt.names:
            if (alias.asname or alias.name) not in factories:
                continue
            definitions = _tree(_read(app, file))
            functions = {f.name: f for f in definitions if isinstance(f, ast.FunctionDef)}
            factory = functions.get(alias.name)
            if not factory:
                continue
            loaders = {c.func.id for c in ast.walk(factory) if isinstance(c, ast.Call)
                       and isinstance(c.func, ast.Name) and c.func.id in functions
                       and any(_literal(a) == "env" for a in c.args)}
            referenced = {n.id for name in loaders for n in ast.walk(functions[name])
                          if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            for name, table in _assigned(definitions).items():
                if name not in referenced:
                    continue
                option = _mapping(_mapping(_mapping(table).get(section)).get(key))
                env = option.get("env")
                if not (isinstance(env, ast.Call) and env.args
                        and isinstance(env.func, ast.Attribute)
                        and ast.unparse(env.func) in ("os.getenv", "os.environ.get")):
                    continue
                variable = _literal(env.args[0])
                if re.fullmatch(syntax, variable):
                    names.add(variable)
                    if sources is not None:
                        sources.add(file)
    return names if len(names) == 1 else set()


def wrapped_keys(app, module, data, *, names=("ALLOWED_HOSTS", "SECRET_KEY")):
    """Read only the value assigned to a recognized Django setting and its direct helper."""
    body = _tree(data)
    settings = _assigned(body)
    for semantic in names:
        expr = settings.get(semantic)
        if not isinstance(expr, ast.Call):
            continue
        nodes = [expr]
        if isinstance(expr.func, ast.Attribute) and isinstance(
            expr.func.value, ast.Name
        ):
            for alias, file in _modules(app, module, body):
                if alias == expr.func.value.id:
                    for fn in _tree(_read(app, file)):
                        if (
                            isinstance(fn, ast.FunctionDef)
                            and fn.name == expr.func.attr
                        ):
                            nodes.extend(
                                n for n in ast.walk(fn) if isinstance(n, ast.Call)
                            )
        keys = {
            _literal(n.args[0])
            for n in nodes
            if n.args
            and ast.unparse(n.func)
            in {
                "get_setting",
                "config.get_setting",
                "env.str",
                "env.list",
                "os.getenv",
                "os.environ.get",
            }
            and re.fullmatch(r"(?:[A-Z0-9]+_)*" + semantic, _literal(n.args[0]))
        }
        if len(keys) == 1:
            yield keys.pop()


def _pair(values):
    names = []
    for field in ("ENGINE", "NAME"):
        call = values.get(field)
        if isinstance(call, ast.BoolOp) and isinstance(call.op, ast.Or):
            call = call.values[0]
        if (
            not isinstance(call, ast.Call)
            or not call.args
            or ast.unparse(call.func)
            not in {"os.getenv", "os.environ.get", "get_setting", "env", "env.str"}
        ):
            return None
        names.append(_literal(call.args[0]))
    prefix = re.fullmatch(r"((?:[A-Z0-9]+_)*(?:DB|DATABASE)_)ENGINE", names[0])
    if prefix and names[1] in (prefix[1] + "NAME", prefix[1] + "DATABASE"):
        return tuple(names)


def delegated_sqlite(app, module):
    """Bind a delegated default only if its builder actually handles SQLite."""
    body = _tree(_read(app, _settings(app, module)))
    variables = _assigned(body)
    default = _mapping(variables.get("DATABASES")).get("default")
    if isinstance(default, ast.Name):
        default = variables.get(default.id)
    if not isinstance(default, ast.Call) or default.args or default.keywords:
        return {}
    call = default.func
    if not isinstance(call, ast.Attribute) or not isinstance(call.value, ast.Name):
        return {}
    pairs = set()
    for name, file in _modules(app, module, body):
        if name != call.value.id:
            continue
        for fn in _tree(_read(app, file)):
            if not isinstance(fn, ast.FunctionDef) or fn.name != call.attr:
                continue
            # Only accept a builder returning the dictionary that owns the two
            # environment keys. A mention of SQLite elsewhere is not enough.
            values = _assigned(fn.body)
            if not fn.body or not isinstance(fn.body[-1], ast.Return):
                continue
            target = fn.body[-1].value
            if not isinstance(target, ast.Name):
                continue
            pair = _pair(_mapping(values.get(target.id)))
            if not pair:
                continue
            # Recognize backend choices declared in a comparison against the
            # engine, including aliases read from the dictionary.
            field = target.id + "['ENGINE']"
            aliases = {field, field + ".lower()"}
            for key, value in values.items():
                if ast.unparse(value) in aliases:
                    aliases.add(key)
            for branch in fn.body:
                if not isinstance(branch, ast.If):
                    continue
                node = branch.test
                # A comparison followed by rejection is not backend support.
                if any(isinstance(n, (ast.Raise, ast.Return)) for n in branch.body):
                    continue
                if not any(
                    isinstance(n, ast.Assign)
                    and len(n.targets) == 1
                    and ast.unparse(n.targets[0]) == field
                    for n in branch.body
                ):
                    continue
                if (
                    not isinstance(node, ast.Compare)
                    or len(node.ops) != 1
                    or ast.unparse(node.left) not in aliases
                ):
                    continue
                choices = node.comparators[0]
                if isinstance(node.ops[0], ast.In) and isinstance(
                    choices, (ast.List, ast.Tuple, ast.Set)
                ):
                    engines = set(map(_literal, choices.elts))
                elif isinstance(node.ops[0], ast.Eq):
                    engines = {_literal(choices)}
                else:
                    continue
                for driver in ("sqlite3", "django.db.backends.sqlite3"):
                    if driver in engines:
                        pairs.add((*pair, driver))
    if len(pairs) == 1:
        engine, db, driver = pairs.pop()
        return {engine: driver, db: "/tmp/acceptance.sqlite3"}
    return {}


def _module_names(data, source):
    if source.name == "pyproject.toml":
        try:
            pytest = tomllib.loads(data.decode()).get("tool", {}).get("pytest", {})
            return [
                group.get("DJANGO_SETTINGS_MODULE")
                for group in (pytest, pytest.get("ini_options", {}))
            ]
        except (ValueError, AttributeError):
            return []
    if source.suffix == ".py":
        return [
            _literal(call.args[1])
            for statement in _tree(data)
            for call in ast.walk(statement)
            if isinstance(call, ast.Call)
            and len(call.args) == 2
            and not call.keywords
            and ast.unparse(call.func) == "os.environ.setdefault"
            and _literal(call.args[0]) == "DJANGO_SETTINGS_MODULE"
        ]
    return re.findall(
        r"(?m)^\s*DJANGO_SETTINGS_MODULE\s*=\s*([.\w]+)\s*$",
        data.decode(errors="replace"),
    )


def options(sb):
    project = sb.project
    if not project.get("runners", {}).get("django-test"):
        return []
    directory = project.get("workdirs", {}).get("django-test")
    if not directory:
        return []
    app = sb.root / directory
    if not app.resolve().is_relative_to(sb.root.resolve()):
        return []
    selected = {}
    declarations = [*sorted(app.glob("*/asgi.py")), *sorted(app.glob("*/wsgi.py"))]
    for folder in dict.fromkeys([app, sb.root]):
        declarations.extend(
            folder / n for n in ("pytest.ini", "tox.ini", "pyproject.toml")
        )
    for source in declarations:
        text = _read(sb.root, source)
        if not text:
            continue
        for name in _module_names(text, source):
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+", name)
                or name == project.get("django_settings")
            ):
                continue
            settings = _read(app, _settings(app, name))
            if settings:
                selected.setdefault(
                    name,
                    dict(
                        kind="django_settings",
                        directory=directory,
                        module=name,
                        source=source.relative_to(sb.root).as_posix(),
                        declaration_sha256=hashlib.sha256(text).hexdigest(),
                        settings_sha256=hashlib.sha256(settings).hexdigest(),
                    ),
                )
    return list(selected.values())


def restore(sb, option):
    from .environments import launch

    require(option in options(sb), "Django 入口或设置声明已改变")
    launch(
        sb,
        sb.project["runners"]["django-test"],
        option["directory"],
        (None, option["module"]),
    )


def temporary_paths(app, module):
    """Bind declared writable directories to distinct locations in this container's tmpfs."""
    names = (
        "STATIC_ROOT",
        "MEDIA_ROOT",
        "BACKUP_DIR",
        "DATA_DIR",
        "UPLOAD_DIR",
        "LOG_DIR",
    )
    data = _read(app, _settings(app, module))
    output = {}
    for key in wrapped_keys(app, module, data, names=names):
        role = next(n for n in names if key.endswith(n))
        output[key] = "/tmp/acceptance-" + role.lower()
    # Storage backends can import the project's settings helper separately.
    # Require both an environment lookup and a matching explicit missing-path
    # exception in that same function. Do not infer a path from a comment.
    for _, file in _modules(app, module, _tree(data)):
        for fn in _tree(_read(app, file)):
            if not isinstance(fn, ast.FunctionDef):
                continue
            calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and n.args]
            for node in calls:
                key = _literal(node.args[0])
                if ast.unparse(node.func) not in (
                    "get_setting",
                    "os.getenv",
                    "os.environ.get",
                ):
                    continue
                if not key or key in output:
                    continue
                role = next(
                    (n for n in names if re.fullmatch(r"(?:[A-Z0-9]+_)*" + n, key)),
                    None,
                )
                if role and any(
                    isinstance(r, ast.Raise)
                    and isinstance(r.exc, ast.Call)
                    and ast.unparse(r.exc.func)
                    in ("FileNotFoundError", "ImproperlyConfigured")
                    and r.exc.args
                    and key in _literal(r.exc.args[0]).split()
                    for r in ast.walk(fn)
                ):
                    output[key] = "/tmp/acceptance-" + role.lower()
    return output


def site_variable(app, module):
    data = _read(app, _settings(app, module))
    body=_tree(data)
    keys=set(wrapped_keys(app,module,data,names=("SITE_URL",)))
    keys.update(layered_variables(app,module,body,_assigned(body).get("SITE_URL"),
                                  r"(?:[A-Z][A-Z0-9_]*_)?SITE_URL"))
    candidates=sorted(keys)
    return (
        candidates[0]
        if len(candidates) == 1 and re.fullmatch(r"[A-Z][A-Z0-9_]*", candidates[0])
        else None
    )


class LoopbackURL:
    def render(self, secret, internal, external):
        require(type(external) is int and 0 < external <= 65535, "缺少临时网关端口")
        return f"http://127.0.0.1:{external}\n"


def site_environment(sb, app, module, mounts):
    import tempfile
    from pathlib import Path

    key = site_variable(app, module)
    if not key:
        return ""
    require(not sb.pending_overlay, "启动地址已被占用")
    dest = Path(tempfile.mkdtemp(dir=sb.root.parent))
    dest.chmod(0o755)
    mounts.extend(["--mount", f"type=bind,source={dest},target=/run/yz-site,readonly"])
    sb.pending_overlay = (LoopbackURL(), dest, 8000)
    sb.info["site_binding"] = {"variable": key, "source": "isolated_gateway"}
    return (
        "for i in $(seq 1 300); do test -f /run/yz-site/settings && break; sleep .1; done; "
        "IFS= read -r site < /run/yz-site/settings; "
        f'export {key}="$site"; '
    )


def autonomous_secret_file(app, module):
    """A project can supply its own test-only random secret on private ephemeral storage.

    Return only the variable whose normal file-based default is statically
    identified. The running service still uses its isolated identity settings.
    """
    body = _tree(_read(app, _settings(app, module)))
    val = _assigned(body).get("SECRET_KEY")
    if not (
        isinstance(val, ast.Call)
        and not val.args
        and not val.keywords
        and isinstance(val.func, ast.Attribute)
        and isinstance(val.func.value, ast.Name)
    ):
        return
    for alias, path in _modules(app, module, body):
        if alias != val.func.value.id:
            continue
        for node in _tree(_read(app, path)):
            if not isinstance(node, ast.FunctionDef) or node.name != val.func.attr:
                continue
            names = list(ast.walk(node))
            if not any(
                isinstance(n, ast.ImportFrom)
                and n.module == "django.core.management.utils"
                and any(
                    x.name == "get_random_secret_key" and not x.asname for x in n.names
                )
                for n in names
            ):
                continue
            functions = [n for n in names if isinstance(n, ast.Call)]
            generated = {
                n.targets[0].id
                for n in names
                if isinstance(n, ast.Assign)
                and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
                and isinstance(n.value, ast.Call)
                and ast.unparse(n.value.func) == "get_random_secret_key"
            }
            writes = {
                c.func.value.id
                for c in functions
                if isinstance(c.func, ast.Attribute)
                and isinstance(c.func.value, ast.Name)
                and c.func.attr == "write_text"
                and c.args
                and isinstance(c.args[0], ast.Name)
                and c.args[0].id in generated
            }
            reads = {
                c.func.value.id
                for c in functions
                if isinstance(c.func, ast.Attribute)
                and isinstance(c.func.value, ast.Name)
                and c.func.attr == "read_text"
            }
            keys = {
                _literal(c.args[0])
                for c in functions
                if c.args
                and ast.unparse(c.func)
                in ("get_setting", "os.getenv", "os.environ.get", "env", "env.str")
                and re.fullmatch(r"[A-Z0-9_]+_SECRET_KEY", _literal(c.args[0]))
            }
            if len(keys) == 1 and writes & reads:
                return keys.pop()
