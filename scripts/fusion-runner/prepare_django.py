"""Django fixture provider. Only run inside an ephemeral, offline database instance."""

import inspect
import json
import os
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, os.getcwd())
import django

from django.conf import settings

if sys.argv[1:] == ["--asset-mode"]:
    sys.argv = ["manage.py", "runserver", "--noreload", "0.0.0.0:8000"]
    # Expose the mode and a loopback port only, never configured URLs or credentials.
    if type(getattr(settings, "VITE_DEV_MODE", None)) is bool:
        from urllib.parse import urlsplit
        mode = dict(debug=settings.DEBUG is True, vite=settings.VITE_DEV_MODE)
        try:
            server = urlsplit(getattr(settings, "VITE_DEV_SERVER", ""))
            if (server.scheme in ("http", "https") and server.hostname in ("localhost", "127.0.0.1", "::1")
                    and not server.username and not server.password and server.port):
                mode["loopback_port"] = server.port
        except (ValueError, TypeError, AttributeError):
            pass
        print(json.dumps(mode))
    raise SystemExit(0)

dirs = []
for database in settings.DATABASES.values():
    if database["ENGINE"] == "django.db.backends.sqlite3" and database.get("NAME"):
        folder = Path(database["NAME"]).resolve().parent
        if not folder.exists() and folder.is_relative_to(Path("/tmp/project")):
            folder.mkdir(parents=True, exist_ok=True)
            dirs.append(str(folder.relative_to("/tmp/project")))
# Only provision storage paths below this run's clone. Never infer project data.
for key in dir(settings):
    if not re.fullmatch(
        r"(?:[A-Z_]+_)?(?:DATA|MEDIA|LOG|LOGGING|CONSUMPTION|UPLOAD|STORAGE|IMPORT|EXPORT|TEMP|CACHE|BACKUP)_(?:DIR|ROOT)",
        key,
    ):
        continue
    value = getattr(settings, key, None)
    if isinstance(value, (Path, str)) and value and Path(value).is_absolute():
        folder = Path(value).resolve()
        if folder.is_relative_to("/tmp/project") and not folder.exists():
            folder.mkdir(parents=True, exist_ok=True)
            dirs.append(str(folder.relative_to("/tmp/project")))
django.setup()
from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import Client
from django.db import transaction
from django.core.management import call_command
from django.urls import get_resolver, URLResolver


def fields(cls):
    return {f.name: f for f in cls._meta.concrete_fields}


def create_user(role):
    model = get_user_model()
    attrs = fields(model)
    unique = "qa" + secrets.token_hex(5)
    args = {
        "email": unique + "@example.test",
        "username": unique,
        "is_staff": role in ("admin", "staff"),
        "is_superuser": role == "admin",
        "is_active": True,
    }
    values = {k: v for k, v in args.items() if k in attrs}
    # Respect custom managers (verification defaults, org relations, custom
    # admin flag). A framework username or a role label does not prove access.
    username = model.USERNAME_FIELD
    signature = {"email", "username", "name", "first_name", "last_name", "display_name"}
    factory = "create_superuser" if role == "admin" else "create_user"
    create = getattr(model._default_manager, factory, None)
    required = set(getattr(model, "REQUIRED_FIELDS", ())) | {username}
    if callable(create) and username in ("email", "username") and required <= signature:
        params = inspect.signature(create)
        accepts_kwargs = any(
            k.kind == k.VAR_KEYWORD for k in params.parameters.values()
        )
        fields_in = {k: values.get(k, unique) for k in required}
        for key in signature:
            if key not in attrs:
                continue
            arg = params.parameters.get(key)
            if (arg and arg.default is arg.empty) or (
                key == "email" and (arg or accepts_kwargs)
            ):
                fields_in[key] = values.get(key, unique)
        if role == "staff" and "is_staff" in attrs:
            if not (accepts_kwargs or "is_staff" in params.parameters):
                raise ValueError("staff not supported by manager")
            fields_in["is_staff"] = True
        params.bind(password=None, **fields_in)
        user = create(password=secrets.token_urlsafe(32), **fields_in)
        if not isinstance(user, model) or not user.pk:
            raise ValueError("identity not created")
        user.refresh_from_db()
        if getattr(user, username) != values[username] or not getattr(
            user, "is_active", True
        ):
            raise ValueError("identity not active")
        if role != "admin" and getattr(user, "is_superuser", False):
            raise ValueError("unexpected privilege")
        if role == "staff" and "is_staff" in attrs and not user.is_staff:
            raise ValueError("manager did not provision staff")
        if role not in {"staff", "admin"} and getattr(user, "is_staff", False):
            raise ValueError("unexpected staff privilege")
        strategy = factory
    else:
        if role == "admin" and callable(create):
            raise ValueError("required identity data not available")
        user = model(**values)
        user.set_unusable_password()
        user.save()
        strategy = "model"
    methods[role] = strategy
    # Initialize reverse one-to-one profiles when the installed schema supports it.
    for rel in model._meta.related_objects:
        if rel.one_to_one and rel.related_model.__name__.lower().endswith("profile"):
            manager = rel.related_model._default_manager
            if callable(getattr(manager, "for_user", None)):
                manager.for_user(user)
            else:
                try:
                    with transaction.atomic():
                        manager.get_or_create(**{rel.field.name: user})
                except Exception:
                    pass
    return user


def shared_space(users):
    """Discover an ownership relation and the actual membership role enum."""
    for cls in apps.get_models():
        f = fields(cls)
        if "role" not in f or not f["role"].choices:
            continue
        fk = [x for x in f.values() if x.many_to_one]
        who = next((x for x in fk if x.related_model == get_user_model()), None)
        into = next(
            (
                x
                for x in fk
                if x != who
                and "owner" in fields(x.related_model)
                and fields(x.related_model)["owner"].related_model == get_user_model()
            ),
            None,
        )
        if not (who and into):
            continue
        space = into.related_model
        roles = {str(label): val for val, label in f["role"].flatchoices if label}
        if not roles:
            continue
        with transaction.atomic():
            group = space(owner=users["owner"])
            title = "qa-" + secrets.token_hex(4)
            for label in ["name", "title", "slug"]:
                if label in fields(space):
                    setattr(group, label, title)
            group.save()
            links = {}
            for i, (label, val) in enumerate(roles.items()):
                key = "member" + str(i + 1)
                user = create_user(key)
                cls._default_manager.create(
                    **{who.name: user, into.name: group, "role": val}
                )
                users[key] = user
                links[key] = label
            return dict(label=space._meta.verbose_name_raw, title=title, roles=links)


def routes(patterns, stem="", seen=()):
    for p in patterns:
        path = stem + str(p.pattern)
        if isinstance(p, URLResolver):
            if id(p) not in seen:
                yield from routes(p.url_patterns, path, (*seen, id(p)))
        else:
            yield path


call_command("migrate", interactive=False, verbosity=0)
if any(
    v.get("BACKEND", "").endswith(".DatabaseCache") for v in settings.CACHES.values()
):
    call_command("createcachetable", verbosity=0)


def sample_data():
    # Interpret only literal, local CSV imports declared by the sandbox build.
    from django.core.management import get_commands

    root = Path("/tmp/project")
    make = root / "Makefile"
    if not make.is_file() or make.is_symlink():
        return []
    records = []
    for line in make.read_text(errors="replace").splitlines():
        m = re.fullmatch(
            r"\s*([\w/-]*manage\.py) (\w+_import_\w+) ([\w/-]+/fixtures/\*\.csv)\s*",
            line,
        )
        if not m:
            continue
        exe, cmd, glob = m.groups()
        if (
            not exe.startswith("/")
            and (root / exe).resolve() == Path("manage.py").resolve()
            and not glob.startswith("/")
            and cmd in get_commands()
        ):
            for f in sorted(root.glob(glob)):
                if not f.resolve().is_relative_to(root) or not f.is_file():
                    continue
                row = dict(command=cmd, file=str(f.relative_to(root)))
                records.append(row)
                try:
                    with transaction.atomic():
                        call_command(cmd, str(f), verbosity=0)
                    row["status"] = "invoked"
                except Exception as e:
                    row["status"] = type(e).__name__
    return records


import runpy

samples = sample_data()
if Path("/declared_data.py").is_file():
    samples += runpy.run_path("/declared_data.py")["load"](
        Path("/tmp/project"), call_command, transaction
    )
actors = {}
methods = {}
issues = []
for role in ("admin", "staff", "owner", "user"):
    try:
        with transaction.atomic():
            actor = create_user(role)
        actors[role] = actor
    except Exception as exc:
        issues.append(role + " " + type(exc).__name__)
# Materialize existing migration-defined roles. Never add permissions to a group.
group_roles = {}
if "groups" in {f.name for f in get_user_model()._meta.many_to_many}:
    try:
        from django.contrib.auth.models import Group

        for idx, group in enumerate(Group.objects.order_by("pk")):
            if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9 _-]{0,46}", group.name):
                continue
            name = "group" + str(idx + 1)
            try:
                with transaction.atomic():
                    person = create_user(name)
                    person.groups.set([group])
                    if getattr(person, "is_staff", False) or getattr(
                        person, "is_superuser", False
                    ):
                        raise ValueError()
                    if list(person.groups.values_list("pk", flat=True)) != [group.pk]:
                        raise ValueError()
                    group_roles[name] = dict(
                        label=group.name, permissions=group.permissions.count()
                    )
                    actors[name] = person
            except Exception as exc:
                issues.append(name + " " + type(exc).__name__)
    except Exception as exc:
        issues.append("groups " + type(exc).__name__)
space = None
if "owner" in actors:
    copy = dict(actors)
    try:
        space = shared_space(copy)
        actors = copy
    except Exception as exc:
        issues.append("membership " + type(exc).__name__)
sessions = {}
csrf = {}
principals = {}
for name, user in actors.items():
    try:
        client = Client()
        client.force_login(user)
        value = client.cookies[settings.SESSION_COOKIE_NAME].value
        if client.session.get("_auth_user_id") != str(user.pk):
            raise ValueError()
        sessions[name] = [settings.SESSION_COOKIE_NAME, value]
        principals[name] = dict(
            identifier=str(user.pk),
            staff=bool(getattr(user, "is_staff", False)),
            superuser=bool(getattr(user, "is_superuser", False)),
        )
        # Obtain a standard CSRF cookie/token pair from Django in this test process.
        if (
            not settings.CSRF_USE_SESSIONS
            and settings.CSRF_HEADER_NAME == "HTTP_X_CSRFTOKEN"
            and not settings.CSRF_COOKIE_SECURE
        ):
            from django.middleware.csrf import get_token, CsrfViewMiddleware
            from django.test import RequestFactory
            from django.http import HttpResponse

            request = RequestFactory().get("/")
            token = get_token(request)
            response = CsrfViewMiddleware(
                lambda request: HttpResponse()
            ).process_response(request, HttpResponse())
            csrf[name] = [
                settings.CSRF_COOKIE_NAME,
                response.cookies[settings.CSRF_COOKIE_NAME].value,
                token,
            ]
    except Exception as exc:
        issues.append(name + " session " + type(exc).__name__)
catalog = {}
if Path("/runtime_catalog.py").is_file() and "rest_framework" in sys.modules:
    try:
        catalog = runpy.run_path("/runtime_catalog.py")["collect"](
            get_resolver().url_patterns
        )
        json.dumps(catalog)
    except Exception as exc:
        catalog = {}
        issues.append("serializer metadata " + type(exc).__name__)

data = dict(
    catalog=catalog,
    principals=principals,
    account_creation={k: methods[k] for k in sessions if k in methods},
    group_roles=group_roles,
    directories=dirs,
    space=space,
    samples=samples,
    issues=issues,
    sessions=sessions,
    csrf=csrf,
    paths=list(routes(get_resolver().url_patterns)),
)
if type(getattr(settings, "VITE_DEV_MODE", None)) is bool:
    import subprocess
    # Configuration can depend on the subcommand. Resolve the same arguments
    # in a fresh interpreter without changing fixture or server configuration.
    try:
        output = subprocess.check_output(
            [sys.executable, __file__, "--asset-mode"], stderr=subprocess.DEVNULL, timeout=12
        )
        data["asset_mode"] = json.loads(output)
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
p = Path("/tmp/.fixtures")
p.write_text(json.dumps(data, default=str))
p.chmod(0o600)
