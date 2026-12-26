import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import configuration, django_recovery, environments
from yanzhen.acceptanything.python_layout import locked_install


def project(tmp_path):
    app = tmp_path / "services" / "api" / "service"
    (app / "cfg").mkdir(parents=True)
    (app / "manage.py").write_text(
        "from django.core.management import execute_from_command_line\nos.environ.setdefault('DJANGO_SETTINGS_MODULE','cfg.settings')"
    )
    (app / "cfg/settings.py").touch()
    return app


def test_nearest_parent_beats_documentation_and_tools(tmp_path):
    app = project(tmp_path)
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies=["unrelated"]')
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/requirements.txt").write_text("irrelevant")
    (app / "pyproject.toml").write_text("[tool.ruff]\nline-length=88")
    (app.parent / "requirements.txt").write_text("-r common.txt\nDjango>=5")
    (app.parent / "common.txt").write_text("sqlparse==0.5.3")
    (app.parent / "requirements-test.txt").write_text("pytest-mock")
    full = environments.django_deps(tmp_path).decode()
    assert "sqlparse==0.5.3" in full and "pytest-mock" in full and "Django>=5" in full
    assert (
        "pytest-mock" not in environments.django_deps(tmp_path, runtime=True).decode()
    )
    assert not any(name in full for name in ("unrelated", "irrelevant"))


def test_nested_project_python_and_lock_selection(tmp_path, monkeypatch):
    app = project(tmp_path)
    (app.parent / "pyproject.toml").write_text(
        '[project]\ndependencies=["Django>=5"]\nrequires-python=">=3.13"'
    )
    record = []
    from yanzhen.acceptanything import sandbox

    monkeypatch.setattr(sandbox, "obtain", lambda tag, aliases: ("h", tag))
    monkeypatch.setattr(environments, "local", lambda _: "image")
    environments.framework_image(tmp_path, "django", record)
    assert record[0]["python"] == "3.13" and record[0]["directory"] == "services/api"


def test_hashed_lock_install_uses_checked_artifacts_and_separate_runner(
    tmp_path, monkeypatch
):
    app = project(tmp_path)
    one = "0" * 64
    two = "a" * 64
    path = app.parent / "requirements.txt"
    path.write_text(
        "Django==5.1.0 \\\n    --hash=sha256:"
        + one
        + " \\\n    --hash=sha256:"
        + two
        + "\n    # via something\n"
    )
    manifest, folder, requirements = environments._django_manifest(tmp_path)
    assert folder == app.parent
    assert requirements.sources == {
        "services/api/requirements.txt": hashlib.sha256(path.read_bytes()).hexdigest()
    }
    assert requirements.hashes["Django==5.1.0"] == ("sha256:" + one, "sha256:" + two)
    data = []

    def build(args, **kwargs):
        files = {f.name: f.read_bytes() for f in Path(args[-1]).iterdir()}
        data.append(files)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(environments.subprocess, "run", build)
    monkeypatch.setattr(environments, "local", lambda _: "built" if data else None)
    info = []
    assert environments.framework_image(tmp_path, "django", info) == "built"
    files = data[0]
    assert (
        one.encode() in files["requirements.txt"]
        and two.encode() in files["requirements.txt"]
    )
    assert b"--require-hashes -r requirements.txt" in files["Dockerfile"]
    assert b"pytest" not in files["requirements.txt"]
    assert b"django==5.1.0" in files["constraints.txt"]
    assert b"-c constraints.txt pytest pytest-django" in files["Dockerfile"]
    assert info[0]["hashed"] == 1
    changed = environments.django_deps(tmp_path)
    assert manifest == changed
    hashes = requirements.hashes
    with pytest.raises(ValueError):
        locked_install({"requirements.txt": manifest + b"unexpected\n"}, hashes)
    with pytest.raises(ValueError):
        environments.framework_image(tmp_path, "django", [], pin=["Django==5.1.0"])


@pytest.mark.parametrize(
    "record",
    [
        "--index-url=https://example.invalid",
        "x @ file:///tmp/a",
        "Django>=5 --hash=sha256:" + "a" * 64,
        "Django==5 --hash=sha256:bad",
        "Django==5 --hash=sha256:" + "a" * 64 + "\nunpinned",
        "Django==5 --hash=sha256:" + "a" * 64 + "\nDjango==5 --hash=sha256:" + "b" * 64,
        "-r ../../../../tmp/outside.txt",
        "Django==5 --hash=sha256:" + "a" * 64 + " --no-deps",
    ],
)
def test_cannot_downgrade_hashes_or_run_options(tmp_path, record):
    app = project(tmp_path)
    (app.parent / "requirements.txt").write_text(record)
    with pytest.raises(ValueError):
        environments.django_deps(tmp_path)


def test_settings_helpers_must_describe_own_database(tmp_path):
    app = project(tmp_path)
    db = app / "cfg/store.py"
    (app / "cfg/settings.py").write_text("""
from . import store
ALLOWED_HOSTS = get_setting('APP_ALLOWED_HOSTS', 'hosts')
SECRET_KEY = store.secret()
database=store.database()
DATABASES={'default':database}
""")
    program = """
def secret():
    return get_setting('ABC_SECRET_KEY', 'secret')
def unrelated():
    return get_setting('S3_SECRET_KEY', 's3')
def database():
    store = {
       'ENGINE':get_setting('APP_DB_ENGINE', 'engine') or '',
       'NAME':get_setting('APP_DB_NAME', 'name') or '',
    }
    engine = store['ENGINE'].lower()
    if engine in ['sqlite3','mysql']:
        store['ENGINE'] = 'django.db.backends.' + engine
    return store
"""
    db.write_text(program)
    assert configuration.django_variables(app, "cfg.settings") == {
        "APP_ALLOWED_HOSTS": "hosts",
        "ABC_SECRET_KEY": "secret",
    }
    assert configuration.django_storage(app, "cfg.settings") == {
        "APP_DB_ENGINE": "sqlite3",
        "APP_DB_NAME": "/tmp/acceptance.sqlite3",
    }
    for old, new in [
        ("APP_DB_NAME", "OTHER_DB_NAME"),
        (
            "store['ENGINE'] = 'django.db.backends.' + engine",
            "raise ValueError('unsupported')",
        ),
        ("if engine in", "if unknown in"),
        ("sqlite3", "sqlite3_disabled"),
    ]:
        db.write_text(program.replace(old, new))
        assert configuration.django_storage(app, "cfg.settings") == {}


def test_framework_recovery_binds_exact_sources(tmp_path, monkeypatch):
    app = project(tmp_path)
    source = app / "cfg/asgi.py"
    source.write_text(
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE','cfg.asgi_settings')"
    )
    other = app / "cfg/asgi_settings.py"
    other.write_text("from .settings import *")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest]\nDJANGO_SETTINGS_MODULE="cfg.unknown"'
    )
    sb = SimpleNamespace(
        root=tmp_path,
        project={
            "runners": {"django-test": "image"},
            "workdirs": {"django-test": app.relative_to(tmp_path).as_posix()},
            "django_settings": "cfg.settings",
        },
    )
    (choice,) = django_recovery.options(sb)
    launch = []
    monkeypatch.setattr(environments, "launch", lambda *args: launch.append(args))
    django_recovery.restore(sb, choice)
    assert launch[-1][-1][1] == "cfg.asgi_settings"
    other.write_text("CHANGED=True")
    with pytest.raises(ValueError):
        django_recovery.restore(sb, choice)
    source.write_text(
        "# os.environ.setdefault('DJANGO_SETTINGS_MODULE','cfg.asgi_settings')"
    )
    assert not django_recovery.options(sb)


def test_generic_pytest_is_not_an_application_environment(tmp_path, monkeypatch):
    app = project(tmp_path)
    monkeypatch.setattr(environments, "local", lambda _: "plain")
    monkeypatch.delenv("YZ_PYTEST_IMAGE", raising=False)
    for before, after in [("plain", None), ("prepared", "prepared")]:
        sb = SimpleNamespace(
            root=tmp_path,
            project={"runners": {"pytest": before}},
            info={"dependencies": [], "services": []},
            origin=None,
            services={},
            networks=[],
            sessions={},
            diagnostics=lambda: [],
        )
        with pytest.raises(ValueError, match="框架运行环境不可用"):
            environments.serve_django(sb, app)
        assert sb.project["runners"]["pytest"] == after


def test_nested_container_libraries_restricted_to_declared_packages(tmp_path):
    folder = tmp_path / "deploy" / "container"
    folder.mkdir(parents=True)
    (folder / "Dockerfile").write_text(
        "RUN apt-get update && apt-get install -y libpango-1.0-0 not-authorized"
    )
    assert configuration.system_packages(tmp_path) == ["libpango-1.0-0"]
