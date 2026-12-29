"""Portable Flask service discovery. Never import the checkout to discover a command."""

import ast
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import flask_profile as fp
from yanzhen.acceptanything import recovery

APP = """from flask import Flask
from flask.cli import FlaskGroup
import click
def create_app():
    return Flask(__name__)
@click.group(cls=FlaskGroup, create_app=create_app)
def cli(): pass
@cli.group()
def db(): pass
@db.command()
def init(): pass
raise RuntimeError('do not import me on the host')
"""
SETTINGS = """import os
FILE=os.getenv('SHOP_SETTINGS_FILE')
REQUIRED_KEYS=['SECRET_KEY','DATABASE_URL','BASE_URL','CACHE_REDIS_URL','DEFAULT_LOCALE','LOG_DIR']
DEFAULTS={'DEFAULT_LOCALE':'fr_FR','SECRET_KEY':'should not be copied'}
"""
CI = """jobs:
  check:
    services:
      db: {image: 'postgres:15'}
      cache: {image: 'redis:7'}
    steps:
      - run: python -m pytest
"""
DOC = "Initialize the database using " + chr(96) + "market db init" + chr(96) + ".\n"


@pytest.fixture
def box(tmp_path):
    p = tmp_path / "source"
    for name, data in {
        "pyproject.toml": "[project]\nname='market'\n[project.scripts]\nmarket = 'shop.cli:cli'\n",
        "shop/__init__.py": "",
        "shop/cli.py": APP,
        "shop/settings.py": SETTINGS,
        ".github/workflows/ci.yml": CI,
        "README.md": DOC,
    }.items():
        dest = p / name
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_text(data)
    return SimpleNamespace(
        root=p,
        flask_image="sha256:" + "2" * 64,
        info={"snapshot": "4" * 64, "dependencies": [], "services": []},
        project={"runners": {}, "workdirs": {}},
        primary=("application", 8000),
        ui=None,
        services={},
        pending_overlay=None,
        net="private",
        networks=["private"],
        issues=[],
    )


def test_slot_bound_to_script_factory_and_current_failure(box):
    (action,) = fp.options(box)
    assert action in recovery.alternatives(box)
    assert action["entry"] == "shop.cli:create_app()"
    assert action["cli"] == "shop.cli:cli"
    assert action["command"] == ["market", "db", "init"]
    assert action["postgres"] == "15" and action["redis"] == "7"
    assert action["snapshot"] == box.info["snapshot"]
    assert action["settings"] == "shop/settings.py" and action["line"] == 1
    assert "should not be copied" not in str(action)
    assert set(action["sources"]) >= {
        "README.md",
        "shop/cli.py",
        "shop/settings.py",
        "pyproject.toml",
        ".github/workflows/ci.yml",
    }
    assert action["parity"] == "unverified"
    ast.parse(fp.BOOT)


@pytest.mark.parametrize(
    "name,bad",
    [
        ("README.md", "Do not " + DOC),
        ("README.md", DOC.replace("init", "reset")),
        ("README.md", DOC.replace("init", "init --force")),
        ("shop/cli.py", APP.replace("def init():", "def init(force):")),
        ("shop/cli.py", APP.replace("db.command()", 'db.command(name="destroy")')),
        ("shop/cli.py", APP.replace("db.command()", "other.command()")),
        ("shop/cli.py", APP.replace("Flask(__name__)", "Service(__name__)")),
        ("shop/settings.py", SETTINGS.replace("DATABASE_URL", "MYSTERY")),
        ("shop/settings.py", SETTINGS.replace("LOG_DIR", "CUSTOM_KEY")),
        (
            "shop/settings.py",
            SETTINGS.replace("SHOP_SETTINGS_FILE", "LD_SETTINGS_FILE"),
        ),
        ("shop/settings.py", SETTINGS.replace("fr_FR", "a\\nb")),
        ("shop/settings.py", SETTINGS.replace("fr_FR", "fr_FR;import os")),
        ("shop/settings.py", SETTINGS.replace("LOG_DIR", "DATABASE_URL")),
        ("shop/settings.py", SETTINGS + "\nother=os.environ['ANOTHER_CONFIG']"),
        ("shop/config.py", SETTINGS),
        (".github/workflows/ci.yml", CI.replace("redis:7", "missing:1")),
        (".github/workflows/ci.yml", CI.replace("pytest", "build")),
        (".github/workflows/ci.yml", CI.replace("postgres:15", "missing:1")),
        (".github/workflows/other.yml", CI.replace("postgres:15", "postgres:16")),
        ("pyproject.toml", '[project]\nname="market"'),
    ],
)
def test_fail_closed_on_conflicting_or_incomplete_declarations(box, name, bad):
    (box.root / name).write_text(bad)
    assert fp.options(box) == []


def test_settings_are_fresh_literals_and_exclude_real_configuration(box):
    (action,) = fp.options(box)
    settings = fp.Overlay(action["config"])
    out = settings.render("c" * 36, 8000, 11455)
    assert "should not be copied" not in out
    props = {s.targets[0].id: ast.literal_eval(s.value) for s in ast.parse(out).body}
    assert props == {
        "DATABASE_URL": "postgresql://runner:" + "c" * 36 + "@database:5432/test",
        "SECRET_KEY": "c" * 36,
        "BASE_URL": "http://127.0.0.1:11455",
        "CACHE_REDIS_URL": "redis://cache:6379/1",
        "DEFAULT_LOCALE": "fr_FR",
        "LOG_DIR": "/tmp/private/log_dir",
    }
    assert out != settings.render("d" * 36, 8000, 11456)
    for args in [
        ("bad", 8000, 100),
        ("a" * 36, 8000, False),
        ("a" * 36, 8000, 80000),
        ("a" * 36, False, 18080),
    ]:
        with pytest.raises(ValueError):
            settings.render(*args)


def test_stale_code_cannot_authorize_a_different_db_command(box):
    (action,) = fp.options(box)
    (box.root / "shop/cli.py").write_text(APP + "\n# changed\n")
    with pytest.raises(ValueError):
        fp.launch(box, action)
    assert box.services == {}


@pytest.mark.parametrize(
    "tables,expected", [([1], False), ([0, 0], False), ([0, 3], True)]
)
def test_observed_new_tables_required_before_a_ready_receipt(
    box, monkeypatch, tables, expected
):
    from yanzhen.acceptanything import sandbox

    (action,) = fp.options(box)
    monkeypatch.setattr(sandbox, "local", lambda key: key)
    monkeypatch.setattr(
        sandbox, "call", lambda *cmd: "true" if cmd[0] == "network" else "serve"
    )
    monkeypatch.setattr(fp, "_tables", lambda db: tables.pop(0))
    monkeypatch.setattr(fp, "ensure_extensions", lambda *args: {})

    def provision(name, *args, **kwargs):
        box.services[name] = name
        box.info["services"].append({"name": name, "probe": {"state": "ready"}})
        return name

    box.origin = None
    box.infrastructure = box.start = provision
    box.gateway = lambda: box.info.update(ready={"status": 200, "probe": "/"})
    if expected:
        fp.launch(box, action)
        assert box.info["flask_initialization"]["state"] == "ready"
        assert box.info["flask_initialization"]["after"] == 3
    else:
        with pytest.raises(ValueError):
            fp.launch(box, action)
        assert "ready" not in box.info
        assert box.info["flask_initialization"]["state"] != "ready"
    assert not tables
