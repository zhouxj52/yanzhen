"""A metadata failure is a hint, not permission to run a migration."""

import asyncio
import copy
import json
import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import config_context, recovery, sandbox

SCRIPT = (
    Path(__file__).parents[1]
    / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
)
verify = runpy.run_path(str(SCRIPT))["_verify_config_context"]
SOURCE = """\
import os
def resolve_settings():
    try:
        return os.path.expanduser(os.environ['APP_CONFIG_FILE'])
    except KeyError:
        pass
    if editable():
        return 'file'
"""
TRACE = """\
Traceback (most recent call last):
  File "/tmp/site/example/settings.py", line 7, in resolve_settings
    if editable():
  File "/tmp/site/example/package.py", line 5, in editable
    token = "do-not-copy"
importlib.metadata.PackageNotFoundError: No package metadata was found for example-app
"""


@pytest.fixture
def root(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname="Example_App"\n')
    (tmp_path / "example").mkdir()
    (tmp_path / "example/settings.py").write_text(SOURCE)
    return tmp_path


def make(data):
    option = {
        "kind": "flask_services",
        "settings": "example/settings.py",
        "sources": {
            "example/settings.py": data["settings_sha256"],
            "pyproject.toml": data["project_sha256"],
        },
        "config": {"variable": "APP_CONFIG_FILE"},
    }
    diagnostic = {
        "service": "application",
        "config_context": data,
        "exceptions": {"importlib.metadata.PackageNotFoundError": 1},
    }
    opts = [{"kind": "inspect"}, option]
    return opts, {
        "diagnostics": [diagnostic],
        "configuration_route": config_context.bound([diagnostic], opts),
    }


def test_full_diagnostic_path(monkeypatch, root):
    sb = SimpleNamespace(
        root=root,
        info={
            "services": [
                {
                    "name": "application",
                    "source_readonly": True,
                    "container": "ephemeral",
                }
            ]
        },
    )
    monkeypatch.setattr(
        sandbox.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0, stderr=TRACE.encode(), stdout=b""
        ),
    )
    diagnostics = sandbox.Sandbox.diagnostics(sb)
    data = diagnostics[0]["config_context"]
    assert (
        data["distribution"] == "Example_App"
        and data["lookup_line"] == 4
        and data["line"] == 7
    )
    assert "do-not-copy" not in json.dumps(diagnostics)
    options, obs = make(data)
    assert obs["diagnostics"] == diagnostics
    assert obs["configuration_route"]["option"] == 2
    verify(obs, options, root)
    verify(obs, options, None)
    verify({}, [], root)
    (root / "example/settings.py").write_text(SOURCE + "\n")
    with pytest.raises(ValueError):
        verify(obs, options, root)


@pytest.mark.parametrize(
    "before,after",
    [
        ("example-app", "other-lib"),
        ("example-app", "example-app bad"),
        ("example-app", ""),
        ("/tmp/site/", "/tmp/site/../"),
        ("/tmp/site/", "/untrusted/"),
        ("line 7", "line 4"),
        (" in resolve_settings", " in other"),
        ("Traceback (most recent call last):", "not trace"),
        ("importlib.metadata.PackageNotFoundError", "ValueError"),
        (" in resolve_settings", " in resolve_settings\nKeyError: next"),
    ],
)
def test_no_assumed_context(root, before, after):
    assert config_context.context(root, TRACE.replace(before, after)) is None


@pytest.mark.parametrize(
    "old,new",
    [
        ("KeyError", "Exception"),
        ("pass", "raise"),
        ("APP_CONFIG_FILE", "LD_BACKUP_CONFIG"),
        ("APP_CONFIG_FILE", "DB_PASSWORD"),
        ("return os.path.expanduser", "return unrelated"),
        ("os.environ[", "os.fake["),
        ("import os", "Syntax Error"),
    ],
)
def test_no_assumed_lookup(root, old, new):
    (root / "example/settings.py").write_text(SOURCE.replace(old, new))
    assert config_context.context(root, TRACE) is None


@pytest.mark.parametrize(
    "field,replacement",
    [
        ("settings", "untracked.py"),
        ("line", 8),
        ("lookup_line", 3),
        ("distribution", "other"),
        ("lookup_line", True),
        ("project_sha256", "0" * 64),
        ("settings_sha256", "e" * 64),
        ("variable", "OTHER_CONFIG"),
        ("protocol", "v3"),
        ("evidence", "accepted"),
    ],
)
def test_proof_edits(root, field, replacement):
    opts, obs = make(config_context.context(root, TRACE))
    obs["configuration_route"]["basis"][field] = replacement
    with pytest.raises(ValueError):
        verify(obs, opts, root)


def test_bad_candidate_is_not_a_route(root):
    raw = config_context.context(root, TRACE)
    opts, obs = make(raw)
    assert config_context.bound(obs["diagnostics"], opts + opts) is None
    other = copy.deepcopy(opts)
    other[1]["sources"]["pyproject.toml"] = "0" * 64
    assert config_context.bound(obs["diagnostics"], other) is None
    other[1]["config"]["variable"] = "OTHER_CONFIG"
    assert config_context.bound(obs["diagnostics"], other) is None
    assert config_context.bound([], opts) is None


@pytest.mark.parametrize("choice", [0, 1, 2])
def test_planner_keeps_choice(root, choice):
    opts, obs = make(config_context.context(root, TRACE))

    class Model:
        max_calls = 0
        calls = ()

        async def complete(self, task, request, schema):
            assert (
                task == "restore_environment"
                and "configuration_route" in request["instruction"]
            )
            assert "do-not-copy" not in str(request)
            return schema(choice=choice, purpose="核对现有声明和本次启动异常")

    history = []
    answer = asyncio.run(recovery.choose(Model(), history, obs, opts, lambda: None))
    assert answer == (opts[choice - 1] if choice else None)
    assert history[-1]["selection"]["choice"] == choice
