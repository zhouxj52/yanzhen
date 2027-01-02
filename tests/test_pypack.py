"""Offline fixtures only. No project imports, registry, containers or real services."""

import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import python_package as package
from yanzhen.acceptanything import sandbox
from yanzhen.acceptanything.restoration import flask_entry

SPEC = """
[project]
name = "workshop"
requires-python = ">=3.12.2, <3.13"
dynamic = ["dependencies", "optional-dependencies"]
[project.scripts]
tool = "engine.cli:main"
[project.entry-points.pytest11]
workshop = "engine.checks"
[build-system]
requires = ["hatchling==1.23", "hatch-requirements-txt==1.1"]
build-backend = "hatchling.build"
[tool.hatch.metadata.hooks.requirements_txt]
files = ["base/packages.txt"]
[tool.hatch.metadata.hooks.requirements_txt.optional-dependencies]
dev = ["test-packages.txt"]
docs = ["missing-docs.txt"]
"""
CLI = """
from click import group
from .helpers import Commands
@group(cls=Commands)
def main():
    raise RuntimeError("must never execute")
"""
HELPER = """
from flask.cli import FlaskGroup
def get_app():
    from .web.main import build_app
    return build_app()
class Commands(FlaskGroup):
    def __init__(self, **kwargs):
        super().__init__(create_app=get_app, **kwargs)
"""
APP = """
from .base import Workshop
def build_app(debug=False, *, args=None):
    app = Workshop(__name__)
    return app
"""


def write(root, rel, data):
    f = root / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(data)


@pytest.fixture
def sample(tmp_path):
    files = {
        "pyproject.toml": SPEC,
        "base/packages.txt": "Flask==3.1.0\n-r libraries.txt\n",
        "base/libraries.txt": "cachetools==5.0 # test marker\n",
        "test-packages.txt": "pytest==9.0.1\npytest-mock==3.2\npytest-snapshot==1.0\n",
        "conftest.py": "pytest_plugins='workshop'",
        "engine/checks.py": "raise RuntimeError('do not import')",
        "engine/cli.py": CLI,
        "engine/helpers.py": HELPER,
        "engine/web/main.py": APP,
        "engine/web/base.py": "from flask import Flask as Server\nclass Workshop(Server): pass",
    }
    for name, data in files.items():
        write(tmp_path, name, data)
    return tmp_path


def test_declarations_link_profiles_receipts_and_inputs(sample):
    full = package.resolve(sample)
    runtime = package.resolve(sample, runtime=True)
    assert full.version == "3.12" and runtime.version == full.version
    assert full.receipt()["distributions"] == 7
    assert set(full.manifest.decode().splitlines()) == {
        "Flask==3.1.0",
        "cachetools==5.0",
        "pytest==9.0.1",
        "pytest-mock==3.2",
        "pytest-snapshot==1.0",
        "hatchling==1.23",
        "hatch-requirements-txt==1.1",
    }
    assert b"pytest" not in runtime.manifest and b"Flask" in runtime.manifest
    assert set(full.sources) == {
        "pyproject.toml",
        "base/packages.txt",
        "base/libraries.txt",
        "test-packages.txt",
    }
    assert set(runtime.sources) == set(full.sources) - {"test-packages.txt"}
    assert all(
        hashlib.sha256((sample / f).read_bytes()).hexdigest() == v
        for f, v in full.sources.items()
    )
    assert sandbox.dependency_files(sample, "py")[0] == full.manifest
    assert not package.legacy_compatible({"pyproject.toml": SPEC.encode()})
    write(sample, "test-packages.txt", "pytest==9.1.1")
    assert package.resolve(sample).key != full.key
    assert package.resolve(sample, runtime=True).key == runtime.key


@pytest.mark.parametrize(
    "bad",
    [
        "--extra-index-url https://untrusted.invalid/simple",
        "-r ../../other.txt",
        "pkg @ https://example.invalid/archive",
        "pkg==1.0 --hash=sha256:" + "a" * 64,
        "pkg \\n--trusted-host foo",
    ],
)
def test_invalid_test_dependency_does_not_relax_runtime(sample, bad):
    write(sample, "test-packages.txt", bad)
    with pytest.raises(ValueError):
        package.resolve(sample)
    assert b"Flask" in package.resolve(sample, runtime=True).manifest
    write(sample, "base/libraries.txt", bad)
    with pytest.raises(ValueError):
        package.resolve(sample, runtime=True)


@pytest.mark.parametrize(
    "bad", ["../other.txt", "/root/pkg.txt", "nonexistent", "raw;cmd"]
)
def test_dynamic_path_traversal_or_missing_fails_closed(sample, bad):
    write(sample, "pyproject.toml", SPEC.replace("base/packages.txt", bad))
    with pytest.raises(ValueError):
        package.resolve(sample)


def test_no_import_of_symlinked_hook_or_module(sample):
    app = sample / "engine/web/main.py"
    app.unlink()
    app.symlink_to(sample / "engine/helpers.py")
    assert flask_entry(sample) is None
    (sample / "base/link").symlink_to(sample / "base", target_is_directory=True)
    write(
        sample,
        "pyproject.toml",
        SPEC.replace("base/packages.txt", "base/link/packages.txt"),
    )
    with pytest.raises(ValueError):
        package.resolve(sample)


def test_group_and_setuptools_extra_are_both_resolved(tmp_path):
    spec = """
[project]
name="site"
dynamic=["dependencies","optional-dependencies"]
[build-system]
build-backend="setuptools.build_meta"
requires=["setuptools"]
[tool.setuptools.dynamic]
dependencies={file=["deps.txt"]}
[tool.setuptools.dynamic.optional-dependencies]
test={file="suite.txt"}
[dependency-groups]
dev=[{include-group="tools"}]
tools=["pytest-httpx"]
"""
    write(tmp_path, "pyproject.toml", spec)
    write(tmp_path, "deps.txt", "Flask")
    write(tmp_path, "suite.txt", "pytest-mock")
    assert set(package.resolve(tmp_path).manifest.decode().splitlines()) == {
        "Flask",
        "setuptools",
        "pytest",
        "pytest-mock",
        "pytest-httpx",
    }
    write(
        tmp_path,
        "pyproject.toml",
        spec.replace('tools=["pytest-httpx"]', 'tools=[{include-group="dev"}]'),
    )
    with pytest.raises(ValueError, match="循环"):
        package.resolve(tmp_path)


@pytest.mark.parametrize(
    ("requires", "docker", "expected"),
    [
        (">=3.12.2,<3.13", "FROM python:3.11-slim", "3.12"),
        ("~=3.11.2,!=3.11.3", "FROM python:3.11.3", "3.11"),
        ("==3.13.7", "FROM python:3.13-slim", "3.13.7"),
        (">=3.12, <3.15", "FROM python:3.14-slim", "3.14"),
        (">=3.12, !=3.12.*", "", "3.13"),
        (">=3.11.98,<3.12", "", "3.11"),
    ],
)
def test_requires_python_selection(requires, docker, expected):
    assert package.interpreter(requires, docker) == expected
    guarded = package.guard("FROM fixed\nWORKDIR /deps\n", requires)
    assert "RUN --network=none python -I" in guarded
    assert "PY_RUNTIME_MISMATCH" in guarded and requires not in guarded


def test_unsupported_python_range_and_data_not_commands(sample):
    with pytest.raises(ValueError, match="3.15"):
        package.interpreter(">3.15, <3.15")
    for untrusted in ["===3.12$HOME", ">3.4; whoami", "not-a-version"]:
        write(sample, "pyproject.toml", SPEC.replace(">=3.12.2, <3.13", untrusted))
        with pytest.raises(ValueError, match="requires-python"):
            package.resolve(sample)


def test_only_registered_cli_can_select_local_flask_factory(sample):
    assert flask_entry(sample) == "engine.web.main:build_app()"
    write(
        sample,
        "pyproject.toml",
        SPEC.replace('tool = "engine.cli:main"', 'tool = "engine.cli:other"'),
    )
    assert flask_entry(sample) is None


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("engine/web/main.py", APP.replace("debug=False", "debug")),
        ("engine/web/main.py", APP.replace("args=None", "args")),
        ("engine/web/main.py", APP.replace("return app", "return object()")),
        ("engine/web/base.py", "from fastapi import FastAPI as Workshop"),
        ("engine/helpers.py", HELPER.replace("from flask.cli", "from unrelated")),
        (
            "engine/helpers.py",
            HELPER.replace("return build_app()", "return build_app(True)"),
        ),
        (
            "engine/helpers.py",
            HELPER.replace(
                "return build_app()", "initialize_db()\n    return build_app()"
            ),
        ),
        ("engine/helpers.py", HELPER.replace("return build_app()", "return get_app()")),
        ("engine/cli.py", CLI.replace("from click", "from unknown")),
    ],
)
def test_ambiguous_or_unsafe_factory_never_inferred(sample, path, code):
    write(sample, path, code)
    assert flask_entry(sample) is None


def test_reject_ambiguous_or_shadowed_factories(sample):
    write(sample, "other.py", "from flask import Flask\napp = Flask(__name__)")
    assert flask_entry(sample) == "engine.web.main:build_app()"
    write(
        sample,
        "alt.py",
        "from flask.cli import FlaskGroup\nfrom flask import Flask\ndef factory(): return Flask(__name__)\ncli=FlaskGroup(create_app=factory)",
    )
    write(
        sample,
        "pyproject.toml",
        SPEC.replace("[project.scripts]", "[project.scripts]\nsecond='alt:cli'"),
    )
    assert flask_entry(sample) is None


def test_custom_pattern_and_no_arbitrary_test_command():
    files = {
        "tests/check_checkout.py": b"",
        "pytest.ini": b"[pytest]\npython_files = check_*.py",
    }
    assert package.pytest_files(files)
    files["pytest.ini"] = b"[pytest]\npython_files = ../../*.py\naddopts = --rootdir /"
    assert not package.pytest_files(files)


def test_plugins_filtered_bound_to_reinstalled_local_and_real_metadata(sample):
    plugin = package.detect_plugins(sample)
    assert plugin["local"] == {"workshop": "engine.checks"}
    assert plugin["providers"] == ["pytest-mock", "pytest-snapshot"]
    real = [
        {
            "pytest-mock": ["pytest_mock.plugin"],
            "pytest-snapshot": ["pytest_snapshot.plugin"],
        },
        {"workshop": ["engine.checks"]},
    ]
    args = package.bind_plugins(plugin, [], json.dumps(real))
    assert args == [
        "-p",
        "workshop",
        "-p",
        "pytest_mock.plugin",
        "-p",
        "pytest_snapshot.plugin",
    ]
    for changed in [
        [real[0], {}],
        [{}, real[1]],
        [real[0], {"workshop": ["other.module"]}],
        [{**real[0], "pytest-unknown": ["pytest_unknown"]}, real[1]],
        [{**real[0], "pytest-mock": ["-p bad"]}, real[1]],
    ]:
        with pytest.raises(ValueError):
            package.bind_plugins(plugin, [], json.dumps(changed))
    write(sample, "pyproject.toml", SPEC.replace("engine.checks", "outside"))
    with pytest.raises(ValueError, match="pytest11"):
        package.detect_plugins(sample)


def test_no_test_receipt_no_free_text():
    raw = b"ImportError while loading conftest\nModuleNotFoundError: No module named 'secret_credentials'"
    msg = package.missing_junit(raw, 1)
    assert "退出码 1" in msg and "模块未找到" in msg
    assert hashlib.sha256(raw).hexdigest() in msg and "secret" not in msg


@pytest.mark.parametrize(
    "failure", [ValueError("missing optional"), subprocess.TimeoutExpired(["pip"], 3)]
)
def test_runtime_failure_cannot_appear_as_test_success(tmp_path, failure):
    sb = SimpleNamespace(
        root=tmp_path,
        project={"runners": {"pytest": "generic", "wheel": "generic"}},
        issues=[],
    )

    def fail():
        raise failure

    assert package.prepare(sb, tmp_path, fail, lambda: "runtime") == "runtime"
    assert sb.project["runners"] == {"pytest": None, "wheel": "runtime"}
    assert sb.issues
    with pytest.raises(type(failure)):
        package.prepare(sb, tmp_path, fail, fail)
    assert sb.project["runners"] == {"pytest": None, "wheel": None}


def test_flask_path_binds_only_the_service_and_declared_runtime(sample, monkeypatch):
    image_calls = []
    launches = []
    sb = SimpleNamespace(
        root=sample,
        project={"runners": {"wheel": "old", "pytest": "old"}, "provenance": {}},
        info={"dependencies": [], "services": []},
        services={},
        secret="temporary",
        primary=None,
        ui=None,
        issues=[],
        gateway=lambda: None,
    )

    def fake_start(name, image, args, env, **kw):
        launches.append((name, image, args, env, kw))
        sb.info["services"].append({})

    def fake_deps(root, kind, record, **kwargs):
        assert kind == "py" and root == sample
        fallback = kwargs.get("python_runtime", False)
        image_calls.append(fallback)
        if not fallback:
            raise ValueError("test wheel missing")
        return "runtime"

    sb.start = fake_start
    monkeypatch.setattr(sandbox, "deps", fake_deps)
    sandbox.Sandbox.launch_apps(sb, [("backend", sample, {})])
    assert image_calls == [False, True] and len(launches) == 1
    name, image, args, env, kw = launches[0]
    assert name == "backend" and image == "runtime"
    assert args[-10:] == [
        "python",
        "-m",
        "flask",
        "--app",
        "engine.web.main:build_app()",
        "run",
        "--host=0.0.0.0",
        "--port=8000",
        "--no-reload",
        "--no-debugger",
    ]
    assert not any("initialize" in part or "engine.cli" in part for part in args)
    assert env["FLASK_DEBUG"] == "0" and kw["source"]
    assert sb.project["runners"] == {"wheel": "runtime", "pytest": None}


def test_query_is_isolated_and_receipt_is_bound_to_actual_provider(sample):
    req = package.detect_plugins(sample)
    raw = (
        json.dumps(
            [
                {
                    "pytest-mock": ["pytest_mock.plugin"],
                    "pytest-snapshot": ["pytest_snapshot.plugin"],
                },
                {"workshop": ["engine.checks"]},
            ],
            sort_keys=True,
        ).encode()
        + b"\n"
    )

    def query(*args, **kwargs):
        assert args[0:6] == (
            "exec",
            "-e",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
            "python",
            "-I",
            "-c",
        )
        assert args[6] == package.PLUGIN_QUERY and json.loads(args[7]) == req
        compile(args[6], "<plugin-query>", "exec")
        return SimpleNamespace(returncode=0, stdout=raw)

    prep = []
    options = package.pytest_options(
        query,
        ("exec", "-e", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1"),
        req,
        ["-p", "pytest_mock.plugin"],
        prep,
    )
    assert options.count("pytest_mock.plugin") == 1
    from yanzhen.verifyagent.schema import digest

    receipt = prep[0]["record"]
    assert receipt["sha256"] == hashlib.sha256(raw).hexdigest()
    assert receipt["metadata"] == json.loads(raw)
    assert receipt["digest"] == digest(json.loads(raw))
    assert receipt["plugins"] == req


def test_non_flask_commands_and_pytest_fixture_names_do_not_imply_host(tmp_path):
    write(tmp_path, "pyproject.toml", "[project.scripts]\npreview='site:main'")
    write(tmp_path, "site.py", "from click import group\n@group()\ndef main(): pass\n")
    write(tmp_path, "tests/__init__.py", "from flask import Flask\napp=Flask(__name__)")
    assert flask_entry(tmp_path) is None


def test_build_only_does_not_relabel_missing_application_or_tests(sample):
    write(sample, "base/packages.txt", "-r missing.txt")
    package_only = package.resolve(sample, build=True)
    assert package_only.profile == "build"
    assert set(package_only.manifest.splitlines()) == {
        b"hatchling==1.23",
        b"hatch-requirements-txt==1.1",
    }
    with pytest.raises(ValueError):
        package.resolve(sample, build=True, runtime=True)
    with pytest.raises(ValueError):
        package.resolve(sample, runtime=True)
    sb = SimpleNamespace(
        root=sample, project={"runners": {"pytest": "old", "wheel": "old"}}, issues=[]
    )

    def runtime():
        raise ValueError("missing runtime")

    with pytest.raises(ValueError, match="missing runtime"):
        package.prepare(sb, sample, runtime, runtime, build=lambda: "build-only")
    assert sb.project["runners"] == {"pytest": None, "wheel": "build-only"}
    assert sb.issues
    with pytest.raises(ValueError, match="missing runtime"):
        package.prepare(sb, sample, runtime, runtime, build=runtime)
    assert sb.project["runners"] == {"pytest": None, "wheel": None}
    sb.project["runners"].pop("wheel")
    with pytest.raises(ValueError, match="missing runtime"):
        package.prepare(
            sb, sample, runtime, runtime, build=lambda: pytest.fail("unexpected build")
        )
    assert sb.project["runners"] == {"pytest": None}


@pytest.mark.parametrize(
    "bad",
    [
        'requires=["build @ file:///other"]\nbuild-backend="setuptools.build_meta"',
        'requires=["build"]\nbackend-path=["."]\nbuild-backend="custom"',
        'requires=[]\nbuild-backend="custom"',
        'requires=["setuptools"]',
    ],
)
def test_no_unproven_build_environment(tmp_path, bad):
    write(tmp_path, "pyproject.toml", "[build-system]\n" + bad)
    with pytest.raises(ValueError):
        package.resolve(tmp_path, build=True)


def test_intake_binds_plugin_declarations_and_rejects_drift(sample, monkeypatch):
    from yanzhen.acceptanything import native
    from yanzhen.verifyagent.projects import folder

    root = sample / "repo"
    root.mkdir()
    for item in list(sample.iterdir()):
        if item != root:
            item.rename(root / item.name)
    write(root, "pytest.ini", "[pytest]\npython_files = verify_*.py")
    write(root, "verify_main.py", "def test_check(): pass")
    monkeypatch.setenv("YZ_PROJECT_ALLOWED_ROOTS", str(sample))
    monkeypatch.setattr(
        native, "docker", lambda *a, **kw: SimpleNamespace(stdout=b"", returncode=1)
    )
    project = native.intake(str(root), "branch", "", sample)
    assert "pytest" in project["runners"]
    original = folder(project["id"]) / "source"
    assert package.bound_plugins(project, original) == package.detect_plugins(root)
    write(root, "test-packages.txt", "pytest==9.0.1")
    with pytest.raises(ValueError, match="不一致"):
        package.bound_plugins(project, root)
    write(root, "conftest.py", "pytest_plugins=unknown()")
    unresolved = native.intake(str(root), "branch", "", sample)
    assert unresolved["pytest_plugins_unresolved"] is True
    assert "wheel" in unresolved["runners"]
    with pytest.raises(ValueError, match="夹具插件"):
        package.bound_plugins(unresolved, root)


def test_declared_group_with_missing_arguments_does_not_launch_decoy(
    sample, monkeypatch
):
    write(sample, "other.py", "from flask import Flask\napp=Flask(__name__)")
    write(sample, "engine/web/main.py", APP.replace("debug=False", "debug"))
    diagnostics = []
    assert flask_entry(sample, diagnostics) is None and "无参" in diagnostics[0]
    monkeypatch.setattr(sandbox, "deps", lambda *a, **kw: "prepared")
    sb = SimpleNamespace(
        root=sample,
        primary=None,
        ui=None,
        issues=[],
        project={"runners": {"wheel": None, "pytest": None}, "provenance": {}},
        info={"dependencies": [], "services": []},
        start=lambda *a, **kw: pytest.fail("wrong target"),
        library_service=lambda *a, **kw: pytest.fail(
            "cannot fall back to generic library"
        ),
    )
    with pytest.raises(ValueError, match="未启动"):
        sandbox.Sandbox.launch_apps(sb, [("main", sample, {})])
    assert "无参" in sb.issues[0]
    assert sb.project["runners"] == {"wheel": "prepared", "pytest": "prepared"}


def test_multiple_aliases_have_stable_order_across_archive_roundtrip():
    requested = {
        "local": {"zz": "example.z", "aa": "example.a"},
        "providers": [],
        "required": [],
    }
    reply = json.dumps([{}, {"aa": ["example.a"], "zz": ["example.z"]}])
    archived = json.loads(json.dumps(requested, sort_keys=True))
    assert (
        package.bind_plugins(requested, [], reply)
        == package.bind_plugins(archived, [], reply)
        == ["-p", "aa", "-p", "zz"]
    )


def test_real_pytest_handles_declared_local_alias_without_autoload(tmp_path):
    """Exercise pytest's actual entry-point loader with an entirely synthetic distribution."""
    import os
    import sys

    from defusedxml import ElementTree

    source, installed = tmp_path / "app", tmp_path / "private_site"
    write(
        source,
        "pyproject.toml",
        '[project]\nname="puzzle"\ndependencies=["pytest"]\n'
        '[project.entry-points.pytest11]\npuzzle="puzzle.fixture_plugin"\n',
    )
    write(source, "puzzle/__init__.py", "")
    write(
        source,
        "puzzle/fixture_plugin.py",
        "import pytest\n@pytest.fixture\ndef contract_number(): return 412\n",
    )
    write(
        source,
        "test_contract.py",
        "def test_contract(contract_number): assert contract_number == 412\n",
    )
    write(source, "conftest.py", "pytest_plugins='puzzle'\n")
    write(
        installed,
        "puzzle-1.0.dist-info/METADATA",
        "Metadata-Version: 2.2\nName: puzzle\nVersion: 1.0\n",
    )
    write(
        installed,
        "puzzle-1.0.dist-info/entry_points.txt",
        "[pytest11]\npuzzle=puzzle.fixture_plugin\n",
    )
    # Autoloading an unrelated installation would abort pytest.
    write(
        installed,
        "extra-1.0.dist-info/METADATA",
        "Metadata-Version: 2.2\nName: extra\nVersion: 1.0\n",
    )
    write(
        installed,
        "extra-1.0.dist-info/entry_points.txt",
        "[pytest11]\nextra=unrelated_module\n",
    )
    write(
        installed, "unrelated_module.py", "raise RuntimeError('Unexpected autoload')\n"
    )
    env = {
        "PATH": os.defpath,
        "PYTHONPATH": os.pathsep.join((str(source), str(installed))),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "HOME": str(tmp_path),
    }
    request = package.detect_plugins(source)

    def offline_query(*args, **kw):
        # Only substitute the private install directory in the worker script.
        assert args[:3] == ("python", "-I", "-c") and args[3] == package.PLUGIN_QUERY
        query = args[3].replace("'/tmp/installed'", repr(str(installed)))
        return subprocess.run(
            [sys.executable, "-I", "-B", "-c", query, args[4]],
            cwd=source,
            env=env,
            timeout=20,
            capture_output=True,
            check=True,
        )

    prep = []
    options = package.pytest_options(offline_query, (), request, [], prep)
    assert options == ["-p", "puzzle"] and prep[0]["record"]["metadata"] == [
        {},
        {"puzzle": ["puzzle.fixture_plugin"]},
    ]
    for enabled in (False, True):
        path = tmp_path / ("active.xml" if enabled else "inactive.xml")
        proc = subprocess.run(
            [
                sys.executable,
                "-P",
                "-B",
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "-q",
                *(options if enabled else []),
                "--junitxml=" + str(path),
            ],
            cwd=source,
            env=env,
            capture_output=True,
            timeout=20,
            check=False,
        )
        xml = ElementTree.fromstring(path.read_bytes())
        assert len(xml.findall(".//testcase")) == 1
        assert len(xml.findall(".//error")) == int(not enabled)
        assert proc.returncode == int(not enabled)

    # Project tests can launch pytest with a different cwd. The outer runner's
    # flags do not transfer, and unrelated installed plugins must remain off.
    runner = Path(__file__).resolve().parents[1] / "scripts" / "fusion-runner"
    child = tmp_path / "child"
    write(child, "test_nested.py", "def test_nested(contract_number): assert contract_number == 412\n")
    write(source, "test_subprocess.py", "import sys, subprocess\n"
          "def test_launch():\n"
          "    subprocess.run([sys.executable,'-m','pytest','-q'],cwd=" + repr(str(child)) + ",check=True)\n")
    process = subprocess.run([sys.executable, "-m", "pytest", "-q", *options, "-p", "yz_subtests",
                              "test_subprocess.py"], cwd=source, env={**env,
        "YZ_PYTEST_CHILD_MODULES": "puzzle.fixture_plugin",
        "PYTHONPATH": str(runner) + os.pathsep + env["PYTHONPATH"]},
        capture_output=True, timeout=20)
    assert process.returncode == 0, process.stdout


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("spec_service.py", "@pytest.mark.asyncio\nasync def test_ok(): pass", True),
        ("spec_alias.py", "from pytest_asyncio import fixture", True),
        ("conftest.py", "import pytest_asyncio as helpers", True),
        ("test_something.py", "import pytest_asyncio", False),
        ("app.py", "import pytest_asyncio", False),
        ("spec_docs.py", "'import pytest_asyncio'\n# pytest.mark.asyncio", False),
    ],
)
def test_async_test_detection_and_image_agree(tmp_path, name, content, expected):
    files = {
        "pytest.ini": b"[pytest]\npython_files = spec_*.py",
        "requirements.txt": b"flask",
        name: content.encode(),
    }
    for key, value in files.items():
        (tmp_path / key).write_bytes(value)
    assert package.async_tests(files) is expected
    assert package.async_tests(tmp_path) is expected
    assert (b"pytest-asyncio" in package.resolve(tmp_path).manifest) is expected


def test_marked_async_provider_does_not_expand_to_unconditional_requirement(sample):
    write(sample, "test-packages.txt", 'pytest-asyncio==1.0; python_version < "3.12"')
    write(sample, "test_one.py", "import pytest_asyncio")
    full = package.resolve(sample)
    assert (
        len(
            [
                line
                for line in full.manifest.splitlines()
                if line.startswith(b"pytest-asyncio")
            ]
        )
        == 1
    )
    assert (
        "pytest-asyncio"
        not in package.requested_plugins(sample, full.manifest)["required"]
    )


@pytest.mark.parametrize(
    "declaration",
    [
        "pytest_plugins='workshop'\npytest_plugins=[]",
        "pytest_plugins=aliases='workshop'",
        "pytest_plugins=['workshop', {'key': 'x'}]",
    ],
)
def test_never_merge_ambiguous_local_plugin_declarations(sample, declaration):
    write(sample, "conftest.py", declaration)
    with pytest.raises(ValueError, match="插件声明"):
        package.detect_plugins(sample)


def test_conditional_async_provider_uses_installed_metadata(sample, monkeypatch):
    from yanzhen.acceptanything import native

    root = sample / "repo"
    root.mkdir()
    for item in list(sample.iterdir()):
        if item != root:
            item.rename(root / item.name)
    write(root, "test-packages.txt", 'pytest-asyncio==1.0; python_version < "3.12"')
    write(root, "test_async.py", "from pytest_asyncio.plugin import fixture")
    monkeypatch.setenv("YZ_PROJECT_ALLOWED_ROOTS", str(sample))
    monkeypatch.setattr(
        native, "docker", lambda *a, **kw: SimpleNamespace(stdout=b"", returncode=1)
    )
    plan = native.intake(str(root), "branch", "", sample)
    request = plan["pytest_plugins"]
    assert request["providers"] == ["pytest-asyncio"] and not request["required"]
    opts = plan["pytest_options"]
    assert "pytest_asyncio.plugin" not in opts
    local = {"workshop": ["engine.checks"]}
    for metadata in [{}, {"pytest-asyncio": ["pytest_asyncio.plugin"]}]:
        args = package.bind_plugins(request, opts, json.dumps([metadata, local]))
        assert args.count("pytest_asyncio.plugin") == int(bool(metadata))


@pytest.mark.parametrize(
    "code",
    [
        "from flask import Flask\nFlask = service\napp = Flask(__name__)",
        "from flask import Flask\ndef Flask(name): pass\napp = Flask(__name__)",
        "from flask import Flask\ndef create_app(Flask=None): return Flask(__name__)",
        "from flask import Flask\ndef create_app():\n Flask = service\n return Flask(__name__)",
        "from other import Flask\nfrom flask import Flask\napp=Flask(__name__)",
        "from flask import Flask\ndef create_app():\n from other import Flask\n return Flask(__name__)",
    ],
)
def test_do_not_assume_shadowed_flask_constructor(tmp_path, code):
    write(tmp_path, "store.py", code)
    assert flask_entry(tmp_path) is None


def test_declared_flask_factory_cannot_be_substituted_by_parameter(sample):
    write(sample, "engine/web/main.py", APP.replace("debug=False", "Workshop=None"))
    diagnostics = []
    assert flask_entry(sample, diagnostics) is None
    assert "无参" in diagnostics[0]


def test_project_entry_points_do_not_require_a_duplicate_conftest(sample):
    (sample / "conftest.py").unlink()
    requested = package.detect_plugins(sample)
    assert requested["local"] == {"workshop": "engine.checks"}
    write(sample, "pyproject.toml", SPEC.replace("engine.checks", "missing.hooks"))
    with pytest.raises(ValueError,match="pytest11"):
        package.detect_plugins(sample)
