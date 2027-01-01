"""All runner, network and service operations in these tests are offline doubles."""

import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import (
    extensions,
    native_services,
    pytest_providers,
    sandbox,
)
from yanzhen.verifyagent import source_runner

IM = "sha256:" + "a" * 64
NET = "f" * 64
WORKER = "e" * 64
PROJECT = {
    "files": 12,
    "source_sha256": "d" * 64,
    "runners": {"pytest": IM},
    "pytest_options": [],
}


def bundle(tmp_path):
    files = {
        ".github/workflows/check.yml": """jobs:
  unit:
    services:
      sql:
        image: postgres:16-alpine
    steps:
      - run: |
          sudo apt-get install redis-server
          psql sample -c "CREATE EXTENSION citext"
      - run: |
          export DEMO_TEST_DB_DSN="postgresql://localhost:5432/sample"
          python -m pytest -v
  reduced:
    steps:
      - run: |
          sudo apt-get install redis-server
          export DEMO_TEST_DB_DSN=""
          pytest
""",
        "pyproject.toml": "[project.entry-points.pytest11]"
        + "\n"
        + 'units="parts.fixtures"\n',
        "conftest.py": 'pytest_plugins = "units"\n',
        "src/parts/fixtures.py": 'pytest_plugins = ("parts.shared",)\n',
        "src/parts/shared.py": """import os, pytest
@pytest.fixture
def db():
    return os.environ['DEMO_TEST_DB_DSN']
@pytest.fixture(scope="session")
def cache():
    return os.environ.get("SAMPLE_TEST_REDIS_URL")
def unrelated():
    return os.environ["OTHER_TEST_DB_DSN"]
""",
        "pytest.ini": "[pytest]\nfilterwarnings = error\n",
    }
    for path, content in files.items():
        dst = tmp_path / path
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_text(content)
    return pytest_providers.discover(tmp_path)


def test_generic_uses_only_reachable_fixture_reads(tmp_path):
    profile = bundle(tmp_path)
    assert profile["job"] == "unit"
    assert profile["services"]["postgres"]["alias"] == "sql"
    assert profile["services"]["postgres"]["fixture"]["key"] == "DEMO_TEST_DB_DSN"
    assert profile["services"]["redis"]["version"] == "7.4-alpine"
    assert profile["services"]["redis"]["fixture"]["key"] == "SAMPLE_TEST_REDIS_URL"
    assert profile["extensions"] == ["citext"]
    assert "pytest.ini" in profile["inputs"]
    assert "localhost" not in json.dumps(profile)
    (tmp_path / "conftest.py").write_text("pytest_plugins = ()")
    assert not pytest_providers.discover(tmp_path)


@pytest.mark.parametrize(
    "source",
    [
        "split",
        "foreign",
        "other_store",
        "other_host",
        "empty",
        "ambiguous",
        "duplicate",
        "multiple",
        "link",
        "write",
    ],
)
def test_no_unconfirmed_bindings(tmp_path, source):
    p = bundle(tmp_path)
    ci = tmp_path / p["workflow"]
    text = ci.read_text()
    fixture = tmp_path / "src/parts/shared.py"
    if source == "split":
        ci.write_text(text.replace("sudo apt-get install redis-server", "echo only", 1))
    elif source == "foreign":
        ci.write_text(text.replace("localhost", "somewhere.invalid"))
    elif source == "other_store":
        ci.write_text(text.replace("psql sample", "psql different"))
    elif source == "other_host":
        ci.write_text(text.replace("psql sample", "psql -h unknown sample"))
    elif source == "empty":
        ci.write_text(text.replace("postgresql://localhost:5432/sample", ""))
    elif source == "ambiguous":
        ci.with_name("more.yaml").write_text(
            text.replace("postgres:16-alpine", "postgres:15")
        )
    elif source == "duplicate":
        fixture.write_text(
            fixture.read_text().replace(
                "def unrelated", "@pytest.fixture\ndef unrelated"
            )
        )
    elif source == "multiple":
        (tmp_path / "parts").mkdir()
        (tmp_path / "parts/fixtures.py").write_text("")
    elif source == "link":
        data = fixture.read_bytes()
        fixture.unlink()
        other = tmp_path / "other.py"
        other.write_bytes(data)
        fixture.symlink_to(other)
    else:
        fixture.write_text(
            "import os, pytest\n@pytest.fixture\ndef f(): os.environ['TEST_DB_URL']=''\n"
        )
    found = pytest_providers.discover_for_plan(tmp_path)
    if source != "write":
        assert found == {"version": 1, "state": "unresolved"}
    else:
        assert found is None


class Private:
    def __init__(self, identifier, project):
        self.networks = []
        self.info = {"services": []}
        self.closed = False
        self.secret = "DO_NOT_STORE"
        self.connected = True
        self.internal = True
        self.own = True
        self.extra = False
        self.bridge = False
        self.probe_ok = True
        self.unavailable = False
        self.clean = True

    def network(self, internal):
        assert internal is True
        self.networks.append(NET)
        return "private"

    def infrastructure(self, name, spec):
        kind, version = spec
        if self.unavailable and kind == "redis":
            raise ValueError("missing image")
        tag = kind + ":" + version
        provider = "mirror.gcr.io/library/" + tag
        if self.bridge and kind == "postgres":
            provider = "yz-runtime:" + "a" * 64
            if self.bridge == "confirmed":
                from yanzhen.acceptanything.registry import LOG

                LOG.get().append(
                    {
                        "stack": "runtime",
                        "source": "oci-bridge",
                        "state": "confirmed",
                        "protocol": 1,
                        "platform": "linux/arm64",
                        "duration_ms": 1,
                        "registry": "mirror.gcr.io/library",
                        "requested": tag,
                        "tag": provider,
                        "manifest": IM,
                        "layer_digests": [IM],
                        "image": IM,
                        "config": IM,
                        "network": "public",
                        "steps": ["resolved", "pinned", "reused", "inspected"],
                    }
                )
        self.info["services"].append(
            {
                "name": name,
                "requested": tag,
                "provider": provider,
                "image": IM,
                "container": ("b" if kind == "postgres" else "c") * 64,
                "probe": {
                    "method": "database-query" if kind == "postgres" else "ping",
                    "attempts": 1,
                    "timeouts": 0,
                    "duration_ms": 6,
                    "state": "ready" if self.probe_ok else "timeout",
                },
            }
        )

    def close(self):
        self.closed = True
        return [] if self.clean else ["remaining"]

    def call(self, *args, **kwargs):
        fmt = args[-2]
        if fmt == "{{.Internal}}":
            return "true" if self.internal else "false"
        if fmt == "{{.Id}}":
            return WORKER
        if fmt == "{{.Image}}":
            return IM
        if ".Containers" in fmt:
            members = {s["container"]: {} for s in self.info["services"]}
            members[WORKER] = {}
            if not self.own:
                members["1" * 64] = {}
            return json.dumps({"internal": self.internal, "members": members})
        if ".NetworkSettings.Networks" in fmt:
            networks = {"private": {"NetworkID": NET}}
            if self.extra:
                networks["other"] = {"NetworkID": "9" * 64}
            return json.dumps(networks)
        raise AssertionError(args)

    def probe(self, *args, **kwargs):
        assert args[:6] == ("exec", WORKER, "python", "-I", "-S", "-c")
        assert not any("DO_NOT_STORE" in p for p in args)
        return SimpleNamespace(
            returncode=0,
            stdout=b"postgres\nredis\n" if self.connected else b"postgres\n",
        )


@pytest.fixture
def private(monkeypatch):
    obj = Private("tmp", PROJECT)
    monkeypatch.setattr(sandbox, "Sandbox", lambda *a: obj)
    monkeypatch.setattr(sandbox, "call", obj.call)
    monkeypatch.setattr(source_runner, "docker", obj.probe)
    monkeypatch.setattr(
        extensions,
        "docker",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=b"citext\n"),
    )
    return obj


def receipt(private, profile):
    with native_services.isolated_pytest(PROJECT, profile) as db:
        env = native_services.pytest_environment(db, "isolated", IM)
        evidence = db["evidence"]
        assert env == (
            "-e",
            "DEMO_TEST_DB_DSN=postgresql://runner:DO_NOT_STORE@native-postgres:5432/test",
            "-e",
            "SAMPLE_TEST_REDIS_URL=redis://native-redis:6379/0",
        )
        assert "DO_NOT_STORE" not in json.dumps(evidence)
        assert evidence["services"]["postgres"]["extensions"]["observed"] == ["citext"]
    assert private.closed
    return evidence


@pytest.mark.parametrize("bridge", [False, "confirmed"])
def test_fresh_service_network(tmp_path, private, bridge):
    private.bridge = bridge
    observed = receipt(private, bundle(tmp_path))
    assert observed["worker"]["members"] == ["b" * 64, "c" * 64, WORKER]


@pytest.mark.parametrize(
    "field",
    [
        "internal",
        "connected",
        "own",
        "extra",
        "bridge",
        "unavailable",
        "probe_ok",
        "clean",
    ],
)
def test_failure_always_cleans(tmp_path, private, field):
    setattr(private, field, not getattr(private, field))
    with pytest.raises(ValueError):
        receipt(private, bundle(tmp_path))
    assert private.closed


@pytest.mark.parametrize(
    "summary,complete", [(b"1 passed\n", True), (b"1 passed, 3 deselected\n", False)]
)
def test_execute_keeps_default_filters_and_protects_environment(
    tmp_path, private, monkeypatch, summary, complete
):
    from contextlib import contextmanager
    from shutil import copytree

    from yanzhen.acceptanything import native, native_progress

    snapshot = tmp_path / "sample"
    bundle(snapshot)
    (snapshot / "conftest.py").write_bytes(
        (snapshot / "src/parts/shared.py").read_bytes()
    )
    (snapshot / "pyproject.toml").unlink()
    profile = pytest_providers.discover(snapshot)
    project = {**PROJECT, "id": "a" * 32, "pytest_providers": profile}
    observed = []

    @contextmanager
    def worker(source, image, **kwargs):
        assert kwargs["private_network"] == NET and kwargs["long_tests"] is True
        assert (source / "pytest.ini").read_bytes() == (
            snapshot / "pytest.ini"
        ).read_bytes()
        yield "isolated"

    def fake(*args, **kwargs):
        assert not any("DO_NOT_STORE" in s for s in args)
        if "tail" in args:
            return SimpleNamespace(returncode=0, stdout=summary)
        if "grep" in args:
            return SimpleNamespace(
                returncode=0, stdout=b"XPASS example[DO_NOT_STORE]\n"
            )
        raw = (
            b'<testsuite tests="1" name="DO_NOT_STORE"><testcase name="example[postgresql://runner:DO_NOT_STORE@native-postgres:5432/test]"/></testsuite>'
            if any("cat /tmp/result.xml" in s for s in args)
            else b""
        )
        return SimpleNamespace(returncode=0, stdout=raw)

    def run(container, *args, **kwargs):
        assert container == "isolated"
        assert "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1" in args
        assert (
            "DEMO_TEST_DB_DSN=postgresql://runner:DO_NOT_STORE@native-postgres:5432/test"
            in args
        )
        assert "SAMPLE_TEST_REDIS_URL=redis://native-redis:6379/0" in args
        observed.append(args[args.index("python") :])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(native, "docker", fake)
    monkeypatch.setattr(
        native,
        "copy_snapshot",
        lambda plan, dest: copytree(snapshot, dest, dirs_exist_ok=True),
    )
    monkeypatch.setattr(native, "workspace", worker)
    monkeypatch.setattr(native_progress, "execute", run)
    result = native.execute(project, "pytest")
    assert result["complete"] is complete
    assert result["tests"][0]["name"] == "example[[REDACTED]]"
    assert result["tests"][0]["suite"] == "[REDACTED]"
    assert result["unexpected_passes"] == ["example[[REDACTED]]"]
    assert result["deselected"] == (0 if complete else 3)
    assert observed == [
        (
            "python",
            "-P",
            "-m",
            "pytest",
            "-q",
            "-rX",
            "-p",
            "yz_subtests",
            "--junitxml=/tmp/result.xml",
        )
    ]
    assert private.closed
    assert "DO_NOT_STORE" not in json.dumps(result)
    assert result["preparation"][-1]["record"]["profile"] == profile
    (snapshot / "pytest.ini").write_text("[pytest]\naddopts = -k filter\n")
    with pytest.raises(ValueError, match="快照"):
        native.execute(project, "pytest")
    assert len(observed) == 1


@pytest.fixture(scope="module")
def inspect_report():
    import runpy

    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


@pytest.fixture
def archived(private, tmp_path, inspect_report):
    from copy import deepcopy

    private.bridge = "confirmed"
    profile = bundle(tmp_path)
    data = receipt(private, profile)
    plugins = {
        "local": {"units": "parts.fixtures"},
        "providers": ["pytest-mock"],
        "required": ["pytest-mock"],
    }
    metadata = [{"pytest-mock": ["pytest_mock.plugin"]}, {"units": ["parts.fixtures"]}]
    options = ["-p", "units", "-p", "pytest_mock.plugin"]
    record = {
        "plugins": plugins,
        "metadata": metadata,
        "digest": inspect_report["digest"](metadata),
        "sha256": inspect_report["sha"](
            (json.dumps(metadata, sort_keys=True) + "\n").encode()
        ),
        "options": options,
    }
    project = {
        **PROJECT,
        "pytest_providers": deepcopy(profile),
        "pytest_plugins": deepcopy(plugins),
        "runners": {"pytest": IM, "wheel": IM},
    }
    report = {
        "image": IM,
        "format": "junit",
        "workdir": ".",
        "complete": True,
        "deselected": 0,
        "command": [
            "python",
            "-P",
            "-m",
            "pytest",
            "-q",
            *options,
            "-rX",
            "-p",
            "yz_subtests",
            "--junitxml=/tmp/result.xml",
        ],
        "preparation": [
            {"command": ["pytest", "providers"], "exit_code": 0, "record": data},
            {
                "command": [
                    "python",
                    "-P",
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-build-isolation",
                    "--no-index",
                    "--no-deps",
                    "--target",
                    "/tmp/installed",
                    ".",
                ],
                "exit_code": 0,
            },
            {
                "command": ["pytest", "plugin-metadata"],
                "exit_code": 0,
                "record": record,
            },
        ],
    }
    env = {"services": [{"container": "5" * 64}]}
    return project, report, env


def test_review_services_and_plugins(inspect_report, archived, tmp_path):
    check = inspect_report["verify_pytest_context"]
    check("pytest", *archived, None)
    check("pytest", *archived, tmp_path)
    check("pytest", archived[0], {}, archived[2], tmp_path)
    check("pytest", {}, {"format": "junit"}, {}, None)  # pre-protocol archives
    (tmp_path / "pytest.ini").write_text("[pytest]\nfilterwarnings=ignore\n")
    with pytest.raises(ValueError, match="源码"):
        check("pytest", *archived, tmp_path)


@pytest.mark.parametrize(
    "issue",
    [
        "membership",
        "missing_install",
        "duplicate",
        "reused",
        "extra_env",
        "unready",
        "redis",
        "image",
        "bridge",
        "registry",
        "extension",
        "missing",
        "extra",
        "wrong_task",
        "exit",
        "fake_variable",
        "override",
        "scope",
        "filters",
        "count",
        "source",
        "test",
        "alias",
        "receipt",
        "injected",
        "removed",
        "module",
        "unresolved",
        "digest",
        "declaration",
        "missing_source",
    ],
)
def test_independent_replay_rejects_bad_evidence(
    archived, tmp_path, inspect_report, issue
):
    project, report, env = archived
    check = inspect_report["verify_pytest_context"]
    p, q = [r["record"] for r in report["preparation"] if "record" in r]
    pg = p["services"]["postgres"]
    fixtures = p["profile"]["services"]["postgres"]["fixture"]
    key = "pytest"
    if issue == "membership":
        p["worker"]["members"].append("7" * 64)
    elif issue == "missing_install":
        report["preparation"].pop(1)
    elif issue == "duplicate":
        p["worker"]["container"] = pg["container"]
    elif issue == "reused":
        env["services"][0]["container"] = pg["container"]
    elif issue == "extra_env":
        p["worker"]["bindings"].append("SKIP_DB")
    elif issue == "unready":
        pg["probe"]["attempts"] = True
    elif issue == "redis":
        p["services"]["redis"]["probe"]["method"] = "database-query"
    elif issue == "image":
        pg["image"] = "sha256:" + "4" * 64
    elif issue == "bridge":
        p["registry"] = []
    elif issue == "registry":
        p["registry"][0]["steps"].pop()
    elif issue == "extension":
        pg["extensions"]["observed"] = []
    elif issue == "missing":
        report["preparation"].pop(0)
    elif issue == "extra":
        report["preparation"].append(report["preparation"][-1])
    elif issue == "wrong_task":
        key = "django-test"
    elif issue == "exit":
        report["preparation"][0]["exit_code"] = False
    elif issue == "fake_variable":
        fixtures["key"] = "ANY_TEST_DB_URL"
        p["worker"]["bindings"][0] = fixtures["key"]
        project["pytest_providers"] = p["profile"]
    elif issue == "override":
        project["pytest_options"] = ["-o", "addopts="]
    elif issue == "scope":
        p["network"] = "public"
    elif issue == "filters":
        report["command"].append("-k")
    elif issue == "count":
        report["deselected"] = 1
    elif issue == "source":
        p["profile"]["extensions"] = []
        project["pytest_providers"] = p["profile"]
        pg["extensions"].update(observed=[], requested=[], probe="not-requested")
    elif issue == "test":
        fixtures["line"] += 1
        project["pytest_providers"] = p["profile"]
    elif issue == "alias":
        project["pytest_plugins"]["local"]["units"] = "parts.other"
    elif issue == "declaration":
        q["plugins"]["local"]["units"] = "parts.shared"
        project["pytest_plugins"] = q["plugins"]
        q["metadata"][1] = {"units": ["parts.shared"]}
    elif issue == "missing_source":
        (tmp_path / "conftest.py").unlink()
        p["profile"]["inputs"].pop("conftest.py")
        project["pytest_providers"] = p["profile"]
    elif issue == "receipt":
        q["metadata"][1]["units"].append("parts.shared")
    elif issue == "injected":
        q["metadata"][0]["pytest-env"] = ["pytest_env.plugin"]
    elif issue == "removed":
        q["metadata"][0] = {}
    elif issue == "module":
        q["metadata"][0]["pytest-mock"] = ["ignore.addopts --new-command"]
    elif issue == "unresolved":
        project["pytest_plugins_unresolved"] = True
    elif issue == "digest":
        q["digest"] = "8" * 64
    else:
        raise AssertionError(issue)
    if issue != "digest":
        q["digest"] = inspect_report["digest"](q["metadata"])
        q["sha256"] = inspect_report["sha"](
            (json.dumps(q["metadata"], sort_keys=True) + "\n").encode()
        )
    with pytest.raises(ValueError):
        check(key, project, report, env, tmp_path)
