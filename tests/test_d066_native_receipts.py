"""Local runner checks without deploying or importing a reviewed repository."""

import io
from pathlib import Path
import runpy
import sys
from types import ModuleType
import unittest
from xml.etree import ElementTree as ET

import pytest

from yanzhen.acceptanything import native


RUNNERS = Path(__file__).resolve().parents[1] / "scripts" / "fusion-runner"


def test_django_preserves_suite_skip_and_subtest_severity(monkeypatch):
    # Only the outer adapter inherits from Django. Test the actual stdlib hooks.
    runner = ModuleType("django.test.runner")
    runner.DiscoverRunner = object
    monkeypatch.setitem(sys.modules, runner.__name__, runner)
    result_type = runpy.run_path(str(RUNNERS / "django_result.py"))["JUnitResult"]
    result = result_type(io.StringIO(), False, 0)

    class Skipped(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            raise unittest.SkipTest("sensitive detail")

        def runTest(self):
            self.fail()

    class Mixed(unittest.TestCase):
        def test_error(self):
            with self.subTest():
                raise ValueError("sensitive detail")
            with self.subTest():
                self.fail()

        def test_failure(self):
            with self.subTest():
                self.fail()
            with self.subTest():
                self.skipTest("later skip")

        def test_success(self):
            pass

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_text", fail_io)
        unittest.TestSuite(
            [Skipped(), unittest.defaultTestLoader.loadTestsFromTestCase(Mixed)]
        ).run(result)
    assert not result.pending and not result.started
    raw = ET.tostring(result.suite)
    assert b"sensitive detail" not in raw
    assert [case["status"] for case in native.junit(raw)["tests"]] == [
        "skipped",
        "error",
        "failed",
        "passed",
    ]


def fail_io(*args, **kwargs):
    raise OSError("unavailable")


def test_progress_io_is_optional_but_subtest_report_is_required(monkeypatch):
    hooks = runpy.run_path(str(RUNNERS / "yz_subtests.py"))
    monkeypatch.setattr(Path, "write_text", fail_io)
    hooks["pytest_runtest_logfinish"]("case", None)
    with pytest.raises(OSError):
        hooks["pytest_sessionfinish"](None, 0)


def test_nested_dependency_boundary_and_local_options(tmp_path):
    package = tmp_path / "services/api"
    app = package / "server"
    (app / "tests").mkdir(parents=True)
    (app / "tests/settings.py").touch()
    (app / "tests/conftest.py").write_text("parser.addoption('--sqlite')")
    (package / "docs").mkdir()
    (package / "docs/tests.md").write_text("pytest --sqlite")
    (package / "requirements.txt").write_text("pytest-mock\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_settings.py").touch()
    (tmp_path / "requirements.txt").write_text("pytest-asyncio\n")
    options, paths = native.django_pytest(tmp_path, "services/api/server", "cfg.base")
    assert "--ds=tests.settings" in options and "--sqlite" in options
    assert "pytest_mock" in options and "pytest_asyncio.plugin" not in options
    assert paths == ["/tmp/project/services/api/server", "/tmp/project/services/api"]
    (app / "tests/settings.py").unlink()
    (app / "tests/conftest.py").rename(package / "tests_config.py")
    options, _ = native.django_pytest(tmp_path, "services/api/server", "cfg.base")
    assert "--ds=cfg.base" in options and "--sqlite" not in options
    with pytest.raises(ValueError):
        native.django_pytest(tmp_path, "services/../server", "cfg.base")
