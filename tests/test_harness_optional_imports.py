"""Distribution evidence is static and only from the declared optional groups."""

import pytest

from yanzhen.acceptanything.harness_env import extra_signals


def signals(root, imports, optional, *, base=()):
    (root / "test_one.py").write_text(imports)
    project = {
        "name": "application",
        "dependencies": list(base),
        "optional-dependencies": optional,
    }
    required = {}
    return extra_signals(root, project, required=required), required


def test_namespace_and_repeated_spellings_vote_once(tmp_path):
    refs, required = signals(
        tmp_path,
        "from cloud.storage.v2 import Blob\nimport cloud_storage\nimport cloud.storage.v2.local\nimport cloud\n",
        {"store": ["cloud-storage"], "other": ["cloud-cache"]},
    )
    assert refs == {"store": {"cloud.storage": "test_one.py:1"}}
    assert required == {"store": {"cloud.storage"}}


@pytest.mark.parametrize(
    "setup",
    [
        "try:\n import driver\nexcept ImportError: pass",
        "if ENABLED: import driver",
        "def test_run(): import driver",
        "import pytest\npytest.importorskip('driver')",
        "import pytest as pt\npt.importorskip('driver')",
        "from pytest import importorskip as load\nload('driver')",
        "import pytest\npytest.importorskip('unrelated')\nimport driver",
        "import sys\nsys.modules['driver']=fake\nimport driver",
    ],
)
def test_optional_code_is_advisory(tmp_path, setup):
    refs, required = signals(
        tmp_path, "import always\n" + setup, {"feat": ["always", "driver"]}
    )
    assert set(refs["feat"]) == {"always", "driver"}
    assert required == {"feat": {"always"}}


def test_static_namespace_fromlist_is_a_hint_not_a_vote(tmp_path):
    refs, required = signals(
        tmp_path, "from ioext import plug\n", {"group": ["ioext-plug"]}
    )
    assert refs == {"group": {"ioext.plug": "test_one.py:1"}}
    assert not required


def test_unambiguous_local_module_links_only_one_hop(tmp_path):
    folder = tmp_path / "src" / "localapp"
    folder.mkdir(parents=True)
    (folder / "service.py").write_text(
        "raise RuntimeError('do not import')\nfrom cloud.writer import Client\n"
        "from .other import Context\ntry:\n import fallback\nexcept ImportError: pass\n"
        "def unrelated(): import deferred\n"
    )
    (folder / "other.py").write_text("import unused")
    refs, required = signals(
        tmp_path,
        "from localapp.service import run\n",
        {"feature": ["cloud-writer", "fallback", "unused", "deferred"]},
    )
    assert refs == {
        "feature": {
            "cloud.writer": "test_one.py:1 → src/localapp/service.py:2",
            "fallback": "test_one.py:1 → src/localapp/service.py:5",
        }
    }
    assert required == {"feature": {"cloud.writer"}}


def test_skip_or_mock_before_local_module_never_forces_install(tmp_path):
    (tmp_path / "wrapper.py").write_text("import driver")
    refs, required = signals(
        tmp_path,
        "import pytest\npytest.importorskip('foo')\nimport wrapper",
        {"feature": ["driver"]},
    )
    assert refs == {"feature": {"driver": "test_one.py:3 → wrapper.py:1"}}
    assert not required


def test_relative_local_helper_and_conftest(tmp_path):
    folder = tmp_path / "tests"
    folder.mkdir()
    (folder / "helper.py").write_text("import driver")
    (folder / "conftest.py").write_text("from .helper import setup\n")
    refs, required = signals(tmp_path, "", {"feature": ["driver"]})
    assert refs == {"feature": {"driver": "tests/conftest.py:1 → tests/helper.py:1"}}
    assert required == {"feature": {"driver"}}


def test_optional_package_already_provided_by_dev_or_base(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[dependency-groups]\ntest = ["disk"]\ndev = [{include-group = "test"}, "cache-driver"]'
    )
    refs, required = signals(
        tmp_path,
        "import disk, cache.driver, store, bonus",
        {"opt": ["disk", "store", "cache-driver", "bonus"]},
        base=["store"],
    )
    assert refs == {"opt": {"bonus": "test_one.py:1"}}
    assert required == {"opt": {"bonus"}}


def test_markers_overlapping_or_shared_groups_are_never_required(tmp_path):
    refs, required = signals(
        tmp_path,
        "import shared, driver, cloud.sub",
        {
            "small": ["shared", "driver; sys_platform == 'linux'", "cloud"],
            "big": ["shared", "cloud-sub"],
        },
    )
    assert not required
    assert set(refs["small"]) == {"shared", "driver"}
    assert set(refs["big"]) == {"shared", "cloud.sub"}


def test_no_fuzzy_alias_stdlib_or_local_shadowing(tmp_path):
    (tmp_path / "local.py").write_text("pass")
    (tmp_path / "maybe.py").write_text("import other")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/maybe.py").write_text("import other")
    (tmp_path / "linked.py").symlink_to(tmp_path / "maybe.py")
    refs, required = signals(
        tmp_path,
        "import json, service, local, maybe, linked\nmock.importorskip('other')",
        {"opt": ["json", "service-sdk", "local", "other"]},
    )
    assert not refs and not required


def test_explicit_import_supersedes_a_weak_reference(tmp_path):
    refs, required = signals(
        tmp_path, "if flag: import driver\nimport driver", {"feature": ["driver"]}
    )
    assert refs == {"feature": {"driver": "test_one.py:2"}}
    assert required == {"feature": {"driver"}}


def test_type_only_or_unreachable_branches_are_not_signals(tmp_path):
    (tmp_path / "adapter.py").write_text(
        "import typing\nif typing.TYPE_CHECKING: import dummy"
    )
    refs, required = signals(
        tmp_path,
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING: import dummy\nif False: import unused\nimport adapter",
        {"group": ["dummy", "unused"]},
    )
    assert not refs and not required
