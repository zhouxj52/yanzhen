"""Bind optional native tools to source requirements and a specific disposable database."""

import runpy
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import database_clients as clients
from yanzhen.acceptanything import sandbox

FINDER = "<?php $finder = new ExecutableFinder(); return $finder->find('mysql') && $finder->find(\"mysqldump\");"
BASE, DB, TOOLS = ("sha256:" + n * 64 for n in "abc")
TAG = "yz-deps:composer-" + "e" * 20


@pytest.fixture
def review():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
        "verify_materials"
    ]


def test_optional_clients_need_both_real_names_in_same_suite(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    helper = tmp_path / "example.php"
    helper.write_text(FINDER)
    (tests / "helper.php").symlink_to(helper)
    path = tests / "tools.php"
    for code in (
        FINDER.replace("mysqldump", "other"),
        FINDER.replace("mysql'", "arbitrary'"),
        FINDER.replace("finder->", "name->"),
        "<?php // mysql mysqldump",
    ):
        path.write_text(code)
        assert not clients.declarations(tmp_path, "mysql")
    path.write_text(FINDER)
    assert not clients.declarations(tmp_path, "pgsql")
    assert set(clients.declarations(tmp_path, "mysql")) == {"tests/tools.php"}


@pytest.mark.parametrize("variant", ["pinned", "changed", "unavailable", "build_error"])
def test_only_temporary_database_runner_gets_matched_client(
    tmp_path, monkeypatch, review, variant
):
    (tmp_path / "tests").mkdir()
    path = tmp_path / "tests/test.php"
    path.write_text(FINDER)
    profile = {"database": "mysql"}
    sb = NS(
        project={
            "runners": {"unit": BASE},
            "php_profile": profile,
            "php_suites": {"unit": "phpunit.xml"},
        },
        info={
            "dependencies": [
                {
                    "source": "composer-lock",
                    "state": "installed",
                    "dev": True,
                    "scripts": False,
                    "plugins": False,
                    "image": BASE,
                    "image_tag": TAG,
                }
            ]
        },
        root=tmp_path,
    )

    def local(tag):
        if tag == TAG:
            return BASE
        if tag == "mysql:8.0":
            return BASE if variant == "changed" else DB
        if variant != "build_error" and tag.startswith("yz-deps:client-"):
            return TOOLS

    def image(*args):
        if variant == "unavailable":
            raise ValueError
        return DB, "mysql:8.0"

    def build(argv, **kwargs):
        assert (
            "--network=none" in argv
            and argv[-1] == "-"
            and b"mysqldump --version" in kwargs["input"]
        )
        return NS(returncode=1, stderr=b"failure")

    monkeypatch.setattr(sandbox, "local", local)
    monkeypatch.setattr(sandbox, "obtain", image)
    monkeypatch.setattr(clients.subprocess, "run", build)
    selected = clients.attach(sb, BASE, profile)
    sb.project["runners"]["unit"] = selected
    review(sb.info, sb.project, tmp_path)
    if variant != "pinned":
        assert selected == BASE and not sb.project.get("db_clients")
        assert sb.info["dependencies"][-1]["state"] == "unavailable"
        return
    assert selected == TOOLS
    db = {"evidence": {"image": DB, "scope": "native-only", "provider": "mysql:8.0"}}
    clients.bind(sb.project, "unit", db)
    assert db["evidence"]["clients"] == sb.project["db_clients"]["manifest"]
    db["evidence"]["image"] = BASE
    with pytest.raises(ValueError):
        clients.bind(sb.project, "unit", db)
    for key in ["base", "database", "manifest", "recipe", "commands", "image"]:
        forged = deepcopy(sb.info)
        forged["dependencies"][-1][key] = "0" * 64
        project = {**sb.project, "db_clients": forged["dependencies"][-1]}
        with pytest.raises(ValueError):
            review(forged, project, tmp_path)
    path.write_text("<?php")
    with pytest.raises(ValueError):
        review(sb.info, sb.project, tmp_path)
