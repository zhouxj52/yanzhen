import hashlib
import json
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import php_platform as platform

BUILD, PHP, COMPOSER = ("sha256:" + n * 64 for n in "abc")
DOCKER = """FROM ubuntu:24.04
ARG PHP_VERSION=8.4
RUN apt-get update \\
 && apt-get install -y \\
    php${PHP_VERSION}-ldap \\
    php${PHP_VERSION}-zip
"""
REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
    "verify_materials"
]


def setup(root, content=DOCKER):
    (root / "Dockerfile").write_text(content)
    (root / "composer.json").write_text(
        json.dumps({"suggest": {"ext-ldap": "*", "ext-soap": "*", "ext-zip": "*"}})
    )
    (root / "composer.lock").write_text("{}")
    return platform.contract(root, "84")


@pytest.mark.parametrize(
    "body",
    [
        DOCKER.replace("8.4", "8.3"),
        DOCKER.replace("8.4", "8.4\nARG PHP_VERSION=8.5"),
        DOCKER.replace("FROM ubuntu:24.04", "FROM alpine:3.21"),
        DOCKER.replace("apt-get install", "echo apt-get install"),
        DOCKER.replace("RUN ", "# RUN "),
        DOCKER.replace("RUN ", "COPY "),
        DOCKER + "\nFROM alpine:3.22",
        "FROM php:8.4-cli-alpine",
        "FROM user/php:8.4-cli-bookworm",
        "FROM php:8.3-apache-bookworm",
        DOCKER + "\nRUN apt-get install php8.5-curl",
        "FROM ubuntu:24.04\nRUN apt install php-ldap",
        DOCKER.replace("ARG PHP_VERSION=8.4", ""),
        DOCKER.replace("8.4", '8.4;php -r "echo 1;"'),
        "FROM ubuntu:24.04\nRUN <<EOF\nRUN apt-get install php8.4-ldap\nEOF",
        "FROM ubuntu:24.04\nRUN echo $HOME # apt install php8.4-ldap",
    ],
)
def test_ambiguous_or_unevidenced_stages_do_not_replace_runtime(tmp_path, body):
    assert setup(tmp_path, body) is None


def test_source_only_symlink(tmp_path):
    src = tmp_path / "Dockerfile"
    other = tmp_path / "other"
    other.write_text(DOCKER)
    src.symlink_to(other)
    assert platform.contract(tmp_path, "84") is None


def trial(tmp_path, monkeypatch, state, content=DOCKER):
    profile = setup(tmp_path, content)
    assert profile

    def obtain(tag, aliases):
        if state == "missing":
            raise ValueError
        assert tag == "php:8.4-cli-bookworm"
        assert aliases == ["mirror.gcr.io/library/" + tag]
        return PHP, tag

    def local(tag):
        if tag == "composer:2":
            return COMPOSER
        if tag == "php:8.4-cli-bookworm":
            return COMPOSER if state == "drift" else PHP
        assert tag.startswith("yz-deps:php-glibc-")
        return BUILD if state == "ready" else None

    def build(argv, **kwargs):
        assert argv[0:2] == ["docker", "build"] and argv[-1] == "-"
        assert (
            b"FROM $PHP" in kwargs["input"]
            and b"apt-get" in kwargs["input"]
            and b"ubuntu" not in kwargs["input"]
        )
        raise OSError

    monkeypatch.setattr(platform.sandbox, "obtain", obtain)
    monkeypatch.setattr(platform.sandbox, "local", local)
    monkeypatch.setattr(platform.subprocess, "run", build)
    row = dict(
        stack="php",
        series="84",
        base=COMPOSER,
        source="composer-lock",
        plugins=False,
        scripts=False,
        inputs={
            k: hashlib.sha256((tmp_path / k).read_bytes()).hexdigest()
            for k in ["composer.json", "composer.lock"]
        },
    )
    result = platform.glibc(
        tmp_path,
        profile,
        row,
        {"ext-imap": []} if state == "unsupported" else {},
        "composer:2",
    )
    if state == "ready":
        assert result[0] == BUILD
        row["interpreter"] = result[0]
    else:
        assert not result
    return row


@pytest.mark.parametrize("state", ["ready", "drift", "build", "unsupported", "missing"])
def test_glibc_or_default_is_auditable(tmp_path, monkeypatch, state):
    row = trial(tmp_path, monkeypatch, state)
    env = dict(dependencies=[row])
    assert row["platform_trial"]["optional"] == ["ldap"]
    assert (row["platform_trial"]["state"] == "ready") == (state == "ready")
    REVIEW(env, {}, tmp_path)
    REVIEW(env, {})
    row["platform_trial"]["state"] = "ready" if state != "ready" else "unavailable"
    with pytest.raises((ValueError, KeyError)):
        REVIEW(env, {}, tmp_path)


def test_debian_php_image(tmp_path, monkeypatch):
    row = trial(tmp_path, monkeypatch, "ready", "FROM php:8.4-cli-bookworm AS builder")
    assert row["platform_trial"]["optional"] == []
    REVIEW({"dependencies": [row]}, {}, tmp_path)


@pytest.mark.parametrize(
    "what",
    [
        "inputs",
        "sha",
        "packages",
        "stage",
        "base",
        "image",
        "provider",
        "optional",
        "ref",
        "extension",
    ],
)
def test_independent_platform_verifier(tmp_path, monkeypatch, what):
    row = deepcopy(trial(tmp_path, monkeypatch, "ready"))
    choice = row["platform_trial"]
    if what == "inputs":
        choice["inputs"] = {"Dockerfile": "a" * 64}
    if what == "sha":
        (tmp_path / "Dockerfile").write_text(DOCKER + "\n# changed")
    if what == "packages":
        choice["packages"].append("zzz")
    if what == "stage":
        choice["stage"] = "ubuntu:16.04"
    if what == "base":
        row["base"] = BUILD
    if what == "image":
        row["interpreter"] = COMPOSER
    if what == "provider":
        choice["provider"] = "php:8.4-alpine"
    if what == "optional":
        choice["optional"] = []
    if what == "ref":
        choice["php"] = COMPOSER
    if what == "extension":
        choice["optional"] = ["ldap", "soap"]
    with pytest.raises(ValueError):
        REVIEW(dict(dependencies=[row]), {}, tmp_path)
