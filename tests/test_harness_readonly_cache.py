"""Transient bytecode must never relax probe or snapshot isolation."""

import subprocess
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_snapshot as hs
from yanzhen.acceptanything import harness_tools as tools
from yanzhen.verifyagent import source_runner

IMAGE = "sha256:" + "e" * 64


@pytest.fixture
def runs(monkeypatch):
    commands = []

    def docker(*args, **kwargs):
        commands.append(args)
        return SimpleNamespace(
            returncode=0, stdout=b'{"value": 4, "source_modules": 1}'
        )

    for module in (tools, source_runner, hs):
        monkeypatch.setattr(module, "docker", docker)
    monkeypatch.setattr(
        hs, "populate", lambda root, image, name: hs.Volume(name, "x" * 64)
    )
    monkeypatch.setattr(hs.subprocess, "run", lambda *a, **kw: None)
    return commands


def test_cached_probe_preserves_isolation_and_lifetime(runs, tmp_path):
    with (
        pytest.raises(RuntimeError, match="interrupted"),
        hs.stage(tmp_path, IMAGE, reuse=1000) as source,
    ):
        assert source.bytecode_image == IMAGE and source.sha256 == "x" * 64
        assert tools.observe(source, IMAGE, "import foo\nfoo.answer()")["value"] == 4
        with pytest.raises(ValueError, match="运行镜像"):
            tools.observe(source, "sha256:" + "a" * 64, "import foo\nfoo.answer()")
        raise RuntimeError("interrupted")
    compile_start, probe_start = [cmd for cmd in runs if cmd[0] == "run"]
    compile_exec, probe_exec = [cmd for cmd in runs if cmd[0] == "exec"]
    for cmd in (compile_start, probe_start):
        assert "--network=none" in cmd and "--read-only" in cmd
        assert "--user=65534:65534" in cmd
        assert hs.mount(source) in cmd and hs.mount(source).endswith(",readonly")
        assert IMAGE in cmd
    assert "-I" in compile_exec and "-S" in compile_exec
    assert "CHECKED_HASH" in compile_exec[-1]
    assert "pycache_prefix=/tmp/bc/cache" in compile_exec
    assert "pycache_prefix=/tmp/bc/cache" in probe_exec[4]
    cache_mount, _ = hs.cache_args(source, IMAGE)
    assert cache_mount[-1].endswith(",readonly")
    assert cache_mount[-1] in probe_start and cache_mount[-1] not in compile_start
    assert [cmd[-1] for cmd in runs if cmd[:2] == ("volume", "rm")] == [
        hs._cache_name(source),
        source.name,
    ]


@pytest.mark.parametrize(
    "exc", [ValueError("docker"), subprocess.TimeoutExpired(["docker"], 25)]
)
def test_precompile_error_keeps_verified_snapshot(runs, tmp_path, monkeypatch, exc):
    def fail(source, image):
        raise exc

    monkeypatch.setattr(hs, "_precompile", fail)
    with hs.stage(tmp_path, IMAGE, reuse=500) as source:
        assert isinstance(source, hs.Volume) and source.bytecode_image is None
        assert hs.cache_args(source, IMAGE) == ((), "")
        assert tools.observe(source, IMAGE, "import foo\nfoo.answer()")["value"] == 4
    assert all("pycache_prefix" not in str(cmd) for cmd in runs)
    assert len([cmd for cmd in runs if cmd[:2] == ("volume", "rm")]) == 2


def test_small_plan_and_plain_bind_unchanged(runs, tmp_path):
    with hs.stage(tmp_path, IMAGE, reuse=5) as source:
        assert source.bytecode_image is None
        assert (
            hs.cache_args(source, IMAGE) == hs.cache_args(tmp_path, IMAGE) == ((), "")
        )
    assert [cmd[:2] for cmd in runs] == [("volume", "create"), ("volume", "rm")]


def test_malformed_cache_name_rejected():
    source = hs.Volume("yz-read-123,readonly", "0" * 64, IMAGE)
    with pytest.raises(ValueError, match="字节码卷"):
        hs.cache_args(source, IMAGE)


def test_offline_cache_roundtrip(tmp_path):
    """Real guest test, opt in when a disposable local image is available."""
    import os
    from dataclasses import replace

    if os.environ.get("YZ_TEST_CACHE_GUEST") != "1":
        pytest.skip("Set YZ_TEST_CACHE_GUEST=1 to use the installed test image")
    image = source_runner.image_id()
    assert image.startswith("sha256:")
    module = tmp_path / "case_data.py"
    module.write_text(
        """
import pathlib
calls=0
def run():
    global calls
    calls+=1
    marker=pathlib.Path('/tmp/marker')
    first=not marker.exists()
    marker.touch()
    return {'calls': calls, 'fresh': first}
"""
    )
    bad = tmp_path / "syntax_error.py"
    bad.write_text("def invalid(:")
    initial = {f.name: f.read_bytes() for f in tmp_path.iterdir()}
    with hs.stage(tmp_path, image, reuse=1000) as source:
        assert source.bytecode_image == image
        output = tools.observe(
            source,
            image,
            """import case_data, os, pathlib
code=pathlib.Path(case_data.__cached__)
{'cache_present': code.exists(), 'hash_checked': int.from_bytes(code.read_bytes()[4:8], 'little')==3, 'cache_readonly': bool(os.statvfs(code).f_flag & os.ST_RDONLY), 'source_readonly': bool(os.statvfs(case_data.__file__).f_flag & os.ST_RDONLY), 'nonroot': os.getuid()==65534}""",
        )
        assert all(output["value"].values()) and len(output["value"]) == 5
        uncached = replace(source, bytecode_image=None)
        for view in (uncached, source, source):
            result = tools.observe(view, image, "import case_data\ncase_data.run()")
            assert result["value"] == {"calls": 1, "fresh": True}
            assert result["calls"]
            error = tools.observe(
                view, image, "import syntax_error\nsyntax_error.run()"
            )
            assert error["error"] == "SyntaxError"
    assert initial == {f.name: f.read_bytes() for f in tmp_path.iterdir()}
    for name in (source.name, hs._cache_name(source)):
        assert hs.docker("volume", "inspect", name, check=False).returncode != 0
