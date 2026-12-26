import runpy
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest


def test_installed_assets(tmp_path):
    directory = Path(__file__).resolve().parents[1] / "scripts"
    build = runpy.run_path(str(directory / "package_ecosystem.py"))["build"]
    outputs = build(tmp_path / "out")
    assert len(outputs) == 5 and build(tmp_path / "again") == outputs
    with pytest.raises(FileExistsError):
        build(tmp_path / "out")
    for name in outputs:
        with zipfile.ZipFile(tmp_path / "out" / name) as archive:
            assert all(
                n.startswith(Path(name).stem + "/")
                and ".." not in n
                and "__pycache__" not in n
                for n in archive.namelist()
            )
            archive.extractall(tmp_path / "installed")
    for name, args in [
        ("yanzhen-acceptance-review/scripts/review.py", ["--self-test"]),
        ("yanzhen-acceptance-swarm/scripts/reconcile.py", ["--help"]),
        ("yanzhen-business-acceptance/scripts/acceptance.py", ["--help"]),
    ]:
        subprocess.run(
            [sys.executable, "-I", "-S", str(tmp_path / "installed" / name), *args],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
    assert (
        tmp_path / "installed/environment-plugin/environment-plugin/manifest.json"
    ).is_file()

    assert (
        tmp_path
        / "installed/acceptance-mcp/skills/yanzhen-acceptance-swarm/scripts/reconcile.py"
    ).is_file()
    assert (tmp_path / "installed/acceptance-mcp/server.py").is_file()


def test_read_only_mcp_fails_closed(monkeypatch):
    pytest.importorskip("mcp")
    monkeypatch.delenv("YZ_MCP_JOBS", raising=False)
    p = Path(__file__).resolve().parents[1] / "integrations/acceptance-mcp/server.py"
    tools = runpy.run_path(str(p))
    for key in ("a" * 32, "../x"):
        assert tools["acceptance_status"](key)["verification"] == "unresolved"
        assert (
            tools["review_acceptance"](key, "a" * 64)["project_decision"]
            == "inconclusive"
        )
    monkeypatch.setenv("YZ_MCP_JOBS", "a" * 32)
    assert not tools["review_acceptance"]("a" * 32, "bad")["verified"]
