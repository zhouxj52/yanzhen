"""Read-only MCP interface to host-authorized, local Fusion records."""

from __future__ import annotations
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

ROOT = Path(__file__).resolve().parent
SKILLS = ROOT / "skills" if (ROOT / "skills").is_dir() else ROOT.parents[1] / "skills"
CLIENT = SKILLS / "yanzhen-business-acceptance/scripts/acceptance.py"
RECHECK = SKILLS / "yanzhen-acceptance-swarm/scripts/reconcile.py"

server = FastMCP("yanzhen-evidence")
READ = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


def invoke(script, *args):
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(script), *args],
        capture_output=True,
        timeout=180,
        check=True,
    )
    return json.loads(result.stdout)


def client(job_id, operation, *args):
    if not re.fullmatch("[a-f0-9]{32}", job_id) or job_id not in {
        x.strip() for x in os.environ.get("YZ_MCP_JOBS", "").split(",")
    }:
        raise ValueError("job not bound")
    port = int(os.environ.get("YZ_PORT", "8767"))
    data = invoke(CLIENT, "--port", str(port), operation, job_id, *args)
    if data["id"] != job_id:
        raise ValueError("different job")
    return data


def failure():
    return {
        "verification": "unresolved",
        "project_decision": "inconclusive",
        "verified": False,
        "error": "请核对宿主授权的任务编号、服务状态和归档摘要。未取得可信结论。",
    }


@server.tool(annotations=READ)
def acceptance_status(job_id: str) -> dict:
    """查询宿主已授权任务的阶段、原生与业务计数、缺口、项目级结论和归档摘要。状态查询不做独立复算。"""
    try:
        return dict(client(job_id, "status"), verification="not_reviewed")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        return failure()


@server.tool(annotations=READ)
def review_acceptance(job_id: str, expected_sha256: str) -> dict:
    """下载同一任务的临时副本，核对预期摘要并离线复算。只返回统计和判定。摘要取自独立台账才提供额外来源保证。"""
    try:
        if not re.fullmatch("[a-f0-9]{64}", expected_sha256):
            return failure()
        with tempfile.TemporaryDirectory(prefix="yz-review-") as folder:
            archive = str(Path(folder) / "review.zip")
            result = client(job_id, "download", archive)
            if result.get("sha256") != expected_sha256:
                return failure()
            checked = invoke(RECHECK, archive, "--sha256", expected_sha256)
            if (
                checked["id"] != job_id
                or checked["sha256"] != expected_sha256
                or checked["verification"] != "consistent"
            ):
                return failure()
            return checked
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        return failure()


if __name__ == "__main__":
    server.run(transport="stdio")
