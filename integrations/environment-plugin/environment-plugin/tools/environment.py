"""openJiuwen native tool for a host-bound, disposable AcceptAnything rehearsal."""

import asyncio
import hashlib
import json
import os
import re
import shutil
import uuid
from collections import Counter
from pathlib import Path

from openjiuwen.core.foundation.tool.base import Tool, ToolCard
from openjiuwen.core.foundation.tool.schema import ToolOutput

_DECLARATIONS = {
    "pyproject.toml",
    "requirements.txt",
    "Pipfile",
    "uv.lock",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Gemfile",
    "composer.json",
    "composer.lock",
    "pom.xml",
    "build.gradle",
    "Dockerfile",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
}


# Only emit fixed categories. Raw build errors can contain untrusted repository
# text, host paths, environment variables or input credentials.
def _reason(exc):
    if isinstance(exc, (ValueError, RuntimeError)):
        return {
            "源码已变化，请重新导入": "source_changed",
            "源码清单与冻结计划不符": "source_changed",
            "导入记录与源码清单不符": "source_changed",
            "Docker 执行器不可用或已超时": "docker_unavailable_or_timeout",
            "无法建立独立 Docker 网络": "network_unavailable",
            "未启动可供验收的服务": "service_not_started",
            "未识别 Node 服务启动方式": "entry_unknown",
            "应用启动进程已退出": "application_exited",
            "临时网关或上游未就绪": "readiness_timeout",
        }.get(str(exc), "unspecified")
    return "unspecified"


def _inspect(root, identifier):
    # Match verifyagent.projects.save_project without importing the execution backend.
    directory = root / "verifyagent" / "projects" / identifier
    if not directory.resolve().is_relative_to(root):
        raise ValueError("snapshot outside store")
    for leaf in ("manifest.json", "project.json"):
        if (directory / leaf).is_symlink():
            raise ValueError("unexpected snapshot link")
    project = json.loads((directory / "project.json").read_text("utf-8"))
    manifest = json.loads((directory / "manifest.json").read_text("utf-8"))
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    if (
        not isinstance(manifest, dict)
        or not manifest
        or not isinstance(project, dict)
        or project["id"] != identifier
        or project["source_sha256"] != digest
        or project["files"] != len(manifest)
    ):
        raise ValueError("invalid snapshot")
    counts = Counter(
        Path(name).name for name in manifest if Path(name).name in _DECLARATIONS
    )
    return project, {
        "project_id": identifier,
        "source_sha256": digest,
        "files": len(manifest),
        "declarations": dict(sorted(counts.items())),
        "docker_cli_found": shutil.which("docker") is not None,
        "authorized": os.environ.get("YZ_ENV_APPROVED_SHA256") == digest,
    }


def _rehearse(project, receipt):
    from yanzhen.acceptanything.sandbox import MANAGED_ORIGINS, Sandbox

    # This invocation restores services only. Native test runner images are not
    # part of a saved project's contract and must never be taken from its files.
    target = {
        key: project[key] for key in ("id", "files", "source_sha256", "provenance")
    }
    target["runners"] = {}
    sandbox = Sandbox(receipt["attempt"], target)
    try:
        sandbox.prepare()  # copy_snapshot verifies file digests before starting anything.
        ready = sandbox.info.get("ready") or {}
        status = ready.get("status")
        live = sandbox.liveness()
        receipt["running_count"] = sum(row.get("running") is True for row in live)
        healthy = live and all(
            row.get("running") is True and not row.get("oom") for row in live
        )
        if (
            not sandbox.origin
            or sandbox.origin not in MANAGED_ORIGINS
            or not isinstance(status, int)
        ):
            receipt["status"] = "no_managed_probe"
        elif (
            not healthy
            or ready.get("partial")
            or sandbox.issues
            or sandbox.info.get("warnings")
            or not 200 <= status < 300
        ):
            receipt["status"] = "partial"
        else:
            receipt["status"] = "probe_ok"
    except Exception as exc:  # noqa: BLE001 - report the error type without leaking backend text
        # Container failures can carry repository text, environment or credentials.
        receipt.update(
            status="preparation_error",
            error_type=type(exc).__name__,
            reason=_reason(exc),
        )
    finally:
        try:
            errors = sandbox.close()
            receipt["cleanup"] = "failed" if errors else "released"
        except Exception as exc:  # noqa: BLE001 - report the error type without leaking backend text
            receipt.update(cleanup="unknown", cleanup_error_type=type(exc).__name__)
        ready = sandbox.info.get("ready") or {}
        receipt.update(
            http_status=ready.get("status"),
            partial_probe=bool(ready.get("partial")),
            issue_count=len(sandbox.issues),
            warning_count=len(sandbox.info.get("warnings", [])),
            service_count=len(sandbox.info["services"]),
            dependency_records=len(sandbox.info["dependencies"]),
        )


def _run(inputs):
    receipt = {
        "schema": "yz.environment.v1",
        "attempt": uuid.uuid4().hex,
        "acceptance_verdict": None,
        "cleanup": "not_started",
    }
    if (
        not isinstance(inputs, dict)
        or set(inputs) != {"action"}
        or inputs["action"] not in ("inspect", "prepare")
    ):
        return dict(receipt, status="invalid_input")
    receipt["action"] = inputs["action"]
    identifier = os.environ.get("YZ_ENV_PROJECT_ID", "")
    root = Path(os.environ.get("YZ_ARTIFACTS_DIR", ""))
    if not root.is_absolute() or not re.fullmatch("[a-f0-9]{32}", identifier):
        return dict(receipt, status="unbound")
    try:
        root = root.resolve()
        project, details = _inspect(root, identifier)
        receipt.update(details)
    except (ValueError, OSError, KeyError, TypeError, RuntimeError) as exc:
        return dict(receipt, status="invalid_snapshot", error_type=type(exc).__name__)
    if receipt["action"] == "inspect":
        return dict(receipt, status="inspected")
    if not receipt["authorized"]:
        return dict(receipt, status="authorization_required")
    try:
        from yanzhen import store

        if store.ARTIFACTS != root:
            return dict(receipt, status="store_mismatch")
        _rehearse(project, receipt)
    except ImportError as exc:
        receipt.update(status="backend_unavailable", error_type=type(exc).__name__)
    except Exception as exc:  # noqa: BLE001 - report the error type without leaking backend text
        receipt.update(
            status="preparation_error",
            error_type=type(exc).__name__,
            reason=_reason(exc),
        )
    return receipt


class EnvironmentTool(Tool):
    def __init__(self):
        super().__init__(
            ToolCard(
                id="yz_environment",
                name="yz_environment",
                parallel_safe=False,
                description="inspect 读取绑定快照清单。prepare 仅在宿主授权后预演容器启动并清理。"
                "检查 status 和 cleanup。probe_ok 仅代表 HTTP 探测，不能作为业务验收通过的依据。",
                input_params={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["inspect", "prepare"]}
                    },
                },
            )
        )

    async def invoke(self, inputs, **kwargs):
        data = await asyncio.to_thread(_run, inputs)
        ok = (
            data["status"] == "inspected"
            or data["status"] == "probe_ok"
            and data["cleanup"] == "released"
        )
        return ToolOutput(success=ok, data=data)

    async def stream(self, inputs, **kwargs):
        yield await self.invoke(inputs, **kwargs)
