"""Run the two-role skill using openJiuwen's native SwarmFlow engine."""

import argparse
import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parents[1]
SWARM = ROOT / "skills" / "yanzhen-acceptance-swarm" / "scripts"


class ReviewOpinion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    verdict: Literal["allow", "reject", "inconclusive"]
    reason: str = Field(min_length=1, max_length=1000)


def reconcile(archive, expected, source=None):
    cmd = [
        sys.executable,
        "-I",
        "-S",
        str(SWARM / "reconcile.py"),
        str(archive),
        "--sha256",
        expected,
    ]
    if source:
        cmd.extend(["--source", str(source)])
    return json.loads(subprocess.run(cmd, capture_output=True, check=True).stdout)


async def assess(receipt, directory):
    from yanzhen.verifyagent.jiuwen import availability
    from yanzhen.verifyagent.planning import ModelClient

    if not availability()["ready"]:
        raise RuntimeError("需要已授权的 openJiuwen 模型配置")
    from openjiuwen.agent_teams.workflow.engine.backends.base import (
        AgentBackend,
        AgentResult,
    )
    from openjiuwen.agent_teams.workflow.engine.runner import run_workflow

    class ReviewBackend(AgentBackend):
        async def run(self, prompt, opts, schema_json, *, call_key=None):
            role = opts["label"]
            if role not in {"业务覆盖", "执行证据"}:
                raise ValueError("未知角色")
            client = ModelClient("openjiuwen", max_calls=1)
            record = dict(
                label=role, call_key=call_key, schema=schema_json, prompt=prompt
            )
            try:
                response = await client.complete(
                    "acceptance_review", {"instruction": prompt}, ReviewOpinion
                )
                return AgentResult(structured=response.model_dump())
            except Exception as exc:
                record["error"] = type(exc).__name__
                return AgentResult(skipped=True)
            finally:
                record.update(calls=client.calls, candidate=client.last_candidate)
                save(role, record)

    def save(name, value):
        with (directory / (name + ".json")).open("x", encoding="utf-8") as file:
            json.dump(value, file, ensure_ascii=False, indent=2)

    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    save("receipt", receipt)
    result = await run_workflow(
        str(SWARM / "workflow.py"),
        args=receipt,
        backend=ReviewBackend(),
        journal_path=str(directory / "journal.json"),
        strict=True,
    )
    save("advice", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--authorize-model-summary",
        action="store_true",
        required=True,
        help="允许将已复核的计数、状态、任务 ID 和摘要送到当前模型",
    )
    args = parser.parse_args()
    receipt = reconcile(args.archive, args.sha256, args.source)
    advice = asyncio.run(assess(receipt, args.output))
    print(json.dumps(advice, ensure_ascii=False))
    return 2 if advice["review"] == "incomplete" else 0


if __name__ == "__main__":
    sys.exit(main())
