"""Job-local checkpoints of transport facts, never a queue for replaying effects."""

import json
import re
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from .. import store
from ..models import now

_job = ContextVar("model_dispatch_job", default=None)
STAGES = (
    "sending",
    "waiting",
    "accepted",
    "generating",
    "terminal",
    "rejected",
    "unknown",
)
FINAL = ("completed", "failed", "interrupted")


@contextmanager
def attached(directory: Path, activity=None):
    token = _job.set((directory, activity))
    try:
        yield
    finally:
        _job.reset(token)


def mark(entry, stage):
    """Save before writing bytes and on the first observation of each new stage.

    There is deliberately no copy of the prompt, model answer, or stream here.
    A process killed in the write window leaves *uncertain* intent, never proof
    that the request did or did not run.
    """
    context = _job.get()
    if context is None:
        return
    base, activity = context
    if stage not in STAGES:
        raise ValueError("无效的模型检查点")
    key = store.safe_id(entry["call_id"])
    job = store.safe_id(base.name)
    stamp = now()
    if stage == "sending":
        entry["dispatch_at"] = stamp
    row = dict(
        job=job,
        call_id=key,
        task=entry["task"],
        model=entry["model"],
        prompt_digest=entry["prompt_digest"],
        dispatch_at=entry["dispatch_at"],
        updated_at=stamp,
        stage=stage,
        thread_id=entry["thread_id"],
    )
    if entry.get("request_id"):
        row.update(request_id=entry["request_id"])
    if entry.get("early_turn_id") and "request_id" not in row:
        row.update(early_turn_id=entry["early_turn_id"])
    if stage == "terminal":
        row.update(turn_status=entry["turn_status"])
    store.write_json(base / "dispatch" / (key + ".json"), row)
    if activity is not None:
        if stage in ("terminal", "unknown", "rejected"):
            activity.pop(key, None)
        else:
            activity[key] = row


def read(directory):
    """Resolve only the transport, including a terminal event lost before validation."""
    records = []
    folder = directory / "dispatch"
    if folder.is_symlink():
        raise ValueError("模型检查点目录异常")
    for path in sorted(folder.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            raise ValueError("模型检查点路径异常")
        row = json.loads(path.read_text("utf-8"))
        if not (
            isinstance(row, dict)
            and row["job"] == directory.name
            and row["call_id"] == store.safe_id(path.stem)
            and row["stage"] in STAGES
            and row["model"] == "gpt-6.2-sol"
            and re.fullmatch("[a-f0-9]{64}", row["prompt_digest"])
            and re.fullmatch("[a-zA-Z0-9_:-]+", row["task"])
            and set(row)
            <= {
                "job",
                "call_id",
                "task",
                "model",
                "prompt_digest",
                "dispatch_at",
                "updated_at",
                "stage",
                "thread_id",
                "request_id",
                "early_turn_id",
                "turn_status",
            }
            and all(isinstance(x, str) and x for x in row.values())
            and ("request_id" not in row or "early_turn_id" not in row)
            and (
                row["stage"] not in ("accepted", "generating", "terminal")
                or row.get("request_id")
            )
            and (
                row.get("turn_status") in FINAL
                if row["stage"] == "terminal"
                else "turn_status" not in row
            )
        ):
            raise ValueError("模型检查点与任务不符")
        # No tool call, verification claim or user prompt is restored from disk.
        records.append(row)
    return sorted(records, key=lambda row: (row["dispatch_at"], row["call_id"]))


def preserve(state, directory):
    """Called only on an unsealed interruption. Unknown dispatches remain unknown."""
    try:
        rows = read(directory)
    except (KeyError, ValueError, TypeError, OSError):
        state["gaps"].append(
            dict(source="model", reason="模型检查点无法核对，无法确认在途请求")
        )
        return
    if not rows:
        return
    state["model_interruption"] = dict(
        version=1,
        records=rows,
        replayed=False,
        unknown=[
            r["call_id"] for r in rows if r["stage"] not in ("terminal", "rejected")
        ],
    )
