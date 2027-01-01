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


HTTP_MODELS = {
    "openbmb_free": "MiniCPM5-15B-A2.5B",
    "opencode_free": "deepseek-v4.1-flash-free",
}
HTTP_REFUSALS = frozenset({400, 401, 402, 403, 404, 405, 413, 415, 422, 429})


def http_mark(entry, stage):
    """Persist transport progress without inventing a Codex thread or response id."""
    context = _job.get()
    if context is None:
        return
    base, activity = context
    key = store.safe_id(entry["call_id"])
    stamp = now()
    if stage == "sending":
        entry["dispatch_at"] = stamp
    row = dict(
        job=store.safe_id(base.name),
        call_id=key,
        provider=entry["provider"],
        task=entry["task"],
        model=entry["requested_model"],
        prompt_digest=entry["prompt_sha256"],
        dispatch_at=entry["dispatch_at"],
        updated_at=stamp,
        stage=stage,
    )
    if "http_status" in entry:
        row["http_status"] = str(entry["http_status"])
    # Public providers control full headers and model text. Store no free-form
    # server string in a checkpoint. An opaque event id can be used for lookup.
    if row["provider"] == "openbmb_free" and entry.get("request_id"):
        row["request_id"] = entry["request_id"]
    if stage == "terminal":
        row["response_event"] = entry["response_event"]
    if not valid_http(row):
        raise ValueError("HTTP 模型调用与检查点不符")
    store.write_json(base / "dispatch" / (key + ".json"), row)
    if activity is not None:
        if stage in ("terminal", "unknown", "rejected"):
            activity.pop(key, None)
        else:
            activity[key] = row


def valid_http(row):
    common = {
        "job",
        "call_id",
        "task",
        "model",
        "prompt_digest",
        "provider",
        "dispatch_at",
        "updated_at",
        "stage",
    }
    if not (
        common <= row.keys() <= common | {"request_id", "http_status", "response_event"}
        and all(isinstance(v, str) and v for v in row.values())
        and HTTP_MODELS.get(row["provider"]) == row["model"]
        and re.fullmatch("[a-f0-9]{32}", row["call_id"])
        and re.fullmatch("[a-f0-9]{64}", row["prompt_digest"])
        and re.fullmatch("[a-zA-Z0-9_:-]+", row["task"])
    ):
        return False
    stage = row["stage"]
    status = row.get("http_status")
    event = row.get("response_event")
    handle = row.get("request_id")
    if status and not re.fullmatch("[1-5][0-9]{2}", status):
        return False
    queued = row["provider"] == "openbmb_free"
    if handle and not (
        queued and status == "200" and re.fullmatch("[a-f0-9]{32}", handle)
    ):
        return False
    if stage == "terminal":
        return (
            status == "200"
            and event in {"complete", "error"}
            and (not queued or bool(handle))
        )
    if event:
        return False
    if stage == "accepted":
        return bool(handle)
    if stage == "sending":
        return status is None
    if stage == "rejected":
        return status is not None and int(status) in HTTP_REFUSALS
    return stage == "unknown" and (status is None or int(status) not in HTTP_REFUSALS)


def http_close(entry):
    if _job.get() is None or not entry.get("dispatch_at"):
        return
    if entry.get("response_event") in ("complete", "error"):
        http_mark(entry, "terminal")
    elif entry.get("http_status") in HTTP_REFUSALS:
        http_mark(entry, "rejected")
    else:
        http_mark(entry, "unknown")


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
        if isinstance(row, dict) and "provider" in row:
            if not (
                valid_http(row)
                and row["job"] == directory.name
                and row["call_id"] == store.safe_id(path.stem)
            ):
                raise ValueError("HTTP 模型检查点与任务不符")
            records.append(row)
            continue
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
        version=2 if any("provider" in r for r in rows) else 1,
        records=rows,
        replayed=False,
        unknown=[
            r["call_id"] for r in rows if r["stage"] not in ("terminal", "rejected")
        ],
    )
