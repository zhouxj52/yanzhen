"""Bounded concurrent reading of immutable inputs. Never runs browser or write tasks."""

import asyncio
import os
from weakref import WeakValueDictionary

from ..verifyagent.planning import ModelClient

_slots = WeakValueDictionary()


def width(model):
    # Do not change provider admission, fallback or model selection. Only the
    # explicitly enabled Sol workflow is eligible, never an arbitrary wrapper.
    requested = os.getenv("YZ_READING_CONCURRENCY")
    if (
        type(model) is ModelClient
        and model.client is None
        and model.provider == "openjiuwen"
        and os.getenv("YZ_ENABLE_MODEL") == "1"
        and os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "codex_sol"
        and requested in ("2", "3")
        and model.actual_call_count() <= model.max_calls
    ):
        return int(requested)
    return 1


def waves(groups, size, key):
    """A repeated material waits for its predecessor's terminal state."""
    batch = []
    seen = set()
    for g in groups:
        k = key(g)
        if len(batch) == size or k in seen:
            yield batch
            batch = []
            seen = set()
        batch.append(g)
        seen.add(k)
    if batch:
        yield batch


async def run(groups, model, work, save, batches, rows=None):
    """Each group owns a client, its retries, and private call buffers.

    Persist a coherent 1-based prefix and the in-flight rows on every boundary.
    No raw receipt is edited. Only references to private positions are rebased,
    so a late corrective call stays beside its first attempt. Segments committed
    by previous waves are immutable. TaskGroup awaits cancellation cleanup.
    """
    loop = asyncio.get_running_loop()
    pool = _slots.setdefault(loop, asyncio.Semaphore(width(model)))
    lanes = [(g, ModelClient(model.provider, max_calls=0), [], []) for g in groups]
    start = len(model.calls)
    budget = model.max_calls
    b0 = len(batches)
    r0 = len(rows) if rows is not None else 0

    def publish():
        calls = []
        records = []
        drafts = []
        for _, client, local, draft in lanes:
            offset = start + len(calls)

            registered = len(client.calls)

            def rebase(x, offset=offset, registered=registered):
                # A pending corrective attempt is saved just BEFORE complete()
                # appends it. Until then its future index can still belong to
                # another completed input, so never publish that index early.
                row = x.copy()
                if type(row.get("call")) is int:
                    if row["call"] > registered and row.get("state") == "pending":
                        row.pop("call")
                    else:
                        row["call"] += offset
                return row

            records.extend(rebase(x) for x in local)
            drafts.extend(rebase(x) for x in draft)
            calls.extend(client.calls)
        model.calls[start:] = calls
        model.max_calls = budget + sum(x.max_calls for _, x, _, _ in lanes)
        batches[b0:] = records
        if rows is not None:
            rows[r0:] = drafts
        save()

    async def lane(group, client, local, drafts):
        async with pool:
            try:
                return await work(group, client, local, drafts, publish)
            finally:
                publish()

    async with asyncio.TaskGroup() as tasks:
        pending = [tasks.create_task(lane(*x)) for x in lanes]
    for _, client, _, _ in reversed(lanes):
        if client.calls:
            model.last_candidate = client.last_candidate
            break
    return [t.result() for t in pending]
