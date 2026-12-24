"""Order waiting local workers without storing prompts or session data."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import time
import uuid
from pathlib import Path

from filelock import FileLock, Timeout


def _lock(path):
    return FileLock(path, mode=0o600, fallback_to_soft=False, preserve_lock_file=True)


@asynccontextmanager
async def turn(path: Path):
    """Order workers by monotonic admission time. OS locks expire after a crash.

    Publishing only after acquiring the private ticket prevents another process
    from discarding a newly created ticket as stale. The resource file remains
    compatible with workers that have not yet upgraded to the ordered queue.
    """
    queue = path.with_suffix(".queue")
    queue.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = f"{time.monotonic_ns():024d}-{uuid.uuid4().hex}"
    ready = queue / (key + ".waiting")
    lease = queue / (key + ".lock")
    owner = _lock(lease)
    resource = _lock(path)
    owner.acquire(blocking=False)
    try:
        ready.touch(mode=0o600, exist_ok=False)
        while True:
            for earlier in sorted(queue.glob("*.waiting")):
                if earlier.name >= ready.name:
                    break
                previous = earlier.with_suffix(".lock")
                guard = _lock(previous)
                try:
                    guard.acquire(blocking=False)
                except Timeout:
                    await asyncio.sleep(0.1)
                    break
                else:
                    try:
                        earlier.unlink(missing_ok=True)
                    finally:
                        guard.release()
                        previous.unlink(missing_ok=True)
            else:
                # Our own ticket must be present. Do not bypass a lost queue.
                raise RuntimeError("等待标识丢失")
            if earlier.name != ready.name:
                continue
            try:
                resource.acquire(blocking=False)
                break
            except Timeout:
                await asyncio.sleep(0.1)
        yield resource
    finally:
        resource.release()
        ready.unlink(missing_ok=True)
        owner.release()
        lease.unlink(missing_ok=True)
