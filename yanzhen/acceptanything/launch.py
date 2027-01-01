"""Acquire container identity before starting it, including lost Docker CLI receipts."""

from __future__ import annotations

import re
import secrets
import subprocess
import time

from .formats import require

ID = re.compile("[0-9a-f]{64}")
PROFILE = (
    '{{.Id}}|{{.Name}}|{{index .Config.Labels "yz.job"}}|'
    '{{index .Config.Labels "yz.launch"}}|{{.Image}}|{{.State.Status}}'
)
NETWORK = (
    '{{.Id}}|{{.Name}}|{{index .Labels "yz.job"}}|'
    '{{index .Labels "yz.launch"}}|{{.Internal}}|{{(index .IPAM.Config 0).Subnet}}'
)


def identity(sb, item, call):
    """A job name or tag by itself is never proof of ownership."""
    net = item["kind"] == "network"
    value = call(
        *(("network",) if net else ("container",)),
        "inspect",
        "--format",
        NETWORK if net else PROFILE,
        item["name"],
        check=False,
        timeout=10,
    )
    if not value:
        return None
    row = value.split("|")
    expected = item["name"] if net else "/" + item["name"]
    require(
        len(row) == 6
        and ID.fullmatch(row[0])
        and row[1:4] == [expected, sb.prefix, item["nonce"]]
        and (not item.get("id") or row[0] == item["id"])
        and (row[4:] == item["binding"] if net else row[4] == item["binding"]),
        "临时资源身份与本次请求不一致",
    )
    return row[0], row[-1]


def reconcile(sb, call):
    """Release only uncertain acquisitions made by this lease. Unknown stays unknown."""
    errors = []
    pending = getattr(sb, "pending_launches", [])
    for item in reversed(list(pending)):
        try:
            found = identity(sb, item, call)
            if not found:
                # Inspection failure or a create request still in flight is not
                # evidence of cleanup. Keep this for a later explicit close.
                errors.append(item["name"])
                continue
            ident, _ = found
            operation = (
                ("network", "rm") if item["kind"] == "network" else ("rm", "-fv")
            )
            if not call(*operation, ident, check=False):
                errors.append(item["name"])
                continue
            pending.remove(item)
            item["receipt"]["cleanup"] = "removed"
        except ValueError:
            errors.append(item["name"])
    return errors


def acquire(sb, kind, name, binding, args, call, *, allow_failure=False):
    nonce = secrets.token_hex(16)
    base = ("network", "create") if kind == "network" else ("create",)
    try:
        ident = call(
            *base,
            "--label",
            "yz.launch=" + nonce,
            *args,
            timeout=90,
            check=not allow_failure,
        )
    except ValueError as error:
        if not isinstance(error.__cause__, subprocess.TimeoutExpired):
            raise
        receipt = dict(kind=kind, operation="create", name=name, outcome="unknown")
        sb.info.setdefault("launch_history", []).append(receipt)
        item = dict(kind=kind, name=name, nonce=nonce, binding=binding, receipt=receipt)
        sb.pending_launches.append(item)
        for delay in (0, 1, 3):
            if delay:
                time.sleep(delay)
            found = identity(sb, item, call)
            if found:
                ident, status = found
                require(kind == "network" or status == "created", "容器未处于新建状态")
                sb.pending_launches.remove(item)
                receipt.update(outcome="recovered", id=ident)
                break
        else:
            raise ValueError("隔离资源创建超时，尚无法确认资源状态") from error
    require((not ident and allow_failure) or ID.fullmatch(ident), "缺少隔离资源标识")
    return ident, nonce


def launch(sb, ident, nonce, name, image, call):
    """Never replay an ambiguous start. Reattach only to the same running process."""
    try:
        call("start", ident, timeout=150)
    except ValueError as error:
        timeout = isinstance(error.__cause__, subprocess.TimeoutExpired)
        receipt = dict(
            kind="container",
            operation="start",
            name=name,
            id=ident,
            outcome="unknown" if timeout else "failed",
        )
        sb.info.setdefault("launch_history", []).append(receipt)
        if not timeout:
            raise
        item = dict(kind="container", name=name, nonce=nonce, id=ident, binding=image)
        for delay in (0, 1, 3):
            if delay:
                time.sleep(delay)
            found = identity(sb, item, call)
            if found:
                _, status = found
                receipt["state"] = status
                if status == "running":
                    receipt["outcome"] = "recovered"
                    return
                if status in ("dead", "exited"):
                    break
        raise ValueError("隔离容器启动超时，未确认服务进程正在运行") from error
