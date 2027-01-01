"""Reject corrupted in-memory copies of the initial synthetic experiment. No source archive is edited."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def read_members(payload):
    with ZipFile(io.BytesIO(payload)) as src:
        return {key: src.read(key) for key in src.namelist()}


def as_bytes(value):
    return json.dumps(value, ensure_ascii=False, indent=2).encode()


def repack_copy(members):
    # For semantic controls only, regenerate the two ZIP file lists so a file-size mismatch
    # alone cannot explain a rejection. Never apply this helper to an existing file.
    files = dict(members)
    meta = json.loads(files.pop("manifest.json"))
    meta["files"] = {
        name: {"size": len(content), "sha256": checksum(content)}
        for name, content in files.items()
    }
    files["manifest.json"] = as_bytes(meta)
    output = io.BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return output.getvalue()


def variants(payload):
    outer = read_members(payload)
    altered = dict(outer)
    altered.pop("web.zip")
    raw = io.BytesIO()
    with ZipFile(raw, "w", ZIP_DEFLATED) as archive:
        for name, data in altered.items():
            archive.writestr(name, data)
    yield "missing_web_archive", raw.getvalue(), "归档清单不完整"

    inner = read_members(outer["web.zip"])
    report = json.loads(inner["report.json"])
    report["approvals"] = [
        event
        for event in report["approvals"]
        if event["action"]["id"] != report["approvals"][-1]["action"]["id"]
    ]
    case = {**inner, "report.json": as_bytes(report)}
    state = json.loads(outer["workflow.json"])
    state["approvals"] = report["approvals"]
    yield (
        "missing_receipt",
        repack_copy(
            {**outer, "workflow.json": as_bytes(state), "web.zip": repack_copy(case)}
        ),
        "缺少操作批准",
    )

    state = json.loads(outer["workflow.json"])
    state["decision"] = "reject" if state["decision"] == "allow" else "allow"
    yield (
        "changed_gate",
        repack_copy({**outer, "workflow.json": as_bytes(state)}),
        "判定不一致",
    )

    report = json.loads(inner["report.json"])
    failed = next(
        a for r in report["results"] for a in r["assertions"] if a["verdict"] == "fail"
    )
    changed = next(
        row
        for row in report["evidence"]
        if row["provenance"].get("probe_id") == failed["assertion_id"]
    )
    changed["observed_value"] = failed["expected"]
    case = {**inner, "report.json": as_bytes(report)}
    yield (
        "changed_observation",
        repack_copy({**outer, "web.zip": repack_copy(case)}),
        "证据被改写",
    )

    state = json.loads(outer["workflow.json"])
    first = next(iter(state["plan"]["challenges"].values()))
    first[0]["observed"] = None
    yield (
        "changed_hypothesis",
        repack_copy({**outer, "workflow.json": as_bytes(state)}),
        "审批摘要不符",
    )


def main(path):
    reviewer = (
        Path(__file__).resolve().parent.parent.parent
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    data = path.read_bytes()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        test = Path(tmp) / "copy.zip"

        def verify(payload):
            test.write_bytes(payload)
            return subprocess.run(
                [sys.executable, "-I", "-S", str(reviewer), str(test)],
                check=False,
                capture_output=True,
                text=True,
            )

        if verify(data).returncode:
            raise SystemExit("原始证据未通过独立校验")
        for name, copy, expected in variants(data):
            r = verify(copy)
            error = json.loads(r.stderr).get("error", "") if r.returncode == 2 else ""
            results.append(
                {
                    "variant": name,
                    "rejected": r.returncode == 2 and expected in error,
                    "error": error,
                }
            )
    print(json.dumps(results, ensure_ascii=False, indent=2))
    if not all(r["rejected"] for r in results) or path.read_bytes() != data:
        raise SystemExit(1)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
