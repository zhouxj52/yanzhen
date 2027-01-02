"""Bind two independent local checks of one fusion-v1 archive for SwarmFlow."""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[2]


def invoke(skill, script, args):
    path = SKILLS / skill / "scripts" / script
    # Only the installed reviewer may need PyYAML from the trusted environment.
    flags = ["-I"] if skill == "yanzhen-acceptance-review" else ["-I", "-S"]
    result = subprocess.run(
        [sys.executable, *flags, str(path), *args], capture_output=True, check=True
    )
    return json.loads(result.stdout)


def observations(initial):
    """Count only reviewed facts, never trust an archive's free-form grouping."""
    counters = {}
    families = {
        "command",
        "publication",
        "lookup",
        "broadcast",
        "article",
        "visibility",
        "transfer",
        "member_read",
        "continuation",
        "role_recheck",
        "role_collection",
        "collection_flow",
        "linked_views",
        "server_table",
        "record_fields",
        "prior_record",
        "relationship",
        "detail_pair",
    }
    states = {
        "verified",
        "observed",
        "returned",
        "matched",
        "retained",
        "incomplete",
        "control_forbidden",
        "control_missing",
        "both_visible",
        "consistent",
        "needs_review",
        "insufficient",
        "unsupported",
        "unstable",
        "identity",
        "difference",
        "unavailable",
        "unverified",
        "inconclusive",
        "blocked",
        "error",
    }
    totals = {
        "sdk": {"observed", "constructed", "consistent", "difference", "unresolved"},
        "journey": {
            "total",
            "pass",
            "fail",
            "review",
            "pending",
            "blocked",
            "executions",
            "requests",
            "repairs",
        },
    }
    # 'pairs' summarizes the whole group; counting it again would double-count trials.
    for key, state in initial.get("scoped_observations", {}).items():
        if key == "pairs":
            continue
        family, _, metric = key.partition("_")
        if family in totals and metric in totals[family]:
            if type(state) is not int or state < 0:
                raise ValueError("复核计数无效")
            counters.setdefault(family, {})[metric] = state
            continue
        name = re.sub(r"(?:_[1-9][0-9]*){1,2}$", "", key)
        name = name if name in families else "other"
        state = state if isinstance(state, str) and state in states else "other"
        bucket = counters.setdefault(name, {})
        bucket[state] = bucket.get(state, 0) + 1
    return counters


def reconcile(archive, expected=None, source=None):
    archive = str(archive.resolve(strict=True))
    receipt = invoke(
        "yanzhen-business-acceptance",
        "acceptance.py",
        ["inspect", archive] + (["--sha256", expected] if expected is not None else []),
    )
    report = invoke(
        "yanzhen-acceptance-review",
        "review.py",
        [archive, "--expect-sha256", receipt["sha256"]]
        + (["--source", str(source.resolve(strict=True))] if source else []),
    )
    initial = report["initial"]
    metadata = report["inputs"]["initial"]
    if not (
        report["verification"] == "consistent"
        and report["format"] == "fusion-v1"
        and metadata["sha256"] == receipt["sha256"]
        and initial["id"] == receipt["id"]
        and initial["decision"] == receipt["decision"]
        and receipt["manifest_checked"] is True
    ):
        raise ValueError("复核结果与任务不匹配")
    # A pre-plan interruption has no evidence to review. Neither a fabricated
    # project outcome nor stray acceptance fields should survive this boundary.
    if receipt.get("plan_checked") is not True:
        return {
            "id": receipt["id"],
            "sha256": receipt["sha256"],
            "status": receipt["status"],
            "verification": "consistent",
            "manifest_checked": True,
            "plan_checked": False,
            "verified": False,
            "snapshot_checked": False,
            "expected_digest_checked": receipt["expected_digest_checked"],
            "decision": "inconclusive",
            "project_decision": "inconclusive",
        }
    # Only structured counters reach model roles. No repository URL, raw text or trace.
    return dict(
        receipt,
        verification="consistent",
        verified=initial["verified"],
        snapshot_checked=metadata["snapshot_checked"],
        blocked_checks=len(initial.get("blocked_checks", [])),
        scoped_observations=observations(initial),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    try:
        result = reconcile(args.archive, args.sha256, args.source)
    except (
        subprocess.SubprocessError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        reason = "本地核对失败，请分别检查技能和输入"
        if isinstance(exc, subprocess.CalledProcessError):
            reason = Path(exc.cmd[3]).name + " 核验失败，请单独检查输入"
        print(
            json.dumps(
                {
                    "error": reason,
                    "verification": "unresolved",
                    "project_decision": "inconclusive",
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
