"""Conservative recovery for npm CI resolution drift on immutable public snapshots."""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

from .formats import require
from ..settings import ROOT

VERIFIER = ROOT / "scripts" / "fusion-runner" / "verify-npm-lock.cjs"
ARCHIVE_VERIFIER = VERIFIER.with_name("verify-npm-archive.cjs")
INSTALL = "RUN npm ci --ignore-scripts --no-audit --no-fund --fetch-retries=2"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def window(files, provenance, flags):
    if (
        flags
        or set(files) != {"package.json", "package-lock.json"}
        or not isinstance(provenance, dict)
        or provenance.get("anonymous") is not True
        or not re.fullmatch("[a-f0-9]{40}", str(provenance.get("commit", "")))
    ):
        return None
    timestamp = provenance.get("committed_at")
    if type(timestamp) is not int or not 0 < timestamp <= time.time():
        return None
    data = json.loads(files["package-lock.json"])
    if (
        data.get("lockfileVersion") != 3
        or not data.get("packages", {}).get("")
        or any(
            not isinstance(info, dict)
            or info.get("link")
            or (
                k
                and not info.get("inBundle")
                and not str(info.get("resolved", "")).startswith(
                    "https://registry.npmjs.org/"
                )
            )
            for k, info in data["packages"].items()
        )
    ):
        return None
    return datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def drift(logs):
    # Never treat missing direct dependencies, a corrupt archive or a network error as drift.
    return (
        bool(re.search(r"\bnpm error code EUSAGE\b", logs))
        and bool(
            re.search(
                r"\bnpm error Invalid: lock file's \S+ does not satisfy \S+", logs
            )
        )
        and not re.search(r"\bnpm error (?:Missing:|code (?!EUSAGE))", logs)
    )


def candidate(key, when, files):
    fingerprint = digest(
        b"npm-commit-v1\0"
        + key
        + b"\0"
        + files["package.json"]
        + b"\0"
        + when.encode()
        + b"\0"
        + VERIFIER.read_bytes()
    )
    return "yz-deps:at-" + fingerprint[:24], fingerprint


def verify(image, files, run, *, staged=None):
    require(re.fullmatch("sha256:[0-9a-f]{64}", image or ""), "依赖镜像未固定")
    raw = run(
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--workdir=/deps",
        "--entrypoint=node",
        image,
        "-e",
        VERIFIER.read_text() + ("\n" + ARCHIVE_VERIFIER.read_text() if staged else ""),
        *(["npm-git-proof"] if staged else []),
        timeout=100,
    )
    row = json.loads(raw)
    members = {
        k: digest(v) for k, v in files.items() if k.endswith("/package.json")
    }
    if members:
        require(
            isinstance(row, dict) and row.get("member_sha256") == members,
            "npm 实装成员清单已变化",
        )
    if staged:
        require(
            isinstance(row, dict)
            and row.get("staged_sha256") == {k: digest(v) for k, v in staged.items()},
            "npm 安装副本发生变化",
        )
    pkgs = json.loads(files["package-lock.json"])["packages"]
    n = sum(1 for k, v in pkgs.items() if k and v.get("optional") is not True)
    require(
        isinstance(row, dict)
        and set(row)
        == {
            *(["member_sha256"] if members else []),
            *(["staged_sha256"] if staged else []),
            "package_sha256",
            "lock_sha256",
            "tree_sha256",
            "required",
            "installed",
            "omitted_optional",
        }
        and row["package_sha256"] == digest(files["package.json"])
        and row["lock_sha256"] == digest(files["package-lock.json"])
        and re.fullmatch("[a-f0-9]{64}", str(row["tree_sha256"]))
        and all(
            type(row[k]) is int and row[k] >= 0
            for k in ("installed", "required", "omitted_optional")
        )
        and row["required"] == n
        and row["installed"] >= n
        and row["installed"] + row["omitted_optional"] == len(pkgs) - 1,
        "npm 实装清单与快照不符",
    )
    return row


def attest(image, files, run, record, origin, *, staged=None, **details):
    """Recheck built and cached root installs before admitting any runner."""
    try:
        row = verify(image, files, run, staged=staged)
    except (ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired):
        reason = "npm 实装清单未能逐项匹配锁文件"
        record.append(dict(stack="js", source="blocked", image=image, reason=reason))
        raise ValueError(reason) from None
    record.append(
        dict(
            stack="js",
            source="npm-verified-root",
            image=image,
            origin=origin,
            ci_scripts="disabled",
            **({"archive_verifier_sha256": digest(ARCHIVE_VERIFIER.read_bytes())} if staged else {}),
            **details,
            **row,
        )
    )


def restore(*, record, when, files, key, provenance, run, lookup, build=None, directory_hint=None):
    """Only invoked for a verified EUSAGE diagnostic or an exact cached recovery."""
    tag, manifest = candidate(key, when, files)
    image = lookup(tag)
    origin = "cached"
    if not image:
        if build is None:
            return None
        directory, recipe, platform = build
        # Lifecycle scripts are intentionally disabled during online dependency assembly.
        # A native add-on that needs compilation is a separate build prerequisite.
        require(recipe.count(INSTALL + "\n") == 1, "未识别标准 npm ci 安装指令")
        recipe = recipe.replace(
            INSTALL + "\n", INSTALL + " --loglevel=error --before=" + when + "\n"
        )
        (Path(directory) / "Dockerfile").write_text(recipe)
        proc = subprocess.run(
            ["docker", "build", *platform, "--pull=false", "-t", tag, directory],
            capture_output=True,
            timeout=1500,
            check=False,
        )
        record.append(
            dict(
                stack="js",
                source="npm-time-attempt",
                manifest=manifest,
                diagnostic_sha256=digest(proc.stderr),
                exit_code=proc.returncode,
            )
        )
        require(proc.returncode == 0, "npm 按提交时间还原失败")
        image = lookup(tag)
        origin = "built"
    try:
        receipt = verify(image, files, run)
    except (ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        record.append(
            dict(
                stack="js",
                source="blocked",
                manifest=manifest,
                reason="npm 实装清单未能逐项匹配锁文件",
            )
        )
        raise ValueError("npm 实装清单未能逐项匹配锁文件") from exc
    record.append(
        dict(
            stack="js",
            source="npm-at-commit",
            **({"directory":directory_hint} if directory_hint else {}),
            manifest=manifest,
            image=image,
            origin=origin,
            files=list(files),
            lifecycle="disabled",
            committed_at=provenance["committed_at"],
            commit=provenance["commit"],
            before=when,
            **receipt,
        )
    )
    return image
