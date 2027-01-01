"""Submit an authorized repository job or inspect its evidence, using Python 3.10+."""

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path


def check(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "重复 JSON 键")
    return obj


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def identifier(value):
    check(
        isinstance(value, str) and re.fullmatch("[a-f0-9]{32}", value), "任务 ID 无效"
    )
    return value


def checksum(stream):
    sha = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        sha.update(chunk)
    return sha.hexdigest()


@contextmanager
def request(port, path="", payload=None):
    check(0 < port < 65536, "端口无效")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        method = "GET" if payload is None else "POST"
        body = None if payload is None else json.dumps(payload).encode()
        conn.request(
            method,
            "/api/fusion/jobs" + path,
            body=body,
            headers={
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
            },
        )
        response = conn.getresponse()
        check(
            response.status == (200 if payload is None else 202),
            f"{method} HTTP {response.status}",
        )
        yield response
    finally:
        conn.close()


def submit(args):
    check(args.authorized, "尚未授权仓库导入、隔离执行及模型调用")
    repo = args.repository
    segment = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
    check(
        len(repo) <= 2048
        and re.fullmatch(
            rf"https://(?:github\.com/{segment}/{segment}|gitlab\.com/{segment}(?:/{segment})+)/?",
            repo,
        ),
        "需要不含凭据的 GitHub 或 GitLab HTTPS 仓库根地址",
    )
    if args.commit is not None:
        check(re.fullmatch("[a-fA-F0-9]{40}", args.commit), "请提供完整提交 SHA")
    brief = args.brief_file.read_text(encoding="utf-8") if args.brief_file else ""
    check(not args.scope_confirmed or brief.strip(), "确认验收范围时必须提供独立要求")
    payload = {
        "repository": repo,
        "ref_kind": "commit" if args.commit else "branch",
        "ref": args.commit or args.branch,
        "authorized": True,
        "mode": "cloud",
        "brief": brief,
        "scope_confirmed": args.scope_confirmed,
    }
    # Submissions have no idempotency key. Never replay on timeout or invalid response.
    with request(args.port, payload=payload) as response:
        job = identifier(parse(response.read())["id"])
    return {"id": job, "submission": "accepted", "project_decision": "inconclusive"}


def enum(value, values, default="other"):
    return value if value in values else default


def summary(s):
    # Archive data is untrusted. Keep only protocol names, never free-form
    # labels, log messages, proposed actions, URLs or role names.
    plan = s.get("plan") or {}
    ledger = s.get("acceptance") or {}
    counts = Counter()
    for key, n in ledger.get("counts", {}).items():
        check(type(n) is int and n >= 0, "必验项计数无效")
        counts[
            enum(key, ("pass", "fail", "blocked", "conflict", "review", "unmapped"))
        ] += n
    required = ledger.get("required")
    check(required is None or type(required) is int and required >= 0, "必验项总数无效")
    native = Counter(
        enum(test.get("status"), ("passed", "failed", "skipped", "error"))
        for task in s.get("native", [])
        for test in (task.get("report") or {}).get("tests", [])
    )
    kinds = (
        "coverage",
        "generation",
        "environment",
        "planning",
        "authority",
        "basis",
        "clarification",
        "execution",
        "observation",
        "obligation",
    )
    stages = ("intake", "design", "confirm", "native", "business", "verify", "gate")
    decisions = ("allow", "reject", "inconclusive")
    commit = ((plan.get("project") or {}).get("provenance") or {}).get("commit")
    sha = s.get("sha256")
    status = enum(
        s["status"],
        ("running", "review", "completed", "blocked", "interrupted", "cancelled"),
    )
    return {
        "id": identifier(s["id"]),
        "status": status,
        "sha256": sha
        if isinstance(sha, str) and re.fullmatch("[a-f0-9]{64}", sha)
        else None,
        "commit": commit
        if isinstance(commit, str) and re.fullmatch("[a-f0-9]{40}", commit)
        else None,
        "decision": enum(s.get("decision"), decisions, "inconclusive"),
        "project_decision": enum(s.get("project_decision"), decisions, "inconclusive"),
        "scope_confirmed": (s.get("input") or {}).get("scope_confirmed") is True,
        "required": required,
        "counts": dict(counts),
        "complete": ledger.get("complete") is True,
        "native": dict(native),
        "stages": [
            {
                "name": enum(row.get("name"), stages),
                "status": enum(
                    row.get("status"),
                    ("running", "completed", "failed", "skipped", "blocked"),
                ),
            }
            for row in s.get("stages", [])
        ],
        "gaps": dict(
            Counter(enum(row.get("kind"), kinds) for row in s.get("gaps", []))
        ),
        "pending_review": status == "review"
        or s.get("pending") is not None
        and s.get("pending") is not False
        or s.get("pending_review", False) is not False,
    }


def status(args):
    with request(args.port, "/" + identifier(args.job)) as response:
        result = summary(parse(response.read()))
    check(result["id"] == args.job, "返回任务与请求不一致")
    return result


def inspect(path, expected=None):
    with path.open("rb") as stream:
        sha = checksum(stream)
        check(expected is None or expected == sha, "归档 SHA-256 不匹配")
        with zipfile.ZipFile(stream) as archive:
            manifest = parse(archive.read("manifest.json"))
            names = archive.namelist()
            files = manifest["files"]
            check(
                manifest["format_version"] == "fusion-v1"
                and len(names) == len(files) + 1
                and set(names) == {*files, "manifest.json"}
                and "manifest.json" not in files,
                "归档目录与清单不符",
            )
            for name, info in files.items():
                with archive.open(name) as src:
                    check(
                        info
                        == {
                            "size": archive.getinfo(name).file_size,
                            "sha256": checksum(src),
                        },
                        "归档文件校验失败",
                    )
            state = parse(archive.read("workflow.json"))
    check(
        state["id"] == manifest["id"] and state.get("digest") == manifest.get("digest"),
        "清单与工作流不匹配",
    )
    if state.get("plan") is not None:
        encoded = json.dumps(
            state["plan"], sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode()
        check(hashlib.sha256(encoded).hexdigest() == state["digest"], "方案摘要不匹配")
    approval = state.get("approval") or {}
    plan_checked = (
        isinstance(state.get("plan"), dict)
        and bool(state["plan"])
        and approval.get("approved") is True
        and approval.get("digest") == state["digest"]
    )
    return dict(
        summary(state),
        plan_checked=plan_checked,
        sha256=sha,
        manifest_checked=True,
        expected_digest_checked=expected is not None,
    )


def download(args):
    record = status(args)
    expected = record["sha256"]
    check(
        isinstance(expected, str) and re.fullmatch("[a-f0-9]{64}", expected),
        "暂无封存证据",
    )
    # Publish only after verification. A concurrent download cannot overwrite a prior artifact.
    with tempfile.TemporaryDirectory(dir=args.output.parent) as directory:
        temporary = Path(directory) / "evidence.zip"
        with request(args.port, "/" + args.job + "/archive") as response:
            check(
                response.getheader("X-Content-SHA256") == expected,
                "响应与任务摘要不一致",
            )
            # Windows cannot reopen a delete-on-close NamedTemporaryFile.
            with temporary.open("xb") as tmp:
                shutil.copyfileobj(response, tmp)
        result = inspect(temporary, expected)
        for key in ("id", "status", "decision", "project_decision", "commit"):
            check(result[key] == record[key], "证据与任务不一致")
        os.link(temporary, args.output)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", type=int, default=8767)
    actions = parser.add_subparsers(dest="command", required=True)
    start = actions.add_parser("submit", allow_abbrev=False)
    start.add_argument("repository")
    ref = start.add_mutually_exclusive_group()
    ref.add_argument("--commit")
    ref.add_argument("--branch", default="")
    start.add_argument("--brief-file", type=Path)
    start.add_argument("--scope-confirmed", action="store_true")
    start.add_argument("--authorized", action="store_true")
    actions.add_parser("status").add_argument("job")
    fetch = actions.add_parser("download")
    fetch.add_argument("job")
    fetch.add_argument("output", type=Path)
    offline = actions.add_parser("inspect")
    offline.add_argument("archive", type=Path)
    offline.add_argument("--sha256")
    args = parser.parse_args()
    try:
        result = {
            "submit": submit,
            "status": status,
            "download": download,
            "inspect": lambda a: inspect(a.archive, a.sha256),
        }[args.command](args)
    except (
        OSError,
        ValueError,
        AttributeError,
        KeyError,
        TypeError,
        RuntimeError,
        http.client.HTTPException,
        zipfile.BadZipFile,
        EOFError,
    ) as error:
        reason = str(error) if type(error) is ValueError else type(error).__name__
        print(
            json.dumps(
                {
                    "error": reason,
                    "project_decision": "inconclusive",
                    "do_not_retry_submission": args.command == "submit",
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
