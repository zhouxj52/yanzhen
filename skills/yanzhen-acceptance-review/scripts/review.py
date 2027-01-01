"""Offline entry point for a VerifyAgent source report or fusion archive."""

import argparse
import hashlib
import json
import re
import runpy
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def inspect_input(path, expected):
    check(path.is_file(), "需要本地普通文件")
    digest = sha256(path)
    if expected is not None:
        check(re.fullmatch("[0-9a-fA-F]{64}", expected), "预期摘要应为 64 位十六进制数")
        check(digest == expected.lower(), "输入与独立提供的 SHA-256 不符")
    with path.open("rb") as stream:
        is_zip = stream.read(4) == b"PK\x03\x04"
    check(is_zip == zipfile.is_zipfile(path), "文件签名与归档结构不符")
    return is_zip, {"sha256": digest, "expected_digest_checked": expected is not None}


def review(
    initial,
    retest=None,
    source=None,
    retest_source=None,
    expected=None,
    retest_expected=None,
):
    check(retest or (retest_source is None and retest_expected is None), "缺少复验输入")
    inputs = {"initial": initial}
    if retest is not None:
        inputs["retest"] = retest
    snapshot = {"initial": source, "retest": retest_source}
    metadata = {}
    kinds = set()
    for key, path in inputs.items():
        is_zip, metadata[key] = inspect_input(
            path, expected if key == "initial" else retest_expected
        )
        kinds.add(is_zip)
    check(len(kinds) == 1, "初验和复验的文件格式不同")

    # Resolve implementations against this trusted Skill installation, not cwd
    # or an archive member, even when Python starts with -I -S.
    fusion = kinds.pop()
    result = {
        "verification": "consistent",
        "format": "fusion-v1" if fusion else "source-v2",
        "inputs": metadata,
    }
    if fusion:
        engine = runpy.run_path(str(HERE / "review_fusion.py"))
        for key, path in inputs.items():
            result[key] = engine["review"](path, snapshot[key])
            metadata[key]["snapshot_checked"] = "snapshot" in result[key]
            check(
                metadata[key]["snapshot_checked"] == (snapshot[key] is not None),
                "快照核验缺失",
            )
        if retest:
            result["changed"] = engine["compare"](result["initial"], result["retest"])
    else:
        check(not source and not retest_source, "源码 JSON 不支持快照参数")
        engine = runpy.run_path(str(HERE / "review_evidence.py"))
        original_plan, original_report, result["initial"] = engine["read_evidence"](
            initial
        )
        if retest:
            plan, report, result["retest"] = engine["read_evidence"](retest)
            result["comparison"] = engine["compare"](
                original_plan, original_report, plan, report
            )
    for key, path in inputs.items():
        check(sha256(path) == metadata[key]["sha256"], "复核期间文件发生变化")
    return result


def self_test():
    """Exercise both formats and a falsified verdict with recomputed local digest."""
    assets = HERE.parent / "assets"
    before = assets / "fixture-before.json"
    after = assets / "fixture-after.json"
    pair = review(before, after)
    check(
        pair["initial"]["decision"] == "fail"
        and pair["retest"]["decision"] == "pass"
        and pair["retest"]["challenge"]["state"] == "detected",
        "原始样例的接口判定或反例不符",
    )
    with tempfile.TemporaryDirectory() as directory:
        fake = Path(directory) / "changed.json"
        data = json.loads(before.read_text(encoding="utf-8"))
        data["report"].update(business="pass", decision="pass")
        data["report_sha256"] = hashlib.sha256(
            json.dumps(
                data["report"],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        fake.write_text(json.dumps(data), encoding="utf-8")
        try:
            review(fake)
        except ValueError as exc:
            if "Business verdict contradicts" not in str(exc):
                raise
        else:
            raise ValueError("未拒绝与原始观察相悖的结果")

        # A synthetic *pre-plan cancellation*, never a claimed project run.
        stop = Path(directory) / "cancelled.zip"
        state = {
            "id": "0" * 32,
            "status": "cancelled",
            "decision": "inconclusive",
            "integrity": False,
        }
        raw = json.dumps(state).encode()
        files = {
            "workflow.json": {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw),
            }
        }
        manifest = {
            "format_version": "fusion-v1",
            "id": state["id"],
            "digest": None,
            "files": files,
        }
        with zipfile.ZipFile(stop, "w") as archive:
            archive.writestr("workflow.json", raw)
            archive.writestr("manifest.json", json.dumps(manifest))
        checked = review(stop)["initial"]
        check(
            checked["decision"] == "inconclusive" and checked["verified"] is False,
            "不完整归档不应产生放行结论",
        )
    return {
        "self_test": "passed",
        "source_pair": [pair[k]["decision"] for k in ("initial", "retest")],
        "synthetic_cancelled_fusion": checked["decision"],
        "rehashed_false_verdict": "rejected",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("initial", nargs="?", type=Path)
    parser.add_argument("--retest", type=Path)
    parser.add_argument(
        "--source", type=Path, help="初验源码快照，仅用于包含材料清单或业务证据的自动验收 ZIP"
    )
    parser.add_argument(
        "--retest-source", type=Path, help="复验源码快照，适用范围同 --source"
    )
    parser.add_argument("--expect-sha256", help="从独立渠道取得的初验文件 SHA-256")
    parser.add_argument(
        "--expect-retest-sha256", help="从独立渠道取得的复验文件 SHA-256"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="运行本地样例与反例，无需仓库、网络或模型",
    )
    args = parser.parse_args()
    try:
        if args.self_test:
            check(
                all(v is None for k, v in vars(args).items() if k != "self_test"),
                "自检不接受其他参数",
            )
            result = self_test()
        else:
            check(args.initial is not None, "请提供验真初验导出文件")
            result = review(
                args.initial,
                args.retest,
                args.source,
                args.retest_source,
                args.expect_sha256,
                args.expect_retest_sha256,
            )
        print(json.dumps(result, indent=2))
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RuntimeError,
        StopIteration,
        IndexError,
        ArithmeticError,
        zipfile.BadZipFile,
        zlib.error,
        EOFError,
    ) as exc:
        print(
            json.dumps(
                {
                    "verification": "invalid",
                    "error": type(exc).__name__
                    if isinstance(exc, OSError)
                    else str(exc)[:200],
                }
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
