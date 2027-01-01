"""Conservative, non-verbatim symptoms from untrusted native suite output.

An observation is never a root cause, a product defect or a passing assertion.
Only typed HTTP status codes may supplement a label. No response bodies or URLs.
"""

import hashlib
import re

from ..verifyagent.projects import folder
from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor
from ..verifyagent.source_flow import read_snapshot

LABELS = {
    "resource": "运行资源不足，需复核执行环境",
    "missing_dependency": "报告提示缺少文件或依赖",
    "runner": "测试执行器报告依赖、资源或运行环境异常",
    "connection": "报告提示连接或域名解析异常",
    "url_validation": "报告包含外部地址校验失败",
    "null_offset": "读取空值的数组下标时出错",
    "response_status": "响应状态与预期不符",
    "array_not_empty": "期望空数组，实际有内容",
    "failed_identical": "值或类型与预期不一致",
    "failed_equal": "比较结果与预期不一致",
    "failed_null": "期望空值，实际有值",
    "session_errors": "会话出现未预期的校验错误",
    "missing_exception": "未出现预期异常",
    "assertion": "断言与预期不符",
    "exception": "报告记录了异常，原因待核实",
    "unclassified": "未取得可归类的失败说明",
}
RECLASSIFY = frozenset({"resource", "missing_dependency", "connection"})

# Never resolve a free-form path from a trace. Resolve only a manifest key.
FRAME = re.compile(
    r'(?m)^[ \t]*(?:at[ \t]+|File[ \t]+")?(?P<root>/tmp/project/)?(?:\./)?'
    r"(?P<path>[\w./-]+\.(?:php|py|[cm]?[jt]sx?|rb|java))"
    r'(?::|", line )(?P<line>[1-9][0-9]{0,8})(?=[:),\s]|$)'
)


def response_mismatch(item):
    """Keep two validated integers only when the runner states the pair twice."""
    if item["status"] != "failed" or item.get("raw_status", "failed") != "failed":
        return None
    text = item["detail"].replace("\r\n", "\n")
    name, suite = item["name"], item.get("suite") or ""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return None
    first, _, rest = text.partition("\n")
    if first == name or (
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\\]*", suite)
        and first in {suite + "::" + name, suite.replace(".", "\\") + "::" + name}
    ):
        text = rest
    prefix = "Expected response status code "
    if text.count(prefix) != 1 or text.count("Failed asserting that ") != 1:
        return None
    match = re.fullmatch(
        r"Expected response status code \[([1-5][0-9]{2})\] but received ([1-5][0-9]{2})\.?",
        text.partition("\n")[0],
    )
    if not match or match[1] == match[2]:
        return None
    supporting = re.findall(
        r"(?m)^Failed asserting that ([1-5][0-9]{2}) is identical to ([1-5][0-9]{2})\.$",
        text,
    )
    if supporting != [(match[2], match[1])]:
        return None
    return {"expected": int(match[1]), "received": int(match[2])}


def symptoms(item):
    message = item["detail"]
    name = item["name"]
    if message.startswith(name) and re.match(
        r"(?:\s|Failed asserting|Response status|Session has|[A-Za-z.]*?(?:Error|Exception):)",
        message[len(name) :],
    ):
        message = message[len(name) :].lstrip()
    first = message.partition("\n")[0]
    if (
        item.get("raw_status") == "failed"
        and item["status"] == "error"
        and message == "ExecutionEnvironmentError:"
    ):
        return "runner"
    # Never treat a quoted exception in an assertion or test value as runner failure.
    assertion = re.match(
        r"(?:assert |Failed asserting|AssertionError[: ]|expect\()", first
    )
    if not assertion and re.search(
        r"(?m)^(?:E\s+)?(?:RuntimeError: can't start new thread|OSError: \[Errno (?:12|24|28)\])",
        message,
    ):
        return "resource"
    # A dependency exception caught by a negative test must not mask the final assertion.
    if (
        re.search(
            r"(?m)^(?:E\s+)?(?:FileNotFoundError|ModuleNotFoundError|importlib\.metadata\.PackageNotFoundError|ImportError):",
            message,
        )
        and not assertion
    ):
        return "missing_dependency"
    if (
        re.search(
            r"(?m)^(?:E\s+)?(?:requests\.exceptions\.ConnectionError|httpx\.ConnectError|socket\.gaierror):",
            message,
        )
        and not assertion
    ):
        return "connection"
    if "must be a valid external URL" in message and first.startswith(
        (
            "Session has unexpected errors",
            "Failed asserting that two strings are equal.",
            "Response status message was not success",
        )
    ):
        return "url_validation"
    if first.startswith("ErrorException: Trying to access array offset on null"):
        return "null_offset"
    if first.startswith("Response status message was not success") or re.fullmatch(
        r"assert [1-5][0-9]{2} == [1-5][0-9]{2}", first
    ):
        return "response_status"
    if first.startswith("Failed asserting that "):
        if first.endswith("an array is empty."):
            return "array_not_empty"
        if " is identical to " in first or first.endswith(" are identical."):
            return "failed_identical"
        if first.endswith(" are equal.") or " is equal to " in first:
            return "failed_equal"
        if first.endswith(" is null."):
            return "failed_null"
        return "assertion"
    if first.startswith("Session has unexpected errors"):
        return "session_errors"
    if first.startswith("Failed: DID NOT RAISE"):
        return "missing_exception"
    if re.match(r"(?:assert |AssertionError[: ]|expect\()", first):
        return "assertion"
    if re.match(r"[\w.]*?(?:Error|Exception):", first):
        return "exception"
    return "unclassified"


def test_path(path):
    return (
        not path.startswith("/")
        and not set(path.split("/"))
        & {"", ".", "..", "vendor", "node_modules", "site-packages", ".venv"}
        and (
            set(path.lower().split("/")[:-1])
            & {"test", "tests", "spec", "specs", "__tests__"}
            or re.search(
                r"(?i)(?:^|/)test_[^/]+\.py$|(?:Test\.php|(?:\.test|\.spec)\.[jt]sx?)$",
                path,
            )
        )
    )


def test_frame(text, cwd, manifest, root, cache, redactor):
    for m in FRAME.finditer(text):
        name = m["path"]
        if not test_path(name):
            continue
        candidates = (
            {name} if m["root"] or cwd in ("", ".") else {name, cwd + "/" + name}
        )
        keys = [k for k in candidates if k in manifest and test_path(k)]
        if len(keys) != 1 or redactor(keys[0]) != keys[0]:
            continue
        key = keys[0]
        if key not in cache:
            cache[key] = None
            try:
                path = (root / key).resolve()
                if not path.is_relative_to(root) or not path.is_file():
                    continue
                raw = path.read_bytes()
                h = hashlib.sha256(raw).hexdigest()
                if h == manifest[key]["sha256"]:
                    cache[key] = (h, len(raw.splitlines()))
            except (OSError, RuntimeError, ValueError, KeyError):
                continue
        info = cache[key]
        if info and int(m["line"]) <= info[1]:
            return {"path": key, "line": int(m["line"]), "sha256": info[0]}
    return None


def snapshot(project):
    try:
        entry, manifest = read_snapshot(project["id"])
        if entry["source_sha256"] == project["source_sha256"]:
            return manifest, (folder(project["id"]) / "source").resolve()
    except (OSError, KeyError, ValueError, RuntimeError):
        pass
    return {}, None


def distill(report, project, cwd, external):
    redactor = Redactor()
    tests = report["tests"]
    excluded = []
    retained = []
    cache = {}
    manifest, root = (
        snapshot(project)
        if any(t["status"] in {"failed", "error"} for t in tests)
        else ({}, None)
    )
    report["diagnostic_version"] = 1
    for item in tests:
        skip = re.fullmatch(
            r"([A-Z][A-Z0-9_]*) not set", item["detail"].partition("\n")[0]
        )
        if item["status"] in {"failed", "error"}:
            pair = response_mismatch(item) if report.get("format") == "junit" else None
            code = "response_status" if pair else symptoms(item)
            output = (
                item.get("output_sha256")
                or hashlib.sha256(item["detail"].encode()).hexdigest()
            )
            location = test_frame(item["detail"], cwd, manifest, root, cache, redactor)
            receipt = {
                "code": code,
                "location": location,
                "original": item.get("raw_status", item["status"]),
            }
            if item["status"] == "failed" and code in RECLASSIFY:
                item.update(status="error", raw_status="failed")
                if code == "connection":
                    item["classification"] = "dependency_unavailable"
            label = LABELS[code]
            if pair:
                report["diagnostic_version"] = 2
                receipt["http"] = pair
                label = f"测试报告预期 HTTP {pair['expected']}，实际返回 {pair['received']}"
            item.update(output_sha256=output, detail=label, diagnostic=receipt)
            item["diagnostic_sha256"] = digest(
                [
                    project["source_sha256"],
                    cwd,
                    report["junit_sha256"],
                    item["id"],
                    item["status"],
                    output,
                    receipt,
                ]
            )
        else:
            item["detail"] = (
                "pytest 标记为预期失败（XFAIL）"
                if item.get("expected_failure")
                else redactor(skip[0])
                if skip and skip[1] in external
                else ""
            )
        item["name"] = redactor(item["name"])[:220]
        item["suite"] = redactor(item["suite"])[:160]
        if item["status"] == "skipped" and skip and skip[1] in external:
            excluded.append(item)
        else:
            retained.append(item)
    report.update(tests=retained, excluded=excluded)
    return retained
