"""Literal documentation checks. Never use a live schema to invent business claims."""

import re
from collections import defaultdict

from ..verifyagent.openapi_receipt import PATH, TOOL
from ..verifyagent.schema import digest
from .authored_sections import hidden_lines, paragraphs
from .discovery import request
from .exploration import _NON_PRODUCT, safe

_VERSION = re.compile(
    r"(?i)\bOpenAPI[ \t]+v?(3\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?)"
    r"(?![\w.+-]|\.[0-9])"
)
_UNCERTAIN = re.compile(
    r"(?i)\b(?:future|preview|examples?|planned|deprecated|unsupported|obsolete|proposed|"
    r"todo|draft|not|without|never|if|may|might|disabled|redirects?|instead|"
    r"auth(?:entication|orization)?|authenticated|login|secret|password|token|credentials?|"
    r"removed|previously|no longer|unavailable|requires?|private)\b|"
    r"示例|计划|不(?:能|支持|可|提供|再|允许)|草案|待实现|弃用|未实现|认证|登录|密钥|重定向|可能"
)
_LIVE = re.compile(
    r"(?i)\b(?:serves?|returns?|exposes?|provides?|available|accessible|retrieve[sd]?|"
    r"fetch(?:es)?|obtain(?:ed)?)\b|获取|返回|提供|访问"
)
_GET = re.compile(r"\bGET[ \t]+(/[^\s\x60)\]，。；]+)")


def _declarations(scope):
    found = defaultdict(dict)
    denied = set()
    for name, text in scope.docs.items():
        if not (
            name.lower().endswith((".md", ".mdx", ".txt"))
            and re.match(
                r"(?i)^(?:(?:docs?|documentation|specs?)/|(?:readme|api|spec|guide|requirements)\.)",
                name,
            )
            and not _NON_PRODUCT.search(name)
            and safe(name)
        ):
            continue
        hidden = hidden_lines(text)
        for line, title, quote in paragraphs(text, hidden):
            if "GET" not in quote:
                continue
            end = line + quote.count("\n")
            if any(n in hidden for n in range(line, end + 1)):
                continue
            links = [p.removesuffix(".") for p in _GET.findall(quote)]
            if len(links) != 1 or not PATH.fullmatch(links[0]):
                continue
            path = links[0]
            if _UNCERTAIN.search(title) or _UNCERTAIN.search(quote):
                denied.add(path)
                continue
            versions = _VERSION.findall(quote)
            if len(versions) > 1:
                denied.add(path)
            if not (
                len(versions) == 1
                and len(quote) <= 1200
                and len(versions[0]) <= 32
                and safe(quote)
                and not re.search(
                    r"://|(?m:^\s{4})|<[^>]*>|\b(?:POST|PUT|PATCH|DELETE|HEAD)\s+/",
                    quote,
                )
                and _LIVE.search(quote)
                and (
                    ("GET", path) in scope.routes or ("GET", path + ".") in scope.routes
                )
            ):
                continue
            found[path].setdefault(versions[0], (name, line, quote, end))
    for path, versions in found.items():
        if len(versions) != 1 or path in denied:
            scope.report["limits"].append(
                f"GET {path} 的规范版本或读取条件有冲突，保留待复核"
            )
            continue
        version, citation = next(iter(versions.items()))
        yield path, version, citation


def register(scope):
    for path, version, citation in _declarations(scope):
        steps = []
        probes = []
        field = "version" if version.count(".") == 2 else "series"
        for key, label in (("read", "读取"), ("repeat", "复读")):
            _, action = request(key, "GET", path)
            steps.append((label + " GET " + path, dict(action, value=TOOL)))
            checkpoint = key if key == "read" else None
            for pointer, expected in (("/status", 200), ("/body/" + field, version)):
                probes.append(
                    (
                        {"source_type": "response", "pointer": pointer},
                        expected,
                        checkpoint,
                    )
                )
        count = len(scope.report["cases"])
        scope.add(
            [citation],
            f"匿名读取并复读 GET {path}，核对 OpenAPI {version} 版本和基础文档结构",
            steps,
            probes,
            "仅验证规范入口。匿名可读与 HTTP 200 为测试前提，不覆盖规范所列业务，也不校验完整规范。",
            kind="openapi-description",
        )
        if len(scope.report["cases"]) != count + 1:
            continue
        case = scope.report["cases"][-1]
        case["description"] = {
            "protocol": TOOL,
            "path": path,
            "release": version,
            "source": digest(citation[2]),
        }
        for item in scope.report.get("obligations", []):
            if (
                item["origin"] in ("semantic", "repository")
                and item.get("path") == citation[0]
                and item.get("line") == citation[1]
                and item["text"] == citation[2]
            ):
                case["obligation"] = item["id"]
                break
