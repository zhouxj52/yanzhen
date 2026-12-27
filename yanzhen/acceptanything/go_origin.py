"""Bind a missing application origin to the lease issued to this isolated job."""

from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path

from .formats import require

PUBLIC = r"(?:(?:service|server|app|http|web)\.)?(?:public_?url|site_?url|app_?url|base_?url)"
MISSING = re.compile(
    rf"(?i)(?<![\w.])({PUBLIC})\s+(?:is required|(?:must|needs to) be (?:configured|set)|cannot be empty)\b"
)
VARIABLE = re.compile(
    r"[A-Z][A-Z0-9_]*_(?:PUBLIC_?URL|SITE_?URL|APP_?URL|BASE_?URL)|PUBLIC_?URL|SITE_?URL|APP_?URL|BASE_?URL"
)


def declarations(module):
    """Follow literal Viper prefix/replacer or Go's own getenv. No source evaluation."""
    found = {}
    for p in sorted(module.rglob("*.go")):
        rel = p.relative_to(module)
        if (
            p.name.endswith("_test.go")
            or p.is_symlink()
            or not p.is_file()
            or {
                "vendor",
                "node_modules",
                ".git",
                "testdata",
                "examples",
                "dist",
            }.intersection(rel.parts)
            or not re.fullmatch(r"[\w./-]+", rel.as_posix())
            or not p.resolve().is_relative_to(module.resolve())
        ):
            continue
        raw = p.read_bytes()
        body = raw.decode(errors="replace")
        if not MISSING.search(body):
            continue
        prefix = re.findall(
            r'(?m)^\s*viper\.SetEnvPrefix\("([A-Za-z][A-Za-z0-9_]*)"\)\s*$', body
        )
        methods = re.findall(r"(?m)^\s*viper\.SetEnvKeyReplacer\((.+)\)\s*$", body)
        for match in MISSING.finditer(body):
            key = match[1].lower()
            names = set()
            if (
                len(prefix) == 1
                and methods
                and len(methods) == 1
                and re.fullmatch(r'strings\.NewReplacer\("\.",\s*"_"\)', methods[0])
                and re.search(r"(?m)^\s*viper\.AutomaticEnv\(\)\s*$", body)
                and re.search(r'["\x60]' + re.escape(key) + r'["\x60]', body)
            ):
                names.add(("viper", (prefix[0] + "_" + key.replace(".", "_")).upper()))
            if "." not in key:
                raw_vars = re.findall(
                    r'\bos\.(?:Getenv|LookupEnv)\("([A-Z_][A-Z0-9_]*)"\)', body
                )
                names.update(("getenv", s) for s in raw_vars if s == key.upper())
            for provider, variable in names:
                if VARIABLE.fullmatch(variable):
                    item = dict(
                        provider=provider,
                        key=key,
                        variable=variable,
                        source=rel.as_posix(),
                        sha256=hashlib.sha256(raw).hexdigest(),
                        destination="loopback_gateway",
                        parity="unverified",
                    )
                    found.setdefault(key, []).append(item)
    return [
        rows[0] for rows in found.values() if len({r["variable"] for r in rows}) == 1
    ]


def discovery(sb, module):
    hints = sb.info.get("missing_origins")
    if not hints:
        return
    viable = [r for r in declarations(module) if r["key"] in hints]
    return viable[0] if len(viable) == 1 else None


class Origin:
    def render(self, secret, port, external):
        require(type(external) is int and 0 < external < 65536, "本机网关端口尚未分配")
        return f"http://127.0.0.1:{external}/\n"


def bind(sb, trial, module, env, mounts):
    selection = trial["gateway_origin"]
    require(
        selection == discovery(sb, module) and sb.pending_overlay is None,
        "服务地址和部署声明不一致",
    )
    name = selection["variable"]
    require(VARIABLE.fullmatch(name) and name not in env, "网关变量取值冲突")
    dest = Path(tempfile.mkdtemp(dir=sb.root.parent))
    dest.chmod(0o755)
    mounts.extend(
        ["--mount", f"type=bind,source={dest},target=/run/yz-origin,readonly"]
    )
    sb.pending_overlay = (Origin(), dest, trial["port"])
    sb.info["gateway_origin"] = dict(selection, state="waiting")
    env["YZ_PUBLIC_VAR"] = name
    return (
        "for i in $(seq 1 300); do test -f /run/yz-origin/settings && break; sleep 0.2; done; "
        "test -s /run/yz-origin/settings || exit 1; "
        'export "$YZ_PUBLIC_VAR=$(cat /run/yz-origin/settings)" || exit 1; unset YZ_PUBLIC_VAR; '
    )
