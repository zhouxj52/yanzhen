"""Diagnose unavailable JS commands without counting supplemental tools as native.

Do not run host npm on project input. The single platform-owned public lock
is validated before npm sees it. All project code still runs in the offline
test container. An unsupported combination stays blocked, with its reason.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from ..settings import ROOT
from .formats import require

LOCK_SHA = "718002391a71cb7eb2c29041dff121454adac5dbf863b6e30e7b7b57eaab7f6c"
TOOLS = ROOT / "scripts/fusion-runner/jest-27"
TOOLS_REL = "/tmp/yz-test-tools"
VERSIONS = {"babel-jest": "27.5.1", "vue": "2.7.16", "vue-template-compiler": "2.7.16"}
PACKAGES = (
    "jest",
    "vitest",
    "mocha",
    "tap",
    "vue-jest",
    "babel-jest",
    "jest-transform-stub",
    "vue",
    "vue-template-compiler",
)


class Unavailable(ValueError):
    def __init__(self, row):
        self.evidence = row
        detail = "、".join(row["unresolved"])
        extra = row.get("diagnostic") or {}
        suffix = ""
        if extra.get("assertions") is not None:
            n = len(extra["assertions"])
            suffix = f"。另用独立工具记录 {n} 条断言，仅供诊断"
            if extra.get("warnings"):
                suffix += "，含运行警告"
        super().__init__(
            f"锁定依赖中缺少可执行的 {row['tool']}，原生测试未启动"
            + (f"。未解析模块 {detail}" if detail else "")
            + suffix
        )


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def install(folder):
    """Optional tooling. No user config, custom registry, lifecycle or local refs."""
    lock = (TOOLS / "package-lock.json").read_bytes()
    require(digest(lock) == LOCK_SHA, "诊断工具锁文件已变化")
    records = json.loads(lock)["packages"]
    for path, row in records.items():
        if not path:
            continue
        require(
            re.fullmatch(
                r"https://registry\.npmjs\.org/(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+/-/[a-z0-9_.-]+\.tgz",
                row["resolved"],
            )
            and re.fullmatch(r"sha512-[a-zA-Z0-9+/]{86}==", row["integrity"])
            and not row.get("link"),
            "诊断工具依赖未锁定",
        )
    (folder / "package-lock.json").write_bytes(lock)
    (folder / "package.json").write_text(json.dumps({**records[""], "private": True}))
    command = [
        "npm",
        "ci",
        "--omit=optional",
        "--ignore-scripts",
        "--no-fund",
        "--no-audit",
        "--prefer-offline",
        "--fetch-retries=1",
        "--registry=https://registry.npmjs.org",
        "--userconfig=/dev/null",
    ]
    result = subprocess.run(
        command,
        check=False,
        cwd=folder,
        timeout=150,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(folder),
            "npm_config_cache": str(Path.home() / ".npm"),
            "npm_config_globalconfig": str(folder / ".empty-config"),
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    require(result.returncode == 0, "平台诊断工具不可用")
    modules = folder / "node_modules"
    require(
        modules.is_dir()
        and not modules.is_symlink()
        and all(
            not p.is_symlink() or p.resolve().is_relative_to(modules.resolve())
            for p in modules.rglob("*")
        ),
        "诊断工具路径无效",
    )
    return modules


def compatible(row, manifest):
    """The adapter major must be grounded in the target's installed dependencies."""
    versions = row["versions"]
    declared = {
        **manifest.get("dependencies", {}),
        **manifest.get("devDependencies", {}),
    }
    if row["tool"] != "jest" or "jest" in declared or "jest" in versions:
        return False
    if not re.fullmatch(
        r"jest(?: --runInBand)?", manifest.get("scripts", {}).get("test", "")
    ):
        return False
    if (
        "babel-jest" not in declared
        or versions.get("babel-jest") != VERSIONS["babel-jest"]
    ):
        return False
    # Do not load the platform's Vue 2 transformer into incompatible projects.
    if "vue" in declared or "vue" in versions:
        if not all(versions.get(key) == value for key, value in VERSIONS.items()):
            return False
    return True


def assist(container, common, base, run):
    from .native import jest_report

    with tempfile.TemporaryDirectory(prefix="yz-jest-") as d:
        tools = install(Path(d))
        run("exec", container, "mkdir", TOOLS_REL)
        run("cp", str(tools), container + ":" + TOOLS_REL + "/", timeout=120)
    path = TOOLS_REL + "/node_modules"
    tokens = (
        "node",
        path + "/jest/bin/jest.js",
        "--runInBand",
        "--json",
        "--outputFile=/tmp/yz-assist.json",
    )
    process = run(
        "exec",
        "-e",
        "NODE_PATH=" + base + "/node_modules:" + path,
        *common[1:],
        "sh",
        "-c",
        '"$@" > /tmp/yz-assist.log 2>&1',
        "diagnostic",
        *tokens,
        check=False,
        timeout=275,
    )
    logs = run(
        "exec", container, "head", "-c", "65536", "/tmp/yz-assist.log", capture=True
    ).stdout
    result = run(
        "exec",
        container,
        "sh",
        "-ec",
        "test -f /tmp/yz-assist.json && test ! -L /tmp/yz-assist.json && cat /tmp/yz-assist.json",
        check=False,
        capture=True,
    )
    receipt = dict(
        protocol="assisted-jest/v1",
        tool_lock=LOCK_SHA,
        command=list(tokens),
        exit_code=process.returncode,
        log_prefix_sha256=digest(logs),
        warnings=[
            label
            for pattern, label in [
                (rb"\[Vue warn\]|Unknown custom element", "component"),
                (rb"console\.error", "console_error"),
                (rb"DeprecationWarning", "deprecated"),
            ]
            if re.search(pattern, logs)
        ],
        gate_eligible=False,
        state="no_report",
    )
    if result.returncode or not result.stdout:
        return receipt
    parsed = jest_report(result.stdout)
    assertions = [
        dict(
            key=digest((str(i) + "\n" + a["suite"] + "\n" + a["name"]).encode()),
            status=a["status"],
        )
        for i, a in enumerate(parsed["tests"])
    ]
    return dict(
        **{**receipt, "state": "recorded"},
        assertions=assertions,
        report_sha256=digest(result.stdout),
        suites=parsed["jest_suites"],
    )


def check(
    tool, binary, base, container, common, folder, image, run, *, supplemental=False
):
    """Differentiate a missing command from a suite failure. Never execute an install hint."""
    if not run(*common, "test", "-x", binary, check=False).returncode:
        return
    row = dict(
        protocol="js-runner/v1",
        tool=tool,
        image=image,
        scope="native-only",
        status="missing_executable",
        versions={},
        unresolved=[],
        inputs={},
    )
    try:
        for filename in (
            "package.json",
            "yarn.lock",
            "package-lock.json",
            "pnpm-lock.yaml",
            "jest.config.js",
            "jest.config.cjs",
        ):
            file = folder / filename
            if file.is_file() and not file.is_symlink():
                row["inputs"][filename] = digest(file.read_bytes())
        # Read the installed package data, not a config file or a target-defined probe.
        program = """const fs=require('fs'), result={};
          for (const name of process.argv.slice(1)) {
            try{const item=JSON.parse(fs.readFileSync('node_modules/'+name+'/package.json','utf8'));
              if(item.name===name) result[name]=item.version;}catch(e){}
          }process.stdout.write(JSON.stringify(result));"""
        version_result = run(*common, "node", "-e", program, *PACKAGES, capture=True)
        versions = json.loads(version_result.stdout)
        row["versions"] = {
            k: v
            for k, v in versions.items()
            if k in PACKAGES
            and isinstance(v, str)
            and re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?", v)
        }
        requested = [tool]
        if tool == "jest":
            for name in ("jest.config.js", "jest.config.cjs"):
                if name not in row["inputs"]:
                    continue
                text = (folder / name).read_text(errors="replace")
                for key in ("vue-jest", "babel-jest", "jest-transform-stub"):
                    if re.search(
                        r"""(?m)^\s*['"][^'"\n]+['"]\s*:\s*['"]"""
                        + key
                        + r"""['"]\s*,?\s*$""",
                        text,
                    ):
                        requested.append(key)
        row["unresolved"] = sorted(set(requested) - set(row["versions"]))
        if supplemental and compatible(
            row, json.loads((folder / "package.json").read_bytes())
        ):
            row["diagnostic"] = assist(container, common, base, run)
    except (
        OSError,
        ValueError,
        TypeError,
        subprocess.SubprocessError,
        KeyError,
        AttributeError,
        IndexError,
        RecursionError,
    ) as exc:
        row["probe_failure"] = type(exc).__name__
    raise Unavailable(row)
