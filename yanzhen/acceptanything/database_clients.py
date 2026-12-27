"""Optional database tools identified in the test suite, independent of the application."""

from __future__ import annotations

import hashlib
import re
import subprocess

from ..settings import ROOT
from ..verifyagent.schema import digest
from .formats import require

TOOLS = ("mysql", "mysqldump")


def declarations(root, driver):
    """Recognize executable discovery, not free-text mentions, package names or commands."""
    if driver != "mysql":
        return {}
    result = {}
    for tests in sorted(root.iterdir()):
        if tests.name.casefold() not in {"test", "tests"}:
            continue
        if (
            not tests.is_dir()
            or tests.is_symlink()
            or tests.resolve().parent != root.resolve()
        ):
            continue
        for path in sorted(tests.rglob("*.php")):
            if (
                not path.is_file()
                or path.is_symlink()
                or not path.resolve().is_relative_to(tests.resolve())
            ):
                continue
            data = path.read_bytes()
            text = data.decode("utf-8", errors="replace")
            if "ExecutableFinder" not in text:
                continue
            for match in re.finditer(
                r"\$(\w+)\s*=\s*new\s+(?:\\?Symfony\\Component\\Process\\)?ExecutableFinder(?:\s*\(\s*\))?\s*;",
                text,
            ):
                pattern = (
                    r"\$"
                    + re.escape(match[1])
                    + r"""\s*->\s*find\(\s*(['"])(mysql|mysqldump)\1\s*\)"""
                )
                if {m[1] for m in re.findall(pattern, text[match.end() :])} == set(
                    TOOLS
                ):
                    result[path.relative_to(root).as_posix()] = hashlib.sha256(
                        data
                    ).hexdigest()
                    break
    return result


def attach(sb, base, profile):
    """Return the original runner on an unavailable optional optimization. Do not retry failed tests."""
    from . import sandbox
    from .symfony_runtime import DATABASES

    records = sb.info["dependencies"]
    sb.project.pop("db_clients", None)
    try:
        inputs = declarations(sb.root, profile["database"])
    except (OSError, RuntimeError):
        return base
    if not inputs:
        return base
    provider = ":".join(DATABASES["mysql"])
    entry = {
        "source": "native-db-tools",
        "protocol": 1,
        "stack": "php",
        "state": "unavailable",
        "scope": "native-only",
        "provider": provider,
        "commands": list(TOOLS),
        "inputs": inputs,
        "base": base,
    }
    records.append(entry)
    try:
        layer = next(
            (
                r
                for r in reversed(records)
                if r.get("source") == "composer-lock"
                and r.get("state") == "installed"
                and r.get("image") == base
                and r.get("dev") is True
            ),
            {},
        )
        tag = layer.get("image_tag", "")
        require(
            re.fullmatch(r"yz-deps:composer-[0-9a-f]{20}", tag)
            and sandbox.local(tag) == base,
            "开发套件来源尚未核实",
        )
        client, origin = sandbox.obtain(provider, ["mirror.gcr.io/library/" + provider])
        recipe = (
            ROOT / "scripts" / "fusion-runner" / "Dockerfile.mysql-client"
        ).read_bytes()
        entry.update(database=client, recipe=hashlib.sha256(recipe).hexdigest())
        key = digest([base, client, entry["recipe"]])
        dest = "yz-deps:client-" + key[:20]
        entry.update(manifest=key)
        image = sandbox.local(dest)
        entry["cached"] = bool(image)
        if not image:
            build = subprocess.run(
                [
                    "docker",
                    "build",
                    "--pull=false",
                    "--network=none",
                    "--build-arg",
                    "CLIENT=" + origin,
                    "--build-arg",
                    "RUNNER=" + tag,
                    "-t",
                    dest,
                    "-",
                ],
                check=False,
                input=recipe,
                capture_output=True,
                timeout=120,
            )
            if build.returncode:
                entry["diagnostic_sha256"] = hashlib.sha256(build.stderr).hexdigest()
                raise ValueError("数据库客户端构建未完成")
            image = sandbox.local(dest)
        require(
            image and sandbox.local(tag) == base and sandbox.local(origin) == client,
            "数据库客户端或测试镜像已改变",
        )
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        entry.update(reason=type(exc).__name__)
        return base
    entry.update(image=image, state="ready")
    sb.project["db_clients"] = dict(entry)
    return image


def bind(project, runner, db):
    """A snapshot restore is meaningful only against the database that provided the tools."""
    tools = project.get("db_clients")
    if tools is None:
        return
    evidence = db["evidence"]
    require(
        evidence["scope"] == "native-only"
        and tools["source"] == "native-db-tools"
        and tools["state"] == "ready"
        and tools["commands"] == list(TOOLS)
        and tools["image"] == project["runners"][runner]
        and tools["database"] == evidence["image"]
        and evidence["provider"]
        in (tools["provider"], "mirror.gcr.io/library/" + tools["provider"]),
        "测试客户端或数据库版本与准备记录不一致",
    )
    evidence["clients"] = tools["manifest"]
