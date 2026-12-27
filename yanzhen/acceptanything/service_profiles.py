"""Offer ambiguous Go entry points and declared ports for isolated HTTP trials."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
import subprocess
import tempfile

from ..verifyagent.schema import digest
from .formats import require
from .runtime import (
    container_recipes,
    final_stage,
    go_container_root,
    go_program,
    port_hints,
)
from .sandbox import local, read, safe_path


def declarations(module, origin, ports):
    recipes = container_recipes(origin)
    lines = [line for path in recipes for line in final_stage(path)]
    docs = [
        read(p) for p in module.glob("README*") if p.is_file() and not p.is_symlink()
    ]
    http = sorted(
        p
        for p in ports
        if any(
            re.search(r"(?i)https?://[\w.\[\]-]+:" + str(p) + r"(?!\d)", text)
            for text in docs
        )
    )
    tools = set()
    for line in lines:
        # Translate only named system packages. No command, argument or URL is replayed.
        if re.search(r"(?i)\b(?:apk\s+add|apt(?:-get)?\s+install)\b", line):
            tools.update(
                set(line.split())
                & {"ffmpeg", "tzdata", "imagemagick", "sqlite", "git", "bash"}
            )
    cgo = any(re.search(r"\bCGO_ENABLED=1\b", read(f)) for f in recipes)
    cgo |= bool(
        re.search(
            r"(?m)^\s*(?:require\s+)?github\.com/mattn/go-sqlite3\s+v[^\s]+\s*$",
            read(module / "go.mod"),
        )
    )
    if cgo:
        tools.update({"gcc", "musl-dev"})
    return dict(
        ports=ports,
        http_examples=http,
        cgo=cgo,
        tools=sorted(tools),
        recipes=[digest(read(f)) for f in recipes],
    )


def choices(sb):
    image = sb.project.get("runners", {}).get("go-test")
    if not image or not sb.networks:
        return []
    rel = sb.project.get("workdirs", {}).get("go-test", ".")
    module = safe_path(sb.root, rel)
    if not all(
        (module / name).is_file() and not (module / name).is_symlink()
        for name in ("go.mod", "go.sum")
    ):
        return []
    entries = [
        p
        for p in (module, module / "cmd", *sorted(module.glob("cmd/*")))
        if not p.is_symlink()
        and go_program(p)
        and p.resolve().is_relative_to(module.resolve())
        and re.fullmatch(r"[\w./-]+", p.relative_to(module).as_posix())
    ]
    origin = go_container_root(sb.root, module, entries)
    ports = port_hints(origin)
    details = declarations(module, origin, ports)
    from .go_origin import discovery
    address = discovery(sb, module)
    if (
        not ports
        or not entries
        or not (len(entries) * len(ports) > 1 or details["tools"] or address)
    ):
        return []
    # Keep a stable parent across retries, including a failed launch after compilation.
    previous = next(
        (
            x
            for x in reversed(sb.info["dependencies"])
            if x.get("source") == "service_toolchain" and x.get("image") == image
        ),
        None,
    )
    base = previous["base"] if previous else image
    return [
        dict(
            kind="declared_listener",
            module=rel,
            entry=p.relative_to(module).as_posix(),
            port=port,
            base=base,
            declarations=details,
            **({"gateway_origin": address} if address else {}),
            manifest=digest([read(module / name) for name in ("go.mod", "go.sum")]),
        )
        for port in sorted(ports, key=lambda x: x not in details["http_examples"])
        for p in entries
    ]


def toolchain(base, details, records):
    """Build a platform image over a verified local Go cache, without source context."""
    tools = details["tools"]
    if not tools:
        return base
    require(
        set(tools)
        <= {
            "gcc",
            "musl-dev",
            "ffmpeg",
            "tzdata",
            "imagemagick",
            "sqlite",
            "git",
            "bash",
        },
        "未验证的系统工具",
    )
    layer = next(
        (
            r
            for r in reversed(records)
            if r.get("image") == base
            and r.get("stack") in {"go", "terminal"}
            and r.get("manifest")
        ),
        None,
    )
    require(layer, "缺少本轮依赖镜像来源")
    tag = "yz-deps:" + layer["stack"] + "-" + layer["manifest"][:12]
    require(local(tag) == base, "依赖镜像已改变")
    recipe = (
        f"FROM {tag}\nUSER root\nRUN apk add --no-cache "
        + " ".join(tools)
        + "\nENV CGO_ENABLED="
        + ("1" if details["cgo"] else "0")
        + "\nUSER 65534:65534\n"
    )
    key = digest([base, recipe])
    dest = "yz-deps:tools-" + key[:16]
    item = dict(
        stack="go",
        source="service_toolchain",
        base=base,
        manifest=key,
        packages=tools,
        cgo=details["cgo"],
        state="blocked",
    )
    records.append(item)
    image = local(dest)
    item["cached"] = bool(image)
    if not image:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text(recipe)
            build = subprocess.run(
                [
                    "docker",
                    "build",
                    "--pull=false",
                    "--progress=plain",
                    "-t",
                    dest,
                    tmp,
                ],
                capture_output=True,
                timeout=480,
            )
            item.update(
                exit=build.returncode,
                diagnostic_sha256=hashlib.sha256(build.stderr).hexdigest(),
            )
            if build.returncode:
                from .runtime import diagnostic

                item["reason"] = diagnostic(build.stderr)
                raise ValueError("声明的系统工具未准备好 " + item["reason"])
            image = local(dest)
    require(image and local(tag) == base, "未确认工具链镜像")
    item.update(image=image, state="ready")
    return image


def run(sb, option):
    require(option in choices(sb), "服务声明已改变")
    image = toolchain(option["base"], option["declarations"], sb.info["dependencies"])
    module = safe_path(sb.root, option["module"])
    sb.go("application", module, image, trial=option)
    sb.gateway()
    from .recovery import listener_evidence

    proof = listener_evidence(sb)
    require(
        proof and any(s in proof["scope"] for s in ("wildcard", "specific")),
        "网关可访问但未在应用容器中核实监听",
    )
    sb.info["listener_trial"] = dict(
        plan=digest(option), entry=option["entry"], listener=proof, image=image
    )
