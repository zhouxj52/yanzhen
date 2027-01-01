"""Recover missing build-time tools inside offline, locked source-wheel stages.

Repository text, diagnostic fragments and model strings never become arguments.
Only a known tool from a failed isolated step unlocks an additional profile.
"""

from __future__ import annotations

import hashlib
import re

from packaging.utils import canonicalize_name

from .formats import require

TOOLS = {
    "setuptools-scm": "setuptools-scm==8.3.1",
    "hatchling": "hatchling==1.27.0",
    "poetry-core": "poetry-core==2.2.1",
    "flit-core": "flit-core==3.12.0",
    "hatch-vcs": "hatch-vcs==0.5.0",
    "cython": "Cython==3.1.4",
    "packaging": "packaging==25.0",
}


def missing(stderr, archives):
    """Attribute the error to one exact non-networked BuildKit log stream."""
    logs = stderr.decode(errors="replace").splitlines()
    indexes = {}
    for row in logs:
        match = re.match(
            r"^(#\d+) \[wheels [\d/ ]+\] RUN (?:--network=none )?python -m pip wheel "
            r"--no-index --no-build-isolation --no-deps --wheel-dir /tmp/built /tmp/([\w.+-]+\.tar\.gz)$",
            row.strip(),
        )
        if match:
            for item in archives:
                if item["source"] and item["file"] == match[2]:
                    indexes[match[1]] = item
    for row in logs:
        if not row or row.split(" ", 1)[0] not in indexes:
            continue
        match = re.search(
            r"(?:No matching distribution found for |No module named ['\"]|Cannot import ['\"])([A-Za-z0-9_-]+)(?=[\s.'\"<>=]|$)",
            row,
        )
        if match and (name := canonicalize_name(match[1])) in TOOLS:
            archive = indexes[row.split(" ", 1)[0]]
            return dict(tool=name, archive=archive["sha256"], package=archive["name"])


def options(sb):
    from .environments import _django_manifest

    attempts = sb.info.get("dependencies", [])
    choices = {}
    current = uv = None
    for event in attempts:
        if event.get("source") == "resolution":
            current, uv = event, None
        elif event.get("source") == "uv-direct":
            uv = event
        elif (
            event.get("source") == "blocked"
            and (diag := event.get("wheel_error"))
            and uv
            and current
        ):
            tool = diag["tool"]
            if tool not in TOOLS or tool in uv.get("build_tools", []):
                continue
            profile = current["profile"]
            manifest, folder, _ = _django_manifest(
                sb.root, runtime=profile == "runtime"
            )
            lock = folder / "uv.lock"
            if (
                event.get("requirement_sha256") != current["manifest_sha256"]
                or event.get("lock_sha256") != uv["lock_sha256"]
                or event.get("profile") != profile
                or not lock.is_file()
                or lock.is_symlink()
                or hashlib.sha256(lock.read_bytes()).hexdigest() != uv["lock_sha256"]
                or hashlib.sha256(manifest).hexdigest() != current["manifest_sha256"]
                or not any(
                    i["source"]
                    and i["sha256"] == diag["archive"]
                    and i["name"] == diag["package"]
                    for i in uv["archives"]
                )
            ):
                continue
            tools = sorted(set(uv.get("build_tools", [])) | {tool})
            key = (current["manifest_sha256"], tuple(tools))
            choices[key] = dict(
                kind="isolated_build_tools",
                profile=profile,
                manifest=key[0],
                failed_build=event["manifest"],
                diagnostic_sha256=event["diagnostic_sha256"],
                lock=uv["lock_sha256"],
                source=diag,
                tools=tools,
                versions=[TOOLS[v] for v in tools],
                network="none during build",
            )
    return list(choices.values())


def run(sb, option):
    from .environments import django_root, framework_image, launch, settings_module

    require(option in options(sb), "构建工具选项与声明不符")
    app = django_root(sb.root)
    image = framework_image(
        sb.root,
        "django",
        sb.info["dependencies"],
        runtime=option["profile"] == "runtime",
        build_tools=tuple(option["tools"]),
    )
    launch(sb, image, app.relative_to(sb.root).as_posix(), (None, settings_module(app)))
