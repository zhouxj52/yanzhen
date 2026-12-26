"""Select a concrete package manager from a manifest or an unambiguous CI declaration."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

from .formats import require
from . import pnpm


def ci(root: Path):
    """Read setup inputs from the same job. Never execute a workflow or evaluate expressions."""
    folder = root / ".github/workflows"
    if not folder.is_dir() or not folder.resolve().is_relative_to(root.resolve()):
        return
    candidates = {}
    for file in sorted(folder.glob("*.y*ml")):
        if (
            not file.is_file()
            or file.is_symlink()
            or file.suffix not in {".yaml", ".yml"}
        ):
            continue
        raw = file.read_bytes()
        try:
            if any(
                isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
                for t in yaml.scan(raw, Loader=pnpm.Loader)
            ):
                continue
            spec = yaml.load(raw, Loader=pnpm.Loader)
        except (ValueError, yaml.YAMLError):
            continue
        if not isinstance(spec, dict) or not isinstance(spec.get("jobs"), dict):
            continue
        for job in spec["jobs"].values():
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                continue
            steps = [s for s in job["steps"] if isinstance(s, dict)]
            if not any(
                re.search(r"(?m)^\s*pnpm\s+(?:i|install)\b", str(s.get("run", "")))
                for s in steps
            ):
                continue

            def inputs(action, field):
                return {
                    str(s["with"][field])
                    for s in steps
                    if str(s.get("uses", "")).startswith(action + "@")
                    and isinstance(s.get("with"), dict)
                    and field in s["with"]
                }

            managers = inputs("pnpm/action-setup", "version")
            if not managers:
                continue
            nodes = inputs("actions/setup-node", "node-version")
            if len(managers) != 1 or len(nodes) > 1:
                return
            version = managers.pop()
            node = nodes.pop() if nodes else ""
            if not re.fullmatch(r"(?:20|22|24|26)(?:\.x)?|", node):
                return
            match = re.fullmatch(r"(\^?)(" + pnpm.VERSION + ")", version)
            if not match:
                return
            resolved = match[2]
            if match[1]:
                # Known, tested release. Record the distinction between constraint and actual version.
                available = {"12": "12.31.0"}.get(resolved.split(".")[0])
                if not available or tuple(map(int, available.split("."))) < tuple(
                    map(int, resolved.split("."))
                ):
                    return
                resolved = available
            candidates[(version, resolved, node)] = dict(
                source="ci-manager",
                stack="js",
                path=file.relative_to(root).as_posix(),
                sha256=hashlib.sha256(raw).hexdigest(),
                constraint=version,
                selected="pnpm@" + resolved,
                node=node,
            )
    if len(candidates) == 1:
        return next(iter(candidates.values()))


def selected(root, package):
    if package.get("packageManager") or (
        isinstance(package.get("devEngines"), dict)
        and package["devEngines"].get("packageManager")
    ):
        return pnpm.manager(package), None
    item = ci(root)
    require(item, "需要明确的 pnpm 版本")
    return item["selected"], item


def npm_pin(data):
    value = (
        data["engines"].get("npm") if isinstance(data.get("engines"), dict) else None
    )
    if not isinstance(value, str) or not re.fullmatch(r"(?:10|11|12)\.\d+\.\d+", value):
        return
    return "npm@" + value


def node_ci(root):
    """Use literal, unanimous CI versions only. No interpolation or reading outside the snapshot."""
    versions = set()
    paths = []
    for f in sorted((root / ".github/workflows").glob("*.y*ml")):
        if (
            not f.is_file()
            or f.is_symlink()
            or not f.resolve().is_relative_to(root.resolve())
        ):
            continue
        raw = f.read_bytes()
        matches = re.findall(
            rb"""(?im)^\s*node[-_]version:\s*['"]?(?:>=\s*)?(\d+)(?:\.x)?['"]?\s*(?:#.*)?$""",
            raw,
        )
        if matches:
            versions.update(x.decode() for x in matches)
            paths.append(
                dict(
                    path=f.relative_to(root).as_posix(),
                    sha256=hashlib.sha256(raw).hexdigest(),
                )
            )
    if len(versions) == 1 and versions <= {"20", "22", "24", "26"}:
        return dict(
            stack="js", source="ci-node", declarations=paths, selected=versions.pop()
        )
