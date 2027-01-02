"""Resolve an explicitly declared JS output consumed by a Go embed directive.

The service sees only a read-only bind of the isolated build. The checkout
and the inputs used by independent native checks remain unchanged.
"""

import hashlib
import json
import re
from pathlib import Path

from .formats import require


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def choices(root, backend, project):
    # macOS exposes /var and /private/var for the same temporary workspace.
    root = root.resolve()
    backend = backend.resolve()
    if not backend.is_relative_to(root):
        return
    for runner, rel in project.get("workdirs", {}).items():
        if not runner.startswith("npm-build") or not project["runners"].get(runner):
            continue
        work = root / rel
        package = work / "package.json"
        if (
            not package.is_file()
            or package.is_symlink()
            or not work.resolve().is_relative_to(root.resolve())
        ):
            continue
        try:
            scripts = json.loads(package.read_bytes()).get("scripts", {})
        except (ValueError, AttributeError, OSError):
            continue
        if not isinstance(scripts, dict):
            continue
        for key, text in scripts.items():
            if not re.fullmatch(r"[a-zA-Z][\w:-]*", key) or not isinstance(text, str):
                continue
            m = re.fullmatch(
                r"\s*vite\s+build\s+(?:(?:--emptyOutDir|--mode(?:=|\s+)[a-zA-Z0-9_-]+)\s+)*--outDir(?:=|\s+)([\w./-]+)(?:\s+--emptyOutDir)?\s*",
                text,
            )
            if not m or m[1].startswith("/"):
                continue
            dest = (work / m[1]).resolve()
            if (
                not dest.is_relative_to(backend.resolve())
                or dest == backend.resolve()
                or dest.name not in ("dist", "build")
            ):
                continue
            folder = dest.relative_to(root.resolve()).as_posix()
            if not re.fullmatch(r"[\w-]+(?:/[\w-]+)*", folder) or not dest.is_dir():
                continue
            for source in sorted(dest.parent.glob("*.go")):
                if (
                    source.is_symlink()
                    or source.name.startswith(("_", "."))
                    or source.name.endswith("_test.go")
                ):
                    continue
                body = source.read_text(errors="replace")
                if re.search(r"(?m)^//(?:go:build|\s*\+build)", body):
                    continue
                if re.search(
                    r"(?m)^//go:embed\s+(?:all:)?" + dest.name + r"(?:/\*)?\s*$", body
                ):
                    yield dict(
                        runner=runner,
                        workdir=rel,
                        script=key,
                        command=text,
                        output=folder,
                        inputs={
                            p.relative_to(root).as_posix(): sha(p)
                            for p in (package, source)
                        },
                    )


def supply(sb, backend):
    from .assets import frontend_assets

    candidates = list(choices(sb.root, backend, sb.project))
    if len(candidates) != 1:
        return
    spec = candidates[0]
    out = Path(sb.temp.name) / "browser-bundle"
    prior = getattr(sb, "browser_bundle", None)
    if prior and prior["bundle"] == spec:
        require(
            all(
                (out / f["path"]).is_file() and sha(out / f["path"]) == f["sha256"]
                for f in prior["files"]
            ),
            "前端原件变化",
        )
    else:
        image = sb.project["runners"][spec["runner"]]
        if not frontend_assets(sb, spec["workdir"], image, bundle=(spec, out)):
            sb.info["bundle_missing"] = True
            return
        prior = sb.info["static_builds"][-1]
        sb.browser_bundle = prior
    return [
        "--mount",
        f"type=bind,source={out},target=/source/{spec['output']},readonly",
    ]
