"""A Go test invocation does not traverse nested module boundaries."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from ..verifyagent.schema import digest
from .formats import require


def latent(root):
    """Map test inputs to their nearest module. No sibling or vendor substitution."""
    manifest = {}
    omit = {
        ".git",
        "node_modules",
        "vendor",
        "__pycache__",
        ".venv",
        "testdata",
        ".cache",
    }
    for path in root.rglob("*_test.go"):
        rel = path.relative_to(root)
        if (
            path.is_symlink()
            or not path.is_file()
            or omit.intersection(rel.parts)
            or any(x.startswith((".", "_")) for x in rel.parts)
            or path.resolve() != root.resolve() / rel
        ):
            continue
        for folder in path.parents:
            mod = folder / "go.mod"
            if mod.is_file():
                if not mod.is_symlink():
                    manifest.setdefault(folder, []).append(rel.as_posix())
                break
            if folder == root:
                break
    return manifest


def spec(root, folder, tests):
    workdir = folder.relative_to(root).as_posix()
    require(
        re.fullmatch(r"[\w./-]+", workdir) and ".." not in Path(workdir).parts,
        "Go 模块目录无效",
    )
    files = {}
    for name in ("go.mod", "go.sum"):
        f = folder / name
        if name == "go.sum" and not f.exists():
            continue
        require(
            f.is_file()
            and not f.is_symlink()
            and f.resolve() == root.resolve() / f.relative_to(root),
            "Go 输入不在冻结快照",
        )
        files[f.relative_to(root).as_posix()] = hashlib.sha256(
            f.read_bytes()
        ).hexdigest()
    return dict(
        protocol="go-module/v1",
        workdir=workdir,
        sources=files,
        test_files=len(tests),
        tests_sha256=digest(sorted(tests)),
    )


def key(rel):
    return "go-module-" + hashlib.sha256(rel.encode()).hexdigest()[:16]


def register(root, project, log):
    """Prepare independently, including when the application could not start."""
    from .sandbox import deps, terminal_deps

    runners = project["runners"]
    dirs = project["workdirs"]
    handled = set(
        dirs[k] for k in dirs if k == "go-test" or k in project.get("go_modules", {})
    )
    for folder, tests in sorted(latent(root).items()):
        rel = folder.relative_to(root).as_posix()
        if rel in handled:
            continue
        task = key(rel)
        runners[task] = None
        dirs[task] = rel
        row = dict(
            stack="go-suite", source="module", task=task, state="blocked", workdir=rel
        )
        try:
            facts = spec(root, folder, tests)
            row.update(facts)
            project.setdefault("go_modules", {})[task] = facts
            # Do not implicitly switch go.work or bypass a local replacement.
            if any(
                (p / "go.work").is_file()
                for p in (folder, *folder.parents)
                if p.is_relative_to(root)
            ):
                row["reason"] = "workspace"
                continue
            if not (folder / "go.sum").is_file() and re.search(
                rb"(?m)^\s*require\b", (folder / "go.mod").read_bytes()
            ):
                row["reason"] = "unlocked"
                continue
            base = deps(
                folder,
                "go",
                log,
                public=project.get("provenance", {}).get("anonymous") is True,
            )
            image = base
            if any(
                re.search(
                    rb'\bexec\.Command(?:Context)?\([^\n]*?"(?:git|bash|ssh-keygen)"',
                    (root / path).read_bytes(),
                )
                for path in tests
            ):
                image = terminal_deps(base, log, "go")
            runners[task] = image
            facts.update(base=base, image=image)
            row.update(base=base, image=image, state="ready")
        except (
            OSError,
            ValueError,
            StopIteration,
            KeyError,
            subprocess.TimeoutExpired,
        ) as exc:
            row["reason"] = type(exc).__name__
        finally:
            log.append(row)
    if any(k.startswith("go-module-") for k in runners):
        runners.pop("undetected", None)


def verify(root, task, module, directory, image):
    folder = root / directory
    require(
        key(directory) == task
        and image
        and folder.resolve().is_relative_to(root.resolve()),
        "独立模块运行目录无效",
    )
    tests = latent(root).get(folder, [])
    require(
        tests
        and module
        == {**spec(root, folder, tests), "base": module["base"], "image": image},
        "Go 模块声明或测试文件范围已变化",
    )
