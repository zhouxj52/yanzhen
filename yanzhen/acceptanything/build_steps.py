"""Resolve small offline frontend prerequisites from CI, not from project names.

Only a local, installed compiler with typed flags may run before build. Never
invoke a workflow, hook, shell segment or arbitrary script copied from a repo.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex

from ..verifyagent.source_runner import docker

# Use CI as evidence of order, not as a source of executable commands.
_COMPILERS = {
    "lingui": (
        "@lingui/cli",
        {"--typescript", "--strict", "--verbose", "--namespace=ts"},
    ),
}
_LINK = re.compile(
    r"(?P<manager>npm run|pnpm(?: run)?|yarn(?: run)?) (?P<step>[\w:-]+)"
)


def sequence(root, rel):
    package = root / rel / "package.json"
    if not package.is_file() or package.is_symlink():
        return []
    data = package.read_bytes()
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError):
        return []
    if not isinstance(manifest, dict):
        return []
    steps = manifest.get("scripts", {})
    if not isinstance(steps, dict) or not isinstance(steps.get("build"), str):
        return []
    choices = []
    for task, command in steps.items():
        if not isinstance(command, str) or task in ("build", "prebuild", "postbuild"):
            continue
        if not re.fullmatch(r"[\w:-]+", task) or re.search(
            r"(?:^|\s)" + re.escape(task) + r"(?:$|\s)", steps["build"]
        ):
            continue
        try:
            args = shlex.split(command)
        except ValueError:
            continue
        if len(args) < 2 or args[0] not in _COMPILERS or args[1] != "compile":
            continue
        dep, options = _COMPILERS[args[0]]
        if not set(args[2:]) <= options or not any(
            isinstance(manifest.get(k), dict) and dep in manifest[k]
            for k in ("dependencies", "devDependencies")
        ):
            continue
        base = dict(
            command=["./node_modules/.bin/" + args[0], *args[1:]],
            workdir=rel,
            compiler=dep,
            task=task,
            package_sha256=hashlib.sha256(data).hexdigest(),
        )
        # Require an unambiguous order tied to this workdir in the same CI step.
        for file in sorted((root / ".github/workflows").glob("*.y*ml")):
            if (
                not file.is_file()
                or file.is_symlink()
                or not file.resolve().is_relative_to(root.resolve())
            ):
                continue
            content = file.read_bytes()
            for n, raw in enumerate(content.decode(errors="replace").splitlines(), 1):
                match = re.fullmatch(r"\s*(?:- )?run:\s*([^|>#]+)", raw)
                if not match:
                    continue
                parts = [v.strip() for v in match[1].strip().split("&&")]
                if rel != "." and parts[:1] not in (["cd " + rel], ["cd ./" + rel]):
                    continue
                if rel != ".":
                    parts = parts[1:]
                if len(parts) != 2:
                    continue
                first, last = (_LINK.fullmatch(x) for x in parts)
                if (
                    first
                    and last
                    and first["manager"] == last["manager"]
                    and first["step"] == task
                    and last["step"] == "build"
                ):
                    choices.append(
                        dict(
                            **base,
                            source=file.relative_to(root).as_posix(),
                            line=n,
                            source_sha256=hashlib.sha256(content).hexdigest(),
                        )
                    )
                    break
    if not choices or len({tuple(v["command"]) for v in choices}) != 1:
        return []
    return [choices[0]]


def prepare(root, rel, common):
    records = []
    for entry in sequence(root, rel):
        result = docker(
            *common,
            "sh",
            "-c",
            '"$@" 2>&1',
            "compiler",
            *entry["command"],
            check=False,
            capture=True,
            timeout=180,
        )
        records.append(
            dict(
                **entry,
                exit_code=result.returncode,
                output_sha256=hashlib.sha256(result.stdout).hexdigest(),
            )
        )
        if result.returncode:
            break
    return records
