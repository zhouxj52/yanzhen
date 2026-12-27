"""Restore explicitly enabled features for native tests from declarative CI jobs.

Only a boolean consumed by a matching Django setting in the scoped test runner
can cross this boundary. Neither free-form CI env nor CI commands are copied.
"""

from __future__ import annotations

import ast
import hashlib
import re

import yaml

from .configuration import workflow_loader

# Authentication, bypass and 'skip' flags can weaken checks. Deliberately
# support positive, local feature activation only, never connectivity flags.
FEATURE = re.compile(
    r"(?:(?:ENABLE|ENABLED)_(?:PLUGINS|EXTENSIONS|MODULES)|(?:PLUGINS|EXTENSIONS|MODULES)_ENABLED)"
)
CMD = re.compile(
    r"(?m)^\s*(?:(?:python[.\d]*\s+(?:-m\s+)?)?(?:pytest|py\.test|manage\.py\s+test)"
    r"|(?:inv|invoke)\s+(?:[\w-]+\.)*tests?)"
    r"(?:[ \t]+(?:--[\w-]+))*[ \t]*$"
)


def switches(source):
    try:
        settings = ast.parse(source.read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError):
        return
    for stmt in settings.body:
        if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
            continue
        name = ast.unparse(stmt.targets[0])
        call = stmt.value
        if (
            not (FEATURE.fullmatch(name) or name == "DEBUG")
            or not isinstance(call, ast.Call)
            or not call.args
        ):
            continue
        if ast.unparse(call.func) not in {
            "env.bool",
            "get_bool",
            "get_boolean_setting",
            "get_bool_setting",
            "get_env_bool",
        }:
            continue
        var = call.args[0]
        if (
            isinstance(var, ast.Constant)
            and isinstance(var.value, str)
            and re.fullmatch(r"(?:[A-Z][A-Z0-9]*_)*" + name, var.value)
        ):
            yield var.value


def jobs(project, variable, storage, *, site=False):
    directory = project / ".github/workflows"
    for file in sorted(directory.glob("*.y*ml")):
        if (
            not file.is_file()
            or file.suffix not in {".yml", ".yaml"}
            or file.is_symlink()
            or not file.resolve().is_relative_to(project.resolve())
        ):
            continue
        raw = file.read_bytes()
        try:
            obj = yaml.load(raw, Loader=workflow_loader())
        except (yaml.YAMLError, ValueError, RecursionError):
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("jobs"), dict):
            continue
        for name, job in obj["jobs"].items():
            if (
                not isinstance(job, dict)
                or not isinstance(job.get("steps"), list)
                or not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z_][\w-]*", name)
            ):
                continue
            for step in job["steps"]:
                if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                    continue
                commands = list(CMD.finditer(step["run"]))
                if len(commands) != 1:
                    continue
                match = commands[0]
                if re.search(
                    r"(?i)--(?:migrations?|skip|exclude|only|ignore|filter|select|tag|failfast|collect-only)\b",
                    match[0],
                ):
                    continue
                variables = {}
                for level in (obj, job, step):
                    if isinstance(level.get("env"), dict):
                        variables.update(level["env"])
                if variable not in variables:
                    continue
                if any(
                    k.endswith("_ENGINE")
                    and k in variables
                    and str(variables[k]).split(".")[-1] != v.split(".")[-1]
                    for k, v in storage.items()
                ):
                    continue
                if site:
                    value = str(variables[variable])
                    m = re.fullmatch(
                        r"http://(?:localhost|127[.]0[.]0[.]1)(?::([0-9]{1,5}))?", value
                    )
                    yield dict(
                        path=file.relative_to(project).as_posix(),
                        job=name,
                        sha256=hashlib.sha256(raw).hexdigest(),
                        origin=value
                        if m and (not m[1] or 1 <= int(m[1]) <= 65535)
                        else None,
                    )
                    continue
                yield dict(
                    path=file.relative_to(project).as_posix(),
                    sha256=hashlib.sha256(raw).hexdigest(),
                    job=name,
                    command=match[0].strip(),
                    enabled=str(variables[variable]).lower() in {"1", "true"},
                )


def features(root, app, module, storage):
    source = app.joinpath(*module.split(".")).with_suffix(".py")
    if source.is_symlink() or not source.resolve().is_relative_to(root.resolve()):
        return []
    profiles = []
    for variable in sorted(set(switches(source))):
        observations = list(jobs(root, variable, storage))
        if observations and all(item["enabled"] for item in observations):
            profiles.append(
                dict(
                    variable=variable,
                    value="true",
                    source=observations,
                    scope="native-only",
                    settings=source.relative_to(root).as_posix(),
                    settings_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                    parity="unverified",
                )
            )
    return profiles


def loopback_site(root, variable, storage):
    """Use a literal CI test origin only. No variables, paths or remote hostnames."""
    if not re.fullmatch(r"(?:[A-Z0-9]+_)*SITE_URL", variable):
        return
    items = list(jobs(root, variable, storage, site=True))
    sites = {x.get("origin") for x in items}
    if len(sites) != 1 or None in sites:
        return
    return dict(
        variable=variable,
        value=sites.pop(),
        source=items,
        scope="native-only",
        parity="unverified",
    )
