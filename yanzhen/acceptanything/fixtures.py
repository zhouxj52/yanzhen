"""Provision a fresh account only inside the current job's own disposable application.

These compilers read *names* from declarations, never values or shell fragments.
A successful seed or CLI exit is not proof of authentication.
"""

from __future__ import annotations

import hashlib
import re
import secrets

from .sandbox import read
from .exploration import safe


def synthetic():
    username = "qa" + secrets.token_hex(6)
    return dict(
        account=username,
        name=username,
        email=username + "@example.test",
        password="Aa!17" + secrets.token_hex(14),
    )


def cli_schema(path, program):
    # Commands must refer to the already-built primary binary. Never execute a
    # name, path, input, subcommand or flag taken verbatim from the documentation.
    if not re.fullmatch(r"[A-Za-z][\w-]*", program):
        return
    docs = [
        *path.glob("README*"),
        *path.glob("docs/**/*.md"),
        *path.glob("docs/**/*.mdx"),
        *path.glob("docs/**/*.rst"),
    ]
    supported = {
        "admin create-user",
        "admin user create",
        "user create",
        "users create",
        "user add",
        "create-user",
    }
    markers = {}
    for file in sorted(docs):
        if not file.is_file() or file.is_symlink():
            continue
        name = file.relative_to(path).as_posix()
        if not safe(name):
            continue
        body = read(file)
        for m in re.finditer(
            r"(?m)^(?:\s*[$] )?(?:\./)?"
            + re.escape(program)
            + r" +(admin create-user|admin user create|user create|users create|user add|create-user) +((?:[^\n]*\\\n[ \t]+)*[^\n]*)",
            body,
        ):
            verb = m[1]
            if verb not in supported:
                continue
            flags = re.findall(r"(?:^|\s)--([\w-]+)", m[2])
            # Admin or activation flags in the *example* are never supplied.
            if set(flags) - {
                "name",
                "username",
                "email",
                "password",
                "admin",
                "config",
            }:
                continue
            if len(flags) != len(set(flags)) or not {"email", "password"} <= set(flags):
                continue
            login = set(flags) & {"name", "username"}
            if len(login) != 1:
                continue
            flag = login.pop()
            markers[(verb, flag)] = dict(
                source=name,
                line=body[: m.start()].count("\n") + 1,
                version=hashlib.sha256(file.read_bytes()).hexdigest(),
                command=verb.split(),
                flags=["--" + flag, "--email", "--password"],
            )
    if len(markers) == 1:
        return next(iter(markers.values()))


def admin_seed(root, app, init):
    """Bind named seed variables only where both distribution and migrations agree."""
    if not init or not re.search(r"\bseed(?:s)?\.(?:run|execute)\(", read(app / init)):
        return
    init_dir = (app / init).parent
    texts = [
        read(f)
        for d in (init_dir / "seeds", init_dir / "seed")
        for f in sorted(d.glob("*.js"))
    ]
    names = {m for t in texts for m in re.findall(r"\bprocess\.env\.([A-Z_]+)\b", t)}
    manifests = [
        *root.glob("*compose*.yml"),
        *root.glob("*compose*.yaml"),
        *root.glob(".env.example"),
        *app.glob(".env.example"),
    ]
    candidates = {}
    for f in sorted(manifests):
        if (
            not f.is_file()
            or f.is_symlink()
            or not safe(f.relative_to(root).as_posix())
        ):
            continue
        docs = set(re.findall(r"(?m)^[ \t#-]*([A-Z][A-Z_]+)\s*[:=]", read(f)))
        for prefix in (
            "DEFAULT_ADMIN_",
            "INITIAL_ADMIN_",
            "BOOTSTRAP_ADMIN_",
            "ADMIN_",
        ):
            roles = {
                prefix + field: field.lower()
                for field in ("EMAIL", "USERNAME", "PASSWORD", "NAME")
                if prefix + field in names & docs
            }
            if prefix + "PASSWORD" in roles and set(roles.values()) & {
                "username",
                "email",
            }:
                roles = {
                    k: ("account" if v == "username" else v) for k, v in roles.items()
                }
                candidates[tuple(roles)] = dict(
                    bindings=roles,
                    version=hashlib.sha256(f.read_bytes()).hexdigest(),
                    source=f.relative_to(root).as_posix(),
                    initializer=(app / init).relative_to(root).as_posix(),
                )
    if len(candidates) == 1:
        return next(iter(candidates.values()))


def bootstrap_cli(sb):
    import subprocess
    from ..verifyagent.projects import MANAGED_ORIGINS

    if (
        sb.origin not in MANAGED_ORIGINS
        or not sb.primary
        or not sb.pending_overlay
        or sb.fixture
    ):
        return
    spec = sb.info.get("identity_cli")
    if not spec or not sb.services.get(sb.primary[0]):
        return
    actor = synthetic()
    a, b, c = spec["flags"]
    # Keep disposable credentials out of the host process list and receipts.
    result = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            "-w",
            "/tmp",
            sb.services[sb.primary[0]],
            "/bin/sh",
            "-ec",
            "IFS= read -r user; IFS= read -r email; IFS= read -r pass; "
            'login=$1; mail=$2; secret=$3; shift 3; exec /tmp/app "$@" "$login" "$user" "$mail" "$email" "$secret" "$pass"',
            "create",
            a,
            b,
            c,
            *spec["command"],
        ],
        input="".join(
            actor[key] + "\n" for key in ("account", "email", "password")
        ).encode(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=30,
    )
    spec["exit_code"] = result.returncode
    if result.returncode == 0:
        sb.fixture = actor
        return actor
