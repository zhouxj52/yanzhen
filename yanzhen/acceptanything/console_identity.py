"""Least-privilege temporary account via a self-described Symfony Console command.

Only explicit positional declarations on a new database are supported. This
provider never operates on a submitted URL or edits a pre-existing account.
"""

from __future__ import annotations

import hashlib
import json
import subprocess

from .artisan_identity import COMMAND, GLOBAL, INTENT, _owned
from .composer import unique
from .exploration import safe
from .fixtures import synthetic


def select(raw):
    data = json.loads(raw, object_pairs_hook=unique)
    commands = data.get("commands") if isinstance(data, dict) else None
    if not isinstance(commands, list) or any(
        not isinstance(c, dict) or not isinstance(c.get("name"), str) for c in commands
    ):
        return
    choices = [
        row
        for row in commands
        if (m := COMMAND.fullmatch(row["name"])) and (m[1] or m[2]).startswith("user")
    ]
    if len(choices) != 1:
        return
    row = choices[0]
    desc = row.get("description")
    intent = isinstance(desc, str) and INTENT.fullmatch(desc.strip())
    if (
        not intent
        or intent["admin"]
        or row.get("hidden") is not False
        or not safe(row["name"])
    ):
        return
    definition = row.get("definition")
    if not isinstance(definition, dict):
        return
    args, opts = definition.get("arguments"), definition.get("options")
    if not isinstance(args, dict) or list(args) not in (
        ["username", "email", "role", "password"],
        ["username", "email", "password"],
        ["email", "password"],
    ):
        return
    for key, arg in args.items():
        if (
            not isinstance(arg, dict)
            or arg.get("name") != key
            or arg.get("is_array") is not False
            or type(arg.get("is_required")) is not bool
            or "default" not in arg
            or arg["default"] != ("ROLE_USER" if key == "role" else None)
            or key == "role"
            and arg["is_required"]
            or key in ("username", "email")
            and not arg["is_required"]
        ):
            return
    if (
        not isinstance(opts, dict)
        or "no-interaction" not in opts
        or "no-ansi" not in opts
    ):
        return
    for key, opt in opts.items():
        if (
            not isinstance(opt, dict)
            or opt.get("name") != "--" + key
            or opt.get("is_multiple") is not False
            or key not in GLOBAL | {"request-password", "ignore-existing", "no-debug"}
        ):
            return
        if key in {
            "no-interaction",
            "no-ansi",
            "request-password",
            "ignore-existing",
        } and (
            opt.get("accept_value") is not False
            or (
                opt.get("default") is not False
                and not (key == "no-ansi" and opt.get("default") is None)
            )
            or opt.get("is_value_required") is not False
        ):
            return
    return dict(
        command=row["name"],
        actor="member",
        arguments=list(args),
        default_role=args.get("role", {}).get("default"),
        declaration_sha256=hashlib.sha256(
            json.dumps(row, sort_keys=True).encode()
        ).hexdigest(),
    )


def provision(sb):
    if "identity_console" in sb.info:
        return
    cid = _owned(sb, framework="console")
    if not cid:
        return
    receipt = sb.info["identity_console"] = dict(
        kind="console_list_v1", container=cid, state="unavailable"
    )
    base = ["docker", "exec", "-i", "-w", "/tmp/project", cid]
    try:
        probe = subprocess.run(
            [
                *base,
                "php",
                "bin/console",
                "list",
                "--format=json",
                "--no-interaction",
                "--no-ansi",
            ],
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=40,
            check=False,
        )
        if probe.returncode:
            return
        receipt["source_sha256"] = hashlib.sha256(probe.stdout).hexdigest()
        spec = select(probe.stdout)
        if not spec:
            receipt["state"] = "no_unique_command"
            return
        if _owned(sb, framework="console") != cid:
            return
        user = synthetic()
        values = {
            "username": user["account"],
            "email": user["email"],
            "password": user["password"],
            "role": "ROLE_USER",
        }
        receipt.update(spec, state="unknown")
        # Bind values via stdin. Never pass secrets in the host command or evidence.
        command = (
            'name=$1; shift; while IFS= read -r item; do set -- "$@" "$item"; done; '
            'exec php bin/console "$name" --no-interaction --no-ansi -- "$@"'
        )
        result = subprocess.run(
            [*base, "/bin/sh", "-ec", command, "identity", spec["command"]],
            input="".join(values[k] + "\n" for k in spec["arguments"]).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=False,
        )
        receipt.update(
            exit_code=result.returncode,
            state="created" if result.returncode == 0 else "unconfirmed",
        )
        if not result.returncode:
            return user
    except (ValueError, OSError, subprocess.TimeoutExpired, RecursionError):
        return
