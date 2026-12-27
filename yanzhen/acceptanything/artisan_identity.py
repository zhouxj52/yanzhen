"""New local identities in a job's isolated Artisan application.

No defaults, password resets, updates, role assignments, external providers or
administrator switches. Privileged-only commands get a separate actor label.
The CLI receipt does not authenticate the account. The browser must do so.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess

from ..verifyagent.projects import MANAGED_ORIGINS
from .composer import unique
from .exploration import safe
from .sandbox import call

COMMAND = re.compile(
    r"(?:(?:[a-z][a-z0-9_-]*):)*(?:(?:create|add)[-:](admin|administrator|user)|(users?|admins?):(?:create|add))",
    re.ASCII,
)
INTENT = re.compile(
    r"(?i)^(?:add|create)s?\s+(?:(?:a|an)\s+)?(?:new\s+)?"
    r"(?:(?P<admin>admin(?:istrator)?)(?:\s+(?:user|account))?|user(?:\s+account)?)\b"
    r"(?:\s+(?:to|in|for|on)\s+(?:the\s+)?(?:application|app|system|database|site|platform))?[.!]?$"
)
GLOBAL = {
    "help",
    "silent",
    "quiet",
    "verbose",
    "version",
    "ansi",
    "no-ansi",
    "no-interaction",
    "env",
    "environment",
    "profile",
}
# These flags must be off by default and are never supplied.
UNUSED = {"external-auth-id", "generate-password", "initial", "admin"}
_LIST = ["php", "artisan", "list", "--format=json", "--no-interaction", "--no-ansi"]


def _declaration(row):
    command = row.get("name")
    if not isinstance(command, str) or not safe(command):
        return
    match = COMMAND.fullmatch(command)
    if not match or row.get("hidden") is not False:
        return
    privileged = (match[1] or match[2]).startswith("admin")
    description = row.get("description")
    intent = isinstance(description, str) and INTENT.fullmatch(description.strip())
    if not intent or bool(intent["admin"]) != privileged:
        return
    definition = row.get("definition")
    if not isinstance(definition, dict) or definition.get("arguments") not in ([], {}):
        return
    opts = definition.get("options")
    if not isinstance(opts, dict) or set(opts) - GLOBAL - UNUSED - {
        "name",
        "username",
        "email",
        "password",
    }:
        return
    names = set(opts) & {"name", "username"}
    if len(names) != 1 or not {"email", "password", "no-interaction"} <= set(opts):
        return
    flags = ["--" + names.pop(), "--email", "--password"]
    for key, item in opts.items():
        if (
            not isinstance(item, dict)
            or item.get("name") != "--" + key
            or item.get("is_multiple") is not False
            or type(item.get("accept_value")) is not bool
            or type(item.get("is_value_required")) is not bool
            or "default" not in item
        ):
            return
        takes_value = key in {
            "name",
            "username",
            "email",
            "password",
            "external-auth-id",
            "env",
            "environment",
        }
        if item["accept_value"] != takes_value:
            return
        if takes_value:
            if item["default"] is not None:
                return
        elif item["is_value_required"] or (
            item["default"] is not False
            and not (key in GLOBAL and item["default"] is None)
        ):
            return
    return dict(
        command=command,
        actor="seed_admin" if privileged else "member",
        flags=flags,
        declaration_sha256=hashlib.sha256(
            json.dumps(row, sort_keys=True).encode()
        ).hexdigest(),
    )


def select(raw):
    """Use a unique least-privilege entry. Never fall back after a user command fails."""
    obj = json.loads(raw, object_pairs_hook=unique)
    rows = obj.get("commands") if isinstance(obj, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return
    choices = []
    ordinary = False
    for row in rows:
        name = row.get("name")
        if not isinstance(name, str):
            return
        match = COMMAND.fullmatch(name)
        if not match:
            continue
        ordinary |= (match[1] or match[2]).startswith("user")
        if candidate := _declaration(row):
            choices.append(candidate)
    role = "member" if ordinary else "seed_admin"
    options = [item for item in choices if item["actor"] == role]
    if (
        len(options) == 1
        and sum(row["name"] == options[0]["command"] for row in rows) == 1
    ):
        return options[0]


def _owned(
    sb,
    *,
    framework="artisan",
    verified_seed=False,
    verified_member=False,
    verified_pair=False,
):
    from .first_run import verified_admin

    setup = sb.info.get("php_initialization") or {}
    if (
        sb.origin not in MANAGED_ORIGINS
        or not re.fullmatch(r"http://127\.0\.0\.1:\d+", sb.origin)
        or sb.info.get("environment") != "isolated"
        or not sb.info.get("ready")
        or sb.primary != ("application", 8080)
        or setup.get("state") != "service_responded"
        or framework not in ("console", "artisan")
        or setup.get("profile", {}).get("kind")
        != ("doctrine_migrate" if framework == "console" else "artisan_migrate")
        or setup.get("profile", {}).get("mode") != "isolated_new_database"
        or (
            sb.sessions
            and not (
                verified_member
                and framework == "console"
                and set(sb.sessions) == {"member"}
                and sb.info.get("onboarding", {}).get("actor") == "member"
                and sb.info["onboarding"].get("method") == "declared_console"
                and sb.info["onboarding"].get("state") == "verified"
            )
            and not (
                framework == "artisan"
                and (
                    verified_seed
                    and set(sb.sessions) == {"seed_admin"}
                    or verified_pair
                    and set(sb.sessions) == {"seed_admin", "reader", "control"}
                    and sb.info.get("member_setup", {}).get("state") == "provisioned"
                )
                and sb.info.get("onboarding", {}).get("actor") == "seed_admin"
                and (
                    sb.info["onboarding"].get("method") == "declared_artisan"
                    and sb.info.get("identity_artisan", {}).get("state") == "created"
                    or sb.info["onboarding"].get("method") == "first_run"
                    and verified_admin(sb.info)
                )
                and sb.info["onboarding"].get("state") == "verified"
            )
        )
        or sb.library
        or sb.fixture
        or not sb.networks
    ):
        return
    cid = sb.services.get("application")
    if (
        not isinstance(cid, str)
        or not re.fullmatch(r"[a-f0-9]{64}", cid)
        or not re.fullmatch(r"[a-f0-9]{64}", sb.networks[0])
        or sb.net != sb.prefix + "-internal"
        or not any(
            service.get("name") == "application"
            and service.get("container") == cid
            and service.get("source_readonly") is True
            and service.get("entry") == "public/index.php"
            for service in sb.info["services"]
        )
    ):
        return
    # Ask Docker for ownership, isolation and liveness only, never its env or args.
    host = call(
        "inspect",
        "--format",
        '{{.Id}} {{index .Config.Labels "yz.job"}} {{.State.Running}} {{.HostConfig.ReadonlyRootfs}} {{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}',
        cid,
        check=False,
    )
    net = call(
        "network",
        "inspect",
        "--format",
        '{{.Name}} {{.Internal}} {{index .Labels "yz.job"}}',
        sb.networks[0],
        check=False,
    )
    if (
        host == f"{cid} {sb.prefix} true true {sb.networks[0]}"
        and net == f"{sb.net} true {sb.prefix}"
    ):
        return cid


def provision(sb):
    from .fixtures import synthetic

    if "identity_artisan" in sb.info:
        return
    cid = _owned(sb)
    if not cid:
        return
    receipt = sb.info["identity_artisan"] = dict(
        kind="artisan_list_v1", container=cid, state="unavailable"
    )
    base = ["docker", "exec", "-i", "-w", "/tmp/project", cid]
    try:
        probe = subprocess.run(
            [*base, *_LIST],
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
        if probe.returncode:
            return
        receipt["source_sha256"] = hashlib.sha256(probe.stdout).hexdigest()
        spec = select(probe.stdout)
        if not spec:
            receipt.update(state="no_unique_command")
            return
        if _owned(sb) != cid:
            return
        account = synthetic()
        receipt.update(spec, state="unknown")
        # Keep secrets off the Docker daemon's exec arguments. Only the three
        # typed flags are bound. No optional switches are ever passed through.
        create = subprocess.run(
            [
                *base,
                "/bin/sh",
                "-ec",
                "IFS= read -r name; IFS= read -r email; IFS= read -r pass; "
                'exec php artisan "$1" --no-interaction --no-ansi "$2=$name" "--email=$email" "--password=$pass"',
                "provision",
                spec["command"],
                spec["flags"][0],
            ],
            input="".join(
                account[key] + "\n" for key in ("account", "email", "password")
            ).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=25,
            check=False,
        )
        receipt.update(
            exit_code=create.returncode,
            state="created" if create.returncode == 0 else "unconfirmed",
        )
        if not create.returncode:
            return account
    except (OSError, subprocess.TimeoutExpired, ValueError):
        # An interrupted creation may have committed. The receipt locks all retries.
        return
