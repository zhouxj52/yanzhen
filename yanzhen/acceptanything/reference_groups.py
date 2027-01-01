"""Restore missing, declared data for observed inputs on a disposable Doctrine site.

The planner receives never-populated field names and counts, not row values.
Even after a successful CLI exit, an independent service query and a new
browser context must observe availability. This grants no acceptance credit.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re

from ..verifyagent.schema import digest
from ..verifyagent.source_runner import docker, workspace
from . import artisan_identity, blank_forms, recovery, symfony_runtime
from .exploration import safe
from .formats import require
from .provider_readiness import QUERIES
from .sandbox import call, read

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RESTRICTED = re.compile(
    r"(?i)auth|login|logout|password|passphrase|access|privileg|permissions?|account|role|"
    r"users?|session|member|credential|admin|secret|token|webhook|outbox|inbox|"
    r"payment|invoice|billing|subscription|checkout|orders?|messag|mail|notification|"
    r"team|password|grant|upload|refresh|reset|configuration|setting|audit|history"
)
CLI = ("php", "bin/console", "doctrine:fixtures:load")
FLAGS = ("--no-interaction", "--no-ansi", "--append")
FORM = re.compile(r"/[a-zA-Z][\w/-]*/?")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def referenced(root, path):
    file = root / path
    require(
        file.is_file()
        and not file.is_symlink()
        and file.resolve(strict=True) == root.resolve(strict=True) / path,
        "声明不在当前源码快照中",
    )
    return file


def definitions(root):
    """Only self-contained Fixture subclasses mapping new entities to named tables."""
    manifest = json.loads(read(referenced(root, "composer.json")))
    if "doctrine/doctrine-fixtures-bundle" not in manifest.get("require-dev", {}):
        return
    bundle = read(referenced(root, "config/bundles.php"))
    if not re.search(
        r"""FixturesBundle\\DoctrineFixturesBundle::class\s*=>\s*\[[^\]]*['"]dev['"]\s*=>\s*true""",
        bundle,
    ):
        return
    for item in sorted((root / "src/DataFixtures").glob("*.php")):
        if not IDENT.fullmatch(item.stem) or RESTRICTED.search(item.stem):
            continue
        file = item.relative_to(root).as_posix()
        code = read(referenced(root, file))
        path = re.search(r"(?m)^namespace ([a-zA-Z]\w*\\DataFixtures);", code)
        if not path or not re.search(
            r"(?m)^(?:final )?class " + item.stem + r"\s+extends Fixture\s*\{", code
        ):
            continue
        ns = path[1]
        if not re.search(r"(?m)^use Doctrine\\Bundle\\FixturesBundle\\Fixture;", code):
            continue
        sources = re.findall(r"(?m)^use ([^;\n]+);", code)
        entities = {
            v.rsplit("\\", 1)[-1]
            for v in sources
            if re.fullmatch(re.escape(ns.split("\\")[0]) + r"\\Entity\\[A-Za-z]\w*", v)
        }
        allowed_imports = {
            "Doctrine\\Bundle\\FixturesBundle\\Fixture",
            "Doctrine\\Persistence\\ObjectManager",
            "Faker\\Factory",
            "Faker\\Generator",
        }
        classes = re.findall(r"\bnew\s+([A-Za-z]\w*)\s*\(", code)
        if (
            not classes
            or len(classes) != len(re.findall(r"\bnew\s+", code))
            or set(classes) != entities
            or len(entities) != len(set(sources) - allowed_imports)
            or not all(IDENT.fullmatch(c) and not RESTRICTED.search(c) for c in classes)
            or re.search(
                r"(?i)__construct|addreference|getreference|getrepository|->(?:remove|find|merge|execute\w*|getconnection|creat[e]query|dispatch|send)\s*\(|\b(?:delete|truncate|purge|unlink|exec|system|eval|include|require|shell_exec|proc_open|file_put_contents)\b|https?://|(?<!\w)\$\$",
                code,
            )
            or not re.search(r"function load\(ObjectManager \$(\w+)\)", code)
            or "->persist(" not in code
            or "->flush(" not in code
        ):
            continue
        files = [
            file,
            "config/bundles.php",
            "composer.json",
            "composer.lock",
            "bin/console",
        ]
        tables = {}
        for name in sorted(entities):
            entity = "src/Entity/" + name + ".php"
            text = read(referenced(root, entity))
            mapping = re.findall(
                r"""#\[ORM\\Table\(\s*name:\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]""", text
            )
            if len(mapping) != 1 or RESTRICTED.search(mapping[0]):
                break
            tables[name] = mapping[0]
            files.append(entity)
        if len(set(tables.values())) == len(entities):
            yield dict(
                kind="reference_group",
                protocol=1,
                group=item.stem,
                fixture=ns + "\\" + item.stem,
                tables=tables,
                files={p: sha(referenced(root, p).read_bytes()) for p in files},
            )


def owned(sb):
    profile = sb.project.get("php_profile") or {}
    db = profile.get("database")
    kind = {"mysql": "mysql", "pgsql": "postgres"}.get(db)
    if (
        not kind
        or profile != (sb.info.get("php_initialization") or {}).get("profile")
        or set(sb.sessions) != {"member"}
        or not sb.services.get("database")
        or not artisan_identity._owned(sb, framework="console", verified_member=True)
    ):
        return
    cid = sb.services["database"]
    if not re.fullmatch(r"[a-f0-9]{64}", cid) or not any(
        x["name"] == "database"
        and x["container"] == cid
        and x.get("requested") == ":".join(symfony_runtime.DATABASES[db])
        and x.get("probe", {}).get("state") == "ready"
        for x in sb.info["services"]
    ):
        return
    identity = call(
        "inspect",
        "--format",
        '{{.Id}} {{index .Config.Labels "yz.job"}} {{.State.Running}} {{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}',
        cid,
        check=False,
    )
    if identity != f"{cid} {sb.prefix} true {sb.networks[0]}":
        return
    images = {sb.project["runners"][key] for key in sb.project.get("php_suites", [])}
    if len(images) != 1 or not re.fullmatch("sha256:[a-f0-9]{64}", next(iter(images))):
        return
    return dict(
        database=cid,
        network=sb.networks[0],
        driver=kind,
        image=next(iter(images)),
        application=sb.services["application"],
    )


def inventory(scope):
    """Use the separate provider CLI. No field values, target PHP or row serialization."""
    mysql = scope["driver"] == "mysql"
    cmd = QUERIES[scope["driver"]].replace('"SELECT 1"', '"$1"')

    def query(sql):
        return call(
            "exec", scope["database"], "sh", "-ec", cmd, "inventory", sql, timeout=60
        )

    tables = query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema="
        + ("database()" if mysql else "'public'")
        + " AND table_type='BASE TABLE' ORDER BY table_name"
    ).splitlines()
    require(
        tables
        and len(set(tables)) == len(tables)
        and all(IDENT.fullmatch(x) for x in tables),
        "表名不可核实",
    )
    quote = chr(96) if mysql else '"'
    values = {}
    for offset in range(0, len(tables), 64):
        batch = tables[offset : offset + 64]
        sql = " UNION ALL ".join(
            f"SELECT '{name}', COUNT(*) FROM {quote}{name}{quote}" for name in batch
        )
        for line in query(sql).splitlines():
            name, total = line.split("\t" if mysql else "|")
            require(
                total.isdigit() and name in batch and name not in values,
                "表数量查询不完整",
            )
            values[name] = int(total)
    require(set(values) == set(tables), "缺少表数量回执")
    return values


def representation(tables, values):
    wanted = set(tables.values())
    return dict(
        rows={k: values[k] for k in sorted(wanted)},
        other_counts=digest({k: v for k, v in values.items() if k not in wanted}),
        table_count=len(values),
    )


def options(root, scope, groups, form, values):
    keys = {
        v["field"].lower().removesuffix("_id")
        for v in form["fields"]
        if v["available"] == 0
    }
    for spec in groups:
        tables = spec["tables"]
        if (
            not keys
            or not keys.issubset({k.lower() for k in tables})
            or not all(values.get(t) == 0 for t in tables.values())
        ):
            continue
        yield dict(
            **spec, scope=scope, before=representation(tables, values), form=form
        )


def load_group(sb, option):
    scope = option["scope"]
    require(
        scope == owned(sb)
        and any(
            all(option.get(k) == v for k, v in item.items())
            for item in definitions(sb.root)
        ),
        "隔离实例或夹具声明已变化",
    )
    env = symfony_runtime.environment(sb.project["php_profile"], sb.secret)
    env["APP_ENV"] = "dev"
    receipt = dict(commands=[], scope=digest(scope), intent=digest(option))
    with workspace(
        sb.root,
        scope["image"],
        private_network=scope["network"],
        compile_tools=True,
        long_tests=True,
    ) as c:

        def run(phase, args):
            cp = docker(
                "exec",
                "-w",
                "/tmp/project",
                *["--env=" + k + "=" + v for k, v in env.items()],
                c,
                *args,
                capture=True,
                timeout=140,
                check=False,
            )
            receipt["commands"].append(
                dict(
                    phase=phase,
                    exit_code=cp.returncode,
                    output_sha256=sha(cp.stdout),
                    output_bytes=len(cp.stdout),
                )
            )
            return cp.returncode, cp.stdout.decode(errors="replace")

        status, _ = run(
            "install",
            [
                "/bin/sh",
                "-ec",
                symfony_runtime.install(dev=True),
                "runner",
                "",
                "public",
                "vendor",
            ],
        )
        if status:
            return receipt
        status, text = run("capability", [*CLI, "--help", "--no-ansi"])
        if status or not all(
            re.search(r"(?m)^\s*" + field + r"(?:[ =]|$)", text)
            for field in ("--append", "--group")
        ):
            return receipt
        receipt["capability"] = ["--append", "--group"]
        require(
            owned(sb) == scope
            and representation(option["tables"], inventory(scope)) == option["before"]
            and all(c == 0 for c in option["before"]["rows"].values()),
            "前置表已非空或已变化",
        )
        receipt["command"] = [*CLI, *FLAGS, "--group=" + option["group"]]
        status, text = run("append", receipt["command"])
        receipt["selected_only"] = re.findall(r"(?m)^\s*>\s+loading\s+(\S+)", text) == [
            option["fixture"]
        ]
        receipt["after"] = representation(option["tables"], inventory(scope))
    return receipt


def changed(before, result):
    after = result.get("after")
    return bool(
        after
        and result["commands"][-1]["exit_code"] == 0
        and result["selected_only"]
        and before["other_counts"] == after["other_counts"]
        and before["table_count"] == after["table_count"]
        and before["rows"].keys() == after["rows"].keys()
        and all(n == 0 for n in before["rows"].values())
        and all(n > 0 for n in after["rows"].values())
    )


async def observe(target, entry, only=None):
    from . import pilot

    d = {"session_entry": entry, "inventory": {}}
    browser = pilot.Explorer(
        target,
        d,
        pilot.mandate(d, target, detailed=True),
        None,
        lambda: None,
        lambda: None,
    )
    try:
        browser.actor = "member"
        _, menu = await browser.ui_snapshot()
        page = await browser.page()
        links = sorted(
            {
                x["path"]
                for x in menu
                if x["kind"] == "open"
                and FORM.fullmatch(x["path"])
                and blank_forms.CREATION.search(x["path"])
                and not blank_forms.RESERVED.search(x["path"])
                and safe(x["path"])
            }
        )
        found = []
        for path in links:
            if only and path != only:
                continue
            dest = browser.tool.policy.validate(path)
            response = await page.goto(
                dest, wait_until="domcontentloaded", timeout=16000
            )
            if not response or response.status != 200 or page.url != dest:
                continue
            state, _ = await browser.ui_snapshot()
            fields = state.get("prerequisites")
            if (
                fields
                and not state.get("identity_prompt")
                and state.get("path") == path
            ):
                found.append(dict(actor="member", path=path, fields=fields))
        return found
    finally:
        await browser.tool.close()


async def prepare(sb, target, report, model, thread, save):
    if (
        (sb.project.get("php_profile") or {}).get("kind") != "doctrine_migrate"
        or set(sb.sessions) != {"member"}
        or not report.get("blueprints")
        or not (sb.root / "src/DataFixtures").is_dir()
        or not report.get("session_entry")
    ):
        return
    row = None
    try:
        groups = list(definitions(sb.root))
        if not groups:
            return
        scope = await thread(owned, sb)
        if not scope:
            return
        entry = report["session_entry"]
        async with asyncio.timeout(60):
            forms = await observe(target, entry)
        if not forms:
            return
        values = await thread(inventory, scope)
        choices = [
            c for form in forms for c in options(sb.root, scope, groups, form, values)
        ]
        if not choices:
            return
        observed = dict(
            snapshot=sb.info["snapshot"],
            entry=entry,
            goals=[
                dict(id=b["id"], title=b["flow"]["title"], refs=b["refs"])
                for b in report["blueprints"]
                if b.get("refs") and safe(b["flow"]["title"])
            ],
        )
        if not observed["goals"]:
            return
        history = sb.info.setdefault("recovery", [])
        option = await recovery.choose(model, history, observed, choices, save)
        if not option:
            return
        row = history[-1]
        row.update(state="preparing")
        save()
        entry_form = option["form"]
        async with asyncio.timeout(60):
            require(
                [entry_form] == await observe(target, entry, entry_form["path"]),
                "待准备表单已经变化",
            )
        receipt = await thread(load_group, sb, option)
        row.update(result=receipt, state="unconfirmed")
        if not changed(option["before"], receipt):
            return
        async with asyncio.timeout(60):
            views = await observe(target, entry, entry_form["path"])
        row["views"] = views
        old = [k["field"] for k in entry_form["fields"]]
        if (
            len(views) == 1
            and old == [k["field"] for k in views[0]["fields"]]
            and all(k["available"] > 0 for k in views[0]["fields"])
        ):
            row.update(state="seeded")
            report["reference_data"] = dict(form=views[0], evidence=digest(row))
    except asyncio.CancelledError:
        if row is not None:
            row.update(state="interrupted")
        raise
    except Exception as exc:  # Optional readiness work must never cancel other checks.
        if row is not None:
            row.update(state="blocked", error=type(exc).__name__)
        else:
            sb.info["reference_probe"] = {
                "state": "blocked",
                "error": type(exc).__name__,
            }
    finally:
        save()
