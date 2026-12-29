"""Combine a declared JS launcher with evidence-backed disposable data services.

Only specific environment *names* are extracted. All values point to fresh
in-network services. No production secrets, default passwords or original
connection strings are copied. A migration requires its own declared launcher,
a fresh database, a successful exit and an independent count of user tables.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from ..verifyagent.schema import digest, now
from .exploration import safe
from .formats import require
from .web_entry import (
    web_entry_chain,
    web_entry_file,
    web_entry_object,
    web_entry_option,
    web_entry_path,
)

# BEGIN WEB STATE GRAMMAR
WEB_STATE_BINDINGS = {
    "postgres": (
        {"pg", "postgres", "@prisma/adapter-pg"},
        {"DATABASE_URL", "POSTGRES_URL", "POSTGRESQL_URL"},
        "16-alpine",
        "database",
    ),
    "redis": (
        {"redis", "ioredis", "@redis/client"},
        {"REDIS_URL", "REDIS_CONNECTION_URL"},
        "7-alpine",
        "cache",
    ),
}
WEB_STATE_MIGRATIONS = {
    "db:migrate",
    "migrate",
    "db:init",
    "migrate:deploy",
    "db:migrate:deploy",
    "migrate:up",
}


def state_command(pkg, script):
    launch = web_entry_chain(pkg["scripts"], script)
    if not launch:
        return
    chain, raw = launch
    m = re.fullmatch(
        r"(node|tsx|node --import[= ]tsx) (?:\./)?((?:[A-Za-z0-9_.-]+/)*[\w.-]+\.(?:js|mjs|cjs|ts|mts|cts))",
        raw,
    )
    if m and web_entry_path(m[2]):
        if m[1] == "node" and re.search(r"\.(?:js|cjs|mjs)$", m[2]):
            return chain, ["node", "./" + m[2]]
        if m[1] != "node" and any(
            "tsx" in pkg.get(dep, {}) for dep in ("dependencies", "devDependencies")
        ):
            return chain, ["node", "--import=tsx", "./" + m[2]]


def state_file(path):
    return (
        web_entry_path(path)
        and not re.search(
            r"(?i)(?:^|[./_-])(?:spec|stories|tests?|testdata|benchmark|fixture|example|mock|mocks|playwright|vite|vitest|jest|cypress|storybook)(?:[./_-]|$)|\.d\.ts$",
            path,
        )
        and re.search(r"\.(?:tsx?|jsx?|mts|cts|mjs|cjs)$", path)
    )


def state_refs(raw):
    # Read static uses, not strings/comments or a value in .env. Preserve the
    # physical line number even when a multi-line block comment precedes it.
    tokens = re.compile(
        r"""(?ms)/\*.*?(?:\*/|\Z)|//[^\r\n]*|"""
        r""""(?:\\.|[^"\\])*"|"""
        + r"'(?:\\.|[^'\\])*'|"
        + r"""`(?:\\.|[^\\`])*`|"""
        + r"""(?<![\w.$])process\.env(?:\.([A-Z_0-9]+)\b|\[['"]([A-Z_0-9]+)['"]\])"""
    )
    line, offset = 1, 0
    for token in tokens.finditer(raw):
        line += raw.count("\n", offset, token.start())
        offset = token.start()
        field = token[1] or token[2]
        if field:
            yield line, field


def state_sources(root, folder, base):
    """Follow static local imports only. A neighboring service must not supply bindings."""
    if base["runtime"] == "next-dev":
        stack = [
            p
            for prefix in ("app", "pages", "src/app", "src/pages")
            for p in (folder / prefix).rglob("*")
            if p.is_file()
            and (prefix.endswith("pages") or p.stem in ("route", "layout", "page"))
        ]
    else:
        stack = [folder / base["argv"][-1]]
    visited = set()
    extensions = (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts")
    while stack:
        file = stack.pop()
        if file in visited or not file.is_relative_to(folder):
            continue
        visited.add(file)
        relative = file.relative_to(folder).as_posix()
        if (
            not state_file(relative)
            or not file.is_file()
            or any(
                (parent / "package.json").exists()
                for parent in file.parents
                if parent != folder and parent.is_relative_to(folder)
            )
        ):
            continue
        path = file.relative_to(root).as_posix()
        content = web_entry_file(root, path)
        raw = content.decode("utf-8-sig")
        yield path, raw, hashlib.sha256(content).hexdigest()
        for local in state_imports(raw):
            target = file.parent
            for part in Path(local).parts:
                if part == "..":
                    if target == folder:
                        break
                    target = target.parent
                elif re.fullmatch(r"[\w.-]+", part):
                    target /= part
                else:
                    break
            else:
                possible = (
                    [target]
                    if target.suffix
                    else [target.with_suffix(x) for x in extensions]
                    + [target / ("index" + x) for x in extensions]
                )
                if target.suffix in {".js", ".mjs", ".cjs"} and not target.exists():
                    possible = [
                        target.with_suffix(
                            {".js": ".ts", ".mjs": ".mts", ".cjs": ".cts"}[
                                target.suffix
                            ]
                        )
                    ]
                found = [p for p in possible if p.is_file() and not p.is_symlink()]
                if len(found) == 1:
                    stack.extend(found)


def state_imports(text):
    tokens = re.compile(
        r"""(?ms)/\*.*?(?:\*/|\Z)|//[^\r\n]*|"""
        + r"""(?<![\w.$])(?:from\s+|import\s+|(?:import|require)\s*\(\s*)['"](\.\.?/[\w./-]+)['"]|"""
        + r""""(?:\\.|[^"\\])*"|"""
        + r"'(?:\\.|[^'\\])*'|"
        + r"""`(?:\\.|[^\\`])*`"""
    )
    return [t[1] for t in tokens.finditer(text) if t[1]]


def web_state_option(root, directory, key):
    root = root.resolve(strict=True)
    base = web_entry_option(root, directory, key, stateful=True)
    if not base:
        return
    folder = root / directory
    pkg = json.loads(
        web_entry_file(root, (folder / "package.json").relative_to(root).as_posix()),
        object_pairs_hook=web_entry_object,
    )
    libs = pkg.get("dependencies", {})
    if not isinstance(libs, dict):
        return
    eligible = {
        kind
        for kind, (drivers, _, _, _) in WEB_STATE_BINDINGS.items()
        if drivers.intersection(libs)
    }
    if not eligible:
        return
    matches = {}
    for path, raw, fingerprint in sorted(
        state_sources(root, folder, base), key=lambda r: r[0]
    ):
        for n, name in state_refs(raw):
            if not any(name in WEB_STATE_BINDINGS[k][1] for k in eligible):
                continue
            matches.setdefault(name, []).append(
                {"file": path, "line": n, "sha256": fingerprint}
            )
    providers = []
    for kind in sorted(eligible):
        drivers, keys, version, name = WEB_STATE_BINDINGS[kind]
        use = keys.intersection(matches)
        if not use:
            continue
        if len(use) != 1:
            return
        field = next(iter(use))
        providers.append(
            {
                "service": name,
                "kind": kind,
                "field": field,
                "version": version,
                "drivers": sorted(drivers.intersection(libs)),
                "source": matches[field],
            }
        )
    if not providers:
        return
    migration = None
    jobs = sorted(WEB_STATE_MIGRATIONS.intersection(pkg["scripts"]))
    if jobs:
        if not any(x["kind"] == "postgres" for x in providers):
            return
        for script in jobs:
            command = state_command(pkg, script)
            if not command:
                return
            chain, argv = command
            if migration and migration["argv"] != argv:
                return
            source = (folder / argv[-1]).relative_to(root).as_posix()
            content = web_entry_file(root, source)
            if not migration:
                migration = {
                    "script": script,
                    "chain": chain,
                    "argv": argv,
                    "file": source,
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
    return {
        **base,
        "kind": "web_state",
        "providers": providers,
        "migration": migration,
        "scope": "new_internal_services",
    }


def state_tables(value):
    return type(value) is int and value >= 0


def state_grammar(opt):
    """Shape checks for review without a source tree. Full review rederives the offer as well."""
    kinds = []
    if not (
        opt.get("scope") == "new_internal_services"
        and type(opt.get("providers")) is list
        and opt["providers"]
    ):
        return False
    for dep in opt["providers"]:
        if (
            set(dep) != {"field", "service", "kind", "version", "drivers", "source"}
            or dep["kind"] not in WEB_STATE_BINDINGS
        ):
            return False
        valid, fields, version, service = WEB_STATE_BINDINGS[dep["kind"]]
        if (
            dep["field"] not in fields
            or dep["service"] != service
            or dep["version"] != version
            or not dep["drivers"]
            or dep["drivers"] != sorted(set(dep["drivers"]) & valid)
            or not dep["source"]
            or type(dep["source"]) is not list
        ):
            return False
        for item in dep["source"]:
            p = Path(item["file"])
            if (
                set(item) != {"file", "line", "sha256"}
                or not p.is_relative_to(opt["directory"])
                or not web_entry_path(item["file"])
                or not state_file(p.relative_to(opt["directory"]).as_posix())
                or type(item["line"]) is not int
                or item["line"] < 1
                or not re.fullmatch("[a-f0-9]{64}", item["sha256"])
            ):
                return False
        kinds.append(dep["kind"])
    if kinds != sorted(set(kinds)):
        return False
    migration = opt["migration"]
    if migration is None:
        return True
    if (
        set(migration) != {"script", "chain", "argv", "file", "sha256"}
        or "postgres" not in kinds
        or migration["script"] not in WEB_STATE_MIGRATIONS
        or not migration["chain"]
        or migration["chain"][0] != migration["script"]
        or len(set(migration["chain"])) != len(migration["chain"])
        or not all(re.fullmatch("[a-z][a-z0-9:_-]*", n) for n in migration["chain"])
        or not re.fullmatch("[a-f0-9]{64}", migration["sha256"])
    ):
        return False
    cmd = migration["argv"]
    return (
        type(cmd) is list
        and cmd[:-1] in (["node"], ["node", "--import=tsx"])
        and re.fullmatch(r"\./(?:[\w.-]+/)*[\w.-]+\.(?:js|mjs|cjs|ts|mts|cts)", cmd[-1])
        is not None
        and (len(cmd) == 3 or not cmd[-1].endswith(("ts", "mts", "cts")))
        and web_entry_path(cmd[-1][2:])
        and (Path(opt["directory"]) / cmd[-1]).as_posix() == migration["file"]
    )


# END WEB STATE GRAMMAR


def options(root):
    from yaml import YAMLError

    from .sandbox import dependency_files

    root = root.resolve(strict=True)
    accepted = []
    seen = set()
    for manifest in sorted(root.rglob("package.json")):
        rel = manifest.parent.relative_to(root).as_posix()
        if rel != "." and (not web_entry_path(rel) or not safe(rel)):
            continue
        try:
            pkg = json.loads(
                web_entry_file(root, manifest.relative_to(root).as_posix()),
                object_pairs_hook=web_entry_object,
            )
            for script in (
                "start",
                "dev",
                "serve",
                "start:dev",
                "dev:server",
                "start:server",
            ):
                if script not in pkg.get("scripts", {}):
                    continue
                item = web_state_option(root, rel, script)
                if not item or not state_grammar(item) or not safe(str(item)):
                    continue
                identity = digest(
                    [rel, item["argv"], item["providers"], item["migration"]]
                )
                if identity in seen:
                    continue
                _, materials = dependency_files(root / item["installation"], "js")
                if (
                    item["lock"] in materials
                    and (
                        Path(rel).relative_to(item["installation"]) / "package.json"
                    ).as_posix()
                    in materials
                ):
                    seen.add(identity)
                    accepted.append(item)
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            OSError,
            AttributeError,
            RecursionError,
            YAMLError,
        ):
            continue
    return accepted


def tables(sb):
    from .sandbox import call

    # The count comes from the database container, independent of the migration process.
    result = call(
        "exec",
        sb.services["database"],
        "sh",
        "-ec",
        'PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=3 exec psql -X -w -tA '
        '-v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" '
        '''-c "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') AND schemaname NOT LIKE 'pg_%'"''',
        timeout=18,
    )
    require(re.fullmatch("[0-9]+", result), "无法独立核实表数量")
    return int(result)


def initialize(sb, opt, image, prepare, member, verify):
    from .sandbox import call

    require(
        state_grammar(opt)
        and not sb.services
        and sb.networks
        and sb.net == sb.prefix + "-internal",
        "准备数据服务需要独占空环境",
    )
    row = sb.info["recovery"][-1]
    data = row["data_services"] = {"binding": digest(opt), "providers": []}
    env = {}
    for provider in opt["providers"]:
        verify()
        name = provider["service"]
        kind = provider["kind"]
        sb.infrastructure(name, (kind, provider["version"]))
        svc = sb.info["services"][-1]
        require(
            svc["name"] == name and svc["probe"]["state"] == "ready",
            "数据服务未通过查询",
        )
        data["providers"].append({"service": name, "receipt": digest(svc)})
        if kind == "postgres":
            data["before"] = tables(sb)
            require(data["before"] == 0, "必须使用全新数据库")
            env[provider["field"]] = f"postgresql://runner:{sb.secret}@{name}:5432/test"
        else:
            env[provider["field"]] = f"redis://{name}:6379/0"
    if migration := opt["migration"]:
        verify()
        event = data["migration"] = {
            "started": now(),
            "source": digest(migration),
            "image": image,
        }
        # Run only the declared node entry in a separate offline copy. No
        # lifecycle hooks, shell fragments or credentials supplied by a model.
        args = [
            "-ec",
            prepare + 'test "$1" = node; shift; exec node "$@"',
            "migration",
            opt["installation"],
            opt["lock"],
            member,
            *migration["argv"],
        ]
        ident = sb.start(
            "migration",
            image,
            args,
            env={
                **env,
                "CI": "true",
                "HOME": "/tmp",
                "BROWSER": "none",
                "npm_config_offline": "true",
            },
            source=True,
            entry="/bin/sh",
        )
        event.update(container=ident)
        exit_code = call("wait", ident, timeout=420)
        require(re.fullmatch("[0-9]+", exit_code), "迁移进程状态未知")
        event["exit_code"] = int(exit_code)
        event["ended"] = now()
        require(exit_code == "0", "初始化未成功退出")
        event["tables"] = tables(sb)
        require(event["tables"] > 0, "未观察到数据库迁移产生业务表")
        verify()
        require(
            sb.services["migration"] == ident
            and call("inspect", "--format", "{{.Id}}", ident) == ident
            and call("rm", "-fv", ident) == ident,
            "迁移容器释放未确认",
        )
        event["cleanup"] = "removed"
        del sb.services["migration"]
        sb.info["services"].pop()
    verify()
    return env


def after_start(sb, item):
    require(state_grammar(item), "未确认数据依赖")
    data = sb.info["recovery"][-1]["data_services"]
    if "before" in data:
        data["after"] = tables(sb)
        if "migration" in data:
            require(data["after"] >= data["migration"]["tables"], "启动后迁移表缺失")
    sb.info["warnings"].append(
        "数据服务为临时实例，仅验证依赖就绪和实际查询结果，未确认生产数据或版本兼容性"
    )
