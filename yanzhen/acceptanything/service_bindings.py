"""Resolve isolated app configuration from declarations, not development credentials."""

from __future__ import annotations

import hashlib
import re

import yaml

from .formats import require
from .runtime import text


def listener(files, port):
    observed = {}
    for path in files:
        for key, endpoint in re.findall(
            r'(?im)^[ \t]*ENV[ \t]+(LISTEN_ADDR|BIND_ADDR|HTTP_ADDR|SERVER_ADDR)(?:=|[ \t]+)"?((?:0\.0\.0\.0|127\.0\.0\.1|\[::\])?:\d+)"?[ \t]*(?:#.*)?$',
            text(path),
        ):
            if key == key.upper():
                observed.setdefault(key, set()).add(endpoint)
    return {
        k: f"0.0.0.0:{port}"
        for k, v in observed.items()
        if all(p.endswith(":" + str(port)) for p in v)
    }


def development_db(root):
    from .sandbox import checked_yaml, role

    configs = [
        root / ".devcontainer" / name
        for name in (
            "compose.yml",
            "compose.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
        )
    ]
    configs = [f for f in configs if f.is_file() and not f.is_symlink()]
    if len(configs) != 1:
        return None
    try:
        spec = checked_yaml(configs[0])
    except (ValueError, yaml.YAMLError):
        return None
    if not isinstance(spec, dict) or not isinstance(spec.get("services"), dict):
        return None
    versions = []
    names = set()
    for row in spec["services"].values():
        if not isinstance(row, dict):
            continue
        dep = role(str(row.get("image", "")))
        if dep and dep[0] == "postgres":
            if not re.fullmatch(
                r"(?:1[3-9]|2\d)(?:\.\d+)?(?:-alpine(?:\d+\.\d+)?)?", dep[1]
            ):
                return None
            versions.append(dep)
        elif not dep:
            env = row.get("environment", {})
            if isinstance(env, (dict, list)):
                names.update(x.split("=", 1)[0] for x in env if isinstance(x, str))
    if len(versions) != 1:
        return None
    return versions[0], configs[0], names


def bindings(root):
    """Keep names and file fingerprints only. Never re-use credentials or endpoint values."""
    supplied = {}
    keys = r"(?:DATABASE_URL|DATABASE_DSN|POSTGRES_URL|POSTGRES_DSN|RUN_MIGRATIONS|AUTO_MIGRATE|MIGRATE_ON_START|CREATE_ADMIN|ADMIN_USERNAME|ADMIN_PASSWORD|ADMIN_EMAIL)"
    for p in sorted(root.rglob("*.go")):
        if p.name.endswith("_test.go") or p.is_symlink():
            continue
        rel = p.relative_to(root)
        if set(rel.parts) & {
            "fixtures",
            "vendor",
            "node_modules",
            "test",
            "tests",
            "examples",
            "example",
            "testdata",
            "mock",
            "mocks",
        }:
            continue
        if any((root / d / "go.mod").is_file() for d in rel.parents if str(d) != "."):
            continue
        body = text(p)
        for n, line in enumerate(body.splitlines(), 1):
            if line.strip().startswith(("//", "/*", "*")):
                continue
            for name in re.findall(
                r'(?:\bos\.(?:Getenv|LookupEnv)\(\s*"('
                + keys
                + r')"\s*\)|^\s*"('
                + keys
                + r')"\s*:\s*(?:\{|[A-Za-z_]))',
                line,
            ):
                key = name[0] or name[1]
                supplied.setdefault(
                    key,
                    dict(
                        path=rel.as_posix(),
                        line=n,
                        sha256=hashlib.sha256(body.encode()).hexdigest(),
                    ),
                )
    return supplied


def go_database(sb, root):
    """A runtime hint needs both a declared driver and a matching local provider."""
    if not re.search(
        r"(?m)^\s*(?:require\s+)?github\.com/(?:jackc/pgx(?:/v\d+)?|lib/pq)\s+v\S+\s*$",
        text(root / "go.mod"),
    ):
        return {}
    hints = development_db(root)
    existing = [
        r["name"]
        for r in sb.info["services"]
        if r.get("requested", "").startswith("postgres:")
    ]
    if len(existing) > 1 or not existing and not hints:
        return {}
    declared = bindings(root)
    urls = sorted(
        set(declared) & {"DATABASE_URL", "DATABASE_DSN", "POSTGRES_URL", "POSTGRES_DSN"}
    )
    if len(urls) != 1:
        return {}
    provider = existing[0] if existing else "db"
    require(provider not in sb.services or provider in existing, "数据库服务名称不唯一")
    if not existing:
        sb.infrastructure(provider, hints[0])
    env = {
        urls[0]: f"postgresql://runner:{sb.secret}@{provider}:5432/test?sslmode=disable"
    }
    flags = sorted(
        set(declared) & {"RUN_MIGRATIONS", "AUTO_MIGRATE", "MIGRATE_ON_START"}
    )
    if len(flags) == 1:
        env[flags[0]] = "1"
    if hints and not existing and not sb.fixture:
        required = {"CREATE_ADMIN", "ADMIN_PASSWORD", "ADMIN_USERNAME"}
        if required <= set(declared) & hints[2]:
            from .fixtures import synthetic

            seed = synthetic()
            fields = {"ADMIN_PASSWORD": "password", "ADMIN_USERNAME": "account"}
            if "ADMIN_EMAIL" in declared and "ADMIN_EMAIL" in hints[2]:
                fields["ADMIN_EMAIL"] = "email"
            env.update({k: seed[v] for k, v in fields.items()})
            env["CREATE_ADMIN"] = "1"
            sb.fixture = seed
            sb.info["identity_seed"] = dict(
                initializer="isolated_environment",
                bindings=fields,
                sources={
                    k: declared[k] for k in sorted(set(fields) | {"CREATE_ADMIN"})
                },
            )
    sb.info["database_binding"] = dict(
        provider=provider,
        kind="postgres",
        keys=sorted(env),
        origin=hints[1].relative_to(root).as_posix()
        if not existing
        else "isolated_service",
        sources={k: declared[k] for k in sorted(env)},
    )
    return env


def go_local_password(sb, module, container):
    """Generate a disposable app password, never copy a value from an example."""
    if sb.fixture or container != sb.root:
        return {}
    example = container / ".env.example"
    if not example.is_file() or example.is_symlink():
        return {}
    declared = re.search(r"(?m)^module[ \t]+([\w./-]+)[ \t]*$", text(module / "go.mod"))
    if not declared:
        return {}
    prefix = declared[1].split("/")[-1].upper().replace("-", "_")
    key = prefix + "_PASSWORD"
    if not re.fullmatch("[A-Z][A-Z0-9_]*", prefix) or prefix in {
        "POSTGRES",
        "REDIS",
        "MYSQL",
        "DB",
        "DATABASE",
        "SMTP",
        "S3",
        "MAIL",
        "ADMIN",
    }:
        return {}
    names = re.findall(
        r"(?m)^[ \t]*(?:export[ \t]+)?([A-Z][A-Z_0-9]*PASSWORD)[ \t]*=", text(example)
    )
    if names != [key]:
        return {}
    refs = []
    for path in sorted(module.rglob("*.go")):
        rel = path.relative_to(module)
        if (
            path.name.endswith("_test.go")
            or path.is_symlink()
            or {
                "vendor",
                "testdata",
                "node_modules",
                "tests",
                "test",
                "examples",
                "example",
                "fixtures",
                "mocks",
                "mock",
            }
            & set(rel.parts)
        ):
            continue
        if any((module / x / "go.mod").is_file() for x in rel.parents if str(x) != "."):
            continue
        for i, line in enumerate(text(path).splitlines(), 1):
            if re.search(
                r'^\s*(?:var\s+)?(?:pass(?:word)?|pwd)\b[\w, \t]*?\s*:?=\s*(?:os\.(?:Getenv|LookupEnv)|readSecretEnv)\(\s*"'
                + key
                + r'"\s*[,)]',
                line,
                re.I,
            ):
                if '"' + key + '"' in line:
                    refs.append(dict(path=path.relative_to(sb.root).as_posix(), line=i))
    if len(refs) != 1:
        return {}
    import secrets

    sb.info["ephemeral_password"] = dict(
        variable=key, source=refs[0], template=example.name, authenticated=False
    )
    return {key: secrets.token_urlsafe(24)}
