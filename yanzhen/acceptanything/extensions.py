"""Recognise explicit CI extension declarations. Run only fixed guest operations."""

from __future__ import annotations

import hashlib
import re
import shlex
from pathlib import Path

import yaml

from ..verifyagent.source_runner import docker
from .configuration import workflow_loader
from .formats import require

# Bundled contrib modules only. Nothing from a project is piped to psql.
EXTENSIONS = frozenset(
    {
        "unaccent",
        "pg_trgm",
        "uuid-ossp",
        "citext",
        "hstore",
        "pgcrypto",
        "btree_gist",
        "btree_gin",
    }
)
_CREATE = re.compile(
    r'(?i)CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"([a-z0-9_-]+)"|([a-z0-9_]+))\s*;?'
)
_PROVIDER = re.compile(
    r"(?:(?:docker\.io/|mirror\.gcr\.io/)(?:library/)?)?(postgres|redis):([1-9][0-9]?(?:\.[0-9]+){0,2}(?:-alpine(?:[0-9.]+)?)?)"
)


def ci_jobs(root: Path):
    root = root.resolve(strict=True)
    workflows = root / ".github/workflows"
    if (root / ".github").is_symlink() or workflows.is_symlink():
        return
    for path in sorted(workflows.glob("*.y*ml")):
        if (
            path.suffix not in {".yml", ".yaml"}
            or not path.is_file()
            or path.is_symlink()
            or path.resolve() != path
        ):
            continue
        content = path.read_bytes()
        try:
            doc = yaml.load(content.decode("utf-8-sig"), Loader=workflow_loader())
        except (UnicodeError, ValueError, yaml.YAMLError, RecursionError):
            if re.search(rb"(?i)CREATE\s+EXTENSION|\bpytest\b", content):
                raise ValueError("工作流存在歧义，未能核对测试服务") from None
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            continue
        for name, job in jobs.items():
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                continue
            if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z_][\w-]*", name):
                continue
            lines = [
                line.strip()
                for step in job["steps"]
                if isinstance(step, dict) and isinstance(step.get("run"), str)
                for line in step["run"].splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            yield (
                path.relative_to(root).as_posix(),
                hashlib.sha256(content).hexdigest(),
                name,
                job,
                lines,
            )


def services(job):
    result = {}
    rows = job.get("services") or {}
    require(isinstance(rows, dict), "工作流的测试服务格式不明确")
    for alias, spec in rows.items():
        image = (
            spec
            if isinstance(spec, str)
            else (spec.get("image") if isinstance(spec, dict) else None)
        )
        m = _PROVIDER.fullmatch(image) if isinstance(image, str) else None
        if not m:
            continue
        require(
            isinstance(alias, str)
            and re.fullmatch(r"[a-z][a-z0-9_-]*", alias)
            and m[1] not in result,
            "同一测试阶段的服务别名不唯一",
        )
        result[m[1]] = {"alias": alias, "version": m[2]}
    return result


def extension_names(lines, *, target=None, hosts=None):
    """Accept complete, literal one-statement psql invocations only."""
    selected = set()
    databases = set()
    for line in lines:
        if not re.search(r"(?i)\bCREATE\s+EXTENSION\b", line):
            continue
        argv = shlex.split(line, comments=True)
        require(
            argv
            and argv[0] == "psql"
            and len(argv) >= 3
            and argv[-2] in ("-c", "--command"),
            "扩展需要独立且明确的初始化声明",
        )
        args = argv[1:-2]
        database = None
        while args:
            flag = args.pop(0)
            if flag in ("-X", "-q", "-w"):
                continue
            if flag in (
                "-d",
                "--dbname",
                "-U",
                "--username",
                "-h",
                "--host",
                "-p",
                "--port",
            ):
                require(
                    args and re.fullmatch(r"[\w.-]+", args[0]), "扩展初始化参数存在歧义"
                )
                arg = args.pop(0)
                if flag in ("-h", "--host") and hosts is not None:
                    require(arg in hosts, "扩展初始化未使用测试服务")
                if flag not in ("-d", "--dbname"):
                    continue
            else:
                arg = flag
            require(
                database is None and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg),
                "目标数据库不明确",
            )
            database = arg
        if target and database is not None:
            require(database == target, "扩展初始化的数据库与测试地址不一致")
        databases.add(database)
        m = _CREATE.fullmatch(argv[-1].strip())
        require(m is not None, "扩展声明含未支持的操作")
        key = m[1] if m[1] else m[2].lower()
        require(key in EXTENSIONS, "扩展未列入受控内置清单")
        selected.add(key)
    require(len(databases) <= 1, "存在多个扩展目标数据库")
    return tuple(sorted(selected))


def detect_extensions(root: Path) -> tuple[str, ...]:
    """A repeated identical declaration is fine. Conflicting plans are not."""
    plans = set()
    for _, _, _, job, lines in ci_jobs(root):
        if not any(re.search(r"(?i)\bCREATE\s+EXTENSION\b", s) for s in lines):
            continue
        require("postgres" in services(job), "扩展声明缺少可确认的 PostgreSQL 服务")
        plans.add(extension_names(lines))
    require(len(plans) <= 1, "不同工作流的扩展声明冲突")
    return next(iter(plans), ())


_PSQL = (
    'PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=4 exec psql -X -w -qAt '
    '-v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"'
)


def ensure_extensions(container: str, extensions: tuple[str, ...]) -> dict:
    """Only the controlled PostgreSQL guest knows its disposable credentials."""
    require(
        isinstance(container, str) and re.fullmatch(r"[a-f0-9]{64}", container),
        "数据库实例标识无效",
    )
    require(
        isinstance(extensions, tuple)
        and all(isinstance(k, str) and k in EXTENSIONS for k in extensions)
        and len(set(extensions)) == len(extensions),
        "不接受未核对或重复的扩展",
    )
    names = sorted(extensions)
    if not names:
        return {"version": 1, "requested": [], "observed": [], "probe": "not-requested"}

    def psql(query):
        result = docker(
            "exec",
            container,
            "sh",
            "-ec",
            _PSQL,
            "extension-check",
            query,
            timeout=30,
            capture=True,
            check=False,
        )
        require(result.returncode == 0, "临时数据库扩展初始化或读回失败")
        return result.stdout.decode("ascii", errors="replace").splitlines()

    for name in names:
        psql(f'CREATE EXTENSION IF NOT EXISTS "{name}"')
    values = ",".join("'" + name + "'" for name in names)
    observed = sorted(
        psql(f"SELECT extname FROM pg_catalog.pg_extension WHERE extname IN ({values})")
    )
    require(observed == names, "临时数据库扩展未完整读回")
    return {
        "version": 1,
        "requested": names,
        "observed": observed,
        "probe": "pg_extension",
    }
