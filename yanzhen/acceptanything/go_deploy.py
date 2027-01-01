"""Translate verified Go deployment declarations to an isolated runtime.

Compose is only evidence. Never run project container images, shell commands,
Makefiles or entrypoints. Build a local main, using fresh test credentials.
"""

from __future__ import annotations

import hashlib
import json
import re

import yaml

from ..verifyagent.schema import digest
from .exploration import safe
from .fixtures import synthetic
from .formats import require
from .runtime import final_stage, go_program, port_hints
from .sandbox import deps, read, role

_COMPOSE = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
_SKIP = {
    "vendor",
    "docs",
    "test",
    "tests",
    "testdata",
    "examples",
    "fixtures",
    "node_modules",
}
_PG = r"(?m)^\s*(?:require\s+)?github\.com/(?:jackc/pgx(?:/v\d+)?|lib/pq)\s+v\S+\s*$"


def _file(path):
    return path.is_file() and not path.is_symlink()


def _tree(path):
    """Inspect scalar aliases without recursively expanding aliased collections."""
    root = yaml.compose(read(path), Loader=yaml.SafeLoader)
    visiting = set()
    visited = set()

    def walk(node):
        if isinstance(node, yaml.ScalarNode):
            require(
                node.tag
                in {
                    f"tag:yaml.org,2002:{name}"
                    for name in ("str", "int", "null", "bool", "float", "merge")
                },
                "不支持自定义标签",
            )
            return
        require(node is not None and id(node) not in visiting, "不支持循环引用")
        if id(node) in visited:
            return
        visiting.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            require(node.tag == "tag:yaml.org,2002:seq", "无效序列")
            for item in node.value:
                walk(item)
        else:
            require(
                isinstance(node, yaml.MappingNode)
                and node.tag == "tag:yaml.org,2002:map",
                "无效映射",
            )
            keys = set()
            for k, v in node.value:
                require(
                    isinstance(k, yaml.ScalarNode)
                    and k.tag in {"tag:yaml.org,2002:str", "tag:yaml.org,2002:merge"}
                    and k.value.casefold() not in keys,
                    "映射键重复或无效",
                )
                keys.add(k.value.casefold())
                walk(v)
        visiting.remove(id(node))
        visited.add(id(node))

    walk(root)
    return root


def _map(node):
    require(isinstance(node, yaml.MappingNode), "需要映射")
    obj = {k.value: v for k, v in node.value}
    require("<<" not in obj, "读取的声明不得含合并键")
    return obj


def _scalar(node):
    require(isinstance(node, yaml.ScalarNode), "只接受声明字面值")
    return node.value


def _args(node):
    require(isinstance(node, yaml.SequenceNode), "只接受显式参数列表")
    return [_scalar(x) for x in node.value]


def _phases(command, executable, source):
    """Decode a finite grammar into phases. No deployment text becomes shell."""
    argv = _args(command)
    if len(argv) == 3 and argv[:2] in (["sh", "-c"], ["/bin/sh", "-c"]):
        sections = [part.split() for part in argv[2].split("&&")]
    else:
        sections = [argv]
    phases = []
    seen = set()
    for i, section in enumerate(sections):
        require(
            section and section[0] in {executable, "./" + executable},
            "程序与镜像不匹配",
        )
        tokens = section[1:]
        flags = []
        while tokens:
            key = tokens.pop(0)
            require(key not in flags, "重复参数")
            if key == "--config":
                require(
                    tokens
                    and tokens.pop(0) in {"''", '""', ""}
                    and re.search(r'\.(?:String|StringSlice)\(\s*"config"\s*,', source),
                    "不是独立环境配置",
                )
                flags.extend(["--config", ""])
            else:
                require(
                    key
                    in {"--install", "--upgrade", "--migrate", "--yes", "--idempotent"}
                    and re.search(r'\.Bool\(\s*"' + key[2:] + r'"\s*,', source),
                    "不支持的启动参数",
                )
                flags.append(key)
        actions = set(flags) & {"--install", "--upgrade", "--migrate"}
        if i == len(sections) - 1:
            require(
                not actions and not set(flags) & {"--yes", "--idempotent"},
                "缺少最后的服务入口",
            )
            action = "serve"
        else:
            require(len(actions) == 1, "初始化动作不明确")
            action = next(iter(actions))[2:]
            require(
                action not in seen and (action != "install" or not seen),
                "初始化顺序错误或重复",
            )
            seen.add(action)
        phases.append({"action": action, "argv": flags})
    return phases


def _bindings(app, provider, port, source):
    environment = _map(app.get("environment"))
    fields = {}
    seeds = {}
    for key, node in environment.items():
        require(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", key), "环境键无效")
        value = _scalar(node)
        suffix = re.search(
            r"(?:^|_)(?:db|database|postgres)_+(host|port|user|username|password|database|name|dbname|ssl_?mode)$",
            key,
            re.IGNORECASE,
        )
        if suffix:
            kind = suffix[1].lower()
            kind = {
                "username": "user",
                "dbname": "database",
                "name": "database",
                "sslmode": "ssl_mode",
            }.get(kind, kind)
            if kind == "host":
                require(value == provider, "数据库不是本地服务")
            elif kind == "port":
                require(value == "5432", "数据库端口冲突")
            elif kind == "ssl_mode":
                require(value == "disable", "数据库加密选项不兼容")
            require(kind not in fields.values(), "数据库字段不唯一")
            fields[key] = kind
        elif re.search(
            r"(?i)(?:^|_)(?:address|listen_addr|bind_addr|http_addr|server_addr)$", key
        ) and value in {f"0.0.0.0:{port}", f":{port}", f"[::]:{port}"}:
            require("listener" not in fields.values(), "监听地址不唯一")
            fields[key] = "listener"
        elif re.search(
            r"(?:^|_)ADMIN_(?:USER(?:NAME)?|PASSWORD|EMAIL)$", key
        ) and re.search(r'\bos\.(?:Getenv|LookupEnv)\(\s*"' + key + r'"\s*\)', source):
            slot = {
                "USER": "account",
                "USERNAME": "account",
                "EMAIL": "email",
                "PASSWORD": "password",
            }[key.split("_")[-1]]
            require(slot not in seeds.values(), "身份字段不唯一")
            seeds[key] = slot
    require(
        {"host", "user", "database", "password"} <= set(fields.values()),
        "数据库字段不完整",
    )
    if not (
        "password" in seeds.values() and {"account", "email"} & set(seeds.values())
    ):
        seeds = {}
    return fields, seeds


def _binding(manifest, name, source, port):
    services = _map(_map(_tree(manifest)).get("services"))
    dbs = []
    for label, s in services.items():
        row = _map(s)
        if "image" in row:
            dep = role(_scalar(row["image"]))
            if (
                dep
                and dep[0] == "postgres"
                and re.fullmatch(
                    r"(?:1[3-9]|2\d)(?:\.\d+)?(?:-alpine(?:\d+\.\d+)?)?", dep[1]
                )
            ):
                dbs.append((label, dep[1]))
    require(len(dbs) == 1, "未确认唯一临时数据库")
    provider, version = dbs[0]
    require(
        re.fullmatch(r"[a-z][a-z0-9-]*", provider)
        and provider not in {"application", "yz-edge"},
        "数据库名称无效",
    )
    apps = []
    for label, s in services.items():
        row = _map(s)
        if label == provider or "command" not in row or "depends_on" not in row:
            continue
        dependencies = row["depends_on"]
        names = (
            list(_map(dependencies))
            if isinstance(dependencies, yaml.MappingNode)
            else _args(dependencies)
        )
        if names == [provider] and "ports" in row:
            exposed = _args(row["ports"])
            if len(exposed) == 1 and re.fullmatch(
                r"(?:127\.0\.0\.1:)?(?:\d+:)?" + str(port) + r"(?:/tcp)?", exposed[0]
            ):
                apps.append(row)
    require(len(apps) == 1, "无法唯一对应编排服务")
    phases = _phases(apps[0]["command"], name, source)
    fields, seeds = _bindings(apps[0], provider, port, source)
    return {
        "provider": provider,
        "database": "postgres:" + version,
        "phases": phases,
        "bindings": fields,
        "identity": seeds,
    }


def _candidate(module, root):
    from . import bun

    manifests = [module / name for name in _COMPOSE if _file(module / name)]
    require(
        len(manifests) == 1 and _file(module / "go.sum"), "需要唯一部署清单和模块锁"
    )
    manifest = manifests[0]
    mod = read(module / "go.mod")
    declared = re.search(r"(?m)^module[ \t]+([\w./-]+)[ \t]*$", mod)
    require(declared and re.search(_PG, mod), "Go 模块或 PostgreSQL 依赖未确认")
    name = declared[1].split("/")[-1]
    require(re.fullmatch(r"[\w][\w.-]*", name), "二进制名称无效")
    cmd = module / "cmd"
    entries = [module]
    if cmd.is_dir() and not cmd.is_symlink() and not (cmd / "go.mod").exists():
        entries.extend([cmd, *sorted(cmd.glob("*"))])
    entries = [
        p
        for p in entries
        if p.is_dir()
        and not p.is_symlink()
        and (p == module or not (p / "go.mod").exists())
        and all(_file(g) for g in p.glob("*.go"))
        and go_program(p)
    ]
    require(len(entries) == 1, "未确认唯一程序")
    entry = entries[0].relative_to(module).as_posix()
    require(re.fullmatch(r"[\w./-]+", entry), "入口无效")
    files = sorted(
        p for p in entries[0].glob("*.go") if not p.name.endswith("_test.go")
    )
    source = "\n".join(read(p) for p in files)
    recipes = [module / x for x in ("Dockerfile", "Containerfile") if _file(module / x)]
    require(len(recipes) == 1, "容器声明不唯一")
    recipe = recipes[0]
    commands = [
        json.loads(m[1])
        for line in final_stage(recipe)
        if (m := re.fullmatch(r"(?i)\s*CMD\s+(.+)", line))
    ]
    require(commands in [[[name]], [["./" + name]]], "容器程序不匹配")
    ports = port_hints(module)
    require(len(ports) == 1, "容器端口不唯一")
    port = ports[0]
    binding = _binding(manifest, name, source, port)
    assets = []
    evidence = [manifest, recipe, module / "go.mod", module / "go.sum", *files]
    for folder in bun.targets(module):
        d = module / folder
        if _SKIP.intersection(d.relative_to(module).parts) or any(
            (p / "go.mod").is_file()
            for p in (d, *d.parents)
            if p.is_relative_to(module) and p != module
        ):
            continue
        rel = d.relative_to(root).as_posix()
        require(
            re.fullmatch(r"[\w./-]+", rel)
            and d.resolve() == root.resolve() / rel
            and _file(d / "package.json")
            and _file(d / "bun.lock"),
            "前端声明路径无效",
        )
        assets.append(rel)
        evidence.extend([d / "package.json", d / "bun.lock"])
    fingerprint = digest(
        {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in evidence
        }
    )
    return dict(
        kind="go_deployment",
        directory=module.relative_to(root).as_posix(),
        entry=entry,
        port=port,
        **binding,
        bun_assets=assets,
        compose=manifest.relative_to(root).as_posix(),
        manifest=fingerprint,
    )


def alternatives(sb):
    if not getattr(sb, "networks", None) or getattr(sb, "pending_overlay", None):
        return []
    rows = []
    for file in sorted(sb.root.rglob("go.mod")):
        module = file.parent
        rel = module.relative_to(sb.root)
        if any(part in _SKIP or part.startswith(".") for part in rel.parts):
            continue
        try:
            if (
                not _file(file)
                or module.resolve() != sb.root.resolve() / rel
                or not re.fullmatch(r"[\w./-]+", rel.as_posix())
            ):
                continue
            choice = _candidate(module, sb.root)
            if safe(str(choice)):
                rows.append(choice)
        except (ValueError, TypeError, OSError, RecursionError, yaml.YAMLError):
            continue
    return rows


def _command(target, phases):
    # The runtime may need writable storage alongside templates. Use a disposable
    # copy of the module inside tmpfs. No repository command is interpolated.
    args = [target]
    script = [
        "set -eu",
        "echo compile > /tmp/.yz-stage",
        'go build -v -p=2 -mod=readonly -o /tmp/app "$1" 2>/tmp/.yz-compile || { tail -n 20 /tmp/.yz-compile >&2; exit 1; }',
        "shift",
        "cp -R . /tmp/runtime",
        "cd /tmp/runtime",
    ]
    for phase in phases:
        flags = phase["argv"]
        action = phase["action"]
        require(action in ("install","upgrade","migrate","serve"),"未知的服务初始化阶段")
        script.append("echo "+action+" > /tmp/.yz-stage")
        script.append(
            ("exec " if phase["action"] == "serve" else "")
            + "/tmp/app"
            + "".join(f' "${i + 1}"' for i in range(len(flags)))
        )
        if flags and phase["action"] != "serve":
            script.append(f"shift {len(flags)}")
        args.extend(flags)
    return ["-c", "\n".join(script), "launch", *args]


def launch(sb, option):
    """Use only the re-derived plan, ignoring model-provided executable strings."""
    from . import bun

    plan = next((row for row in alternatives(sb) if row == option), None)
    require(
        plan and not sb.services and not sb.fixture, "Go 部署依据变化或临时环境未隔离"
    )
    folder = sb.root / plan["directory"]
    image = deps(
        folder,
        "go",
        sb.info["dependencies"],
        public=sb.project.get("provenance", {}).get("anonymous") is True,
    )
    if "go-test" not in sb.project["runners"]:
        sb.project["runners"].pop("undetected", None)
        sb.project["runners"]["go-test"] = image
        sb.project["workdirs"]["go-test"] = plan["directory"]
    for rel in plan["bun_assets"]:
        output = bun.build_asset(sb, rel)
        require(
            output == sb.root / rel / "dist"
            and output.is_dir()
            and not output.is_symlink(),
            "静态产物未核实",
        )
    sb.infrastructure(plan["provider"], role(plan["database"]))
    env = {"GOMAXPROCS": "2", "GOMEMLIMIT": "1400MiB", "PORT": str(plan["port"])}
    values = {
        "host": plan["provider"],
        "user": "runner",
        "database": "test",
        "password": sb.secret,
        "ssl_mode": "disable",
        "port": "5432",
        "listener": f"0.0.0.0:{plan['port']}",
    }
    env.update({key: values[tag] for key, tag in plan["bindings"].items()})
    sb.info["database_binding"] = {
        "provider": plan["provider"],
        "kind": "postgres",
        "origin": plan["compose"],
        "keys": sorted(plan["bindings"]),
        "manifest": plan["manifest"],
    }
    if plan["identity"]:
        sb.fixture = synthetic()
        env.update({key: sb.fixture[tag] for key, tag in plan["identity"].items()})
        sb.info["identity_seed"] = {
            "initializer": "isolated_environment",
            "bindings": plan["identity"],
            "manifest": plan["manifest"],
        }
    target = "./" + plan["entry"]
    sb.start(
        "application",
        image,
        _command(target, plan["phases"]),
        env=env,
        source=True,
        work="/source/" + plan["directory"],
        entry="/bin/sh",
    )
    sb.primary = ("application", plan["port"])
    sb.info["services"][-1].update(
        entry="go build " + target,
        port=plan["port"],
        manifest=plan["manifest"],
        phases=[x["action"] for x in plan["phases"]],
        stages=["compile", *[x["action"] for x in plan["phases"]]],
    )
    sb.gateway()
