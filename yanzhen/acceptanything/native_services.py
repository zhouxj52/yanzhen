"""Provision independent test services. Never attach a worker to a running app."""

import secrets
from contextlib import contextmanager

from .configuration import django_postgres
from .formats import require


@contextmanager
def isolated_database(project, app, enabled, *, php_profile=None):
    from .symfony_runtime import DATABASES
    if php_profile:
        if php_profile["database"] not in DATABASES:
            require(php_profile["database"] == "sqlite", "未确认的原生数据库")
            yield None
            return
    elif not enabled or not django_postgres(app, project["django_settings"]):
        yield None
        return
    from .sandbox import Sandbox, call

    sb = Sandbox(secrets.token_hex(16), project)
    try:
        sb.net = sb.network(True)
        net_id = sb.networks[0]
        require(
            call("network", "inspect", "--format", "{{.Internal}}", net_id) == "true",
            "测试网络并非内部网络",
        )
        sb.infrastructure("database", DATABASES[php_profile["database"]] if php_profile else ("postgres", "16-alpine"))
        service = sb.info["services"][-1]
        proof = service.get("probe") or {}
        require(proof.get("state") == "ready" and proof.get("method") == "database-query",
                "原生测试数据库缺少查询就绪证据")
        yield dict(
            network=net_id,
            **({"secret": sb.secret} if php_profile else {"url": f"postgresql://runner:{sb.secret}@database:5432/test"}),
            evidence=dict(
                scope="native-only",
                network="internal",
                provider=service["provider"],
                probe=service["probe"],
                image=service["image"],
            ),
        )
    finally:
        require(not sb.close(), "原生测试的独立数据库或网络未释放")


def copy_assets(origin, rows, dest):
    """Copy only attested additional static files into the temporary native workspace."""
    from pathlib import Path
    from hashlib import sha256

    copied = []
    for row in rows:
        if row.get("state") != "ready":
            continue
        for artifact in row.get("files", []):
            if not isinstance(artifact, dict) or not artifact.get("path"):
                continue
            path = Path(artifact["path"])
            is_index = row.get("vite") and path.as_posix() == row["vite"]["destination"]+"/.vite/manifest.json"
            if "static" not in path.parts or not is_index and path.suffix.lower() not in {
                ".css",
                ".js",
                ".mjs",
                ".woff",
                ".woff2",
                ".png",
                ".webp",
                ".jpg",
                ".svg",
            }:
                continue
            src = origin / path
            dst = dest / path
            require(
                not path.is_absolute()
                and ".." not in path.parts
                and src.resolve().is_relative_to(origin.resolve())
                and dst.resolve().is_relative_to(dest.resolve())
                and not src.is_symlink(),
                "静态资源路径不合法",
            )
            if dst.exists() or dst.is_symlink():
                continue
            data = src.read_bytes()
            require(
                sha256(data).hexdigest() == artifact["sha256"], "静态资源与构建记录不符"
            )
            dst.parent.mkdir(parents=True, exist_ok=True)
            with dst.open("xb") as f:
                f.write(data)
            copied.append(artifact)
    return copied


def collect_static(app, settings, common, bindings):
    """Prepare framework assets on disposable storage for native tests only."""
    import ast
    import hashlib
    import re

    from ..verifyagent.source_runner import docker

    if not (
        (app / "manage.py").is_file()
        and re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", settings)
        and [v for k, v in bindings.items() if k.endswith("STATIC_ROOT")] == ["/tmp/acceptance-static_root"]
        and any(p.is_dir() for p in app.glob("*/static"))
    ):
        return
    file = app.joinpath(*settings.split(".")).with_suffix(".py")
    if not file.is_file() or not file.resolve().is_relative_to(app.resolve()):
        return
    try:
        root = ast.parse(file.read_bytes())
    except (SyntaxError, RecursionError, ValueError):
        return
    installed = [n.value for n in root.body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id=="INSTALLED_APPS" for t in n.targets)]
    if not any(isinstance(v, (ast.Tuple, ast.List)) and any(isinstance(e,ast.Constant)
               and e.value=="django.contrib.staticfiles" for e in v.elts) for v in installed):
        return
    cmd = ["python", "-P", "-m", "django", "collectstatic", "--noinput", "--verbosity", "0",
           "--settings", settings]
    try:
        proc = docker("exec", "-e", "PYTHONPATH=.:/tmp/project:/tmp/project/src",
                      *common[1:], *cmd, check=False, capture=True, timeout=180)
        ready = docker("exec", *common[1:], "test", "-d", "/tmp/acceptance-static_root",
                       check=False)
        return dict(command=cmd, exit_code=proc.returncode, record=dict(
            scope="native-only", destination="temporary", observed_directory=ready.returncode==0,
            stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),
            settings_sha256=hashlib.sha256(file.read_bytes()).hexdigest()))
    except ValueError:
        return dict(command=cmd,exit_code=None,record=dict(scope="native-only",status="blocked"))


@contextmanager
def isolated_pytest(project, profile):
    """Keep disposable pytest data off the business network and out of evidence."""
    import re

    from . import extensions, registry
    from .sandbox import Sandbox, call

    slots = profile["services"]
    require(slots and set(slots) <= {"postgres", "redis"}, "测试服务清单无效")
    sb = Sandbox(secrets.token_hex(16), project)
    try:
        sb.net = sb.network(True)
        net_id = sb.networks[0]
        require(
            re.fullmatch(r"[a-f0-9]{64}", net_id)
            and call("network", "inspect", "--format", "{{.Internal}}", net_id)
            == "true",
            "原生测试需要独占内部网络",
        )
        bindings, services, events = {}, {}, []
        for kind, item in sorted(slots.items()):
            tag = kind + ":" + item["version"]
            require(extensions._PROVIDER.fullmatch(tag), "测试服务版本无效")
            host = "native-" + kind
            with registry.tracing(events):
                sb.infrastructure(host, (kind, item["version"]))
            service = sb.info["services"][-1]
            proof = service.get("probe") or {}
            require(
                service["name"] == host
                and service["requested"] == tag
                and proof.get("state") == "ready"
                and proof.get("method")
                == ("database-query" if kind == "postgres" else "ping"),
                "原生测试服务缺少就绪证据",
            )
            if service["provider"] not in (tag, "mirror.gcr.io/library/" + tag):
                require(
                    any(
                        r.get("requested") == tag
                        and r.get("state") == "confirmed"
                        and r.get("image") == service["image"]
                        and r.get("tag") == service["provider"]
                        for r in events
                    ),
                    "测试服务镜像中转缺少来源记录",
                )
            row = {
                k: service[k]
                for k in (
                    "name",
                    "container",
                    "requested",
                    "provider",
                    "image",
                    "probe",
                )
            }
            if kind == "postgres":
                row["extensions"] = extensions.ensure_extensions(
                    service["container"], tuple(profile["extensions"])
                )
                uri = f"postgresql://runner:{sb.secret}@{host}:5432/test"
            else:
                uri = f"redis://{host}:6379/0"
            services[kind] = row
            bindings[item["fixture"]["key"]] = uri
        yield {
            "network": net_id,
            "bindings": bindings,
            "evidence": {
                "version": 1,
                "scope": "native-only",
                "network": "internal",
                "network_id": net_id,
                "snapshot": project["source_sha256"],
                "profile": profile,
                "services": services,
                "registry": events,
            },
        }
    finally:
        require(not sb.close(), "原生测试独立服务或网络未释放")


# The worker must independently reach the private peers, not just the provider's loopback.
# No project modules, connection strings or credentials are imported by these probes.
PYTEST_REACH = """import socket,sys
for kind in sys.argv[1:]:
    with socket.create_connection(('native-'+kind,5432 if kind=='postgres' else 6379),timeout=4) as client:
        if kind=='redis':
            client.sendall(b'*1\\r\\n$4\\r\\nPING\\r\\n')
            if client.makefile('rb').readline(32)!=b'+PONG\\r\\n':
                sys.exit(2)
    print(kind)
"""


def pytest_report_text(db, value):
    """Parameter IDs can contain fixture values. Redact before any length truncation."""
    from urllib.parse import urlsplit

    for address in db["bindings"].values():
        value = value.replace(address, "[REDACTED]")
        password = urlsplit(address).password
        if password:
            value = value.replace(password, "[REDACTED]")
    return value


def pytest_environment(db, worker, image):
    """Prove network membership before passing ephemeral URLs to pytest alone."""
    import json
    import re

    from ..verifyagent.source_runner import docker
    from .sandbox import call

    receipt = db["evidence"]
    net = db["network"]
    worker_id = call("inspect", "--format", "{{.Id}}", worker)
    require(
        re.fullmatch("[0-9a-f]{64}", worker_id)
        and call("inspect", "--format", "{{.Image}}", worker_id) == image,
        "原生测试容器镜像与执行计划不一致",
    )
    peers = [worker_id, *(r["container"] for r in receipt["services"].values())]
    state = json.loads(
        call(
            "network",
            "inspect",
            "--format",
            '{"internal":{{json .Internal}},"members":{{json .Containers}}}',
            net,
        )
    )
    require(
        state["internal"] is True and sorted(state["members"]) == sorted(peers),
        "原生测试网络非独占",
    )
    for peer in peers:
        networks = json.loads(
            call("inspect", "--format", "{{json .NetworkSettings.Networks}}", peer)
        )
        require(
            [v["NetworkID"] for v in networks.values()] == [net],
            "原生测试服务或工作容器连接了其他网络",
        )
    checks = sorted(receipt["services"])
    probe = docker(
        "exec",
        worker_id,
        "python",
        "-I",
        "-S",
        "-c",
        PYTEST_REACH,
        *checks,
        timeout=20,
        capture=True,
        check=False,
    )
    require(
        probe.returncode == 0 and probe.stdout.decode("ascii").splitlines() == checks,
        "原生测试容器未连通所有临时服务",
    )
    receipt["worker"] = {
        "container": worker_id,
        "image": image,
        "members": sorted(peers),
        "reached": checks,
        "bindings": sorted(db["bindings"]),
    }
    return tuple(
        part
        for key, value in sorted(db["bindings"].items())
        for part in ("-e", key + "=" + value)
    )
