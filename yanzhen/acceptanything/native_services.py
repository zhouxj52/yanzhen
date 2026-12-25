"""Provision independent test services. Never attach a worker to a running app."""

import secrets
from contextlib import contextmanager

from .configuration import django_postgres
from .formats import require


@contextmanager
def isolated_database(project, app, enabled):
    if not enabled or not django_postgres(app, project["django_settings"]):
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
        sb.infrastructure("database", ("postgres", "16-alpine"))
        service = sb.info["services"][-1]
        yield dict(
            network=net_id,
            url=f"postgresql://runner:{sb.secret}@database:5432/test",
            evidence=dict(
                scope="native-only",
                network="internal",
                provider=service["provider"],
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
            if "static" not in path.parts or path.suffix.lower() not in {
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
