"""Deliver attested build output at a framework-declared static URL in the isolated edge.

No directory fallback, no source tree on the gateway. Only identical, non-hidden
browser assets are materialized in a separate, read-only directory.
"""

from __future__ import annotations

import ast
from hashlib import sha256
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import httpx

from .formats import require


def static_prefix(settings):
    try:
        tree = ast.parse(settings.read_bytes())
    except (SyntaxError, OSError, ValueError, RecursionError):
        return
    values = [
        n.value
        for n in tree.body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == "STATIC_URL"
    ]
    if len(values) != 1 or not isinstance(values[0], ast.Constant):
        return
    v = values[0].value
    if isinstance(v, str) and re.fullmatch(
        r"/(?:[a-zA-Z0-9_-]+/)*(?:static|assets)/", v
    ):
        return v


def collect(root, build, prefix, dest):
    require(
        isinstance(prefix, str)
        and re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)*(?:static|assets)/", prefix),
        "未找到唯一的静态 URL 前缀",
    )
    relative = Path(build["output"])
    require(
        relative.as_posix() == build["vite"]["destination"]
        and re.fullmatch(r"[\w-]+(?:/[\w-]+)*", relative.as_posix())
        and relative.parts.count("static") == 1
        and "static" in relative.parts[:-1],
        "构建产物目录无效",
    )
    inside = relative.parts[relative.parts.index("static") + 1 :]
    mappings = []
    entrypoints = set()
    for f in build["files"]:
        name = f["path"]
        key = Path(name).relative_to(relative)
        require(
            not key.is_absolute() and ".." not in key.parts and "\\" not in name,
            "静态文件越界",
        )
        path = root / name
        require(
            not path.is_symlink()
            and path.resolve().is_relative_to(root.resolve())
            and path.is_file(),
            "静态文件路径失效",
        )
        content = path.read_bytes()
        require(
            sha256(content).hexdigest() == f["sha256"] and len(content) == f["size"],
            "静态文件与构建记录不一致",
        )
        if key.as_posix() == ".vite/manifest.json":
            index = json.loads(content)
            entrypoints.update(
                i["file"] for i in index.values() if i.get("isEntry") is True
            )
            continue
        if not re.fullmatch(
            r"[a-zA-Z0-9_@-][a-zA-Z0-9_.@-]*(?:/[a-zA-Z0-9_@-][a-zA-Z0-9_.@-]*)*",
            key.as_posix(),
        ) or key.suffix.lower() not in {
            ".js",
            ".mjs",
            ".css",
            ".png",
            ".ico",
            ".jpg",
            ".jpeg",
            ".webp",
            ".gif",
            ".svg",
            ".woff",
            ".woff2",
            ".ttf",
            ".otf",
            ".webmanifest",
            ".wasm",
            ".avif",
            ".eot",
        }:
            continue
        url = prefix + Path(*inside, key).as_posix()
        if not re.fullmatch(r"/[a-zA-Z0-9_@.-]+(?:/[a-zA-Z0-9_@.-]+)*", url):
            continue
        dst = dest / url[1:]
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as w:
            w.write(content)
        dst.chmod(0o444)
        mappings.append(dict(source=name, url=url, size=f["size"], sha256=f["sha256"]))
    require(mappings, "没有可交付脚本")
    for item in mappings:
        item["entry"] = (
            Path(item["source"]).relative_to(relative).as_posix() in entrypoints
        )
    require(
        not entrypoints or sum(x["entry"] for x in mappings) == len(entrypoints),
        "未交付 Vite 入口",
    )
    return mappings


# Paths are derived from declared Django application modules, not from URLs
# observed in a browser. Deliver only typed binary assets, never scripts or arbitrary uploads.
BINARIES = {
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".ttf": (b"\x00\x01\x00\x00", b"true"),
    ".otf": (b"OTTO",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".ico": (b"\x00\x00\x01\x00",),
}


def app_assets(root, project, settings, prefix, dest, reserved):
    if not project or not project.resolve().is_relative_to(root.resolve()):
        return []
    try:
        parsed = ast.parse(settings.read_bytes())
    except (SyntaxError, OSError, ValueError, RecursionError):
        return []
    nodes = [
        v.value
        for v in parsed.body
        if isinstance(v, ast.Assign)
        and any(isinstance(k, ast.Name) and k.id == "INSTALLED_APPS" for k in v.targets)
    ]
    names = {
        n.value
        for v in nodes
        if isinstance(v, (ast.List, ast.Tuple))
        for n in v.elts
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    if "django.contrib.staticfiles" not in names:
        return []
    candidates = {}
    base = project.resolve()
    for app in sorted(names):
        if not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", app):
            continue
        component = app.split(".apps.")[0]
        sub = project.joinpath(*component.split(".")) / "static"
        if (
            not sub.is_dir()
            or sub.is_symlink()
            or not sub.resolve().is_relative_to(base)
        ):
            continue
        for path in sub.rglob("*"):
            if (
                path.suffix.lower() not in BINARIES
                or not path.is_file()
                or path.is_symlink()
            ):
                continue
            rel = path.relative_to(sub).as_posix()
            if not re.fullmatch(
                r"(?:[a-zA-Z0-9_@-][a-zA-Z0-9_@.-]*/)*[a-zA-Z0-9_@-][a-zA-Z0-9_@.-]*",
                rel,
            ) or not path.resolve().is_relative_to(sub.resolve()):
                continue
            url = prefix + rel
            if url in reserved:
                continue
            candidates.setdefault(url, {})[path] = app
    records = []
    for url, choices in sorted(candidates.items()):
        # A shadowed entry is inconclusive. Do not choose an application by sort order.
        if len(choices) != 1:
            continue
        path, app = next(iter(choices.items()))
        raw = path.read_bytes()
        if not raw.startswith(BINARIES[path.suffix.lower()]):
            continue
        target = dest / url[1:]
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as out:
            out.write(raw)
        target.chmod(0o444)
        records.append(
            dict(
                source=path.relative_to(root).as_posix(),
                url=url,
                entry=False,
                size=len(raw),
                sha256=sha256(raw).hexdigest(),
                origin="django-static",
                app=app,
                module=project.relative_to(root).as_posix(),
            )
        )
    return records


def stage(sb, settings, project=None):
    prefix = static_prefix(settings)
    builds = [
        b
        for b in sb.info.get("static_builds", [])
        if b.get("state") == "ready" and b.get("vite")
    ]
    if not builds:
        return
    sb.delivery_root = None
    dest = Path(tempfile.mkdtemp(dir=sb.root.parent, prefix="web-"))
    try:
        files = [item for b in builds for item in collect(sb.root, b, prefix, dest)]
        files.extend(
            app_assets(
                sb.root, project, settings, prefix, dest, {x["url"] for x in files}
            )
        )
        for p in [dest, *dest.rglob("*")]:
            if p.is_dir():
                p.chmod(0o755)
        sb.delivery_root = dest
        sb.info["static_delivery"] = dict(
            state="staged",
            prefix=prefix,
            settings=settings.relative_to(sb.root).as_posix(),
            settings_sha256=sha256(settings.read_bytes()).hexdigest(),
            files=files,
        )
    except (ValueError, KeyError, TypeError, OSError, RecursionError) as exc:
        sb.info["static_delivery"] = dict(state="unbound", error=type(exc).__name__)
        sb.issues.append("静态 URL 或资源清单无法核对")


def edge(sb):
    root = getattr(sb, "delivery_root", None)
    if root is None:
        return "", []
    require(
        root.is_dir()
        and not root.is_symlink()
        and root.resolve().parent == sb.root.resolve().parent
        and root.name.startswith("web-"),
        "缺少本次隔离构建目录",
    )
    rules = []
    for item in sb.info["static_delivery"]["files"]:
        url = item["url"]
        require(
            re.fullmatch(r"(?:/[A-Za-z0-9_@-][A-Za-z0-9_@.-]*)+", url)
            and sha256((root / url[1:]).read_bytes()).hexdigest() == item["sha256"],
            "未认可的静态资源绑定",
        )
        rules.append(
            "location = "
            + url
            + " { root /srv/yz-assets; limit_except GET { deny all; } }"
        )
    return "\n".join(rules), [
        "--mount",
        f"type=bind,source={root},target=/srv/yz-assets,readonly",
    ]


def verify(sb):
    receipt = sb.info.get("static_delivery", {})
    if receipt.get("state") != "staged":
        return
    receipt.update(state="unconfirmed", observations=[])
    try:
        landing = sb.info["readiness_history"][-1].get("landing", {}).get("path", "/")
        files = {x["url"]: x for x in receipt["files"]}
        with httpx.Client(
            base_url=sb.origin, trust_env=False, follow_redirects=False, timeout=12
        ) as client:
            require(
                landing.startswith("/")
                and not landing.startswith("//")
                and "\\" not in landing,
                "未绑定的入口",
            )
            result = client.get(landing)
            require(result.status_code == 200, "页面无法加载")
            receipt.update(
                page=landing, document_sha256=sha256(result.content).hexdigest()
            )
            links = set()
            for node in BeautifulSoup(result.content, "html.parser").select(
                "script[src],link[rel=modulepreload][href],link[rel=stylesheet][href]"
            ):
                address = urljoin(str(result.url), node.get("src") or node.get("href"))
                if address.startswith(sb.origin + "/") and urlsplit(
                    address
                ).path.startswith(receipt["prefix"]):
                    links.add(urlsplit(address).path)
            for path in sorted(links & files.keys()):
                asset = client.get(path)
                receipt["observations"].append(
                    dict(
                        url=path,
                        status=asset.status_code,
                        size=len(asset.content),
                        sha256=sha256(asset.content).hexdigest(),
                        mime=asset.headers.get("content-type", "").split(";")[0],
                    )
                )
            rows = receipt["observations"]
            require(
                rows
                and all(
                    x["status"] == 200
                    and x["sha256"] == files[x["url"]]["sha256"]
                    and x["size"] == files[x["url"]]["size"]
                    for x in rows
                )
                and any(
                    x["url"].endswith((".js", ".mjs"))
                    and x["mime"] in ("application/javascript", "text/javascript")
                    and (
                        files[x["url"]]["entry"]
                        or not any(f["entry"] for f in files.values())
                    )
                    for x in rows
                ),
                "没有从页面取回可比对的构建入口",
            )
            receipt["state"] = "matched"
    except (ValueError, httpx.HTTPError, KeyError, IndexError, OSError) as exc:
        receipt["error"] = type(exc).__name__
        sb.issues.append("入口脚本与构建产物尚未核对")
