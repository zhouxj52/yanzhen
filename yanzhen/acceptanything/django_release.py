"""Restore the declared production asset pipeline on a second disposable Django deployment.

Do not run shell snippets from repositories or reuse the original role cookies.
Only swap a lease after an observed production build and same-origin asset reads.
"""

from __future__ import annotations

import ast
import asyncio
import copy
import re
import shutil
import uuid
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from ..verifyagent.schema import digest, now
from . import django_recovery as cfg
from . import django_samples as samples
from . import python_node
from .formats import require

BUILD_NAME = re.compile(
    r"(?:build|rebuild|compile)(?:_?(?:frontend|assets|static|staticfiles))?"
)


def instructions(root, app, module):
    """Collect positive, standalone manage.py or python -m commands in setup documentation."""
    seen = set()
    for doc in sorted(root.rglob("*")):
        if (
            doc.suffix.lower() not in {".md", ".rst", ".adoc"}
            or not samples.candidate(doc, root)
            or doc.stem.lower()
            not in {
                "readme",
                "installation",
                "install",
                "deployment",
                "maintenance",
                "setup",
                "production",
                "development",
            }
        ):
            continue
        data = doc.read_bytes()
        for n, row in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            parsed = re.fullmatch(
                r"\s*(?:(?:\([\w-]+\))?\$\s+)?(?:(?:poetry|uv) run )?python3? (?:-m ([a-zA-Z_]\w*)|(?:\./)?([\w./-]*manage\.py)) ([a-z_]+)\s*",
                row,
            )
            if not parsed:
                continue
            alias, entry, name = parsed.groups()
            if not BUILD_NAME.fullmatch(name) or name in seen:
                continue
            if alias:
                target = app / alias / "__main__.py"
                if not python_node.local_file(root, target):
                    continue
                main = target.read_text(errors="replace")
                binding = re.search(
                    r"""setdefault\(\s*["']DJANGO_SETTINGS_MODULE["']\s*,\s*["']([\w.]+)["']\s*\)""",
                    main,
                )
                if (
                    not binding
                    or binding[1] != module
                    or not re.search(
                        r"\bexecute_from_command_line\(\s*(?:sys\.argv)?\s*\)", main
                    )
                ):
                    continue
            elif entry not in (
                "manage.py",
                (app / "manage.py").relative_to(root).as_posix(),
            ):
                continue
            definitions = [
                f
                for f in app.rglob("management/commands/" + name + ".py")
                if samples.candidate(f, root)
            ]
            if len(definitions) != 1 or samples.signature(definitions[0]) != []:
                continue
            definition = definitions[0]
            code = ast.parse(definition.read_bytes())
            collection = any(
                isinstance(v, ast.Call)
                and getattr(v.func, "id", None) == "call_command"
                and v.args
                and cfg._literal(v.args[0]) == "collectstatic"
                and any(
                    k.arg == "interactive"
                    and isinstance(k.value, ast.Constant)
                    and k.value.value is False
                    for k in v.keywords
                )
                for v in ast.walk(code)
            )
            commands = {
                tuple(cfg._literal(a) for a in node.args[0].elts)
                for node in ast.walk(code)
                if isinstance(node, ast.Call)
                and ast.unparse(node.func)
                in ("subprocess.check_call", "subprocess.run")
                and node.args
                and isinstance(node.args[0], (ast.List, ast.Tuple))
            }
            if (
                not collection
                or not {("npm", "ci"), ("npm", "run", "build")} <= commands
            ):
                continue
            seen.add(name)
            fields = dict(
                command=name,
                source=doc.relative_to(root).as_posix(),
                line=n,
                implementation=definition.relative_to(root).as_posix(),
            )
            if alias:
                fields["entry"] = target.relative_to(root).as_posix()
            yield fields


def options(sb):
    from .sandbox import MANAGED_ORIGINS

    p = sb.project
    env = sb.info
    if (
        sb.origin not in MANAGED_ORIGINS
        or not p.get("wheel_toolchain")
        or not p.get("django_settings")
        or any(item.get("state") == "ready" for item in env.get("recovery", ()))
        or env.get("release_build")
        or env.get("static_delivery")
        or env.get("environment") != "isolated"
        or env.get("snapshot") != p["source_sha256"]
        or (env.get("ready") or {}).get("application") != "application"
        or env.get("assembly")
        or (env.get("state") or {}).get("framework") != "django"
    ):
        return []
    image = p["runners"]["wheel"]
    base = p["runners"]["django-test"]
    sources = [
        x
        for x in env.get("dependencies", [])
        if x.get("stack") == "python-node"
        and x.get("status") == "ready"
        and x.get("manifest") == p["wheel_toolchain"]
        and x.get("image") == image
        and x.get("base") == base
    ]
    if len(sources) != 1:
        return []
    supply = sources[0]
    root = sb.root
    folder = p["workdirs"]["django-test"]
    app = root / folder
    module = p["django_settings"]
    if (
        not re.fullmatch(r"[\w./-]+", folder)
        or Path(folder).is_absolute()
        or ".." in Path(folder).parts
        or not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", module)
    ):
        return []
    settings = cfg._settings(app, module)
    if not python_node.local_file(root, settings) or not python_node.local_file(
        root, app / "manage.py"
    ):
        return []
    tree = cfg._tree(settings.read_bytes())
    values = cfg._assigned(tree)
    # A separate development JS origin would otherwise be blocked. Only the
    # documented non-debug branch may be tried. Never allow an external port.
    if not (
        isinstance(values.get("VITE_DEV_MODE"), ast.Name)
        and values["VITE_DEV_MODE"].id == "DEBUG"
        and "STATIC_ROOT" in values
        and "STATIC_URL" in values
    ):
        return []
    bindings = set()
    keys = cfg.layered_variables(
        app,
        module,
        tree,
        values.get("DEBUG"),
        r"(?:[A-Z][A-Z0-9_]*_)?DEBUG",
        method="getboolean",
        sources=bindings,
    )
    keys.update(cfg.wrapped_keys(app, module, settings.read_bytes(), names=("DEBUG",)))
    if len(keys) != 1 or any(not python_node.local_file(root, f) for f in bindings):
        return []
    debug = keys.pop()
    selected = []
    for opt in instructions(root, app, module):
        files = dict(supply["sources"])
        for f in (
            settings,
            *sorted(bindings),
            app / "manage.py",
            *(
                root / opt[key]
                for key in ("source", "implementation", "entry")
                if key in opt
            ),
        ):
            files[f.relative_to(root).as_posix()] = samples.sha(f.read_bytes())
        selected.append(
            dict(
                kind="release_assets",
                protocol=1,
                manifest=p["wheel_toolchain"],
                settings=module,
                folder=folder,
                application=base,
                worker=image,
                mode={debug: "false"},
                files=files,
                snapshot=p["source_sha256"],
                **opt,
            )
        )
    return selected


def probe(sb):
    from .sandbox import MANAGED_ORIGINS

    require(sb.origin in MANAGED_ORIGINS, "新网关尚未获得授权")
    with httpx.Client(trust_env=False, timeout=12, follow_redirects=False) as client:
        doc = client.get(sb.origin + "/")
        require(
            doc.status_code == 200
            and "text/html" in doc.headers.get("content-type", ""),
            "首页无 HTML",
        )
        found = []
        for link in BeautifulSoup(doc.content, "html.parser").select(
            'link[rel~="stylesheet"][href],script[src]'
        ):
            src = link.get("href") if link.name == "link" else link.get("src")
            dest = urlsplit(urljoin(sb.origin + "/", src))
            if dest.scheme + "://" + dest.netloc != sb.origin:
                continue
            if not re.fullmatch(
                r"/(?:[a-zA-Z0-9_@-]+/)*[a-zA-Z0-9_.-]+\.(?:m?js|css)", dest.path
            ):
                continue
            if dest.query and not re.fullmatch(
                r"(?:v|ver|version)=[\w.-]{1,56}", dest.query
            ):
                continue
            reply = client.get(dest.geturl())
            typ = reply.headers.get("content-type", "").partition(";")[0].lower()
            if (
                reply.status_code == 200
                and reply.content
                and typ in ("text/css", "text/javascript", "application/javascript")
            ):
                found.append(
                    dict(
                        path=dest.path,
                        content_type=typ,
                        status=200,
                        sha256=samples.sha(reply.content),
                    )
                )
    require(
        any(x["content_type"].endswith("javascript") for x in found), "缺少同源脚本响应"
    )
    return dict(home=samples.sha(doc.content), assets=found)


def observe(sb):
    """Only direct script links to loopback development servers are evidence. Never request them."""
    from .sandbox import MANAGED_ORIGINS

    require(sb.origin in MANAGED_ORIGINS, "应用未获得网关授权")
    doc = httpx.get(
        sb.origin + "/", timeout=10, follow_redirects=False, trust_env=False
    )
    if doc.status_code != 200 or "text/html" not in doc.headers.get("content-type", ""):
        return
    ports = set()
    for node in BeautifulSoup(doc.content, "html.parser").select("script[src]"):
        dest = urlsplit(urljoin(sb.origin + "/", node["src"]))
        if (
            dest.scheme in ("http", "https")
            and dest.hostname in ("localhost", "127.0.0.1", "::1")
            and dest.port
            and dest.scheme + "://" + dest.netloc != sb.origin
            and dest.path == "/@vite/client"
        ):
            ports.add(dest.port)
    mode = (sb.info.get("state") or {}).get("asset_mode") or {}
    port = mode.get("loopback_port")
    if (
        mode.get("vite") is True
        and mode.get("debug") is True
        and type(port) is int
        and 0 < port <= 65535
    ):
        ports.add(port)
    if ports and mode.get("vite") is True and mode.get("debug") is True:
        return dict(
            mode=mode,
            home=samples.sha(doc.content),
            offline_vite_ports=sorted(ports),
            authorized_origin_only=True,
        )


def adopt(sb, fresh):
    """Preserve state owners, including the journal that Job.progress writes concurrently."""
    info, project, issues = sb.info, sb.project, sb.issues
    retired = {
        k: info[k]
        for k in (
            "state",
            "ready",
            "services",
            "site_binding",
            "readiness_history",
            "startup",
            "fallback_probes",
            "attempts",
            "warnings",
        )
        if k in info
    }
    retired["issues"] = list(issues)
    updated = dict(fresh.info)
    for key in ("static_builds", "recovery", "attempts"):
        if key in info:
            updated[key] = info[key]
    updated["dependencies"] = [*info["dependencies"], *updated["dependencies"]]
    # Generic entry retries may already have relinquished one or more leases.
    # Keep every receipt. Only the final released application is a build swap.
    updated["retired_deployments"] = [
        *info.get("retired_deployments", []),
        *updated.get("retired_deployments", []),
        retired,
    ]
    slots = vars(sb).copy()
    previous = object.__new__(type(sb))
    previous.__dict__ = slots
    # close() clears its own session jars. Never keep a previous identity on the replacement.
    previous.info = dict(info)
    previous.project = dict(project)
    previous.issues = list(issues)
    sb.__dict__ = {**vars(fresh), "info": info, "project": project, "issues": issues}
    info.clear()
    info.update(updated)
    project.clear()
    project.update(fresh.project)
    issues[:] = fresh.issues
    try:
        cleanup = previous.close()
    except Exception as exc:
        cleanup = [type(exc).__name__]
    retired["cleanup"] = "incomplete" if cleanup else "clean"
    if cleanup:
        issues.append("原实例退役不完整")


def trial(sb, selected, prior, row):
    from . import environments, sandbox

    require(
        selected in options(sb) and prior == observe_bindings(sb, prior),
        "发布前提已变化",
    )
    fresh = sandbox.Sandbox(uuid.uuid4().hex, copy.deepcopy(sb.project))
    receipt = row["trial"] = dict(
        started=now(),
        selection=digest(selected),
        snapshot=selected["snapshot"],
        state="preparing",
    )
    try:
        fresh.net = fresh.network(True)
        shutil.copytree(sb.root, fresh.root, dirs_exist_ok=True)
        environments.launch(
            fresh,
            selected["worker"],
            selected["folder"],
            (None, selected["settings"]),
            release=selected,
        )
        receipt["ready"] = fresh.info.get("ready")
        require(
            fresh.origin != sb.origin
            and fresh.origin in sandbox.MANAGED_ORIGINS
            and fresh.info["ready"]["status"] == 200,
            "新实例未独立就绪",
        )
        receipt["build"] = fresh.info["release_build"]
        receipt["page"] = probe(fresh)
        receipt["mode"] = fresh.info["state"].get("asset_mode")
        require(receipt["mode"] == {"debug": False, "vite": False}, "未确认发布模式")
        require(not observe(fresh), "发布页面仍依赖外部开发服务")
        receipt["roles"] = list(fresh.sessions)
        require(
            set(sb.sessions).issubset(fresh.sessions) and not fresh.issues,
            "新实例缺少已建立的身份或服务",
        )
        receipt["liveness"] = fresh.liveness()
        require(
            receipt["liveness"]
            and all(i.get("running") and not i.get("oom") for i in receipt["liveness"]),
            "新实例状态异常",
        )
        receipt.update(state="verified", finished=now())
        adopt(sb, fresh)
        row.update(state="verified", result=digest(receipt))
    finally:
        if sb.temp is not fresh.temp:
            receipt.update(
                state="rolled_back",
                finished=now(),
                startup=fresh.info.get("startup", []),
                exits=fresh.info.get("startup_probes", []),
            )
            if fresh.close():
                sb.issues.append("候选实例回收不完整")


def observe_bindings(sb, prior):
    observation = observe(sb)
    if (
        observation
        and observation["offline_vite_ports"] == prior["offline_vite_ports"]
        and observation["mode"] == prior["mode"]
    ):
        # Landing pages can contain independent CSRF cookies that change on every visit.
        return prior


async def prepare(sb, model, save):
    from .recovery import choose

    current = None
    task = None
    try:
        choices = await asyncio.to_thread(options, sb)
        if not choices:
            return
        observed = await asyncio.to_thread(observe, sb)
        if not observed:
            return
        history = sb.info.setdefault("recovery", [])
        action = await choose(
            model,
            history,
            dict(
                ready=sb.info["ready"],
                snapshot=sb.info["snapshot"],
                roles=list(sb.sessions),
                **observed,
            ),
            choices,
            save,
        )
        if not action:
            return
        current = history[-1]
        task = asyncio.create_task(
            asyncio.to_thread(trial, sb, action, observed, current)
        )
        await asyncio.shield(task)
    except asyncio.CancelledError:
        if task:
            await asyncio.gather(task, return_exceptions=True)
        if current and current.get("state") == "selected":
            current.update(state="blocked", error="CancelledError")
        raise
    except Exception as exc:
        if current:
            current.update(state="blocked", error=type(exc).__name__)
        sb.info.setdefault("warnings", []).append("前端发布资源未核实，继续使用原实例")
    finally:
        save()
