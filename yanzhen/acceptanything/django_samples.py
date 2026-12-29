"""Proven zero-input sample tasks in an isolated Django deployment.

A setup instruction is environment evidence, never an acceptance criterion.
Never execute recipe or document text. Reconstruct a single registered command.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import time
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from ..verifyagent.schema import now
from .formats import require

SAMPLE = re.compile(
    r"(?:create|generate|load|seed|populate)_(?:demo|sample|test)_([a-z][a-z0-9]{1,38})"
)
EXCLUDE = {
    "node_modules",
    ".venv",
    "vendor",
    "fixtures",
    "tests",
    ".git",
    "dist",
    "build",
}
UNSAFE = {
    "admin",
    "user",
    "group",
    "permission",
    "token",
    "session",
    "identity",
    "account",
    "email",
    "secret",
    "password",
    "key",
    "staff",
    "payment",
    "database",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def candidate(path, root):
    if (
        not path.is_file()
        or path.is_symlink()
        or not path.resolve().is_relative_to(root.resolve())
    ):
        return False
    rel = path.relative_to(root)
    return not EXCLUDE.intersection(rel.parts) and bool(
        re.fullmatch(r"[\w./-]+", rel.as_posix())
    )


def signature(path):
    """Allow only BaseCommand.handle with optional flags. No interactive inputs."""
    try:
        tree = ast.parse(path.read_bytes())
    except (SyntaxError, UnicodeError, ValueError, RecursionError):
        return
    classes = [
        c for c in tree.body if isinstance(c, ast.ClassDef) and c.name == "Command"
    ]
    if (
        len(classes) != 1
        or len(classes[0].bases) != 1
        or ast.unparse(classes[0].bases[0]).split(".")[-1] != "BaseCommand"
    ):
        return
    cls = classes[0]
    if not any(isinstance(t, ast.FunctionDef) and t.name == "handle" for t in cls.body):
        return
    flags = []
    for c in ast.walk(tree):
        if not isinstance(c, ast.Call):
            continue
        name = getattr(c.func, "attr", getattr(c.func, "id", None))
        if (
            name == "confirm"
            and isinstance(c.func, ast.Attribute)
            and isinstance(c.func.value, ast.Name)
            and not (c.args or c.keywords)
            and c.func.value.id
            not in {"click", "prompt", "ui", "typer", "self", "questionary"}
        ):
            # A domain object's parameterless method is not a prompt. Stdin is still closed.
            continue
        if name in (
            "input",
            "getpass",
            "prompt",
            "confirm",
            "raw_input",
            "add_subparsers",
            "add_argument_group",
            "set_defaults",
            "add_mutually_exclusive_group",
        ):
            return
        if name != "add_argument":
            continue
        if not c.args or not all(
            isinstance(a, ast.Constant)
            and isinstance(a.value, str)
            and a.value.startswith("-")
            for a in c.args
        ):
            return
        args = {k.arg: k.value for k in c.keywords}
        if None in args or (
            "required" in args
            and not (
                isinstance(args["required"], ast.Constant)
                and args["required"].value is False
            )
        ):
            return
        if (
            any(a.value == "--seed" for a in c.args)
            and not args.keys() & {"nargs", "choices", "action"}
            and (
                "type" not in args
                or getattr(args["type"], "id", None) in ("str", "int")
            )
        ):
            flags = ["--seed", "1"]
    return flags


def wrappers(root, app):
    # Resolve a transparent 'just' forwarder only. No shell, variable evaluation or recipe execution.
    files = [
        f
        for f in root.iterdir()
        if f.name.casefold() in ("justfile", ".justfile") and candidate(f, root)
    ]
    if len(files) != 1:
        return {}
    file = files[0]
    raw = file.read_bytes()
    lines = raw.decode("utf8", "replace").splitlines()
    vars = {}
    for row in lines:
        m = re.fullmatch(
            r"""([a-zA-Z_]\w*)\s*:=\s*["']((?:(?:uv|poetry) run )?python3?)["']""", row
        )
        if m:
            vars[m[1]] = m[2]
    result = {}
    for i, row in enumerate(lines):
        m = re.fullmatch(r"([\w-]+) \*\w+:\s*", row)
        if (
            not m
            or i + 1 >= len(lines)
            or (i + 2 < len(lines) and lines[i + 2].startswith((" ", "\t")))
        ):
            continue
        attrs = []
        for a in reversed(lines[:i]):
            if not a.startswith("["):
                break
            attrs.append(a)
        if "[positional-arguments]" not in attrs:
            continue
        ds = [
            re.fullmatch(r"""\[working-directory\(["']([\w./-]+)["']\)\]""", a)[1]
            for a in attrs
            if re.fullmatch(r"""\[working-directory\(["']([\w./-]+)["']\)\]""", a)
        ]
        if ds != ([app.relative_to(root).as_posix()] if app != root else []):
            continue
        cmd = lines[i + 1].strip().removeprefix("@")
        cmd = re.sub(r'^if \[ "\$#" -eq 0 \]; then exec just [\w-]+; fi; ', "", cmd)
        cmd = re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda v: vars.get(v[1], "?"), cmd)
        if re.fullmatch(
            r'(?:(?:uv|poetry) run )?python3? (?:\./)?manage\.py "\$@"', cmd
        ):
            result[m[1]] = dict(
                wrapper=file.name, wrapper_line=i + 1, wrapper_sha256=sha(raw)
            )
    return result


def discover(root, app):
    if not app or not candidate(app / "manage.py", root):
        return []
    choices = {}
    commands = {}
    for path in sorted(app.rglob("management/commands/*.py")):
        m = SAMPLE.fullmatch(path.stem)
        if m and m[1].rstrip("s") not in UNSAFE and candidate(path, root):
            commands.setdefault(path.stem, []).append(path)
    if not commands:
        return []
    forward = wrappers(root, app)
    for doc in sorted(root.rglob("*")):
        if doc.suffix.lower() not in {".md", ".rst", ".adoc"} or not candidate(
            doc, root
        ):
            continue
        if doc.name.lower().split(".")[0] not in {
            "readme",
            "development",
            "contributing",
            "setup",
            "installation",
            "quickstart",
        } and not {"doc", "docs", "documentation"}.intersection(
            doc.relative_to(root).parts
        ):
            continue
        raw = doc.read_bytes()
        for i, line in enumerate(raw.decode("utf8", "replace").splitlines(), 1):
            text = re.sub(r"^\s*(?:\$\s+)?", "", line).strip().strip(chr(96))
            match = re.fullmatch(
                r"(?:(?:uv|poetry) run )?python3?\s+(?:\./)?([\w./-]*manage\.py)\s+(\w+)",
                text,
            )
            wrap = {}
            if match:
                loc = match[1]
                if loc not in (
                    "manage.py",
                    (app / "manage.py").relative_to(root).as_posix(),
                ):
                    continue
                command = match[2]
            else:
                match = re.fullmatch(r"just\s+([\w-]+)\s+(\w+)", text)
                if not match or match[1] not in forward:
                    continue
                command = match[2]
                wrap = forward[match[1]]
            files = commands.get(command, [])
            if len(files) != 1 or command in choices:
                continue
            implementation = files[0]
            args = signature(implementation)
            if args is None:
                continue
            choices[command] = dict(
                kind="declared_sample",
                command=command,
                arguments=args,
                entity=SAMPLE.fullmatch(command)[1],
                source=doc.relative_to(root).as_posix(),
                line=i,
                source_sha256=sha(raw),
                directory=app.relative_to(root).as_posix(),
                entry_sha256=sha((app / "manage.py").read_bytes()),
                implementation=implementation.relative_to(root).as_posix(),
                implementation_sha256=sha(implementation.read_bytes()),
                **wrap,
            )
    return list(choices.values())


def options(sb):
    from .environments import django_root

    return discover(sb.root, django_root(sb.root))


# Runs under the application's own settings in its disposable offline container.
# Return a count and an optional short public slug only. Never export record bodies.
OBSERVE = """
import json,django,sys,re
django.setup()
from django.apps import apps
from django.core.management import get_commands,load_command_class
from pathlib import Path
import inspect
command,source,name=sys.argv[1:]
cmd=load_command_class(get_commands()[command],command)
if Path(inspect.getfile(type(cmd))).resolve()!=Path(source).resolve():raise ValueError()
matches=[m for m in apps.get_models() if m._meta.model_name in {name,name.removesuffix("s")} and m._meta.managed and not m._meta.proxy]
if len(matches)!=1:raise ValueError()
model=matches[0]
q=model._base_manager.all()
data={"count":q.count(),"model":model._meta.label_lower}
if data["count"]==1 and any(f.name=="slug" for f in model._meta.concrete_fields):
    slug=q.values_list("slug",flat=True).first()
    if isinstance(slug,str) and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]{0,22}",slug):data["slug"]=slug
print("YZOBS "+json.dumps(data))
"""


def application(sb, directory):
    """Recheck isolation before any host-initiated fixture operation."""
    from .sandbox import MANAGED_ORIGINS, call

    require(
        directory == "."
        or (
            re.fullmatch(r"[\w./-]+", directory)
            and not directory.startswith("/")
            and not set(directory.split("/")) & {"", ".", ".."}
        ),
        "非法部署子目录",
    )

    cid = sb.services["application"]
    require(
        sb.origin in MANAGED_ORIGINS
        and sb.info.get("environment") == "isolated"
        and sb.info["snapshot"] == sb.project["source_sha256"]
        and sb.primary[0] == "application"
        and re.fullmatch(r"[a-f0-9]{64}", cid)
        and call("inspect", "--format", "{{.Id}}", cid) == cid
        and any(
            r["name"] == "application"
            and r["container"] == cid
            and r.get("source_readonly") is True
            for r in sb.info["services"]
        ),
        "临时样本实例或只读快照无效",
    )
    networks = json.loads(
        call("inspect", "--format", "{{json .NetworkSettings.Networks}}", cid)
    )
    require(list(networks) == [sb.net], "业务实例同时连接其他网络")
    nid = networks[sb.net]["NetworkID"]
    require(
        nid in sb.networks
        and re.fullmatch("[a-f0-9]{64}", nid)
        and call("network", "inspect", "--format", "{{.Internal}}", nid) == "true",
        "临时网络尚未核实",
    )
    args = ["exec", "-w", "/tmp/project/" + directory]
    site = sb.info.get("site_binding")
    if site:
        key = site["variable"]
        value = call("exec", cid, "cat", "/run/yz-site/settings")
        require(
            re.fullmatch(r"[A-Z][A-Z0-9_]*", key) and value == sb.origin,
            "回环地址已变化",
        )
        args.extend(["-e", key + "=" + value])
    return cid, nid, args


def execute(sb, option, read):
    from ..verifyagent.source_runner import docker

    require(option in options(sb), "样本任务与来源不符")
    cid, nid, args = application(sb, option["directory"])
    cmd = (
        [
            "-c",
            OBSERVE,
            option["command"],
            "/tmp/project/" + option["implementation"],
            option["entity"],
        ]
        if read
        else ["manage.py", option["command"], *option["arguments"]]
    )
    result = docker(
        *args,
        cid,
        "python",
        *cmd,
        check=False,
        capture=True,
        timeout=45 if read else 240,
    )
    raw = result.stdout or b""
    reply = dict(
        container=cid,
        network=nid,
        internal=True,
        exit_code=result.returncode,
        output_sha256=sha(raw),
    )
    if read:
        lines = [l[6:] for l in raw.splitlines() if l.startswith(b"YZOBS ")]
        require(not result.returncode and len(lines) == 1, "没有唯一的业务表观测")
        data = json.loads(lines[0])
        name = option["entity"]
        require(
            re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", data["model"])
            and data["model"].split(".")[-1] in {name, name.removesuffix("s")}
            and type(data["count"]) is int
            and data["count"] >= 0,
            "无效的样本计数",
        )
        reply.update(count=data["count"], model=data["model"])
        if data["count"] == 1 and re.fullmatch(
            "[a-zA-Z0-9][a-zA-Z0-9_-]{0,22}", data.get("slug", "")
        ):
            reply.update(slug=data["slug"])
    return reply


def links(sb):
    """Only same-origin, visible, anonymous navigation. Never follow redirects."""
    from .entrances import literal
    from .sandbox import MANAGED_ORIGINS

    require(sb.origin in MANAGED_ORIGINS, "未授权的入口")
    with httpx.Client(trust_env=False, timeout=8, follow_redirects=False) as client:
        response = client.get(sb.origin + "/")
    info = dict(
        status=response.status_code, response_sha256=sha(response.content), paths=[]
    )
    if (
        response.status_code != 200
        or "text/html" not in response.headers.get("content-type", "").lower()
    ):
        return info
    page = BeautifulSoup(response.content, "html.parser")
    for el in page.select('script,template,noscript,[hidden],[aria-hidden="true"]'):
        el.decompose()
    for a in page.select("a[href]"):
        try:
            dest = urlsplit(urljoin(sb.origin + "/", a.get("href", "")))
        except ValueError:
            continue
        if (
            dest.scheme + "://" + dest.netloc != sb.origin
            or dest.query
            or dest.fragment
        ):
            continue
        path = dest.path
        if (
            literal(path, "anonymous") == path
            and re.fullmatch(r"/[\w/-]{1,150}", path, re.ASCII)
            and path not in info["paths"]
        ):
            info["paths"].append(path)
    return info


def visible(sb, before, after, table):
    from .sandbox import MANAGED_ORIGINS
    from .entrances import literal

    if not table.get("slug") or before["status"] != 200 or after["status"] != 200:
        return
    paths = [
        v
        for v in after["paths"]
        if v not in before["paths"] and table["slug"] in v.strip("/").split("/")
    ]
    for path in sorted(paths, key=lambda v: (v.count("/"), len(v))):
        require(
            sb.origin in MANAGED_ORIGINS
            and literal(path, "anonymous") == path
            and re.fullmatch(r"/[\w/-]{1,150}", path, re.ASCII),
            "入口范围变化",
        )
        with httpx.Client(trust_env=False, timeout=8, follow_redirects=False) as client:
            r = client.get(sb.origin + path)
        if (
            r.status_code == 200
            and r.content
            and "text/html" in r.headers.get("content-type", "").lower()
        ):
            return dict(path=path, status=200, response_sha256=sha(r.content))


async def prepare(sb, model, thread, save):
    from .recovery import choose

    choices = await thread(options, sb)
    while choices:
        history = sb.info["recovery"]
        available = []
        checks = {}
        for option in choices:
            try:
                first = await thread(execute, sb, option, True)
                checks[option["command"]] = {
                    k: v for k, v in first.items() if k != "slug"
                }
                available.append(option)
            except Exception as exc:
                sb.info.setdefault("sample_gaps", []).append(
                    dict(command=option["command"], reason=type(exc).__name__)
                )
                sb.issues.append("无法确认业务示例对应的数据表 " + option["command"])
                save()
        choices = available
        if not choices:
            return
        observed = dict(
            snapshot=sb.info["snapshot"],
            environment=sb.info["environment"],
            source_readonly=True,
            checks=checks,
            ready=sb.info["ready"],
            roles=list(sb.sessions),
            account_creation=sb.info["state"].get("account_creation", {}),
            phase="仅在本轮独占临时内部网络中准备示例。checks 为已核实的注册命令、实际网络与表计数。每个候选均附开发文档行和实现摘要，无必填参数，不执行文档或脚本原文。",
        )
        opt = await choose(model, history, observed, choices[:], save)
        if not opt:
            return
        choices.remove(opt)
        row = history[-1]
        start = time.monotonic()
        row.update(started=now())
        try:
            before = row["before_table"] = await thread(execute, sb, opt, True)
            if before["count"] > 0:
                row["state"] = "present"
            else:
                initial = row["before_home"] = await thread(links, sb)
                row["state"] = "initializing"
                save()
                result = row["result"] = await thread(execute, sb, opt, False)
                after = row["after_table"] = await thread(execute, sb, opt, True)
                final = row["after_home"] = await thread(links, sb)
                require(
                    after["model"] == before["model"]
                    and before["container"]
                    == result["container"]
                    == after["container"],
                    "样本实例变化",
                )
                path = await thread(visible, sb, initial, final, after)
                if result["exit_code"]:
                    row.update(state="blocked")
                elif after["count"] and path:
                    row.update(state="seeded", landing=path)
                    sb.info["state"].setdefault("sample_entries", []).append(
                        path["path"]
                    )
                else:
                    row.update(state="unconfirmed")
        except Exception as exc:
            row.update(state="blocked", error=type(exc).__name__)
        finally:
            row.update(
                ended=now(), duration_ms=round((time.monotonic() - start) * 1000)
            )
        if row["state"] in ("blocked", "unconfirmed"):
            sb.issues.append("示例数据或公开入口未核实 " + opt["command"])
        save()
