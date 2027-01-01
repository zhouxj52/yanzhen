"""Ephemeral account identities and declared, zero-input business seed tasks."""

from __future__ import annotations

import hashlib
import re
import time

import httpx

from ..verifyagent.schema import digest, now
from .formats import require

ID = re.compile(r"[1-9]\d*|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
SEED = re.compile(
    r"(?:create|seed|populate|initialize|init|load|setup)_(?:default_)?(?:roles|groups|categories|defaults|reference_data|initial_data|currencies|units|languages|countries|lookups|statuses|types)"
)


def identities(sb):
    result = {}
    seen = set()
    for name, row in getattr(sb, "principals", {}).items():
        if name not in sb.sessions or not isinstance(row, dict):
            continue
        identifier = row.get("identifier")
        if (
            not isinstance(identifier, str)
            or not ID.fullmatch(identifier)
            or identifier in seen
        ):
            return {}
        if type(row.get("superuser")) is not bool or type(row.get("staff")) is not bool:
            continue
        seen.add(identifier)
        result[name] = dict(
            subject=digest([sb.info["snapshot"], identifier]),
            staff=row["staff"],
            superuser=row["superuser"],
        )
    return result


def declared(sb):
    """Only a registered, unambiguous command declared after migration in a launch script."""
    from .environments import django_root

    root = sb.root
    app = django_root(root)
    if not app:
        return []
    tasks = {}
    for file in sorted(root.rglob("*.sh")):
        if (
            not file.is_file()
            or file.is_symlink()
            or set(file.parts)
            & {"tests", "fixtures", "vendor", "node_modules", ".venv"}
        ):
            continue
        raw = file.read_bytes()
        path = file.relative_to(root).as_posix()
        if not re.fullmatch(r"[\w./-]+", path):
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        for i, line in enumerate(lines):
            match = re.fullmatch(
                r"\s*python3?\s+(?:\./)?manage\.py\s+(\w+)\s*;?\s*", line
            )
            if not match or not SEED.fullmatch(match[1]):
                continue
            prior = [
                x.strip()
                for x in lines[:i]
                if x.strip() and not x.strip().startswith("#")
            ]
            if not prior or not re.fullmatch(
                r"python3?\s+(?:\./)?manage\.py\s+migrate(?:\s+--no-?input)?\s*;?",
                prior[-1],
            ):
                continue
            command = match[1]
            implementations = [
                f
                for f in app.rglob("management/commands/" + command + ".py")
                if f.is_file() and not f.is_symlink()
            ]
            if len(implementations) != 1:
                continue
            definition = implementations[0]
            tasks.setdefault(
                command,
                dict(
                    kind="declared_seed",
                    command=command,
                    source=path,
                    line=i + 1,
                    source_sha256=hashlib.sha256(raw).hexdigest(),
                    directory=app.relative_to(root).as_posix(),
                    implementation=definition.relative_to(root).as_posix(),
                    implementation_sha256=hashlib.sha256(
                        definition.read_bytes()
                    ).hexdigest(),
                ),
            )
    return list(tasks.values())


def witness(sb, option):
    """Inspect a single read-only local collection, never forwarding values to the planner."""
    from .exploration import path_ok
    from ..verifyagent.schema import Target
    from ..verifyagent.security import TargetPolicy
    from .sandbox import MANAGED_ORIGINS

    require(
        sb.origin in MANAGED_ORIGINS
        and sb.info.get("snapshot") == sb.project["source_sha256"],
        "临时实例已更换",
    )
    state = sb.info.get("state", {})
    name = SEED.fullmatch(option["command"]).group(0).split("_")[-1]
    paths = [
        "/" + raw
        for raw in state.get("paths", [])
        if re.fullmatch(r"(?:(?:api|v[0-9]+)/)*" + re.escape(name) + "/?", raw)
        and path_ok("/" + raw)
    ]
    actors = [
        k
        for k, row in state.get("principals", {}).items()
        if row.get("superuser") and sb.sessions.get(k)
    ]
    if len(actors) != 1 or len(paths) != 1:
        return dict(state="unbound")
    path = paths[0]
    actor = actors[0]
    target = Target(
        name="临时隔离部署",
        base_url=sb.origin + "/",
        authorized=True,
        environment="test",
        project_id=sb.project["id"],
        isolation_note="当前任务的临时身份和内部网络",
    )
    dst = TargetPolicy(target).validate(path)
    cookie = sb.sessions[actor]
    result = dict(state="unavailable", path=path, actor=actor)
    try:
        with httpx.Client(
            trust_env=False,
            timeout=6,
            follow_redirects=False,
            cookies=cookie if isinstance(cookie, dict) else dict([cookie]),
            headers={"Accept": "application/json", "Cache-Control": "no-cache"},
        ) as client:
            response = client.get(dst)
        result.update(
            status=response.status_code,
            response_sha256=hashlib.sha256(response.content).hexdigest(),
        )
        if response.status_code != 200:
            return result
        data = response.json()
        if isinstance(data, dict):
            if data.get("next") or data.get("previous"):
                return result
            values = data.get("results")
            if isinstance(values, list) and data.get("count", len(values)) != len(
                values
            ):
                return result
        else:
            values = data
        if isinstance(values, list) and all(isinstance(v, dict) for v in values):
            result.update(state="observed", count=len(values))
    except (httpx.HTTPError, ValueError, RecursionError) as exc:
        result["error"] = type(exc).__name__
    return result


def run(sb, option):
    from ..verifyagent.source_runner import docker
    from .sandbox import call

    require(
        option in declared(sb) and SEED.fullmatch(option["command"]),
        "初始化命令与声明不一致",
    )
    cid = sb.services["application"]
    require(
        sb.primary[0] == "application"
        and re.fullmatch(r"[0-9a-f]{64}", cid)
        and call("inspect", "--format", "{{.Id}}", cid) == cid,
        "临时服务已更换",
    )
    directory = option["directory"]
    require(
        re.fullmatch(r"[\w./-]+", directory)
        and not directory.startswith("/")
        and ".." not in directory.split("/"),
        "隔离目录不符",
    )
    result = docker(
        "exec",
        "-w",
        "/tmp/project/" + directory,
        cid,
        "python",
        "manage.py",
        option["command"],
        check=False,
        capture=True,
        timeout=90,
    )
    return dict(
        container=cid,
        exit_code=result.returncode,
        output_sha256=hashlib.sha256(result.stdout or b"").hexdigest(),
    )


async def prepare(sb, model, thread, save):
    from .recovery import choose
    from .sandbox import MANAGED_ORIGINS

    if (sb.info.get("state") or {}).get(
        "framework"
    ) != "django" or sb.origin not in MANAGED_ORIGINS:
        return
    choices = await thread(declared, sb)
    while choices:
        history = sb.info["recovery"]
        option = await choose(
            model,
            history,
            dict(
                snapshot=sb.info["snapshot"],
                ready=sb.info["ready"],
                phase="服务已就绪，准备隔离实例中的业务基础字典。已完成迁移，尚未运行以下部署脚本中的无参数初始化命令。不要重复迁移。",
                roles=list(sb.sessions),
            ),
            choices[:],
            save,
        )
        if not option:
            break
        choices.remove(option)
        row = history[-1]
        start = time.monotonic()
        row.update(started=now())
        try:
            before = row["before_collection"] = await thread(witness, sb, option)
            # Do not overwrite a pre-existing dictionary or replay a previous attempt.
            if before.get("count", 0) > 0:
                row.update(state="present")
            else:
                result = row["result"] = await thread(run, sb, option)
                after = row["after_collection"] = await thread(witness, sb, option)
                changed = (
                    before.get("count") == 0
                    and after.get("count", 0) > 0
                    and all(before[k] == after[k] for k in ("path", "actor"))
                    and before["response_sha256"] != after["response_sha256"]
                )
                row.update(
                    state=("seeded" if changed else "unconfirmed")
                    if result["exit_code"] == 0
                    else "blocked"
                )
        except Exception as exc:
            row.update(state="blocked", error=type(exc).__name__)
        finally:
            row.update(
                ended=now(), duration_ms=round((time.monotonic() - start) * 1000)
            )
        if row["state"] in {"blocked", "unconfirmed"}:
            sb.issues.append("基础数据初始化未完成 " + option["command"])
        save()
    from . import django_samples

    await django_samples.prepare(sb, model, thread, save)
    from . import django_identity

    await django_identity.prepare(sb, model, thread, save)
