"""Restore an isolated CI service for standalone Go integration tests.

Shell text is never executed. The producer and consumer must be in one CI
step and the running server must already have been observed in this job.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import re
import secrets
import time
import yaml

from ..verifyagent.schema import digest
from ..verifyagent.source_runner import docker, removable_container
from .formats import require
from .local_suites import NotReady, isolated_id, read
from .runtime import go_program


def slots(env, port, imports):
    """Decode a restricted *configuration*, never inherit or publish original token values."""
    if (
        not isinstance(env, dict)
        or not env
        or not all(
            isinstance(k, str)
            and re.fullmatch(r"[A-Z][A-Z0-9_]{1,99}", k)
            and isinstance(v, (int, str, bool))
            for k, v in env.items()
        )
    ):
        return
    base = "http://127.0.0.1:" + str(port)
    groups = {}
    result = dict(server={}, client={})
    for key, value in sorted(env.items()):
        raw = str(value)
        side = "client" if key in imports else "server"
        name = key.replace("_", "")
        if re.search(r"(?:TOKEN|JWTSECRET|SECRETKEY|SESSIONSECRET)$", name):
            if not re.fullmatch(r"[\w.+/-]{12,180}", raw):
                return
            # Never persist, echo or hash a CI secret. Only equality matters.
            rule = "temporary-" + str(groups.setdefault(raw, len(groups) + 1))
        elif raw in (
            base,
            base + "/",
            base.replace("127.0.0.1", "localhost"),
            base.replace("127.0.0.1", "localhost") + "/",
        ) and name.endswith(("URL", "ENDPOINT")):
            rule = "origin" if not raw.endswith("/") else "origin-slash"
        elif raw in (
            str(port),
            ":" + str(port),
            "127.0.0.1:" + str(port),
        ) and name.endswith(("INTERFACE", "PORT", "LISTEN", "ADDRESS")):
            rule = "port" if raw.isdigit() else "listen"
        elif name.endswith(("DBTYPE", "DATABASETYPE", "DIALECT")) and raw in (
            "sqlite",
            "sqlite3",
        ):
            rule = raw
        elif name.endswith(
            ("DBPATH", "DATABASEPATH", "DBNAME", "DATABASENAME")
        ) and raw in ("memory", ":memory:"):
            rule = raw
        elif raw.casefold() == "false" and name.endswith("ENABLED"):
            rule = "false"
        elif name.endswith("LOGLEVEL") and raw.lower() in (
            "info",
            "warn",
            "warning",
            "error",
        ):
            rule = raw
        elif (
            side == "server"
            and re.search(r"RATELIMIT(?:[A-Z0-9]*LIMIT)?$", name)
            and re.fullmatch("[1-9][0-9]{0,4}", raw)
        ):
            # A whole suite shares one IP. Preserve the declared test-instance rate
            # rather than substituting defaults. Never apply this to the review target.
            rule = raw
        else:
            return
        result[side][key] = rule
    client = set(result["client"].values())
    server = set(result["server"].values())
    if (
        not client.intersection({"origin", "origin-slash"})
        or any(r.startswith("temporary-") and r not in server for r in client)
        or not server.intersection({"sqlite", "sqlite3"})
        or not server.intersection({"memory", ":memory:"})
    ):
        return
    return result


def render(variables, port):
    values = {}

    def material(rule):
        if rule.startswith("temporary-"):
            return values.setdefault(rule, secrets.token_hex(24))
        return {
            "origin": f"http://127.0.0.1:{port}",
            "origin-slash": f"http://127.0.0.1:{port}/",
            "port": str(port),
            "listen": f"127.0.0.1:{port}",
        }.get(rule, rule)

    def side(role):
        return tuple(
            x for k, v in variables[role].items() for x in ("-e", k + "=" + material(v))
        )

    return side("server"), side("client")


def proposals(root, project, key, service):
    from .sandbox import checked_yaml

    module = project.get("go_modules", {}).get(key)
    port = service.get("port")
    if (
        not module
        or not module.get("image")
        or project["workdirs"].get("go-test") != "."
        or service.get("entry") != "go build ./."
        or not service.get("source_readonly")
        or service["image"] != project["runners"].get("go-test")
        or not go_program(root)
        or service.get("metadata")
        or type(port) != int
        or not 1024 <= port <= 65535
    ):
        return []
    rel = module["workdir"]
    if rel == ".":
        return []
    suite = root / rel
    imports = {}
    for f in sorted(suite.rglob("*.go")):
        if not re.search(
            r"(?:^|/)(?:e2e|integration(?:-tests)?|tests?)/",
            f.relative_to(suite).as_posix(),
        ):
            continue
        raw = read(root, f, {})
        for var in re.findall(
            r'\bos\.(?:Getenv|LookupEnv)\("([A-Z][A-Z0-9_]+)"\)', raw
        ):
            imports.setdefault(var, set()).add(f)
    if not imports:
        return []
    results = []
    for ci in sorted((root / ".github/workflows").glob("*.y*ml")):
        if (
            ci.is_symlink()
            or not ci.is_file()
            or not ci.resolve().is_relative_to(root.resolve())
        ):
            continue
        try:
            doc = checked_yaml(ci)
        except (ValueError, OSError, yaml.YAMLError, RecursionError):
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job, item in jobs.items():
            if not (
                isinstance(job, str)
                and re.fullmatch(r"[\w.-]+", job)
                and isinstance(item, dict)
                and isinstance(item.get("steps"), list)
                and not item.get("services")
                and not item.get("container")
            ):
                continue
            for i, step in enumerate(item["steps"]):
                if (
                    not isinstance(step, dict)
                    or not isinstance(step.get("run"), str)
                    or not step.get("env")
                ):
                    continue
                code = step["run"]
                args = re.findall(
                    r"(?m)^\s*(?:nohup\s+)?\./([a-zA-Z0-9_-]+)(?: +(serve|web|server))?"
                    r"(?:\s*>\s*/tmp/[\w.-]+(?:\s+2>&1)?)?\s*&\s*$",
                    code,
                )
                if len(args) != 1 or not re.search(
                    r"(?m)^[ \t]*\(?cd\s+(?:\./)?"
                    + re.escape(rel)
                    + r"\s*&&\s*(?:go test(?: [\w=./-]+)*|(?:go tool )?mage (?:test:e2e|test:integration)|make (?:test-e2e|integration-test))\)?[ \t]*$",
                    code,
                ):
                    continue
                command, action = args[0]
                probe = set(
                    re.findall(
                        r"(?m)^[ \t]*(?:if\s+!?\s*)?curl\s+-[sfS]+\s+http://(?:127\.0\.0\.1|localhost):"
                        + str(port)
                        + r"(/(?:[\w-]+/)*(?:health|healthz|ping|info|ready|status))(?=\s|;|$)",
                        code,
                    )
                )
                if len(probe) != 1:
                    continue
                values = slots(step["env"], port, imports)
                if not values:
                    continue
                files = {}
                for k in values["client"]:
                    for path in sorted(imports[k]):
                        read(root, path, files)
                for path in (ci, root / "go.mod", suite / "go.mod"):
                    read(root, path, files)
                results.append(
                    dict(
                        kind="local_suite",
                        mode="go-ci",
                        protocol=1,
                        snapshot=project["source_sha256"],
                        runner=key,
                        workdir=rel,
                        service="go",
                        suite=module["image"],
                        image=service["image"],
                        port=port,
                        probe=next(iter(probe)),
                        transport="none",
                        files=files,
                        workflow=ci.relative_to(root).as_posix(),
                        job=job,
                        step=i + 1,
                        program=command,
                        arguments=[action] if action else [],
                        bindings=values,
                        shared=[],
                        media=None,
                        coverage="go test ./...",
                    )
                )
    return results


def ready(cid, choice):
    url = "http://127.0.0.1:" + str(choice["port"]) + choice["probe"]
    deadline = time.monotonic() + 55
    while time.monotonic() < deadline:
        result = docker(
            "exec",
            cid,
            "wget",
            "-T",
            "2",
            "-qO-",
            url,
            capture=True,
            check=False,
            timeout=8,
        )
        if not result.returncode and result.stdout:
            return dict(
                path=choice["probe"], response=hashlib.sha256(result.stdout).hexdigest()
            )
        time.sleep(1)
    raise ValueError("CI 声明的就绪探针没有响应")


@contextmanager
def start(root, project, key):
    """Never touch the active gateway. A separate namespace and ephemeral store per suite."""
    choice = project["local_suites"][key]
    facts = dict(
        protocol=1,
        binding=digest(choice),
        snapshot=project["source_sha256"],
        state="pending",
    )
    started = False
    try:
        config = dict(
            image=choice["image"],
            entry="go build ./.",
            port=choice["port"],
            source_readonly=True,
        )
        require(
            choice in proposals(root, project, key, config)
            and re.fullmatch(r"sha256:[a-f0-9]{64}", choice["image"]),
            "CI 测试声明不再匹配",
        )
        with removable_container() as name:
            docker(
                "run",
                "-d",
                "--rm",
                "--name",
                name,
                "--network=none",
                "--pull=never",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user=65534:65534",
                "--cpus=2",
                "--pids-limit=256",
                "--memory=3800m",
                "--log-driver=none",
                "--env=HOME=/tmp",
                "--env=GOMAXPROCS=2",
                "--env=GOMEMLIMIT=1400MiB",
                "--mount",
                "type=volume,destination=/tmp",
                "--mount",
                f"type=bind,source={root.resolve()},target=/source,readonly",
                "--entrypoint=/bin/sleep",
                choice["image"],
                "2100",
            )
            cid = isolated_id(name, choice["image"])
            facts.update(container=cid, network="none", state="compiling")
            result = docker(
                "exec",
                "-w",
                "/source",
                cid,
                "go",
                "build",
                "-mod=readonly",
                "-p=2",
                "-o",
                "/tmp/server",
                "./.",
                check=False,
                timeout=720,
            )
            facts["build_exit"] = result.returncode
            require(result.returncode == 0, "独立 CI 服务编译失败")
            server, client = render(choice["bindings"], choice["port"])
            docker(
                "exec",
                "-d",
                "-w",
                "/tmp",
                *server,
                cid,
                "/tmp/server",
                *choice["arguments"],
            )
            facts.update(state="starting")
            facts["before"] = ready(cid, choice)
            facts.update(state="ready", shared=[])
            started = True
            yield dict(container=cid, shared=[], facts=facts, client=client)
    except Exception as exc:
        if started:
            raise
        facts.update(
            failed_at=facts["state"], state="blocked", reason=type(exc).__name__
        )
        raise NotReady(facts, "CI 前置服务未就绪，保留准备记录") from exc
