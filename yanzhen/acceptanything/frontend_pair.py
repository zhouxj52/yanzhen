"""Recover a UI-only deployment using its *own* missing same-origin reads.

Only a browser-observed, read-only path can become a probe. The selected
backend starts on a different internal network. An opaque response, soft 200
or working home page cannot substitute for two independent client reads.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import shutil
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from playwright.async_api import Error as BrowserError
from playwright.async_api import TimeoutError as PlaywrightTimeout

from ..verifyagent.executor import ToolExecutor
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.response_json import response_json
from ..verifyagent.schema import Run, Target, digest, now
from ..verifyagent.security import TargetPolicy
from . import web_entry, web_state
from .deployment_swap import adopt
from .exploration import safe
from .formats import require
from .web_entry import web_entry_file, web_entry_object, web_entry_path


# BEGIN UI PAIR
def pair_path(value):
    return (
        type(value) is str
        and re.fullmatch(
            r"/api/(?:[a-zA-Z][a-zA-Z0-9_-]{0,30}/)*[a-zA-Z][a-zA-Z0-9_-]{0,30}/?",
            value,
        )
        is not None
        and not re.search(
            r"(?i)token|secret|auth|callback|hook|logout|signin|signout|login|register|signup|account|user|password|reset|cancel|activate|delete|remove|flush|execute|approve|send|download|upload|unsubscribe|install|confirm|purge|publish|purchase|import|export|check[-_]?out|notify|bill|payment|invite|privilege|permission|session|admin|billing|report|setup|config|health|ready|ping|diagnostic|metrics|debug|cron|sync|status|(?:^|/)[a-f0-9]{20}",
            value,
        )
    )


def pair_ui(root, rel):
    if rel != "." and not web_entry_path(rel):
        return
    base = Path(rel)
    pkg = json.loads(
        web_entry_file(root, (base / "package.json").as_posix()),
        object_pairs_hook=web_entry_object,
    )
    scripts = pkg.get("scripts", {})
    key = "dev" if scripts.get("dev") else "start"
    declared = scripts.get(key)
    if (
        not isinstance(declared, str)
        or not re.fullmatch(
            r"vite(?: (?:dev|serve))?(?: --host(?: (?:0\.0\.0\.0|localhost|127\.0\.0\.1))?)?(?: --port [0-9]{2,5})?(?: --strictPort)?",
            declared,
        )
        or "pre" + key in scripts
        or "post" + key in scripts
        or not any(
            pkg.get(k, {}).get("vite") for k in ("dependencies", "devDependencies")
        )
    ):
        return
    if rel != "." and (root / "package.json").is_file():
        parent = json.loads(
            web_entry_file(root, "package.json"), object_pairs_hook=web_entry_object
        )
        if parent.get("workspaces") or (root / "pnpm-workspace.yaml").is_file():
            return
    if any(
        (root / base / f).exists()
        for f in (
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "bun.lockb",
            "pnpm-workspace.yaml",
        )
    ):
        return
    names = ["package.json", "package-lock.json", "index.html"]
    files = {}
    for name in names:
        path = (base / name).as_posix()
        files[path] = hashlib.sha256(web_entry_file(root, path)).hexdigest()
    lock = json.loads(
        web_entry_file(root, (base / "package-lock.json").as_posix()),
        object_pairs_hook=web_entry_object,
    )
    if lock.get("lockfileVersion") not in (2, 3) or "node_modules/vite" not in lock.get(
        "packages", {}
    ):
        return
    return {
        "directory": rel,
        "launcher": key,
        "files": files,
        "mode": "vite",
        "port": 5173,
    }


def pair_valid_reads(row, phase, path):
    if (
        not row
        or not pair_path(path)
        or row.get("path") != path
        or row.get("phase") != phase
    ):
        return False
    if not (
        type(row.get("http")) is int
        and row["http"] == 200
        and type(row.get("contexts")) is str
        and re.fullmatch(r"[a-f0-9]{32}", row["contexts"])
        and type(row.get("reads")) is list
        and row["reads"]
    ):
        return False
    for event in row["reads"]:
        if not (
            set(event) == {"digest", "kind", "status", "size"}
            and type(event["status"]) is int
            and type(event["size"]) is int
            and event["size"] >= 0
            and re.fullmatch(r"[0-9a-f]{64}", event["digest"])
        ):
            return False
        if phase == "initial":
            if not (
                event["kind"] == "missing"
                and event["status"] in (404, 405, 502, 503, 504)
                or event["kind"] == "html"
                and event["status"] == 200
                and event["size"]
            ):
                return False
        elif (
            event["kind"] not in ("object", "array")
            or event["status"] != 200
            or event["size"] < 2
        ):
            return False
    return True


def pair_final(initial, reads, path):
    return bool(
        pair_valid_reads(initial, "initial", path)
        and type(reads) is list
        and len(reads) == 2
        and all(pair_valid_reads(r, "paired", path) for r in reads)
        and len({r["contexts"] for r in [initial, *reads]}) == 3
        and len({e["kind"] for row in reads for e in row["reads"]}) == 1
        and not (
            {e["digest"] for e in initial["reads"]}
            & {e["digest"] for r in reads for e in r["reads"]}
        )
    )


def pair_outcomes(initial, visits, selected):
    """Prove coverage separately for every missing path, including silent clients."""
    if (
        type(initial) is not dict
        or selected not in initial
        or type(visits) is not list
        or len(visits) != 2
        or not all(type(v) is dict and v.keys() == initial.keys() for v in visits)
        or not all(
            pair_valid_reads(row, "initial", path) for path, row in initial.items()
        )
        or len({row["contexts"] for row in initial.values()}) != 1
    ):
        raise ValueError("服务组合缺少完整的原始路径或两轮独立读取")
    for visit in visits:
        if not visit.get(selected):
            raise ValueError("主路径未读回")
        for path, row in visit.items():
            if row is None:
                continue
            if not (
                type(row) is dict
                and set(row) == {"http", "path", "contexts", "phase", "reads"}
                and row["phase"] == "paired"
                and row["path"] == path
                and row["contexts"] == visit[selected]["contexts"]
                and type(row["http"]) is int
                and row["http"] == 200
                and type(row["reads"]) is list
                and row["reads"]
            ):
                raise ValueError("跨路径观测没有来自同一轮浏览器会话")
            for event in row["reads"]:
                if not (
                    type(event) is dict
                    and set(event) == {"digest", "kind", "status", "size"}
                    and type(event["status"]) is int
                    and 100 <= event["status"] < 600
                    and type(event["size"]) is int
                    and event["size"] >= 0
                    and isinstance(event["digest"], str)
                    and re.fullmatch("[a-f0-9]{64}", event["digest"])
                    and event["kind"]
                    in ("missing", "unknown", "html", "object", "array")
                    and (
                        event["kind"] == "unknown"
                        or event["kind"] == "missing"
                        and event["status"] in (404, 405, 502, 503, 504)
                        or event["kind"] in ("object", "array", "html")
                        and event["status"] == 200
                    )
                ):
                    raise ValueError("接口回读格式或状态不符")
    outcomes = {}
    for path in sorted(initial):
        reads = [visit[path] for visit in visits]
        if None in reads:
            outcomes[path] = "not_observed"
        elif pair_final(initial[path], reads, path):
            outcomes[path] = "restored"
        else:
            outcomes[path] = "unverified"
    if outcomes[selected] != "restored":
        raise ValueError("主路径未在两个独立会话中恢复")
    return outcomes


def pair_issues(outcomes):
    return [
        "组合启动后接口未核实 "
        + path
        + (
            "，至少一次会话未观测到响应"
            if state == "not_observed"
            else "，两次响应未形成一致证据"
        )
        for path, state in sorted(outcomes.items())
        if state != "restored"
    ]


# END UI PAIR


def ui_entry(sb):
    if not (
        sb.ui
        and not sb.primary
        and sb.origin in MANAGED_ORIGINS
        and sb.info.get("ready", {}).get("ui") == sb.ui[0]
        and not sb.info.get("recovered")
        and not sb.sessions
        and not sb.library
    ):
        return
    rows = [
        x["root"] for x in sb.info.get("inferred_apps", []) if x.get("name") == sb.ui[0]
    ]
    if len(rows) != 1:
        return
    return pair_ui(sb.root, rows[0])


def options(sb, ui):
    state = web_state.options(sb.root)
    used = {x["directory"] for x in state}
    offers = state + [
        x for x in web_entry.options(sb.root) if x["directory"] not in used
    ]
    return [
        x
        for x in offers
        if x["directory"] != ui["directory"]
        and x["runtime"] in ("ts-service", "node-service")
    ]


def launch_ui(sb, ui):
    from .sandbox import deps

    folder = sb.root / ui["directory"]
    require(pair_ui(sb.root, ui["directory"]) == ui, "前端声明已变更")
    prov = sb.project.get("provenance", {})
    image = deps(
        folder,
        "js",
        sb.info["dependencies"],
        public=prov.get("anonymous") is True,
        snapshot=sb.root,
        provenance=prov,
        npm=prov.get("inputs", {}).get("npm", {}).get(ui["directory"]),
    )
    require(pair_ui(sb.root, ui["directory"]) == ui and image, "前端声明或依赖未就绪")
    sb.node("paired-ui", folder, ui["directory"], image)
    require(sb.ui == ("paired-ui", 5173), "前端入口未绑定")
    sb.info["services"][-1].update(workdir=ui["directory"], declaration=digest(ui))


def response_kind(body, status, media):
    if status in (404, 405, 502, 503, 504):
        return "missing"
    if status != 200:
        return "unknown"
    if media == "text/html" and b"<" in body:
        return "html"
    if media == "application/json":
        try:
            payload = response_json(body)
            if type(payload) is list:
                return "array"
            if (
                type(payload) is dict
                and payload
                and not any(
                    k in payload for k in ("error", "errors", "exception", "traceback")
                )
            ):
                return "object"
        except ValueError:
            pass
    return "unknown"


async def observe(sb, *, selected=None):
    require(sb.origin in MANAGED_ORIGINS, "界面没有有效的隔离入口")
    target = Target(
        name="服务组合核对",
        environment="test",
        authorized=True,
        base_url=sb.origin + "/",
    )
    run = Run(
        bundle_id="local",
        target_id=target.id,
        contract_digest="local",
        planner="manual",
    )

    class Probe(ToolExecutor):
        """The executor owns navigation. Collect only first-load response handles."""

        async def record_response(self, response, action_id, contract_id):
            captured.append(response)

    allowed = (
        ({selected} if isinstance(selected, str) else set(selected))
        if selected
        else None
    )
    captured = []
    tool = Probe(target, run, TargetPolicy(target))
    tool.bindings = True
    answers = {}
    try:
        async with asyncio.timeout(64):
            page = await tool.page("anonymous")
            try:
                await page.wait_for_load_state("networkidle", timeout=6500)
            except PlaywrightTimeout:
                # Long-polling is not proof of failed startup. Require a completed
                # response for every observation we keep, even after a timeout.
                pass
            await asyncio.gather(*tool.response_tasks)
            documents = []
            received = []
            for response in captured:
                request = response.request
                parts = urlsplit(response.url)
                if request.frame != page.main_frame:
                    continue
                if request.resource_type == "document":
                    documents.append(response)
                if (
                    request.method == "GET"
                    and request.resource_type in ("fetch", "xhr")
                    and not request.redirected_from
                    and parts.scheme + "://" + parts.netloc == sb.origin
                    and not parts.query
                    and not parts.fragment
                    and pair_path(parts.path)
                    and safe(parts.path)
                    and (allowed is None or parts.path in allowed)
                ):
                    received.append((parts.path, response))
            require(
                len(documents) == 1
                and documents[0].status == 200
                and documents[0].url == sb.origin + "/"
                and not documents[0].request.redirected_from,
                "页面未就绪",
            )
            start = documents[0]
            for path, r in received:
                checks = answers.setdefault(
                    path,
                    {
                        "http": start.status,
                        "path": path,
                        "contexts": run.id,
                        "phase": "paired" if selected else "initial",
                        "reads": [],
                    },
                )
                media = (
                    r.headers.get("content-type", "").partition(";")[0].strip().lower()
                )
                try:
                    body = await r.body()
                except BrowserError:
                    # A failed secondary response must neither hide another path's
                    # success nor let an earlier response for this path count alone.
                    answers[path] = None
                    continue
                if checks is None:
                    continue
                checks["reads"].append(
                    {
                        "status": r.status,
                        "digest": hashlib.sha256(body).hexdigest(),
                        "size": len(body),
                        "kind": response_kind(body, r.status, media),
                    }
                )
        return {p: r for p, r in answers.items() if r is not None}
    finally:
        await tool.close()


def launch(fresh, original, row, option):
    from .registry import tracing

    with tracing(fresh.info["dependencies"]):
        fresh.net = fresh.network(True)
        shutil.copytree(original.root, fresh.root, dirs_exist_ok=True, symlinks=True)
        require(
            option["backend"] in options(fresh, option["ui"]), "服务启动依据发生变化"
        )
        fresh.info["recovery"] = [row]
        web_entry.run(
            fresh, option["backend"], frontend=option["ui"], probe=option["probe"]
        )


async def trial(sb, row, option, thread, save):
    from .sandbox import Sandbox

    ready = sb.info["ready"]
    fresh = Sandbox(uuid.uuid4().hex, copy.deepcopy(sb.project))
    start = time.monotonic()
    required = row["observed"]["missing"]
    initial = required[option["probe"]]
    record = row["trial"] = {
        "started": now(),
        "dep_start": len(sb.info["dependencies"]),
    }
    row.update(before=copy.deepcopy(sb.info["services"]), pair_reads=[], pair_visits=[])
    try:
        require(
            await thread(ui_entry, sb) == option["ui"]
            and pair_valid_reads(initial, "initial", option["probe"])
            and not sb.sessions,
            "试运行依据不再有效",
        )
        await thread(launch, fresh, sb, row, option)
        require(
            fresh.origin != sb.origin
            and fresh.info.get("ready", {}).get("ui") == "paired-ui",
            "前后端未同时就绪",
        )
        for _ in range(2):
            witness = await observe(fresh, selected=required.keys())
            row["pair_visits"].append({path: witness.get(path) for path in required})
            if option["probe"] in witness:
                row["pair_reads"].append(witness[option["probe"]])
            save()
        require(
            pair_final(initial, row["pair_reads"], option["probe"]),
            "两次全新会话没有独立读回",
        )
        outcomes = pair_outcomes(required, row["pair_visits"], option["probe"])
        live = await thread(fresh.liveness)
        require(live == row["processes"] and not fresh.issues, "试运行进程状态变化")
        fresh.info["recovered"] = {"kind": "pair_frontend", "parity": "unverified"}
        adopt(sb, fresh, reason="pair_frontend")
        row.update(state="ready", response=fresh.info["ready"], pair_outcomes=outcomes)
        return True
    except Exception as exc:  # noqa: BLE001 - keep the original deployment on trial failure
        row.update(state="blocked", error=type(exc).__name__)
        return False
    finally:
        if fresh.temp is not sb.temp:
            row["rollback"] = {"ready": ready, "candidate": fresh.info.get("ready")}
            row["rollback"]["cleanup"] = await asyncio.to_thread(fresh.close)
            sb.info["dependencies"].extend(fresh.info["dependencies"])
            if row["rollback"]["cleanup"]:
                sb.issues.append("候选组合未完全释放")
        record.update(
            ended=now(),
            duration_ms=round((time.monotonic() - start) * 1000),
            dep_end=len(sb.info["dependencies"]),
            services=digest(fresh.info["services"]),
        )
        save()


async def recover(sb, model, thread, save):
    """Optional post-start repair. A bad proposal never replaces a usable UI."""
    from .recovery import choose

    if not getattr(sb, "ui", None) or getattr(sb, "primary", None):
        return
    try:
        ui = await thread(ui_entry, sb)
        if not ui:
            return
        backends = await thread(options, sb, ui)
        if not backends:
            return
        observations = await observe(sb)
        evidence = {
            p: r for p, r in observations.items() if pair_valid_reads(r, "initial", p)
        }
        if not evidence:
            return
        gap = "原始界面存在未接通的接口，前后端组合需要独立复核"
        sb.issues.append(gap)
        known = [
            {"kind": "pair_frontend", "ui": ui, "backend": entry, "probe": p}
            for p in evidence
            for entry in backends
            if safe(str([p, entry, ui]))
        ]
        history = sb.info["recovery"]
        attempts = []
        while known:
            previous = {
                "pair_protocol": 2,
                "snapshot": sb.info["snapshot"],
                "ready": sb.info["ready"],
                "missing": evidence,
                "previous": copy.deepcopy(attempts),
            }
            pick = await choose(model, history, previous, known, save)
            if not pick:
                return
            row = history[-1]
            if await trial(sb, row, pick, thread, save):
                # Adopt the usable service without clearing unrelated interface gaps.
                sb.issues.extend(pair_issues(row["pair_outcomes"]))
                sb.issues.remove(gap)
                save()
                return
            attempts.append(
                {
                    "service": pick["backend"]["directory"],
                    "state": row["state"],
                    "error": row.get("error"),
                }
            )
            known = [x for x in known if x["backend"] != pick["backend"]]
    except Exception as exc:  # noqa: BLE001 - this recovery is optional
        sb.issues.append("页面与接口组合未核实 " + type(exc).__name__)
