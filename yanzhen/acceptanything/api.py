"""Loopback-only API for the fusion workbench."""

import asyncio
import os
import zipfile
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response

from .. import store
from ..verifyagent import dispatch
from ..verifyagent.api import local_operator
from ..verifyagent.schema import now
from .workflow import (
    Job,
    Approval,
    Submission,
    TERMINAL,
    load,
    interrupted_intake,
    root,
    save,
    SAVE_REQUIREMENT,
)


def local(request: Request):
    local_operator(request)
    if urlsplit("//" + request.headers.get("host", "")).hostname not in {
        "localhost",
        "127.0.0.1",
        "::1",
        "testserver",
    }:
        raise HTTPException(403, "请使用本机地址")


def history():
    for path in (store.ARTIFACTS / "fusion").glob("*/state.json"):
        try:
            yield load(path.parent.name)
        except (OSError, ValueError, KeyError):
            continue


def record_list(states):
    """Relate retests and resumed work without changing the signed retest parent."""
    rows = {}
    for state in states:
        req = state["input"]
        row = dict(
            id=state["id"],
            created=state["created"],
            url=req["repository"] if state.get("automation") else req["url"],
            parent=req["parent"],
            mode=req["mode"],
            status=state["status"],
        )
        if req.get("resume_business"):
            row.update(continued_from=req["resume_business"], continuation="business")
        elif req.get("resume_reading"):
            row.update(
                continued_from=req["resume_reading"],
                continuation="design" if req.get("resume_design") else "reading",
            )
        rows[row["id"]] = row

    # Archives can arrive out of order, or lack an earlier run. Resolve each
    # link once. A broken cycle must not turn into a fictitious initial run.
    for identifier in rows:
        current = identifier
        path = set()
        while current in rows and "family" not in rows[current]:
            if current in path:
                current = None
                break
            path.add(current)
            row = rows[current]
            previous = row.get("continued_from") or row["parent"]
            if not previous:
                break
            current = previous
        family = rows.get(current, {}).get("family", current)
        for key in path:
            rows[key]["family"] = family or key
    return sorted(rows.values(), key=lambda r: r["created"], reverse=True)


class Fusion:
    def __init__(self, service):
        self.jobs = {}
        self.service = service

    def recover(self):
        for s in history():
            if s["status"] not in TERMINAL:
                from . import interruption
                directory = root(s["id"])
                if (directory / "evidence.zip").exists():
                    try:
                        restored = interruption.committed(directory, s)
                    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
                        # Preserve an orphaned archive byte for byte for manual inspection.
                        s.update(status="interrupted", decision="inconclusive", project_decision="inconclusive",
                                 integrity=False, finished=now())
                        s.pop("sha256", None)
                        s["gaps"].append(dict(source="seal", reason="已有归档与提交回执不匹配，已保留原件"))
                        save(s)
                    else:
                        save(restored)
                    continue
                s.update(status="interrupted", finished=now(), decision="inconclusive")
                s["gaps"].append(
                    dict(
                        source="restart",
                        reason="服务重新启动，请重新审阅，未重放写入动作",
                    )
                )
                dispatch.preserve(s, directory)
                if interrupted_intake(s) or interruption.record(s):
                    from .bridge import seal

                    try:
                        directory = root(s["id"])
                        if not (directory / "evidence.zip").exists():
                            s["sha256"] = seal(directory, s)
                    except (OSError, ValueError, zipfile.BadZipFile):
                        s["gaps"].append(dict(source="seal", reason="中断证据无法封存"))
                save(s)

    async def close(self):
        tasks = [t for j, t in self.jobs.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def router(self):
        routes = APIRouter(prefix="/api/fusion", dependencies=[Depends(local)])

        @routes.get("/config")
        def config():
            return dict(
                sample_origin=os.getenv(
                    "YZ_SAMPLE_ORIGIN", "http://127.0.0.1:8771"
                ).rstrip("/"),
                sample_requirement=SAVE_REQUIREMENT,
                model=(
                    "本地 · " + os.getenv("YZ_LOCAL_MODEL", "")
                    if os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "local"
                    else "Codex · GPT-6.2 Sol"
                    if os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "codex_sol"
                    else "OpenBMB · MiniCPM5-15B-A2.5B"
                    if os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "openbmb_free"
                    else "OpenCode · DeepSeek V4.1 Flash Free"
                    if os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "opencode_free"
                    else "模型未配置"
                ),
            )

        @routes.post("/jobs", status_code=202)
        async def start(req: Submission):
            if len(self.jobs) >= 6:
                raise HTTPException(429, "正在等待审批或执行的任务过多")
            if (
                not req.parent
                and req.mode == "cloud"
                and os.getenv("YZ_ENABLE_MODEL") != "1"
            ):
                raise HTTPException(409, "请先配置并启用模型")
            job = Job(req, self.service)
            task = asyncio.create_task(job.work())
            self.jobs[job.identifier] = (job, task)
            task.add_done_callback(lambda _: self.jobs.pop(job.identifier, None))
            return {"id": job.identifier}

        @routes.get("/jobs")
        def records():
            return record_list(history())

        @routes.get("/jobs/{identifier}")
        async def detail(identifier: str):
            try:
                state = await asyncio.to_thread(load, identifier, True)
            except FileNotFoundError:
                raise HTTPException(404, "找不到该验收记录") from None
            except (zipfile.BadZipFile, ValueError, KeyError):
                raise HTTPException(
                    409, "证据校验失败，当前判定待定，禁止放行"
                ) from None
            if identifier in self.jobs and state.get("status") == "running":
                # The transport updates immutable rows on this event loop. Do
                # not reread every previous call on each workbench refresh.
                job = self.jobs[identifier][0]
                if getattr(job, "native_activity", None) is not None:
                    state["native_activity"] = job.native_activity.snapshot()
                activity = job.model_activity
                if activity:
                    state["model_activity"] = list(activity.values())
            run = self.service.active.get(state.get("run_id"))
            if run:
                state.update(
                    pending=run.pending_approval,
                    actions=run.trace,
                    run_status=run.status,
                    approvals=run.approvals,
                    collaboration=run.collaboration,
                )
            if state.get("automation") and state.get("sha256"):
                from .route_review import review
                state["route_review"] = review(state)
                if state.get("role_collection_result"):
                    from .role_collection import bound_observation
                    state["role_sample_complete"] = await asyncio.to_thread(bound_observation, state)
                if state.get("scenario_execution"):
                    from .relationship_review import project
                    try:
                        groups = await asyncio.to_thread(project, state)
                    except (KeyError, ValueError, TypeError, IndexError):
                        groups = []
                    if groups:
                        state["relationship_review"] = groups
            return state

        @routes.post("/jobs/{identifier}/approve")
        async def approve(identifier: str, data: Approval):
            if identifier not in self.jobs:
                raise HTTPException(409, "审批会话已过期")
            job = self.jobs[identifier][0]
            if job.auto:
                raise HTTPException(409, "自动任务只接受隔离环境中的已绑定计划")
            if job.state.get("status") == "review":
                job.approve(data)
            else:
                self.service.approve(
                    job.state.get("run_id"), data.digest, data.approved, data.reviewer
                )
            return {"accepted": data.approved}

        @routes.get("/jobs/{identifier}/archive")
        def archive(identifier: str):
            state = load(identifier, True)
            if not state.get("sha256"):
                raise HTTPException(409, "归档尚未完成")
            return FileResponse(
                root(identifier) / "evidence.zip",
                filename="yanzhen-" + identifier + ".zip",
                headers={"X-Content-SHA256": state["sha256"]},
            )

        @routes.get("/jobs/{identifier}/screens/{name}")
        def screen(identifier: str, name: str):
            import io
            import re

            if not re.fullmatch(r"screen-[a-f0-9]{32}\.png", name) or not load(
                identifier, True
            ).get("integrity"):
                raise HTTPException(404)
            with (
                zipfile.ZipFile(root(identifier) / "evidence.zip") as z,
                zipfile.ZipFile(io.BytesIO(z.read("web.zip"))) as web,
            ):
                if name not in web.namelist():
                    raise HTTPException(404)
                return Response(
                    web.read(name),
                    media_type="image/png",
                    headers={"X-Content-Type-Options": "nosniff"},
                )

        return routes
