"""Server-owned, parameterized catalogs for isolated review sessions."""

import asyncio
import io
import json
import os
import re
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import Field

from ..settings import ROOT
from ..verifyagent.schema import Identity, Strict, digest
from .api import local
from .workflow import Job, Submission, load, root


class Request(Strict):
    version: str
    value: str = Field(min_length=1, max_length=64)
    parent: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    authorized: bool = Field(strict=True)


def instantiate(profile, value):
    if (
        not re.fullmatch(r"[\w\u4e00-\u9fff][\w \u4e00-\u9fff·-]{0,63}", value)
        or value.strip() != value
    ):
        raise ValueError("输入限文字、数字、空格、间隔号、下划线和短横线")
    if value in profile.get("reserved", []):
        raise ValueError("该名称已用于独立对照数据")
    catalog = json.loads(json.dumps(profile["catalog"], ensure_ascii=False))
    for op in catalog["operations"]:
        a = op["action"]
        if a["kind"] in ("fill", "select") and a.get("value") == "$input":
            a["value"] = value
    for check in catalog["checks"]:
        if check["expected"] == "$input":
            check["expected"] = value
    return profile["requirement"].replace("$input", value), catalog


def contrast_rows(state):
    result = []
    for cid, items in state["plan"]["challenges"].items():
        cases = [c for c in state.get("results", []) if c["contract_id"] == cid]
        for item in items:
            matches = [
                a
                for c in cases
                for a in c["assertions"]
                if a["assertion_id"] == item["check"]
            ]
            status = "未核实"
            if (
                len(matches) == 1
                and matches[0].get("evidence_ids")
                and state.get("integrity")
            ):
                a = matches[0]
                if a["verdict"] == "pass":
                    status = "未出现"
                elif a["verdict"] == "fail":
                    status = (
                        "已复现"
                        if type(a["actual"]) is type(item["observed"])
                        and a["actual"] == item["observed"]
                        else "其他偏差"
                    )
            result.append(dict(case=cid, **item, status=status))
    return result


def router(fusion, file):
    profile = json.loads(Path(file).read_text(encoding="utf-8"))
    versions = profile["versions"]
    trusted = {
        "digest": digest(profile),
        "roles": profile["roles"],
        "origins": list(versions.values()),
        "identities": {
            k: Identity.model_validate(v) for k, v in profile["identities"].items()
        },
    }
    routes = APIRouter(dependencies=[Depends(local)])

    @routes.get("/experience")
    def index():
        return FileResponse(ROOT / "yanzhen/web/experience.html")

    @routes.get("/api/experience")
    def config():
        return dict(
            **{
                k: profile[k]
                for k in ("name", "roles", "label", "default", "requirement")
            },
            versions=list(versions),
            model=os.environ.get("YZ_LOCAL_MODEL", ""),
        )

    @routes.post("/api/experience", status_code=202)
    async def launch(req: Request):
        if (
            req.version not in versions
            or not req.authorized
            or os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") != "local"
            or os.getenv("YZ_ENABLE_MODEL") != "1"
        ):
            raise HTTPException(409, "本地模型、授权或目标版本尚未就绪")
        if len(fusion.jobs) >= 6:
            raise HTTPException(429, "当前任务正在执行，请稍后重试")
        text, catalog = instantiate(profile, req.value)
        if req.parent:
            old = load(req.parent, True)
            if old["input"]["parent"] or old["input"]["value"] != req.value:
                raise ValueError("复验必须直接沿用初验输入")
        submission = Submission(
            requirements=text,
            catalog=catalog,
            isolated=True,
            authorized=True,
            url=versions[req.version],
            parent=req.parent,
            value=req.value,
        )
        job = Job(submission, fusion.service, trusted_profile=trusted)
        task = asyncio.create_task(job.work())
        fusion.jobs[job.identifier] = (job, task)
        task.add_done_callback(lambda _: fusion.jobs.pop(job.identifier, None))
        return {"id": job.identifier}

    @routes.get("/api/experience/{identifier}")
    def observations(identifier: str):
        s = load(identifier, True)
        if not s.get("experience") or not s.get("sha256") or not s.get("integrity"):
            raise HTTPException(409, "当前证据尚未完成核验")
        with (
            zipfile.ZipFile(root(identifier) / "evidence.zip") as outer,
            zipfile.ZipFile(io.BytesIO(outer.read("web.zip"))) as z,
        ):
            report = json.loads(z.read("report.json"))
        if (
            report["id"] != s["run_id"]
            or report["contract_digest"] != s["plan"]["contract_digest"]
            or report["results"] != s["results"]
        ):
            raise HTTPException(409, "执行记录与验收标准不一致")
        evidence = [
            {
                k: e[k]
                for k in (
                    "evidence_id",
                    "action_id",
                    "timestamp",
                    "source_type",
                    "artifact_reference",
                )
            }
            for e in report["evidence"]
        ]
        return {"evidence": evidence, "challenges": contrast_rows(s)}

    return routes
