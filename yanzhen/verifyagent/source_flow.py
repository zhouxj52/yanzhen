"""Human-reviewed source acceptance plans executed by the official openJiuwen workflow."""
import asyncio
from collections import OrderedDict
import hashlib
import json
import logging
from pathlib import Path
import shutil
import tempfile
import uuid

from pydantic import Field, field_validator
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from .. import store
from . import source_runner as runner
from . import source_workflow as orchestration
from .projects import folder, load_project, relative_name
from .schema import Strict, digest, now

STAGES = ("prepare", "pytest", "business", "verify", "challenge", "report")
LOGGER = logging.getLogger("uvicorn.error")


class Contract(Strict):
    requirement: str = Field(min_length=5, max_length=4000)
    path: str = Field(pattern=r"^/[a-zA-Z0-9/_%.?=&~-]{0,500}$")
    status: int = Field(ge=100, le=599)
    body: str = Field(max_length=8000)

    @field_validator("path")
    @classmethod
    def local_path(cls, path):
        if path.startswith("//"):
            raise ValueError("请输入项目内的接口路径")
        return path


class PlanInput(Strict):
    project: str
    entry: str
    contract: Contract
    challenge: bool = False
    parent: str | None = None


class Confirmation(Strict):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmed: bool = Field(strict=True)


class DemoInput(Strict):
    parent: str | None = None


def record_dir(identifier):
    return store.ARTIFACTS / "verifyagent" / "source-runs" / store.safe_id(identifier)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_plan(identifier):
    saved = read_json(record_dir(identifier) / "plan.json")
    if digest(saved["plan"]) != saved["digest"] or saved["plan"]["id"] != identifier:
        raise ValueError("计划摘要核验失败")
    if saved["plan"]["version"] >= 3:
        if digest(saved["plan"]["contract"]) != saved["plan"]["contract_digest"]:
            raise ValueError("契约摘要核验失败")
        review = {"workflow_id": "source-" + identifier, "state": "INPUT_REQUIRED", "node": "confirm"}
        if saved.get("review") != review:
            raise ValueError("缺少 openJiuwen 审阅节点回执")
    return saved


def read_snapshot(identifier):
    project = load_project(identifier)
    manifest = read_json(folder(identifier) / "manifest.json")
    hash_value = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    if hash_value != project["source_sha256"]:
        raise ValueError("导入记录与源码清单不符")
    return project, manifest


async def inspect_project(identifier):
    state = {}

    def read_import():
        state["project"], _ = read_snapshot(identifier)

    def detect():
        state["entries"] = sorted(runner.flask_entries(folder(identifier) / "source"))

    audit = await orchestration.run_steps("inspect-" + uuid.uuid4().hex, "识别导入项目", {
        "read_import": read_import, "identify_flask": detect,
    })
    return {"project": identifier, "entries": state["entries"],
            "source_sha256": state["project"]["source_sha256"], "workflow": audit}


async def prepare(request):
    identifier = uuid.uuid4().hex
    state = {}

    def identify():
        state["project"], _ = read_snapshot(request.project)
        if request.entry not in runner.flask_entries(folder(request.project) / "source"):
            raise ValueError("该启动入口未在源码快照中识别")

    def validate_contract():
        if not request.parent:
            return
        previous = read_plan(request.parent)["plan"]
        report = verified_report(request.parent)
        if report["state"] != "completed" or previous["contract"] != request.contract.model_dump():
            raise ValueError("复验需要引用已完成的原始运行并沿用原契约")

    def bind_runner():
        state["image"] = runner.image_id()

    audit = await orchestration.run_steps("plan-" + identifier, "生成待确认验收计划", {
        "identify_project": identify, "validate_contract": validate_contract, "bind_runner": bind_runner,
    })
    project = state["project"]
    plan = {
        **request.model_dump(), "id":identifier, "version":3, "source_sha256":project["source_sha256"],
        "input_kind":project["kind"], "commit":project["provenance"].get("commit"),
        "contract_digest":digest(request.contract), "image":state["image"],
        "stages":["confirm", *STAGES], "planning_workflow":audit,
    }
    if project["kind"] == "builtin_demo":
        from .source_demo import CONTRACT
        if request.contract == CONTRACT and request.entry == "app:app":
            plan["demo_variant"] = project["provenance"]["variant"]
    return {"plan":plan, "digest":digest(plan)}


def copy_snapshot(plan, destination):
    root = folder(plan["project"])
    project, manifest = read_snapshot(plan["project"])
    if project["source_sha256"] != plan["source_sha256"]:
        raise ValueError("源码清单与冻结计划不符")
    source = (root / "source").resolve()
    for filename, metadata in manifest.items():
        name = relative_name(filename)
        path = (source / name).resolve()
        if not path.is_relative_to(source):
            raise ValueError("源码路径不在快照内")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != metadata["sha256"]:
            raise ValueError("源码已变化，请重新导入")
        out = destination / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)


def decision(report):
    outcomes = [report.get("native", {}).get("verdict", "blocked"), report["business"]]
    if "fail" in outcomes:
        return "fail"
    return "pass" if all(outcome == "pass" for outcome in outcomes) else "blocked"


def verified_report(identifier, *, active=False):
    directory = record_dir(identifier)
    saved = read_plan(identifier)
    if not (directory / "report.json").exists():
        state = "running" if active else "interrupted" if (directory / "claimed").exists() else "awaiting_confirmation"
        return {"id":identifier, "state":state}
    receipt = read_json(directory / "report.json")
    if digest(receipt["report"]) != receipt["digest"] or receipt["report"]["plan_digest"] != saved["digest"]:
        raise ValueError("报告摘要与冻结记录不一致")
    if saved["plan"]["version"] >= 2:
        confirmation = read_json(directory / "claimed" / "confirmation.json")
        if confirmation["digest"] != saved["digest"]:
            raise ValueError("执行确认与冻结计划不一致")
    report = receipt["report"]
    if report["state"] == "running" and not active:
        report["state"] = "interrupted"
        report["decision"] = "blocked"
    if report.get("business") in {"pass", "fail"}:
        if runner.judge(report["observation"], saved["plan"]["contract"]) != report["business"]:
            raise ValueError("接口判定无法由存档证据复算")
    native = report.get("native")
    if native and runner.native_verdict(native["exit_code"], native["counts"]) != native["verdict"]:
        raise ValueError("pytest 状态与存档证据不一致")
    challenge = report.get("challenge", {})
    if challenge.get("state") in {"detected", "survived", "inconclusive"}:
        change = challenge["change"]
        if change["operator"] == "replace_route_return_literal":
            restored = runner.challenge_state(challenge["observation"], saved["plan"]["contract"], change)
            if restored != challenge["state"]:
                raise ValueError("反例结果与存档证据不一致")
    if report["state"] == "completed":
        if decision(report) != report["decision"]:
            raise ValueError("交付结论与分项结果不一致")
        if saved["plan"]["version"] >= 3:
            approval = report.get("workflow_review", {})
            if (report.get("workflow_state") != "COMPLETED"
                    or approval.get("confirmation_digest") != saved["digest"]
                    or approval.get("resumed") is not True):
                raise ValueError("报告缺少 openJiuwen 恢复执行回执")
    return report


class SourceRuns:
    def __init__(self):
        self.jobs: dict[str, asyncio.Task] = {}
        self.reviews: OrderedDict[str, None] = OrderedDict()
        self.planning = asyncio.Semaphore(2)
        self.warmup: asyncio.Task | None = None

    async def warm_runtime(self):
        LOGGER.info("正在初始化 openJiuwen 源码验收工作流")
        try:
            await orchestration.run_steps("startup-" + uuid.uuid4().hex, "源码验收启动检查", {
                "start": lambda: None, "finish": lambda: None,
            })
        except Exception:
            LOGGER.exception("openJiuwen 启动检查失败")
            return {"state": "unavailable", "message": "openJiuwen 初始化失败。请检查启动日志，安装竞赛运行时后重启工作台。"}
        LOGGER.info("openJiuwen 源码验收工作流已就绪")
        return {"state": "ready"}

    def begin_warmup(self):
        if self.warmup is None:
            self.warmup = asyncio.create_task(self.warm_runtime())
        return self.warmup

    async def require_runtime(self):
        state = await asyncio.shield(self.begin_warmup())
        if state["state"] != "ready":
            raise HTTPException(503, state["message"])

    async def readiness(self):
        task = self.begin_warmup()
        if not task.done():
            return {"state": "warming", "message": "正在启动 openJiuwen。首次启动可能需要一分钟。"}
        state = task.result()
        if state["state"] != "ready":
            return state
        try:
            await asyncio.to_thread(runner.image_id, timeout=4)
        except ValueError:
            return {"state": "runner_required", "message": "请启动 Docker 并构建 Flask 执行镜像，然后重试。"}
        return {"state": "ready", "message": "openJiuwen 与 Docker 执行环境已就绪。"}

    async def prepare(self, request):
        await self.require_runtime()
        async with self.planning:
            saved = await prepare(request)
            identifier = saved["plan"]["id"]
            sdk = await asyncio.to_thread(orchestration.load_runtime)
            graph = orchestration.execution_graph(sdk, identifier, saved["digest"])
            session = sdk.create_workflow_session(session_id=identifier)
            try:
                await orchestration.pause_for_confirmation(graph, session, saved["digest"])
                saved["review"] = {"workflow_id": "source-" + identifier, "state": "INPUT_REQUIRED", "node": "confirm"}
                store.write_json(record_dir(identifier) / "plan.json", saved)
            except BaseException:
                await orchestration.release(identifier)
                raise
            self.reviews[identifier] = None
            if len(self.reviews) > 32:
                oldest, _ = self.reviews.popitem(last=False)
                await orchestration.release(oldest)
            return saved

    def report(self, identifier):
        return verified_report(identifier, active=identifier in self.jobs)

    def start(self, saved):
        identifier = saved["plan"]["id"]
        claim = record_dir(identifier) / "claimed"
        if claim.exists():
            return self.report(identifier)
        if len(self.jobs) >= 2:
            raise ValueError("已有两项源码验收正在执行")
        try:
            claim.mkdir()
        except FileExistsError:
            return self.report(identifier)
        store.write_json(claim / "confirmation.json", {"digest":saved["digest"], "confirmed_at":now()})
        armed = identifier in self.reviews
        self.reviews.pop(identifier, None)
        task = asyncio.create_task(execute(saved, armed=armed), name="source-acceptance-" + identifier)
        self.jobs[identifier] = task

        def finish(done):
            self.jobs.pop(identifier, None)
            if not done.cancelled():
                # Consume unexpected persistence errors. The durable claim prevents re-execution.
                done.exception()

        task.add_done_callback(finish)
        return {"id":identifier, "state":"running"}

    async def close(self):
        await asyncio.gather(*self.jobs.values(), return_exceptions=True)
        if self.warmup is not None:
            await self.warmup
        for identifier in self.reviews:
            await orchestration.release(identifier)
        self.reviews.clear()


async def execute(saved, *, armed):
    plan = saved["plan"]
    identifier = plan["id"]
    directory = record_dir(identifier)
    report = {"id":identifier, "state":"running", "plan_digest":saved["digest"], "framework":"openJiuwen",
              "workflow_id":"source-"+identifier, "events":[], "parent":plan["parent"],
              "business":"blocked", "decision":"blocked"}

    def persist():
        store.write_json(directory / "report.json", {"report":report,"digest":digest(report)})

    persist()
    sdk = None
    try:
        sdk = await asyncio.to_thread(orchestration.load_runtime)
        from openjiuwen.core.session import InteractiveInput

        confirmation = read_json(directory / "claimed" / "confirmation.json")
        with tempfile.TemporaryDirectory(dir=directory) as temporary:
            source = Path(temporary) / "project"
            prepared = False

            def stage(name):
                nonlocal prepared
                if name == "confirm":
                    report["workflow_review"] = {"input_state": "INPUT_REQUIRED", "resumed": True,
                                                 "confirmation_digest": confirmation["digest"],
                                                 "checkpoint_recreated": not armed}
                elif name == "prepare":
                    copy_snapshot(plan, source)
                    prepared = True
                elif name == "pytest":
                    report["native"] = runner.native(source, plan)
                elif name == "business":
                    report["observation"] = runner.observe(source, plan)
                elif name == "verify":
                    if "observation" not in report:
                        raise ValueError("缺少独立接口响应证据")
                    report["business"] = runner.judge(report["observation"], plan["contract"])
                elif name == "challenge":
                    mutant = Path(temporary) / "mutant"
                    shutil.copytree(source, mutant)
                    change = runner.mutate(mutant, plan["entry"], plan["contract"])
                    if change:
                        observed = runner.observe(mutant, plan)
                        report["challenge"] = {"state":runner.challenge_state(observed, plan["contract"], change),
                                               "change":change, "observation":observed}
                    else:
                        report["challenge"] = {"state":"no_applicable_mutation"}
                elif name == "report":
                    report.setdefault("challenge", {
                        "state": "no_passing_control" if plan["challenge"] else "not_requested",
                    })
                    report["decision"] = decision(report)
                    if plan["parent"]:
                        original = verified_report(plan["parent"])
                        report["comparison"] = {"original_business":original["business"],
                                                "current_business":report["business"],
                                                "original_decision":original["decision"]}

            async def run_stage(name):
                event = {"stage":name, "started":now()}
                report["events"].append(event)
                persist()
                try:
                    await asyncio.to_thread(stage, name)
                    event["state"] = "completed"
                except Exception as exc:
                    event.update(state="blocked", reason=str(exc)[:300])
                    if name == "challenge":
                        report["challenge"] = {"state":"blocked"}
                event["finished"] = now()
                persist()
                return {"completed":event["state"] == "completed"}

            flow = orchestration.execution_graph(
                sdk, identifier, saved["digest"], run_stage, prepared=lambda: prepared,
                challenge_allowed=lambda: plan["challenge"] and report["business"] == "pass",
            )
            session = sdk.create_workflow_session(session_id=identifier)
            if not armed:
                await orchestration.pause_for_confirmation(flow, session, saved["digest"])
            confirmation_input = InteractiveInput()
            confirmation_input.update("confirm", confirmation)
            output = await flow.invoke(confirmation_input, session)
            report["workflow_state"] = output.state.value
            finished = output.state.value == "COMPLETED" and any(
                e["stage"] == "report" and e.get("state") == "completed" for e in report["events"]
            )
            report["state"] = "completed" if finished and prepared else "blocked"
            if not finished:
                report["decision"] = "blocked"
    except Exception as exc:
        report.update(state="blocked", decision="blocked", error=str(exc)[:300])
    finally:
        try:
            persist()
        finally:
            if sdk is not None:
                await orchestration.release(identifier)


def router(service: SourceRuns):
    from .api import local_operator
    routes = APIRouter(prefix="/source-flow", dependencies=[Depends(local_operator)])

    @routes.get("/readiness")
    async def readiness():
        return await service.readiness()

    @routes.get("/history")
    def history():
        root = store.ARTIFACTS / "verifyagent" / "source-runs"
        rows = []
        for path in sorted(root.glob("*/plan.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True):
            identifier = path.parent.name
            try:
                saved = read_plan(identifier)
                state = service.report(identifier)["state"]
                rows.append({"id":identifier, "requirement":saved["plan"]["contract"]["requirement"], "state":state})
            except (ValueError, OSError, KeyError):
                rows.append({"id":identifier, "requirement":"记录无法核验", "state":"blocked"})
        return rows

    @routes.get("/projects/{identifier}")
    async def inspect(identifier: str):
        await service.require_runtime()
        return await inspect_project(identifier)

    @routes.post("/plans")
    async def plan(request: PlanInput):
        return await service.prepare(request)

    @routes.post("/demo")
    async def demo(request: DemoInput):
        from .source_demo import demo_request
        await service.require_runtime()
        return await service.prepare(await asyncio.to_thread(demo_request, request.parent))

    @routes.get("/plans/{identifier}")
    def get_plan(identifier: str):
        return read_plan(identifier)

    @routes.post("/plans/{identifier}/start")
    async def start(identifier: str, request: Confirmation):
        saved = read_plan(identifier)
        if not request.confirmed or request.digest != saved["digest"]:
            raise ValueError("请确认当前运行计划与契约")
        await service.require_runtime()
        return service.start(saved)

    @routes.get("/runs/{identifier}")
    def result(identifier: str):
        return service.report(identifier)

    @routes.get("/runs/{identifier}/download")
    def download(identifier: str):
        report = service.report(identifier)
        if report["state"] not in {"completed", "blocked", "interrupted"}:
            raise ValueError("验收尚未结束，请等待报告生成")
        directory = record_dir(identifier)
        confirmation = directory / "claimed" / "confirmation.json"
        return JSONResponse({"format_version":2, "frozen":read_plan(identifier), "report":report,
                             "confirmation":read_json(confirmation) if confirmation.is_file() else None,
                             "report_sha256":digest(report)},
                            headers={"Content-Disposition":f'attachment; filename="source-acceptance-{identifier}.json"'})
    return routes
