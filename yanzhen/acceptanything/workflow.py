"""One openJiuwen session owns intake, review, isolated checks and the final release decision."""

import asyncio
import json
import logging
import subprocess
import os
import time
import uuid
import zipfile
from importlib.metadata import PackageNotFoundError, version
from typing import Annotated, Literal

from pydantic import Field, ValidationError, model_validator

from .. import store
from ..verifyagent import repository as repo
from ..verifyagent import source_workflow as sdk_runtime
from ..verifyagent.examples import SAVE_REQUIREMENT, persistence
from ..verifyagent.go_budget import PROTOCOL as GO_EXECUTION_PROTOCOL
from ..verifyagent.planning import ModelUnavailable, draft
from ..verifyagent.projects import MANAGED_ORIGINS
from ..verifyagent.replay import reduce_run
from ..verifyagent.schema import Action, Bundle, RunInput, Strict, Target, digest, now
from ..verifyagent.security import TargetPolicy
from . import bridge, exploration, native, obligations
from .design import Proposal
from .discovery import Scope, discover
from .formats import require
from .journey import Catalog, design_journeys
from .plan import DeliveryDesign
from .remote import address, reference
from .sandbox import Sandbox

LOG = logging.getLogger("uvicorn.error")
STAGES = ("intake", "design", "confirm", "native", "business", "verify", "gate")
# Prepared browser sessions have a finite lifetime. Run their frozen checks
# before potentially hours of unrelated source tests, without running two
# resource-heavy lanes on the same host slot or skipping any required stage.
MANAGED_STAGES = ("intake", "design", "confirm", "business", "native", "verify", "gate")
TERMINAL = {"completed", "blocked", "interrupted", "cancelled"}


def runtime_version():
    try:
        return version("openjiuwen")
    except PackageNotFoundError:
        return "未安装"


class Submission(Strict):
    brief: str = ""
    scope_confirmed: bool = False
    mode: Literal["cloud", "sample"] = "cloud"
    requirements: str = ""
    value: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=2048)
    schema_url: str = Field(default="", max_length=1024)
    repository: str = Field(default="", max_length=2048)
    ref_kind: Literal["branch", "commit"] = "branch"
    ref: str = Field(default="", max_length=160)
    catalog: Catalog | None = None
    external_keys: list[Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{1,99}$")]] = (
        Field(default_factory=list, max_length=32)
    )
    isolated: bool = False
    authorized: Literal[True]
    resume_reading: str | None = Field(default=None, pattern="^[0-9a-f]{32}$")
    resume_business: str | None = Field(default=None,pattern="^[0-9a-f]{32}$")
    resume_design: bool = Field(default=False, strict=True)
    parent: str | None = Field(default=None, pattern="^[0-9a-f]{32}$")

    @model_validator(mode="after")
    def inputs(self):
        if self.resume_business and (self.url or self.resume_reading or self.parent or self.brief
                or self.ref_kind!="commit" or not self.ref):
            raise ValueError("续验需要指定原仓库与固定提交，不能修改验收范围")
        if self.resume_design and not self.resume_reading:
            raise ValueError("延用设计须指定同一提交的已封存阅读任务")
        if self.resume_reading and (self.url or self.parent or self.ref_kind!="commit"):
            raise ValueError("续读仅适用于固定提交的自动验收")
        if self.brief or self.scope_confirmed:
            if self.url or not obligations.external(self.brief):
                raise ValueError("独立要求仅适用于仓库自动验收，确认范围时须有必验条目")
        if not self.url:
            address(self.repository)
            reference(self.ref_kind, self.ref)
            if (
                self.requirements
                or self.catalog
                or self.external_keys
                or self.schema_url
                or self.parent
                or self.isolated
                or self.mode != "cloud"
                or self.value
            ):
                raise ValueError(
                    "自动模式请用 brief 登记独立要求，不能混入自定义动作或环境"
                )
            if self.authorized is not True:
                raise ValueError("需要授权创建独立环境")
        elif len(self.requirements.strip()) < 5:
            raise ValueError("请提供验收要求")
        return self


class Approval(Strict):
    digest: str = Field(pattern="^[0-9a-f]{64}$")
    reviewer: str = Field(min_length=1, max_length=120)
    approved: bool
    replay: bool = False


def root(identifier):
    return store.ARTIFACTS / "fusion" / store.safe_id(identifier)


def save(state):
    store.write_json(root(state["id"]) / "state.json", state)


def load(identifier, verify=False):
    directory = root(identifier)
    state = json.loads((directory / "state.json").read_text(encoding="utf8"))
    if verify and (state.get("sha256") or state.get("status") in ("completed", "blocked")
                   or state.get("interruption") and (directory / "evidence.zip").is_file()):
        archive = directory / "evidence.zip"
        require(
            archive.is_file()
            and bridge.sha(archive.read_bytes()) == state.get("sha256"),
            "证据包缺失或已改变",
        )
        with zipfile.ZipFile(archive) as z:
            sealed = json.loads(z.read("workflow.json"))
        require(
            sealed == {k: v for k, v in state.items() if k != "sha256"},
            "任务与归档记录不一致",
        )
    return state


def interrupted_intake(state):
    """Preserve pre-plan evidence without representing an interrupted run as reviewed."""
    if "automation" not in state or "plan" in state or state.get("sha256"):
        return False
    state.update(project_decision="inconclusive", integrity=False)
    from .interruption import unresolved
    state["pending_at_interruption"] = unresolved(state)
    if state.get("host_slot") and state["host_slot"].get("state") not in {"finished", "released"}:
        state["host_slot"].update(state="interrupted", finished=state.get("finished") or now())
    stamp = state.get("finished") or now()
    for stage in state.get("stages", []):
        if stage.get("status") == "running":
            stage.update(status="interrupted", finished=stamp)
    for lane in state["automation"].get("preparation", {}).values():
        if isinstance(lane, dict) and not lane.get("finished"):
            lane.update(state="interrupted", finished=stamp)
    receipts = state["design_review"] = []
    seen = set()
    for key in ("model", "environment_model"):
        for entry in (state.get(key) or {}).get("calls", []):
            leaf = entry.get("underlying_call") or {}
            name = leaf.get("call_record")
            if not name or name in seen:
                continue
            seen.add(name)
            try:
                if not isinstance(name, str) or not name.endswith(".json"):
                    raise ValueError
                store.safe_id(name[:-5])
                file = store.ARTIFACTS / "verifyagent" / "model-calls" / name
                receipt = json.loads(file.read_text(encoding="utf-8"))
                require(receipt["metadata"] == leaf, "调用记录不匹配")
                receipts.append(receipt)
            except (ValueError, TypeError, KeyError, OSError):
                state["gaps"].append(dict(source="model", reason="中断前模型回执无法核对"))
    return True


def sample_plan(req, target):
    require(
        req.requirements.startswith(SAVE_REQUIREMENT) and req.value.strip(),
        "人工样例需要备注一致性原文与测试值",
    )
    contract, actions = persistence()
    actions[0].value = req.value
    contract.assumptions = ["在隔离命名空间使用提供的测试值，分别从页面与接口回读"]
    contract.constraints.required_operations = []
    from ..verifyagent.schema import RequiredOperation

    contract.constraints.required_operations.append(
        RequiredOperation(kind="fill", value=req.value)
    )
    bundle = Bundle(
        requirements=req.requirements,
        target_id=target.id,
        provider="manual",
        contracts=[contract],
    )
    bundle.digest = bundle.calculate_digest()
    return bundle, actions


def failure_frame(exc):
    """Only publish the platform location. Never log arbitrary inputs, secrets or local paths."""
    import traceback
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for frame in reversed(traceback.extract_tb(exc.__traceback__)):
        file = Path(frame.filename).resolve()
        if file.is_relative_to(root):
            return f"{file.relative_to(root)}:{frame.lineno}"
    return type(exc).__name__


def reason(exc):
    if isinstance(exc, ValidationError):
        return "结构校验失败 " + "、".join(
            ".".join(map(str, i["loc"])) for i in exc.errors()[:4]
        )
    if isinstance(exc, (ValueError, ModelUnavailable)):
        return str(exc)[:300]
    return "执行未完成 " + type(exc).__name__


def independent_checks(automation, *, include_command=True):
    """Count only bound cases and contracts, never a proposal or a draft."""
    return any((automation.get(key) or {}).get("cases") for key in ("visibility", "transfers")) or any(
        (automation.get(key) or {}).get("contract")
        for key in ("publication", "lookup", "command", "broadcast", "pairs", "role_collection","browser_preference")
        if include_command or key != "command"
    )


def missing_catalog(automation):
    discovery = automation.get("discovery") or {}
    if independent_checks(automation):
        return "coverage", "已安排独立分项用例，其他业务流程尚未绑定可执行的验收标准"
    if drafts := discovery.get("blueprints"):
        return "coverage", f"已设计 {len(drafts)} 条业务草案，尚未形成带独立判据的正式用例。分项探索记录单独列出"
    return "basis", "未找到能和运行服务对应的独立验收标准，保留原生检查"


def environment_issue(info, issue):
    # An alternative service is usable, but cannot establish deployment parity.
    if (info.get("ready") and (info.get("recovered") or {}).get("kind")
            and issue.startswith(("服务编排未解析 ", "application Go 服务需要唯一 main 入口", "Go 服务需要唯一 main 入口"))):
        return issue + "。已用备选启动方式验证服务可用，仍需核对与原编排的一致性"
    return issue


def no_bound_case(name, state, *, has_contracts):
    # Do not duplicate inventory gaps across phases, but never display green
    # for a skipped design or execution just because the gap was logged earlier.
    if has_contracts or name not in {"design","business"}:
        return False
    spec=state.get("plan",{}).get("automation") or state.get("automation") or {}
    if (spec.get("harness") or {}).get("cases") or independent_checks(spec) or state.get("journeys",{}).get("tasks"):
        return False
    return any(gap.get("source") in {"basis","design","business"} for gap in state["gaps"])


def join_deployment_calls(model, environment, info):
    """Preserve legacy, 1-based call references in the final combined ledger."""
    offset = len(model.calls)
    rows = list(info.get("recovery", []))
    if info.get("assembly"):
        rows.append(info["assembly"])
    for row in rows:
        if "call" in row:
            row["call"] += offset
    model.calls.extend(environment.calls)
    model.max_calls += environment.max_calls


class Job:
    def __init__(self, submission, service, *, trusted_profile=None):
        self.trusted_profile = trusted_profile
        self.req, self.service = submission, service
        self.auto = not submission.url
        self.sandbox = None
        self.host_slot = None
        self.scope = None
        self.target = None
        self.event = asyncio.Event()
        self.identifier = uuid.uuid4().hex
        self.model_activity = {}
        self.native_activity = None
        self.directory = root(self.identifier)
        self.state = dict(
            id=self.identifier,
            workflow_id="delivery-" + self.identifier,
            execution_order=list(MANAGED_STAGES if self.auto else STAGES),
            sdk_version=runtime_version(),
            input=submission.model_dump(),
            created=now(),
            status="running",
            stages=[],
            gaps=[],
            native=[],
            integrity=False,
            decision="inconclusive",
        )
        self.project, self.coverage, self.actions = {}, {}, []
        self.scenarios = {}
        self.run = self.bundle = self.parent = self.receipt = None
        if self.auto:
            self.state["project_decision"] = "inconclusive"
            self.state["request"] = submission.model_dump()
            self.state["automation"] = dict(
                baseline=obligations.external(submission.brief),
                scope="documented_subset",
                policy="isolated-snapshot-v1",
            )
        if submission.parent:
            self.parent = load(submission.parent, True)
            old = self.parent
            require(
                not old.get("automation"), "临时环境已回收，请用固定提交重新自动验收"
            )
            require(
                old["status"] == "completed" and old.get("run_id") and old["integrity"],
                "初验记录不可复用",
            )
            require(
                old["input"].get("catalog") == self.state["input"].get("catalog"),
                "复验不得修改操作和检查目录",
            )
            for key in ("mode", "requirements", "value", "isolated", "external_keys"):
                require(
                    old["input"].get(key, []) == self.state["input"][key],
                    "复验不得替换原需求、样例输入或执行模式",
                )
            require(
                old["input"]["repository"] != "@sample"
                or submission.repository == "@sample",
                "复验需沿用样例来源",
            )
            require(
                bool(old["input"]["repository"]) == bool(submission.repository),
                "复验不得移除或增加源码范围",
            )
        sample = submission.url in [
            os.getenv("YZ_SAMPLE_ORIGIN", "http://127.0.0.1:8771").rstrip("/")
            + "/app/"
            + v
            + "/"
            for v in ("persistence_bug", "healthy")
        ]
        require(
            sample
            or (submission.mode != "sample" and submission.repository != "@sample"),
            "内置人工样例只在随附测试站上提供",
        )
        if self.parent:
            require(
                (self.parent["input"]["repository"] == "@sample")
                == (submission.repository == "@sample"),
                "复验不得改变样例与自定义来源",
            )
        if submission.repository == "@sample":
            require(submission.isolated, "随附测试站必须启用隔离")
        if submission.mode == "cloud" and not self.parent:
            require(
                os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER")
                in {"local", "opencode_free", "openbmb_free", "codex_sol"},
                "请启用明确授权的模型连接",
            )
        if self.auto:
            save(self.state)
            return
        self.target = Target(
            name="隔离测试站" if sample else "指定测试环境",
            base_url=submission.url,
            authorized=True,
            environment="local" if sample else "test",
            namespace_header="X-Verify-Sandbox" if submission.isolated else None,
            isolation_note="按 X-Verify-Sandbox 隔离"
            if submission.isolated
            else "未声明后端隔离，不允许自动复现",
            api_description_urls=[submission.schema_url]
            if submission.schema_url
            else [],
        )
        if trusted_profile:
            require(submission.url in trusted_profile["origins"] and submission.isolated
                    and submission.catalog and not submission.repository, "目标与操作授权不符")
            self.target.identities = trusted_profile["identities"]
            self.state["experience"] = dict(profile=trusted_profile["digest"],
                                            roles=trusted_profile["roles"])
            if self.parent:
                require(self.parent.get("experience")==self.state["experience"] and
                        self.parent["plan"]["target"]["identities"]==self.target.model_dump()["identities"],
                        "复验不可更换原身份或配置")
        elif self.parent:
            require(not self.parent.get("experience"),"受控任务须从原授权入口复验")
        policy = TargetPolicy(self.target)
        if submission.schema_url:
            policy.validate(submission.schema_url)
        save(self.state)

    def gap(self, source, message, **extra):
        self.state["gaps"].append(dict(source=source, reason=message, **extra))

    def approve(self, data):
        s = self.state
        require(
            s["status"] == "review"
            and not self.event.is_set()
            and data.digest == s.get("digest")
            and data.reviewer.strip(),
            "审批已处理或计划摘要已变化",
        )
        if data.replay:
            require(
                self.req.repository == "@sample"
                and self.req.isolated
                and self.bundle
                and len(self.bundle.contracts) == 1,
                "仅允许对隔离站单用例复现",
            )
        self.receipt = dict(**data.model_dump(), confirmed_at=now())
        self.event.set()

    async def intake(self):
        if self.req.repository:
            self.project = await asyncio.to_thread(
                native.intake,
                self.req.repository,
                self.req.ref_kind,
                self.req.ref,
                self.directory,
                self.auto,
            )
            if not self.auto:
                self.target.project_id = self.project["id"]
                return
            self.sandbox = Sandbox(self.identifier, self.project)
            a = self.state["automation"]
            a["environment"] = self.sandbox.info
            a["provenance"] = self.project["provenance"]
            save(self.state)
            from ..verifyagent.planning import ModelClient

            self.flow_model = ModelClient("openjiuwen", max_calls=0)
            # A provider writes its response into its own most recent call. Never
            # let the deployment and document tasks share an in-flight client.
            env_model = ModelClient("openjiuwen", max_calls=0)
            a["deployment_protocol"] = 2
            lanes = a["preparation"] = {
                "environment": {"state": "queued"},
                "requirements": {"state": "queued"},
            }
            from ..verifyagent.projects import folder
            from . import blueprints

            from . import recovery

            def progress():
                self.state["model"] = self.flow_model.usage()
                save(self.state)

            from . import jiuwen_harness
            if self.req.resume_business and not jiuwen_harness.enabled(self):
                raise ValueError("续验仅支持已授权的本地原生运行环境")
            if jiuwen_harness.enabled(self):
                if await jiuwen_harness.start(self,folder(self.project["id"])/"source",progress):
                    return

            def env_progress():
                self.state["environment_model"] = env_model.usage()
                save(self.state)

            async def inventory():
                # The input is the immutable intake snapshot, never the build workspace.
                self.scope = await self.thread(
                    Scope, folder(self.project["id"]) / "source"
                )
                a["discovery"] = self.scope.report
                obligations.register(self.scope, a["baseline"])
                from .collections_api import declarations

                try:
                    await self.thread(declarations, self.scope)
                except Exception as exc:
                    self.gap("api-contracts", type(exc).__name__, kind="coverage")

                progress()

            async def read_basis():
                from .checkpoint import restore
                previous, prior_designs, note = await self.thread(restore, load, self.req, self.project)
                if note:
                    self.scope.report["resume"] = note
                try:
                    await exploration.interpret(
                        self.scope, self.flow_model, progress, previous=previous,
                    )
                except Exception as exc:
                    self.gap("reading", type(exc).__name__, kind="generation")
                finally:
                    discovery = self.scope.report
                    discovery["reading_gaps"] = [
                        dict(
                            state=b["state"],
                            rejected=b.get("rejected", 0),
                            sources=b["sources"],
                        )
                        for b in discovery.get("reading", [])
                        if b["state"] != "read" or b.get("rejected")
                    ]
                await blueprints.plan(self.scope, self.flow_model, progress, **({"previous": prior_designs} if prior_designs else {}))
                progress()

            async def environment():
                lane = lanes["environment"]
                restored = False
                try:
                    await self.acquire_host()
                    lane.update(started=now(), state="preparing")
                    env_progress()
                    await recovery.restore(self.sandbox, env_model, self.thread, env_progress)
                    restored = True
                    if self.project.get("runners", {}).get("wheel") and self.project.get("django_settings"):
                        from .python_node import attach
                        await self.thread(attach, self.sandbox.root, self.project,
                                          self.sandbox.info["dependencies"])
                        env_progress()
                    await recovery.onboard(self.sandbox, env_model, env_progress)
                    from . import prerequisites
                    await prerequisites.prepare(self.sandbox, env_model, self.thread, env_progress)
                except asyncio.CancelledError:
                    lane["state"] = "interrupted"
                    raise
                except Exception as exc:
                    lane["error"] = type(exc).__name__
                    self.gap("environment", reason(exc), kind="environment")
                finally:
                    for issue in self.sandbox.issues:
                        self.gap("environment", environment_issue(self.sandbox.info, issue), kind="environment")
                    if lane["state"] != "interrupted":
                        lane["state"] = "ready" if restored and serving() else "blocked"
                    if lane["state"] != "ready":
                        MANAGED_ORIGINS.discard(self.sandbox.origin)
                    lane.update(finished=now())
                    if lane["state"] == "blocked" and lanes["requirements"]["state"] not in {"completed","blocked","interrupted"}:
                        await self.yield_idle_host()
                    env_progress()

            def serving():
                return bool(
                    self.sandbox.origin
                    and self.sandbox.origin in MANAGED_ORIGINS
                    and self.sandbox.info.get("ready")
                )

            async def independent_design():
                # The immutable snapshot is available even in the Docker queue.
                lane = lanes["requirements"]
                lane.update(started=now(), state="inventory")
                progress()
                try:
                    await inventory()
                    lane.update(state="reading")
                    await read_basis()
                    lane["state"] = "completed"
                except asyncio.CancelledError:
                    lane["state"] = "interrupted"
                    raise
                except Exception as exc:
                    self.gap(lane["state"], type(exc).__name__, kind="generation")
                    lane.update(state="blocked", error=type(exc).__name__)
                finally:
                    lane["finished"] = now()
                    progress()

            try:
                async with asyncio.TaskGroup() as tasks:
                    tasks.create_task(independent_design())
                    tasks.create_task(environment())
            finally:
                # TaskGroup has drained both clients, including in-flight cancellation receipts.
                join_deployment_calls(self.flow_model, env_model, self.sandbox.info)
                self.state.pop("environment_model", None)
                progress()
            ready = lanes["environment"]["state"] == "ready" and serving()
            if getattr(self.sandbox, "root", None) and any(self.sandbox.root.rglob("go.mod")):
                from .module_suites import register
                try:
                    if self.host_slot is None:
                        await self.acquire_host()
                    await self.thread(register, self.sandbox.root, self.project,
                                      self.sandbox.info["dependencies"])
                except (ValueError, OSError, RuntimeError) as exc:
                    self.gap("go-modules", reason(exc), kind="environment")
            if not ready:
                self.gap(
                    "environment",
                    "没有可验证的业务服务，保留原生检查和未绑定要求",
                    kind="environment",
                )
                return
            if not self.scope:
                raise ValueError("独立材料清单无法读取")
            from . import local_suites, role_fixture

            await local_suites.plan(self.sandbox, self.flow_model, progress)
            await role_fixture.prepare(self.sandbox, self.scope.report, self.flow_model, progress)
            self.target = Target(
                name="临时隔离部署",
                identities={name: {} for name in self.sandbox.sessions},
                base_url=self.sandbox.origin + "/",
                environment="test",
                project_id=self.project["id"],
                authorized=True,
                isolation_note="本任务创建的独立内部网络和临时存储",
            )
            self.req = self.req.model_copy(
                update=dict(url=self.target.base_url, external_keys=self.scope.external)
            )
            self.state["input"] = self.req.model_dump()
            from ..verifyagent.sessions import bind

            bind(
                self.target,
                self.sandbox.sessions,
                getattr(self.sandbox, "headers", None),
            )
            self.sandbox.target_id = self.target.id
            setup = self.sandbox.info.get("onboarding") or {}
            if (setup.get("state") == "unavailable" and not self.target.identities
                    and setup.get("entry_observation", {}).get("kind") == "password_form"):
                self.gap(
                    "onboarding",
                    "浏览器已加载密码表单，未取得可核验的测试身份。登录后业务尚未验证。",
                    kind="environment",
                )
            if (setup.get("state") == "verified" and setup.get("actor") in self.target.identities
                    and setup.get("comparison_path", "/") != "/"):
                self.scope.report["session_entry"] = {
                    "actor": setup["actor"], "path": setup["comparison_path"]
                }
            if self.sandbox.info.get("prepared_entry"):
                self.scope.report["session_entry"]=dict(self.sandbox.info["prepared_entry"])
            from . import reference_groups

            await reference_groups.prepare(
                self.sandbox, self.target, self.scope.report, self.flow_model, self.thread, progress
            )
            try:
                await discover(
                    self.scope,
                    self.sandbox.origin,
                    bool(self.sandbox.ui and self.sandbox.info["ready"].get("ui")),
                    self.sandbox.library,
                    state=self.sandbox.info.get("state"),
                    target=self.target,
                )
            except Exception as exc:
                self.gap(
                    "discovery",
                    type(exc).__name__ + " " + failure_frame(exc),
                    kind="coverage",
                )
            from .business import discover_flows
            from .entrances import bind_samples

            bind_samples(self.scope.report, self.sandbox.info)

            if not self.sandbox.library:
                try:
                    await exploration.plan_links(
                        self.scope,
                        self.target.base_url,
                        self.flow_model,
                        lambda: save(self.state),
                    )
                except Exception as exc:
                    self.gap(
                        "link-planning",
                        type(exc).__name__ + " " + failure_frame(exc),
                        kind="planning",
                    )
            obligations.literals(self.scope, not self.sandbox.library)
            self.strategies = {}
            try:
                self.strategies = await discover_flows(
                    self.scope,
                    self.target,
                    self.sandbox.info.get("state") or {},
                    self.flow_model,
                )
            except Exception as exc:
                self.gap(
                    "flow-discovery",
                    type(exc).__name__ + " " + failure_frame(exc),
                    kind="planning",
                )
            if not self.sandbox.library:
                from . import role_transfer
                try:
                    await role_transfer.plan(self, progress)
                    from .scenario import prepare as prepare_continuation
                    prepare_continuation(self)
                except Exception as exc:
                    self.gap("transfer", type(exc).__name__, kind="planning")
                from .collections_api import plan as plan_collections

                try:
                    self.strategies.update(
                        await plan_collections(
                            self.scope,
                            self.target,
                            self.sandbox.info.get("state") or {},
                            self.flow_model,
                            lambda: save(self.state),
                        )
                    )
                except Exception as exc:
                    self.gap("collection-plan", type(exc).__name__, kind="planning")
                from . import peer

                try:
                    await peer.plan(self, progress)
                except Exception as exc:
                    self.gap("peer-plan", type(exc).__name__, kind="planning")
                from . import query_trials

                try:
                    await query_trials.design(self, progress)
                except Exception as exc:
                    self.gap("query-plan", type(exc).__name__, kind="planning")
                from .interactive import plan as plan_interactions
                from . import linked_views

                try:
                    await linked_views.plan(self, progress)
                except Exception as exc:
                    self.gap("linked-views", type(exc).__name__, kind="planning")

                try:
                    await plan_interactions(
                        self.scope,
                        self.target,
                        self.flow_model,
                        lambda: save(self.state),
                        group_roles=self.sandbox.info.get("state", {}).get(
                            "group_roles", {}
                        ),
                    )
                except Exception as exc:
                    self.gap("interaction", type(exc).__name__, kind="planning")
            obligations.attach(self.scope)
            blueprints.bind(self.scope.report)
            for issue in self.scope.report.get("conflicts", []):
                self.gap("conflict", issue["reason"], kind="authority")
            if not self.sandbox.library:
                from . import command_flow, documented_pairs, stream_trial

                try:
                    await documented_pairs.plan(self, progress)
                except Exception as exc:
                    self.gap("pairs-plan", type(exc).__name__, kind="planning")

                try:
                    await stream_trial.plan(self, progress)
                except Exception as exc:
                    self.gap("broadcast-plan", type(exc).__name__, kind="planning")
                try:
                    await command_flow.plan(self, progress)
                except Exception as exc:
                    self.gap("command-plan", type(exc).__name__, kind="planning")
                from . import lookup
                try:
                    await lookup.plan(self, progress)
                except Exception as exc:
                    self.gap("lookup-plan",type(exc).__name__,kind="planning")
                from . import local_choices
                try:
                    await local_choices.plan(self, progress)
                except Exception as exc:
                    self.gap("browser-preference-plan", type(exc).__name__, kind="planning")
                if self.target and self.target.identities:
                    from . import visibility
                    try:
                        await visibility.plan(self,progress)
                    except Exception as exc:
                        self.gap("visibility-plan",type(exc).__name__,kind="planning")
                    from . import role_collection, syndication
                    try:
                        await role_collection.plan(self, progress)
                    except Exception as exc:
                        self.gap("role-collection-plan", type(exc).__name__, kind="planning")
                    try:
                        await syndication.plan(self, progress)
                    except Exception as exc:
                        self.gap("publication-plan", type(exc).__name__, kind="planning")
                if setup.get("state")=="verified" and setup.get("read_samples"):
                    from .rpc_observation import confirm_personal_reads
                    a["transport_contract"]=2
                    try:
                        await confirm_personal_reads(self, a)
                    except Exception as exc:
                        self.gap("member-views",type(exc).__name__,kind="environment")
                a["mandate"] = exploration.mandate(self.scope.report)
            self.state["model"] = self.flow_model.usage()
            text, catalog = self.scope.finish()
            for issue in self.scope.report["limits"]:
                self.gap("discovery", issue, kind="coverage")
            if not catalog:
                kind, message = missing_catalog(a)
                self.gap("basis", message, kind=kind)
                return
            self.req = self.req.model_copy(
                update=dict(catalog=catalog, requirements=text)
            )
            self.state["input"] = self.req.model_dump()

    async def yield_idle_host(self):
        """A blocked deployment can have hours of document work left.

        Keep the private network and immutable artifacts. Require both the
        local ledger and Docker to report no containers, including stopped
        ones from an interrupted launch. Native execution queues afresh.
        """
        from .sandbox import call

        sb=self.sandbox
        if self.host_slot is None or not isinstance(sb, Sandbox) or sb.origin or sb.services or sb.sessions:
            return
        try:
            residual=await self.thread(call,"ps","-aq","--no-trunc","--filter","label=yz.job="+sb.prefix)
        except (OSError, ValueError, subprocess.SubprocessError):
            return
        if residual or sb.origin or sb.services or sb.sessions:
            return
        try:
            await self.host_turn.__aexit__(None,None,None)
        finally:
            self.host_slot=self.host_turn=None
        slot=self.state["host_slot"]
        slot.update(state="released",finished=now(),reason="idle_during_design")
        self.state.setdefault("host_history",[]).append(slot.copy())

    async def acquire_host(self):
        from pathlib import Path

        from ..verifyagent.fair_slot import turn

        # The lease spans execution *and* evidence sealing. A later project
        # must not win repeated polls while a large job waits for the host.
        directory = Path.home() / ".cache" / "yanzhen"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        slot = self.state["host_slot"] = dict(state="waiting", queued=now())
        save(self.state)
        # Optional second worker for single-project Python guests only. Never
        # shared with a service deployment, host ports or credentialed runners.
        lane = "docker-host"
        if (os.environ.get("YZ_ISOLATED_PYTHON_WORKER") == "1"
                and getattr(self, "controller", None)
                and self.controller.ledger["attempts"]
                and self.controller.selected != "managed"
                and self.project.get("runners")
                and set(self.project["runners"]) <= {"wheel", "pytest"}
                and not self.project.get("pytest_providers") and not self.req.external_keys):
            from ..verifyagent.source_runner import engine_memory
            memory = await self.thread(engine_memory)
            if memory and memory >= 7500 * 1024 * 1024:
                lane = "docker-isolated-python"
                slot.update(worker=lane, engine_bytes=memory)
        queue = turn(directory / (lane + ".lock"))
        self.host_slot = await queue.__aenter__()
        self.host_turn = queue
        slot.update(state="active", acquired=now())
        save(self.state)

    async def thread(self, fn, *args):
        task = asyncio.create_task(asyncio.to_thread(fn, *args))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            # A late worker failure must not start recovery after cancellation.
            await asyncio.gather(task, return_exceptions=True)
            raise

    def check_lease(self):
        require(
            self.sandbox
            and self.sandbox.origin in MANAGED_ORIGINS
            and self.target
            and self.target.base_url == self.sandbox.origin + "/"
            and self.target.project_id == self.project["id"]
            and self.project["source_sha256"] == self.sandbox.info["snapshot"],
            "自动批准仅适用于本任务创建且仍有效的隔离环境",
        )

    async def internal_action(self, run, action):
        self.check_lease()
        require(
            run.target_id == self.target.id
            and run.contract_digest == self.bundle.digest
            and digest(self.state["plan"]) == self.state["digest"],
            "任务摘要或目标变化",
        )
        remaining = self.approved_actions
        entry = action.model_dump(mode="json")
        require(entry in remaining, "该动作不在已冻结的自动方案内")
        remaining.remove(entry)
        approval_id = uuid.uuid4().hex
        token = digest(
            dict(
                run_id=run.id,
                contract_digest=run.contract_digest,
                target=run.target_id,
                approval_id=approval_id,
                action=entry,
            )
        )
        run.approvals.append(
            dict(
                digest=token,
                approval_id=approval_id,
                action=entry,
                contract_digest=run.contract_digest,
                target_id=run.target_id,
                approved=True,
                reviewer="系统策略 · 临时隔离环境",
                timestamp=now(),
            )
        )
        repo.save_run(run)
        return True

    async def design(self):
        if self.state.get("automation",{}).get("harness"):
            if not self.controller.ledger["plans"] and not self.state.get("journeys",{}).get("packets"):
                self.gap("design","没有已绑定的文档用例，保留独立测试",kind="basis")
            if not self.req.scope_confirmed:
                self.gap("basis","自动发现的文档约束仅支持已核实范围，整仓范围尚未确认",kind="coverage")
            return
        # Source files and server-side repository paths are not model input.
        if self.auto:
            if not self.target or not self.req.catalog:
                discovery = self.state["automation"].get("discovery") or {}
                if not self.target and discovery.get("blueprints"):
                    self.gap(
                        "design",
                        f"已设计 {len(discovery['blueprints'])} 条测试草案，等待运行环境绑定操作",
                        kind="environment",
                    )
                    return
                if independent_checks(self.state["automation"]) or any(
                    row.get("source") == "basis" for row in self.state.get("gaps", [])
                ):
                    return
                self.gap(
                    "design",
                    "缺少可绑定的业务操作或独立依据，草案不计入已执行用例",
                    kind="basis",
                )
                return
            self.check_lease()
        repo.save_target(self.target)
        if self.parent:
            old = self.parent["plan"]
            bundle = repo.load_bundle(old["bundle_id"])
            bundle.assert_frozen()
            require(old["contract_digest"] == bundle.digest, "初验标准已变化")
            self.actions = [Action.model_validate(a) for a in old["actions"]]
        elif self.req.catalog and self.req.mode == "cloud":

            def progress(rows, total, usage):
                self.state.update(
                    batch_progress=dict(total=total, batches=rows), model=usage
                )
                save(self.state)

            bundle = await design_journeys(
                self.req.requirements,
                self.req.catalog,
                self.target,
                samples=self.scope.samples if self.auto else None,
                progress=progress,
                model=getattr(self, "flow_model", None),
                strategies=getattr(self, "strategies", None),
                grouped=self.auto,
                contrast=bool(self.trusted_profile),
                context=exploration.context(self.scope.report) if self.auto else {},
            )
            if self.auto:
                if "selected_catalog" in bundle.discovery:
                    self.req = self.req.model_copy(
                        update={
                            "catalog": Catalog.model_validate(
                                bundle.discovery["selected_catalog"]
                            )
                        }
                    )
                    self.state["input"] = self.req.model_dump()
                    self.scope.report["sample_choices"] = bundle.discovery[
                        "sample_choices"
                    ]
                records = {r["id"]: r for r in self.scope.report["cases"]}
                for c in bundle.contracts:
                    r = records[c.id]
                    c.assumptions = [r["assumption"]] if r["assumption"] else []
                    # Fixture choices are separate from the documented invariant.
                    require(
                        r["basis"]
                        and all(
                            p.source.quote == r["requirement"] for p in c.postconditions
                        ),
                        "业务依据不匹配",
                    )
                    for rule in c.postconditions:
                        rule.source.explanation = r["goal"]
                if "obligations" in self.scope.report:
                    obligations.qualify(bundle, self.scope)
                    for row in self.scope.report["cases"]:
                        if any(
                            x["basis"] != "direct" for x in row.get("assertions", [])
                        ):
                            self.gap(
                                row["id"],
                                "含推断或弱判据，需独立依据复核",
                                kind="authority",
                            )
                bundle.discovery["basis"] = self.scope.report["cases"]
                # Keep the approved scenario representation and compiled contracts identical.
                frozen = {c.id: c.model_dump(mode="json") for c in bundle.contracts}
                for scenario in bundle.discovery["design"]["scenarios"]:
                    scenario["contract"] = frozen[scenario["contract"]["id"]]
                bundle.digest = bundle.calculate_digest()
            self.state["model"] = bundle.usage
        elif self.req.mode == "sample":
            bundle, self.actions = sample_plan(self.req, self.target)
        else:
            public = self.target.model_copy(update={"project_id": None})
            bundle = await draft(
                self.req.requirements, public, "openjiuwen", design_schema=Proposal
            )
            self.state["model"] = bundle.usage
        if self.req.mode == "cloud":
            design = DeliveryDesign.model_validate(bundle.discovery["design"])
            self.scenarios = {
                s.contract.id: dict(
                    counterexample=s.counterexample,
                    actions=[a.model_dump(mode="json") for a in s.actions],
                )
                for s in design.scenarios
            }
        # The executable subset can be reviewed, but unanswered questions always
        # remain part of its digest and block release of the entire submission.
        if not self.parent:
            if bundle.clarification_questions and bundle.contracts:
                bundle.discovery["open_questions"] = list(
                    bundle.clarification_questions
                )
                bundle.clarification_questions = []
                bundle.digest = bundle.calculate_digest()
            repo.save_bundle(bundle)
        for question in bundle.discovery.get("open_questions", []):
            self.gap("design", question, kind="clarification")
        self.bundle = bundle
        if bundle.clarification_questions or not bundle.contracts:
            self.gap(
                "design",
                "；".join(bundle.clarification_questions) or "没有可执行的结果检查",
                kind="generation",
            )

    def prepare_review(self):
        b = self.bundle
        rules = bridge.rules_for(self.project, b)
        if self.parent:
            original = self.parent["plan"]
            require(
                rules == original["rules"]
                and original["policy"] == bridge.policy_hash(),
                "复验规则发生变化，须重新初验",
            )
        plan = dict(
            **({"go_event_contract": "terminal-v2", "go_execution_protocol": GO_EXECUTION_PROTOCOL} if any(
                key == "go-test" or key in self.project.get("go_modules", {})
                for key in (self.project or {}).get("runners", {})
            ) else {}),
            open_questions=b.discovery.get("open_questions", []) if b else [],
            scenarios=self.scenarios,
            target=self.target.model_dump() if self.target else {},
            project=self.project,
            policy=bridge.policy_hash(),
            evidence_policy=bridge.EVIDENCE_POLICY,
            gate_explanation_version=1,
            rules=rules,
            input=self.req.model_dump(),
            actions=[a.model_dump(mode="json") for a in self.actions],
            bundle_id=b.id if b else None,
            contract_digest=b.digest if b else None,
            contracts=[c.model_dump(mode="json") for c in b.contracts] if b else [],
            parent_run=self.parent["run_id"] if self.parent else None,
        )
        if self.trusted_profile:
            plan["experience"]=self.state["experience"]
            plan["challenges"]=b.discovery["challenges"] if b and b.contracts else {}
            if self.parent:
                require(plan["challenges"]==original["challenges"] and plan["scenarios"]==original["scenarios"],
                        "复验计划发生变化")
        if self.auto:
            plan["execution_order"] = list(MANAGED_STAGES)
            plan["automation"] = self.state["automation"]
            plan["batches"] = b.discovery.get("batches", []) if b else []
            plan["feedback_version"] = 3
            if plan["automation"].get("discovery",{}).get("blueprints"):
                plan["draft_trace_version"]=2
            if (
                self.target
                and self.sandbox
                and not self.sandbox.library
                and self.scope
                and self.sandbox.origin
            ):
                from .pilot import mandate

                # The execution policy binds goals and operations regardless of provider.
                plan["pilot"] = mandate(self.scope.report, self.target, detailed=True, pathways=True)
                if getattr(self,"controller",None) and self.controller.ledger.get("rounds"):
                    from .native_web import BROWSER, FOLLOWUP
                    from .native_actions import POLICY as actions_policy
                    plan["pilot"].update(native_version=1, native_policies={
                        "browser": digest(BROWSER), "followup": digest(FOLLOWUP), "actions":digest(actions_policy)},
                        native_discovery=digest(self.controller.ledger))
                from .rpc_observation import derive, session_bootstrap
                if (plan["pilot"].get("sample_format_version")==1 and
                    plan["automation"].get("environment",{}).get("onboarding")):
                    if permits := derive(self.scope.root.resolve(),plan["automation"]):
                        plan["ui_read_transport"] = permits
                        if boot := session_bootstrap(plan["automation"]):
                            plan["ui_session_start"] = boot
                            plan["ui_context_version"] = 1
                from .followup_proof import approval as followup_policy
                if followup_policy(plan):
                    plan["object_reuse_version"] = 2
                    plan["followup_guard"] = 1
                    if plan.get("ui_context_version")==1:
                        setup = plan["automation"]["environment"]["onboarding"]
                        requests = setup.get("requests", {})
                        check = "POST " + plan["ui_session_start"]["path"] + " "
                        if any(type(requests.get(check + code)) is int and requests[check + code] > 0
                               for code in ("401", "403")):
                            plan["public_start_version"] = 1
                    if plan.get("draft_trace_version")==2:
                        plan["draft_trace_version"]=3
                    plan["followup"] = followup_policy(plan)
                    if plan.get("public_start_version") == 1 and plan["followup"]["identity"]:
                        plan["peer_identity_version"] = 1
                from .editor_contract import editor_policy

                if sample := editor_policy(plan, self.state["request"]):
                    plan["editor_sample"] = sample

                from .response_contract import rc_policy

                try:
                    if response_rules := rc_policy(plan, self.scope.root.resolve()):
                        plan["responses"] = response_rules
                except (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError) as exc:
                    self.gap("responses", "无法冻结响应规范 " + type(exc).__name__, kind="planning")

                from .surfaces import surface_policy
                if policy := surface_policy(plan):
                    plan["surface"] = policy
                    from .child_contract import child_policy
                    try:
                        if any(row["type"]=="api" for row in policy["resources"]):
                            children=child_policy(plan,self.scope.root.resolve())
                            if children:
                                plan["children"]=children
                    except (IndexError,KeyError,OSError,ValueError,TypeError,AttributeError,RecursionError) as exc:
                        self.gap("children","无法绑定关联操作 "+type(exc).__name__,kind="planning")
                    from .collaboration_contract import share_policy
                    try:
                        if sharing := share_policy(plan, self.scope.root.resolve()):
                            plan["collaboration"] = sharing
                    except (ValueError, KeyError, OSError, TypeError, AttributeError, RecursionError) as exc:
                        self.gap("collaboration", "无法绑定协作操作 " + type(exc).__name__, kind="planning")
        self.state.update(plan=plan, digest=digest(plan))
        self.state["design_review"] = []
        for call in self.state.get("model", {}).get("calls", []):
            leaf = call.get("underlying_call") or {}
            if leaf.get("call_record"):
                receipt = (
                    store.ARTIFACTS
                    / "verifyagent"
                    / "model-calls"
                    / leaf["call_record"]
                )
                self.state["design_review"].append(
                    json.loads(receipt.read_text(encoding="utf-8"))
                )

    async def confirm(self):
        approval = self.receipt
        require(
            approval
            and approval["approved"]
            and approval["digest"] == digest(self.state["plan"])
            and self.state["plan"]["policy"] == bridge.policy_hash(),
            "未批准此计划",
        )
        if self.target and (not self.auto or self.bundle):
            require(
                self.target == repo.load_target(self.target.id), "审批后目标发生变化"
            )
        self.state["approval"] = approval
        if (
            self.bundle
            and not self.bundle.clarification_questions
            and self.bundle.contracts
        ):
            self.bundle = repo.freeze(
                self.bundle.id, self.bundle.digest, approval["reviewer"], True
            )

    async def native(self):
        task=getattr(getattr(self,"controller",None),"native_task",None)
        if task and task is not asyncio.current_task():
            await self.controller.join_native()
            return
        if getattr(self,"_native_done",False):
            return
        from .native_activity import observing

        runners = self.project.get("runners", {})
        transfer = {} if "wheel" in runners and "django-test" in runners else None
        for runner in sorted(runners, key=lambda name: name != "wheel") if transfer is not None else runners:
            item = dict(id="native-" + runner, state="blocked")
            try:
                if self.auto and self.host_slot is None:
                    await self.acquire_host()
                inputs=[self.project,runner,self.req.external_keys]
                sandbox = getattr(self,"sandbox",None)
                if runner == "django-test" and sandbox and sandbox.info.get("static_builds"):
                    inputs.append((sandbox.root, sandbox.info["static_builds"]))
                # A nested Go suite can compile the root service in its own
                # namespace. It needs the same measured embed bundle as go-test.
                uses_root = runner == "go-test" or (
                    runner in self.project.get("go_modules", {})
                    and self.project.get("local_suites", {}).get(runner, {}).get("mode") == "go-ci"
                )
                if (uses_root and sandbox and sandbox.info.get("static_builds")
                        and sandbox.info.get("embedded", {}).get("directory")):
                    inputs.append((sandbox.root, sandbox.info))
                if transfer is not None and runner in {"wheel", "django-test"}:
                    if len(inputs) == 3:
                        inputs.append(None)
                    inputs.append(transfer)
                with observing(self, runner, len(self.state["native"]) + 1, len(runners)):
                    report=await self.thread(native.execute,*inputs)
                item.update(report=report, state="completed", report_ref="native.json")
                if report.get("pytest_recovery"):
                    self.gap(
                        runner,
                        "原生测试因线程或进程资源耗尽中断。已按原清单分批回放，跨批次的会话状态未验证。",
                        kind="environment",
                    )
                if not report["complete"]:
                    from .go_accounting import gaps as go_gaps

                    issues = list(go_gaps(report))
                    if report.get("phpunit_partial") or report.get("phpunit_driver_warning"):
                        from .laravel_tests import coverage_gap

                        self.gap(runner, coverage_gap(report), kind="environment",
                                 category="environment", phpunit_issue="coverage_driver_unavailable")
                    for code, kind, message in issues:
                        category = {"category": "environment"} if kind == "environment" else {}
                        self.gap(runner, message, kind=kind, go_issue=code, **category)
                    skipped = [t for t in report["tests"] if t["status"] == "skipped"]
                    expected = sum(t.get("expected_failure", False) for t in skipped)
                    errors = [t for t in report["tests"] if t["status"] == "error"]
                    suite = report.get("jest_suites", {})
                    if suite.get("issues") or suite.get("runtime"):
                        self.gap(
                            runner,
                            f"Jest 有 {len(suite['issues'])} 组结果不完整，报告运行异常 {suite['runtime']} 组，"
                            f"另保留 {suite['assertions']} 条断言结果",
                            kind="execution",
                        )
                    from .native import preparation_succeeded
                    prereqs = [
                        item
                        for item in report.get("preparation", [])
                        if not preparation_succeeded(item)
                    ]
                    if prereqs:
                        self.gap(
                            runner,
                            f"{len(prereqs)} 个准备步骤失败，任务结果仅供排查",
                            kind="execution",
                        )
                    if errors:
                        self.gap(
                            runner,
                            report.get("diagnostic") or f"{len(errors)} 项执行异常，需复核测试环境或执行器",
                            kind="execution",
                        )
                    if skipped:
                        reasons = list(
                            dict.fromkeys(t["detail"] for t in skipped if t["detail"])
                        )
                        self.gap(
                            runner,
                            f"{len(skipped)} 项未计入通过，其中 {expected} 项预期失败。"
                            + "、".join(reasons)[:175],
                            kind="coverage",
                        )
                    elif (
                        not errors
                        and not issues
                        and not report.get("pytest_recovery")
                        and not report.get("phpunit_partial")
                        and not report.get("phpunit_driver_warning")
                        and not suite.get("issues")
                        and not suite.get("runtime")
                    ):
                        self.gap(
                            runner,
                            "自测报告不完整，退出码 " + str(report["exit_code"]),
                            kind="execution",
                        )
            except Exception as exc:
                from .provider_readiness import ServiceUnavailable
                from .test_tools import Unavailable
                from .local_suites import NotReady
                from .runtime_observation import SuiteInterrupted
                from .native_progress import TaskPressure
                if isinstance(exc, TaskPressure):
                    item.update(interruption="task_pressure", task_pressure=exc.evidence)
                    self.gap(runner,str(exc),kind="environment")
                elif isinstance(exc, SuiteInterrupted):
                    item.update(interruption="process_killed", termination=exc.evidence)
                    self.gap(runner, str(exc), kind="environment" if
                             exc.evidence["resources"].get("oom_kill_delta") else "execution")
                elif isinstance(exc, NotReady):
                    item["service_trial"] = exc.facts
                    self.gap(runner, str(exc), kind="environment")
                elif isinstance(exc, Unavailable):
                    item["tool_diagnostic"]=exc.evidence
                    self.gap(runner,reason(exc),kind="environment")
                elif isinstance(exc, ServiceUnavailable):
                    item["unavailable_service"] = exc.service
                    self.gap(runner, str(exc), kind="environment")
                elif isinstance(exc.__cause__, subprocess.TimeoutExpired):
                    item.update(interruption="timeout", timeout_s=exc.__cause__.timeout)
                    message = f"命令在 {item['timeout_s']} 秒后超时，未取得完整自测结果"
                    if hasattr(exc.__cause__, "completed_tests"):
                        item.update(completed_before_timeout=exc.__cause__.completed_tests,
                                    elapsed_s=exc.__cause__.elapsed)
                        if getattr(exc.__cause__, "partial",None):
                            item["partial_events"]=exc.__cause__.partial
                        message = (f"运行 {item['elapsed_s']} 秒，收到 {item['completed_before_timeout']} 条完成事件，"
                                   f"连续 {item['timeout_s']} 秒无进展，缺少完整自测报告")
                    self.gap(
                        runner,
                        message,
                        kind="execution",
                    )
                else:
                    self.gap(runner, reason(exc))
            self.state["native"].append(item)
            save(self.state)
        if self.state.get("native_start"):
            self.state["native_finished"]=now()
        store.write_json(
            self.directory / "native.json", {"tasks": self.state["native"]}
        )

    async def adapt(self):
        import httpx

        from ..verifyagent.planning import ModelClient

        plan = self.state["plan"]
        m = plan.get("automation", {}).get("mandate")
        if not m or not m["goals"]:
            return
        require(
            digest(plan) == self.state["approval"]["digest"]
            and self.target.base_url == plan["target"]["base_url"]
            and m == exploration.mandate(plan["automation"]["discovery"]),
            "授权或目标漂移",
        )
        self.check_lease()
        model = ModelClient("openjiuwen", max_calls=0)
        j = self.state["adaptive"] = dict(
            parent=digest(plan), steps=[], stop="pending", effect=m["effect"]
        )
        goals = [
            i["text"]
            for i in plan["automation"]["discovery"]["obligations"]
            if i["id"] in m["goals"]
        ]
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                await asyncio.wait_for(
                    exploration.navigate(
                        client,
                        self.target.base_url,
                        model,
                        goals,
                        j,
                        digest(plan),
                        lambda: save(self.state),
                    ),
                    m["max_seconds"],
                )
        except Exception as exc:
            j.update(stop="interrupted", error=type(exc).__name__)
        finally:
            j.update(usage=model.usage(), receipts=[])
            for call in model.calls:
                ref = (call.get("underlying_call") or {}).get("call_record")
                if ref:
                    j["receipts"].append(
                        json.loads(
                            (
                                store.ARTIFACTS / "verifyagent" / "model-calls" / ref
                            ).read_text()
                        )
                    )
            j["digest"] = digest(j)
            save(self.state)

    async def business(self):
        native_ui = (self.state.get("plan",{}).get("pilot") or {}).get("native_version")==1
        if self.state.get("automation",{}).get("harness"):
            await self.controller.execute()
            return
        if self.auto and self.state["plan"]["automation"].get("command", {}).get(
            "contract"
        ):
            from . import command_flow

            try:
                await command_flow.run(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("command", type(exc).__name__, kind="execution")
        comparison = self.auto and self.state["plan"]["automation"].get("peer_comparison", {}).get("cases")
        if comparison:
            from . import peer

            try:
                await peer.begin(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("peer-setup", type(exc).__name__, kind="environment")
        try:
            await self.frozen_business()
        finally:
            if self.auto and not asyncio.current_task().cancelling() and self.state["plan"].get("responses"):
                from .response_contract import reconcile

                try:
                    report = await asyncio.to_thread(reconcile, self.state, self.state["plan"])
                    self.state["response_review"] = report
                    for group in report["samples"]:
                        if group["state"] in ("difference", "incomplete"):
                            self.gap("responses", group["case"] + " 接口响应与声明存在差异或证据不足", kind="review")
                    save(self.state)
                except Exception as exc:
                    self.gap("responses", "响应核对异常 " + type(exc).__name__, kind="execution")
            if comparison:
                try:
                    if not asyncio.current_task().cancelling():
                        await peer.finish(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("peer-readback", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("publication",{}).get("contract")):
                from . import syndication
                try:
                    await syndication.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("publication", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("pairs",{}).get("contract")):
                from . import documented_pairs
                try:
                    await documented_pairs.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("pairs", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("lookup",{}).get("contract")):
                from . import lookup
                try:
                    await lookup.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("lookup",type(exc).__name__,kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("browser_preference",{}).get("contract")):
                from . import local_choices
                try:
                    await local_choices.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("browser-preference", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("transfers",{}).get("cases")):
                from . import role_transfer
                try:
                    await role_transfer.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("transfer", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("visibility",{}).get("cases")):
                from . import visibility
                try:
                    await visibility.run(self,lambda:save(self.state))
                except Exception as exc:
                    self.gap("visibility",type(exc).__name__,kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and not native_ui and self.state.get("plan",{}).get("automation",{}).get("continuation")):
                from . import continuation
                try:
                    await continuation.run(self,lambda:save(self.state))
                except Exception as exc:
                    self.gap("continuation", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("broadcast",{}).get("contract")):
                from . import stream_trial
                try:
                    await stream_trial.run(self, lambda: save(self.state))
                except Exception as exc:
                    self.gap("broadcast", type(exc).__name__, kind="execution")
            if (self.auto and not asyncio.current_task().cancelling()
                and self.state.get("plan",{}).get("automation",{}).get("role_collection",{}).get("contract")):
                from . import role_collection
                try:
                    await role_collection.run(self, lambda:save(self.state))
                except Exception as exc:
                    self.gap("role-collection",type(exc).__name__,kind="execution")
            try:
                if (self.auto and not asyncio.current_task().cancelling()
                        and self.state.get("plan",{}).get("surface")
                        and self.state["plan"]["automation"].get("query_trials",{}).get("cases")):
                    from . import query_trials
                    await query_trials.run(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("queries", type(exc).__name__, kind="execution")
            if native_ui and not asyncio.current_task().cancelling():
                from . import native_actions
                try:
                    await native_actions.run(self,lambda:save(self.state))
                except Exception as exc:
                    self.gap("service",type(exc).__name__,kind="execution")
            try:
                if (not native_ui and self.auto and self.state.get("plan", {}).get("surface")
                        and not asyncio.current_task().cancelling()):
                    from . import surfaces
                    await surfaces.run(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("surface", type(exc).__name__, kind="execution")
            try:
                if (not native_ui and self.auto and self.state.get("plan",{}).get("children")
                        and not asyncio.current_task().cancelling()):
                    from . import child_flow
                    await child_flow.run(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("children",type(exc).__name__,kind="execution")
            try:
                if (not native_ui and self.auto and self.state.get("plan", {}).get("collaboration")
                        and not asyncio.current_task().cancelling()):
                    from . import collaboration
                    await collaboration.run(self, lambda: save(self.state))
            except Exception as exc:
                self.gap("collaboration", type(exc).__name__, kind="execution")
            finally:
                if (not (self.state.get("plan",{}).get("pilot") or {}).get("peer_read_version")
                        or asyncio.current_task().cancelling()):
                    self.peer_session = None
            # Keep exploratory writes out of frozen checks and their original readbacks.
            if (
                self.auto
                and self.state.get("plan", {}).get("pilot")
                and not asyncio.current_task().cancelling()
            ):
                from . import pilot

                try:
                    await pilot.run(self, lambda: save(self.state))
                    if self.state["plan"].get("followup"):
                        from . import followup
                        try:
                            await followup.run(self, lambda: save(self.state))
                        except Exception as exc:
                            self.gap("followup",type(exc).__name__+" "+failure_frame(exc),kind="coverage")
                except Exception as exc:
                    self.gap(
                        "pilot",
                        type(exc).__name__ + " " + failure_frame(exc),
                        kind="planning",
                    )
                finally:
                    self.peer_session = None

                if self.state["plan"].get("editor_sample") and not asyncio.current_task().cancelling():
                    from . import editor_sample

                    try:
                        if native_ui:
                            from . import native_actions
                            await native_actions.run(self,lambda:save(self.state),editor=True)
                        else:
                            await editor_sample.run(self, lambda: save(self.state))
                    except Exception:
                        self.gap("private_editor", "私有编辑器观察未完成，保留已有记录", kind="coverage")

    async def frozen_business(self):
        native_ui = (self.state.get("plan",{}).get("pilot") or {}).get("native_version")==1
        if self.auto and not native_ui:
            try:
                await self.adapt()
            except Exception as exc:
                self.gap("adaptive", type(exc).__name__, kind="planning")
        if not self.bundle or not self.bundle.frozen:
            automation = self.state.get("plan", {}).get("automation", {})
            if not self.state.get("command_result") and not independent_checks(
                automation, include_command=False
            ) and not any(row.get("source") in {"basis", "design"} for row in self.state["gaps"]):
                self.gap("business", "缺少可执行且已冻结的标准")
            return
        request = RunInput(
            bundle_id=self.bundle.id,
            planner="manual",
            manual_actions_by_contract={
                k: v["actions"] for k, v in self.scenarios.items()
            },
            manual_actions=self.actions,
            max_seconds=570,
            parent_run=self.state["plan"]["parent_run"],
            candidate_target_id=self.target.id if self.parent else None,
        )
        if self.auto:
            self.check_lease()
            self.approved_actions = [
                a
                for item in self.state["plan"]["scenarios"].values()
                for a in item["actions"]
            ]
            from .effects import supervise

            async def witness(executor, contract, actions, row):
                if self.state["plan"].get("feedback_version"):
                    if native_ui:
                        from .native_actions import Actions
                        await Actions(self,lambda:save(self.state),
                            {"readback":lambda:supervise(self,executor,contract,actions,row)},
                            "readback").run(immediate=True)
                    else:
                        await supervise(self, executor, contract, actions, row)
                save(self.state)

            run = self.service.start(
                request, approval_handler=self.internal_action, observer=witness
            )
        else:
            run = self.service.start(request)
        self.state.update(run_id=run.id)
        save(self.state)
        task = self.service.tasks[run.id]
        if self.state["plan"].get("batches"):
            last = None
            while not task.done():
                progress = (len(run.trace), len(run.results), len(run.events))
                if progress != last:
                    executed = {r["contract_id"]: r["verdict"] for r in run.results}
                    self.state.update(
                        executed=executed,
                        active_case=next(
                            (
                                e.get("contract_id")
                                for e in reversed(run.events)
                                if e.get("contract_id")
                                and e["contract_id"] not in executed
                            ),
                            None,
                        ),
                    )
                    save(self.state)
                    last = progress
                await asyncio.wait([task], timeout=1)
        await task
        self.run = repo.load_run(run.id)
        if self.state["plan"].get("batches"):
            self.state.update(
                executed={r["contract_id"]: r["verdict"] for r in self.run.results},
                active_case=None,
            )
        self.state.update(
            execution=self.run.usage,
            actions=self.run.trace,
            approvals=self.run.approvals,
            design_origin=self.bundle.provider,
            executor="frozen_actions",
            run_status=self.run.status,
            collaboration=self.run.collaboration,
        )
        if self.run.status != "completed":
            self.gap("business", self.run.error or "业务执行中断")

    async def verify(self):
        if self.run:
            failures = [r for r in self.run.results if r["verdict"] == "fail"]
            if self.receipt.get("replay") and failures:
                try:
                    self.state["replay"] = await reduce_run(
                        self.run.id,
                        failures[0]["contract_id"],
                        confirmed=True,
                        budget=8,
                    )
                except Exception as exc:
                    self.gap("replay", reason(exc))
                if self.state.get("replay", {}).get("status") != "verified":
                    self.gap("replay", "失败未稳定复现")
                self.run = repo.load_run(self.run.id)
            if "replay" in self.state:
                self.state["trial_archives"] = await asyncio.to_thread(
                    bridge.collect_trials,
                    self.state["replay"],
                    self.run,
                    self.directory,
                )
            self.coverage = await asyncio.to_thread(
                bridge.attest, self.run, self.bundle, self.target, self.directory
            )
            if self.run.status == "completed":
                planned = self.state["plan"]
                for c in self.bundle.contracts:
                    intended = (
                        planned["scenarios"]
                        .get(c.id, {})
                        .get("actions", planned["actions"])
                    )
                    executed = [
                        t["action"]
                        for t in self.run.trace
                        if t["contract_id"] == c.id and t.get("ok")
                    ]
                    if executed != intended:
                        attempts = [
                            t["action"]
                            for t in self.run.trace
                            if t["contract_id"] == c.id
                        ]
                        require(
                            attempts == intended[: len(attempts)]
                            and any(
                                r["contract_id"] == c.id and r["verdict"] == "blocked"
                                for r in self.run.results
                            ),
                            "实际操作与审批清单不一致",
                        )
                        self.gap(c.id, "用例执行中断，保留已执行步骤与其他用例证据")
            self.state.update(
                coverage=self.coverage["requirements"],
                counts=self.coverage["summary"],
                proof_count=len(self.run.evidence),
                results=self.run.results,
                integrity=True,
            )
            if self.auto:
                from .effects import controls

                self.state["business_controls"] = controls(
                    {c["id"]: c for c in self.state["plan"]["contracts"]},
                    self.run.results,
                )
            self.state["network"] = [
                dict(
                    id=e.evidence_id,
                    url=e.observed_value.get("url"),
                    method=e.observed_value.get("method"),
                    status=e.observed_value.get("status"),
                    action=e.action_id,
                )
                for e in self.run.evidence
                if e.source_type == "http_response"
                and isinstance(e.observed_value, dict)
            ]
            store.write_json(self.directory / "coverage.json", self.coverage)
            seen = set()
            for row in self.coverage["requirements"]:
                for check in row["checks"]:
                    if check["verdict"] in {"pass", "fail"} or check["id"] in seen:
                        continue
                    seen.add(check["id"])
                    probes = check.get("probes", [])
                    locations = ", ".join(
                        (pr.get("url") or pr["source_type"]) + (pr.get("pointer") or "")
                        for pr in probes
                    )
                    self.gap(
                        check["id"],
                        "未取得有效观测，请核对检查条件和测试环境 " + locations,
                        kind="observation",
                    )

                if row["state"] not in ("verified", "failed") or row["unlinked_text"]:
                    self.gap(
                        row["id"],
                        row["reason"]
                        if not row["unlinked_text"]
                        else "已观测操作，缺少直接支持全部预期的依据"
                        if row["state"] == "partial"
                        and row["checks"]
                        and all(c["basis"] == "assumption" for c in row["checks"])
                        else "未核对原文 " + row["unlinked_text"][:200],
                    )

    async def gate(self):
        if self.auto and self.sandbox and self.sandbox.origin:
            try:
                rows = await self.thread(self.sandbox.liveness)
                self.state["service_health"] = rows
                for row in rows:
                    if not row["running"]:
                        cause = (
                            "内存不足"
                            if row.get("oom")
                            else row.get("reason", "服务已退出")
                        )
                        self.gap(row["service"], cause, kind="environment")
            except Exception as exc:
                self.gap(
                    "services",
                    "无法核对服务状态 " + type(exc).__name__,
                    kind="environment",
                )
        if self.auto:
            auto = self.state["plan"]["automation"]
            inv = auto.get("discovery") or dict(
                cases=[], obligations=auto.get("baseline", [])
            )
            if "obligations" in inv:
                ledger = self.state["acceptance"] = obligations.reconcile(
                    inv,
                    self.state.get("results", []),
                    self.state["integrity"]
                    and self.state["digest"] == digest(self.state["plan"]),
                    self.state.get("coverage", []),
                )
                if (auto.get("harness") or {}).get("version") in (6,7):
                    from . import harness_proof

                    verified = await self.thread(harness_proof.verify, self.state)
                    ledger["journeys"] = {
                        key: verified[key] for key in ("summary", "links", "coverage")
                        if key in verified
                    }
                for r in ledger["rows"]:
                    if r["required"] and r["status"] not in ("pass", "fail"):
                        self.gap(
                            r["id"], "必验要求未完成 " + r["status"], kind="obligation"
                        )
        plan = self.state["plan"]
        if "draft_trace_version" in plan:
            from .draft_trace import draft_evidence

            version = plan["draft_trace_version"]
            if type(version) is not int or version not in (1, 2, 3):
                raise ValueError("无法按未知版本归档业务草案")
            self.state["draft_trace"] = draft_evidence(self.state, plan)
        view = await asyncio.to_thread(
            bridge.decide,
            self.state,
            self.directory,
            self.bundle,
            self.run,
            self.coverage,
        )
        self.state["result"] = view
        if "acceptance" in self.state:
            self.state["project_decision"] = obligations.project_decision(
                view["gate"]["decision"],
                self.state["acceptance"],
                self.req.scope_confirmed,
            )
            if (
                auto.get("discovery", {}).get("reading_gaps")
                and self.state["project_decision"] == "allow"
            ):
                self.state["project_decision"] = "inconclusive"

    async def step(self, name):
        s = self.state
        started, prior = time.monotonic(), len(s["gaps"])
        item = dict(name=name, status="running", started=now())
        s["stages"].append(item)
        save(s)
        try:
            await getattr(self, name)()
        except Exception as exc:
            if name == "confirm":
                raise
            LOG.warning(
                "Fusion %s %s %s %s",
                self.identifier,
                name,
                type(exc).__name__,
                failure_frame(exc),
            )
            item["error_frame"] = failure_frame(exc)
            if name == "verify":
                self.coverage = {}
                self.state["integrity"] = False
            if getattr(exc, "model_usage", None):
                s["model"] = exc.model_usage
            self.gap(
                name,
                reason(exc),
                **({"kind": "generation"} if name == "design" else {}),
            )
        if name == "design":
            self.prepare_review()
        item["status"] = "blocked" if len(s["gaps"]) > prior else "completed"
        if self.auto and no_bound_case(name,s,has_contracts=bool(
                self.bundle and self.bundle.contracts and (name=="design" or self.bundle.frozen))):
            item.update(status="blocked",reason="缺少已绑定的独立验收用例")
        if name == "native" and any(
            t.get("report", {}).get("event_contract") == "terminal-v2"
            and t["report"].get("complete") is False
            for t in s["native"]
        ):
            item["status"] = "blocked"
        elif name == "native" and any(
            t.get("report", {}).get("metrics", {}).get("tests.failed", 0)
            for t in s["native"]
        ):
            item["status"] = "failed"
        if (
            name == "business"
            and self.run
            and any(r["verdict"] in ("unclear", "blocked") for r in self.run.results)
        ):
            item["status"] = "blocked"
        if name == "native" and s.get("native_start") and any(
            x.get("state")!="completed" or not x.get("report",{}).get("complete") for x in s["native"]
        ) and item["status"]!="failed":
            item["status"]="blocked"
        if name=="native" and s.get("native_start") and s.get("native_finished"):
            item.update(parallel_started=s["native_start"]["started"], parallel_finished=s["native_finished"])
        if name == "native" and not self.project:
            item["status"] = "skipped" if not self.req.repository else "blocked"
        if (
            name == "business"
            and self.run
            and any(r["verdict"] == "fail" for r in self.run.results)
        ):
            item["status"] = "failed"
        if name == "gate" and "result" in s:
            item["status"] = {"reject": "failed", "inconclusive": "blocked"}.get(
                s["result"]["gate"]["decision"], "completed"
            )
        item.update(
            finished=now(), duration_ms=round(1000 * (time.monotonic() - started))
        )
        save(s)
        return {}

    async def execute(self):
        sdk = await asyncio.to_thread(sdk_runtime.load_runtime)
        from openjiuwen.core.session import InteractiveInput

        job, s = self, self.state

        stages=MANAGED_STAGES if self.auto else STAGES

        class Node(sdk.WorkflowComponent):
            def __init__(self, name):
                super().__init__()
                self.name = name

            async def invoke(self, inputs, session, context):
                if self.name == "confirm":
                    receipt = await session.interact(
                        dict(id=job.identifier, digest=s["digest"])
                    )
                    require(
                        receipt == job.receipt and receipt.get("digest") == s["digest"],
                        "openJiuwen 回执不匹配",
                    )
                require(
                    len(s["stages"]) == stages.index(self.name),
                    "禁止重复执行工作流节点",
                )
                return await job.step(self.name)

        flow = sdk.Workflow(
            card=sdk.WorkflowCard(id=s["workflow_id"], name="验真交付验收", version="1")
        )
        flow.set_start_comp(stages[0], Node(stages[0]))
        for name in stages[1:-1]:
            flow.add_workflow_comp(name, Node(name), max_retries=0)
        flow.set_end_comp(stages[-1], Node(stages[-1]))
        for left, right in zip(stages, stages[1:]):
            flow.add_connection(left, right)
        # The SDK default is shorter than even one allowed source transfer.
        # Scope timeouts to this session, keep individual transport/step limits.
        from openjiuwen.core.session.constants import WORKFLOW_EXECUTE_TIMEOUT

        from .remote import transfer_timeout

        limit = -1 if self.auto else max(1800, int(transfer_timeout()) + 900)
        s["workflow_timeout_s"] = limit
        session = sdk.create_workflow_session(
            session_id=s["workflow_id"], envs={WORKFLOW_EXECUTE_TIMEOUT: limit}
        )
        try:
            output = await flow.invoke({}, session)
            require(
                output.state.value == "INPUT_REQUIRED"
                and any(
                    getattr(p, "id", None) == "confirm"
                    and p.value["digest"] == s["digest"]
                    for p in (getattr(item, "payload", None) for item in output.result)
                ),
                "SDK 未到达人工确认节点",
            )
            s.update(
                status="review", workflow_state=output.state.value, waiting_since=now()
            )
            save(s)
            if self.auto:
                if self.bundle:
                    self.check_lease()
                self.approve(
                    Approval(
                        digest=s["digest"],
                        reviewer="系统策略 · 仅限独立临时环境",
                        approved=True,
                    )
                )
            await asyncio.wait_for(self.event.wait(), timeout=1800)
            if not self.receipt["approved"]:
                s.update(status="cancelled", approval=self.receipt)
                return
            s.update(status="running", workflow_state="RUNNING")
            confirmation = InteractiveInput()
            confirmation.update("confirm", self.receipt)
            output = await flow.invoke(confirmation, session)
            require(
                output.state.value == "COMPLETED" and len(s["stages"]) == len(stages),
                "SDK 工作流未完整结束",
            )
            decision = (
                s.get("result", {}).get("gate", {}).get("decision", "inconclusive")
            )
            s.update(
                status="completed" if decision in ("allow", "reject") else "blocked",
                workflow_state=output.state.value,
                decision=decision,
            )
        finally:
            await sdk_runtime.release(s["workflow_id"])

    async def work(self):
        try:
            await self.run_to_archive()
        finally:
            if self.host_slot is not None:
                try:
                    await self.host_turn.__aexit__(None, None, None)
                finally:
                    self.host_slot = self.host_turn = None

    async def run_to_archive(self):
        from ..verifyagent import dispatch

        s = self.state
        try:
            with dispatch.attached(self.directory, self.model_activity):
                await self.execute()
        except asyncio.CancelledError:
            s.update(status="interrupted", decision="inconclusive")
            raise
        except Exception as exc:
            LOG.warning(
                "Fusion workflow %s stopped (%s)", self.identifier, type(exc).__name__
            )
            s.update(status="blocked", decision="inconclusive")
            stage = next(
                (x for x in reversed(s["stages"]) if x["status"] == "running"), None
            )
            if stage:
                stage.update(status="blocked", finished=now())
            message = (
                "工作流执行超时" if "exceeded time limit" in str(exc) else reason(exc)
            )
            self.gap(stage["name"] if stage else "workflow", message)
        finally:
            worker=getattr(getattr(self,"controller",None),"native_task",None)
            if worker and not worker.done():
                worker.cancel()
                await asyncio.gather(worker,return_exceptions=True)
            if self.sandbox:
                try:
                    s["diagnostics"] = await self.thread(self.sandbox.diagnostics)
                except Exception:
                    s["diagnostics"] = []
                try:
                    s["cleanup"] = await self.thread(self.sandbox.close)
                except Exception as exc:
                    s["cleanup"] = [reason(exc)]
                if s["cleanup"]:
                    self.gap(
                        "cleanup", "资源清理未确认，须核对临时任务 " + self.identifier
                    )
                    s.update(status="blocked", decision="inconclusive")
            if (
                self.auto
                and s.get("status") != "completed"
                and s.get("project_decision") == "allow"
            ):
                s["project_decision"] = "inconclusive"
            if self.host_slot is not None:
                s["host_slot"].update(state="finished", finished=now())
            elif s.get("host_slot") and s["host_slot"].get("state")!="released":
                s["host_slot"].update(state="interrupted", finished=now())
            s["finished"] = now()
            from .interruption import record
            if s["status"] in ("blocked", "interrupted") and s.get("workflow_state") != "COMPLETED":
                dispatch.preserve(s, self.directory)
                if not interrupted_intake(s):
                    record(s)
            if s["status"] in ("completed", "blocked") or (
                s["status"] == "interrupted" and ("interruption" in s or "pending_at_interruption" in s)
            ):
                try:
                    s["sha256"] = await asyncio.to_thread(
                        bridge.seal, self.directory, s
                    )
                except Exception as exc:
                    s.update(
                        status="interrupted",
                        decision="inconclusive",
                        project_decision="inconclusive",
                    )
                    self.gap("seal", reason(exc))
            save(s)
