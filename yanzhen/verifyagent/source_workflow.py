"""openJiuwen graphs for source inspection, plan review, and verified execution."""
import asyncio

from .. import store
from .schema import now


def load_runtime():
    try:
        from openjiuwen.core.common.logging.log_config import log_config

        log_config.load_from_dict({
            "log_path": str(store.ARTIFACTS / "verifyagent" / "openjiuwen-logs"),
            "level": "ERROR",
            "output": ["file"],
            "interface_output": ["file"],
            "performance_output": ["file"],
        })
        from openjiuwen.core import workflow
    except ImportError as exc:
        raise ValueError("请先通过 scripts/bootstrap.ps1 安装 openJiuwen 运行时") from exc
    return workflow


async def release(session_id):
    from openjiuwen.core.session.checkpointer import CheckpointerFactory
    await CheckpointerFactory.get_checkpointer().release(session_id)


async def run_steps(workflow_id, title, steps):
    """Run deterministic preparation steps and retain the executed SDK nodes."""
    sdk = await asyncio.to_thread(load_runtime)
    events = []
    original_error = None

    class Step(sdk.WorkflowComponent):
        def __init__(self, name, run):
            super().__init__()
            self.name = name
            self.run = run

        async def invoke(self, inputs, session, context):
            nonlocal original_error
            started = now()
            try:
                await asyncio.to_thread(self.run)
            except Exception as exc:
                original_error = exc
                raise
            events.append({"stage": self.name, "started": started, "finished": now()})
            return {}

    card = sdk.WorkflowCard(id=workflow_id, name=title, version="1")
    flow = sdk.Workflow(card=card)
    names = list(steps)
    flow.set_start_comp(names[0], Step(names[0], steps[names[0]]))
    for name in names[1:-1]:
        flow.add_workflow_comp(name, Step(name, steps[name]), max_retries=0)
    flow.set_end_comp(names[-1], Step(names[-1], steps[names[-1]]))
    for left, right in zip(names, names[1:]):
        flow.add_connection(left, right)
    try:
        output = await flow.invoke({}, sdk.create_workflow_session(session_id=workflow_id))
        if output.state.value != "COMPLETED" or len(events) != len(names):
            raise ValueError("openJiuwen 未完成验收准备工作流")
    except Exception:
        if original_error:
            raise original_error
        raise
    finally:
        await release(workflow_id)
    return {"workflow_id": workflow_id, "state": output.state.value, "nodes": events}


def execution_graph(sdk, plan_id, plan_digest, stage=None, *, prepared=None, challenge_allowed=None):
    """The same graph pauses for review and resumes only with the exact plan digest."""
    class Confirm(sdk.WorkflowComponent):
        async def invoke(self, inputs, session, context):
            receipt = await session.interact({"plan_id": plan_id, "digest": plan_digest})
            if not isinstance(receipt, dict) or receipt.get("digest") != plan_digest or not receipt.get("confirmed_at"):
                raise ValueError("openJiuwen 未收到与该计划匹配的确认回执")
            if stage is None:
                raise ValueError("审阅会话不能执行项目")
            return await stage("confirm")

    class Stage(sdk.WorkflowComponent):
        def __init__(self, name):
            super().__init__()
            self.name = name

        async def invoke(self, inputs, session, context):
            if stage is None:
                raise ValueError("审阅会话不能执行项目")
            return await stage(self.name)

    card = sdk.WorkflowCard(id="source-" + plan_id, name="源码交付验收", version="3")
    flow = sdk.Workflow(card=card)
    flow.set_start_comp("confirm", Confirm())
    for name in ("prepare", "pytest", "business", "verify", "challenge"):
        flow.add_workflow_comp(name, Stage(name), max_retries=0)
    flow.set_end_comp("report", Stage("report"))
    for name, condition, target in (
        ("prepared", prepared or (lambda: False), "pytest"),
        ("challenge_ready", challenge_allowed or (lambda: False), "challenge"),
    ):
        branch = sdk.BranchComponent()
        branch.add_branch(condition, target)
        branch.add_branch(lambda: True, "report")
        flow.add_workflow_comp(name, branch, max_retries=0)
    for left, right in (
        ("confirm", "prepare"), ("prepare", "prepared"), ("pytest", "business"),
        ("business", "verify"), ("verify", "challenge_ready"), ("challenge", "report"),
    ):
        flow.add_connection(left, right)
    return flow


async def pause_for_confirmation(flow, session, plan_digest):
    output = await flow.invoke({}, session)
    for item in output.result if output.state.value == "INPUT_REQUIRED" else ():
        payload = getattr(item, "payload", None)
        if getattr(payload, "id", None) == "confirm" and payload.value.get("digest") == plan_digest:
            return
    raise ValueError("openJiuwen 未在人工确认节点暂停")
