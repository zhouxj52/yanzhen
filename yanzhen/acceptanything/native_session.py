"""Native ReAct loop. The dispatcher can return evidence, never a model reply."""

from __future__ import annotations

import asyncio
import json
import tempfile
from urllib.parse import urlsplit

from ..verifyagent import source_workflow
from ..verifyagent.schema import now
from .harness_proof import decode, digest, require
from .harness_tools import clean

# Use the same local transport profile as the rest of the application.
LOCAL_BODY = {"chat_template_kwargs": {"enable_thinking": False}}


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def bound(name, description, fields, required):
    return (
        name,
        description,
        {
            "type": "object",
            "properties": fields,
            "required": required,
            "additionalProperties": False,
        },
    )


def repeated_read(steps):
    """Find a revisit in the suffix of reads that supplied no new material.

    A new result, execution or non-read action breaks the suffix. This is a
    context signal only. It never authorizes, skips, or schedules a tool.
    """
    if not steps or steps[-1].get("phase") != "business":
        return None
    seen = set()
    revisited = False
    for row in reversed(steps):
        if (
            row.get("phase") != "business"
            or row.get("tool") != "sources"
            or "receipt" not in row
            or row.get("result", {}).get("new_refs") != []
        ):
            break
        result = row["result"]
        if "rows" not in result:
            break
        args = row["arguments"]
        key = digest(
            [args.get("query", "").casefold(), args.get("start", 1), result["rows"]]
        )
        if key in seen:
            revisited = True
        seen.add(key)
    if not revisited:
        return None
    return dict(distinct_searches=len(seen), latest=steps[-1]["result"]["rows"])


def compact(messages, state, revisit=None, generated_query=None):
    """Keep whole assistant/tool exchanges. The complete history stays on disk."""
    from openjiuwen.core.foundation.llm import UserMessage

    if not isinstance(messages, list) or (
        not revisit and sum(len(str(m)) for m in messages) < 18000
    ):
        return messages
    starts = [
        i
        for i, m in enumerate(messages)
        if (m.get("role") if isinstance(m, dict) else m.role) == "assistant"
    ]
    if starts and revisit:
        # Preserve the SDK/system instructions. Summarize our own generated
        # inventory instead of sending its opening page as a fresh assignment.
        # This branch is exclusive to the automatic repository workflow.
        return [
            *(
                m
                for m in messages[: starts[0]]
                if not (
                    generated_query
                    and (m.get("role") if isinstance(m, dict) else m.role) == "user"
                    and (m.get("content") if isinstance(m, dict) else m.content)
                    == generated_query
                )
            ),
            UserMessage(
                content=(
                    "仍在同一个已授权项目进行真实业务验收。以下是已封存的会话摘要，重复查阅没有新增原文。完整记录可以通过工具查看。"
                    "请自行评估已有证据。可以提出新实验或转向，也可以直接输出本批总结并列出缺口。"
                    "已解决全部问题或获得通过都不是结束一批的条件。"
                    + wire(dict(progress=state(), read_history=revisit))
                )
            ),
        ]
    if len(starts) < 3:
        return messages
    tail = starts[-1]
    for i in reversed(starts[1:-1]):
        if sum(len(str(m)) for m in messages[i:]) > 9400:
            break
        tail = i
    return [
        *messages[: starts[0]],
        UserMessage(content="已保存的进度，完整证据可再查 " + wire(state())),
        *messages[tail:],
    ]


async def run(controller, phase, instructions, query, definitions, dispatch, state):
    """One real DeepAgent session per invocation. No injected assistant messages."""
    from openjiuwen.core.foundation.llm import (
        Model,
        ModelClientConfig,
        ModelRequestConfig,
    )
    from openjiuwen.core.foundation.tool import Tool, ToolCard
    from openjiuwen.core.runner.runner import Runner
    from openjiuwen.core.single_agent.schema.agent_card import AgentCard
    from openjiuwen.harness import create_deep_agent
    from openjiuwen.harness.rails.model_anomaly_detection_rail import (
        ModelAnomalyDetectionRail,
        ToolLoopCompactConfig,
    )

    # Use SDK-native context folding. Preserve every requested tool operation
    # in the external journal. No stopping limit or automatic replay.
    loop = ToolLoopCompactConfig(enabled=True, bailout_threshold=0)

    config = controller.config
    require(
        urlsplit(config["base_url"]).hostname in {"localhost", "127.0.0.1", "::1"},
        "只允许本地推理",
    )
    ledger = controller.ledger
    session = f"yz-{controller.job.identifier}-{phase}-{len(ledger['rounds'])}"
    record = dict(
        session=session,
        phase=phase,
        started=now(),
        goal=query,
        policy=digest(instructions),
        local_profile=digest(LOCAL_BODY),
        tool_loop_compact=loop.model_dump(),
        tools=[x[0] for x in definitions],
    )
    ledger["rounds"].append(record)
    controller.progress()
    calls = ledger["calls"]
    steps = ledger["steps"]
    pending = []
    lock = asyncio.Lock()

    class Capability(Tool):
        async def invoke(self, inputs, **kwargs):
            async with lock:
                name = self.card.name
                # Native Tool calls are bound to the immediately preceding
                # response. Unrequested or duplicate side effects are impossible.
                signature = [name, digest(inputs)]
                if signature not in pending:
                    return wire({"error": "工具参数与模型请求不符，请确认格式。"})
                pending.remove(signature)
                args = wire(inputs)
                if clean(args) != args:
                    return wire({"error": "输入包含敏感信息或过长，未执行。"})
                item = dict(
                    session=session,
                    phase=phase,
                    call=len(calls) - 1,
                    tool=name,
                    arguments=inputs,
                    started=now(),
                    previous=steps[-1].get("receipt")
                    if steps and steps[-1]["phase"] == phase
                    else None,
                )
                steps.append(item)
                controller.progress()
                try:
                    result = await dispatch(name, inputs, item)
                except (
                    ValueError,
                    TypeError,
                    SyntaxError,
                    KeyError,
                    IndexError,
                    OverflowError,
                    RecursionError,
                    OSError,
                ) as exc:
                    result = {
                        "error": type(exc).__name__,
                        "detail": clean(str(exc))[:500],
                    }
                # Save an immutable copy. Browser and role data may continue to
                # change after the next action is dispatched.
                result = json.loads(wire(result))
                item.update(finished=now(), result=result)
                from .harness_progress import native_feedback

                if hint := native_feedback(steps, item):
                    item["hint"] = hint
                item["receipt"] = digest(item)
                controller.progress()
                # Only generated programs and repository content are untrusted.
                # Serialize them as data and preserve the original tool result.
                return wire(
                    dict(result, advice=item["hint"]) if "hint" in item else result
                )

        async def stream(self, inputs, **kwargs):
            yield await self.invoke(inputs, **kwargs)

    class Recorder(Model):
        async def invoke(self, messages, **kwargs):
            pending.clear()
            revisit = repeated_read(steps) if phase == "business" else None
            messages = compact(messages, state, revisit, query)
            row = dict(
                session=session,
                phase=phase,
                started=now(),
                status="unknown",
                input=digest(str(messages)),
                after=len(steps),
                **({"read_compaction": digest(revisit)} if revisit else {}),
            )
            calls.append(row)
            controller.progress()
            response = await asyncio.wait_for(
                super().invoke(
                    messages, **{**kwargs, "timeout": 240, "extra_body": LOCAL_BODY}
                ),
                timeout=260,
            )
            for call in response.tool_calls or []:
                try:
                    args = (
                        decode(call.arguments)
                        if isinstance(call.arguments, str)
                        else call.arguments
                    )
                    pending.append([call.name, digest(args)])
                except (TypeError, ValueError, RecursionError):
                    continue
            row.update(
                status="returned",
                requested=[x[0] for x in pending],
                requests=pending.copy(),
                output=digest(str(response)),
                finished=now(),
            )
            row["receipt"] = digest(row)
            controller.progress()
            return response

    tools = [
        Capability(
            ToolCard(
                id=session + "-" + name,
                name=name,
                description=desc,
                input_params=params,
            )
        )
        for name, desc, params in definitions
    ]
    model = Recorder(
        ModelClientConfig(
            client_provider="OpenAI",
            api_base=config["base_url"],
            api_key="local",
            timeout=240,
            max_retries=0,
        ),
        ModelRequestConfig(model=config["model"], temperature=0.1, max_tokens=2600),
    )
    with tempfile.TemporaryDirectory() as workspace:
        agent = create_deep_agent(
            model,
            card=AgentCard(id=session, name="acceptance", description="自主业务验收"),
            workspace=workspace,
            tools=tools,
            rails=[ModelAnomalyDetectionRail(tool_loop_compact=loop)],
            enable_sys_operation=False,
            parallel_tool_calls=False,
            enable_read_image_multimodal=False,
            enable_tool_resilience_rail=False,
            system_prompt=instructions,
        )
        try:
            response = await agent.invoke(dict(query=query, conversation_id=session))
            record.update(
                state="returned", summary=clean(str(response.get("output", "")))[:2400]
            )
        except BaseException as exc:
            record.update(state="interrupted", reason=type(exc).__name__)
            raise
        finally:
            record["finished"] = now()
            record["receipt"] = digest(record)
            controller.progress()
            try:
                await agent.cleanup_task_resources()
            finally:
                for tool in tools:
                    Runner.resource_mgr.remove_tool(tool.card.id)
                await source_workflow.release(session)
    return record
