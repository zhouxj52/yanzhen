"""Observe -> Plan -> Act -> Verify -> Replan, with persisted human approvals."""
from __future__ import annotations

import asyncio
import time
from typing import Callable

from .schema import Bundle, Run, RunInput, now
from .repository import path, load_bundle, load_target, save_run, event
from .executor import ToolExecutor
from .security import TargetPolicy
from .planning import ManualPlanner, ModelClient, ModelPlanner
from .oracle import decide, evaluate, evidence_graph, operation_gaps


async def execute(run: Run, request: RunInput, approve: Callable, *, planner=None, observer=None):
    bundle = Bundle.model_validate_json((path("runs", run.id) / "contract.json").read_text(encoding="utf-8"))
    bundle.assert_frozen()
    target = load_target(run.target_id)
    executor = ToolExecutor(target, run, TargetPolicy(target))
    model = ModelClient(request.planner, max_calls=request.max_model_calls) if request.planner != "manual" else None
    if model and request.planner == 'openjiuwen_team':
        def role_event(item):
            run.collaboration.append(executor.redact(item))
            save_run(run)
        model.on_role_event = role_event
    planner = planner or (ModelPlanner(model,target) if model else None)
    run.status = "running"
    started = time.monotonic()
    try:
        batches=bundle.discovery.get("batches",[]) if request.planner=="manual" else []
        batch_by_id={cid:b["number"] for b in batches for cid in b["planned"]}
        if batches and ([cid for b in batches for cid in b["planned"]] != [c.id for c in bundle.contracts]):
            raise ValueError("批次明细与冻结用例不一致")
        if request.manual_actions_by_contract and set(request.manual_actions_by_contract) != {c.id for c in bundle.contracts}:
            raise ValueError('Per-contract plans must match the frozen contracts before execution')

        async def execute_contract(contract):
            nonlocal executor
            if bundle.discovery.get("catalog"):
                if executor.current_contract:
                    await executor.close()
                    executor = ToolExecutor(target, run, executor.policy)
                executor.bindings = True
                actions = request.manual_actions_by_contract.get(contract.id, [])
                executor.guarded_form=any(a.kind=="click" and isinstance(a.value,dict) and "form" in a.value for a in actions)
                executor.server_forms = any(a.kind=="navigate" and a.value=="server_form" for a in actions)
                for probe in contract.probes:
                    if probe.source_type == "dom_visible" and probe.phase in ("after", "checkpoint") and actions:
                        trigger = probe.after_action_id or actions[-1].id
                        for rule in contract.postconditions:
                            if rule.left==probe.id and rule.op=="eq" and type(rule.expected) is bool:
                                executor.ui_checkpoints.setdefault(trigger, []).append((probe.locator,rule.expected))
                if actions and any(p.phase=="after" and p.source_type=="response" for p in contract.probes):
                    executor.response_terminal = actions[-1].id
            contract_planner = planner or ManualPlanner(request.manual_actions_by_contract.get(contract.id, request.manual_actions))
            bundle.assert_frozen()
            executor.current_contract = contract.id
            event(run, "observe", "Collecting actual target state", contract_id=contract.id)
            observations, invariant_results, checkpoint_actions = {}, [], {}

            async def collect(phase, action=None, action_ok=True):
                for probe in contract.probes:
                    checkpoint_context = {}
                    if probe.phase == phase or (phase == "checkpoint" and probe.phase == "always"):
                        if phase == "checkpoint" and probe.phase == "checkpoint":
                            if not action_ok:
                                continue  # A failed attempt cannot witness this checkpoint.
                            if probe.after_action != action.kind or (probe.after_action_id and probe.after_action_id != action.id):
                                continue
                            matched = checkpoint_actions.setdefault(probe.id, [])
                            matched.append(action.id)
                            if len(matched) > 1:
                                # Preserve every sealed observation. A later
                                # same-kind event is explicitly ambiguous.
                                checkpoint_context = {'checkpoint_ambiguous':True,'matching_action_ids':list(matched)}
                        evidence = await executor.probe(probe, **checkpoint_context)
                        observations[probe.id] = evidence
                if phase in {"always", "checkpoint"}:
                    invariant_results.extend(evaluate(p, observations) for p in contract.invariants)

            await collect("before")
            await collect("always")
            prerequisites = [evaluate(p, observations, prerequisite=True) for p in contract.preconditions]
            if any(p["verdict"] != "pass" for p in prerequisites):
                run.results.append({"contract_id":contract.id,"title":contract.title,"verdict":"blocked","assertions":prerequisites,"reason":"Preconditions are not established","fingerprint":""})
                event(run, "verify", "Preconditions blocked execution", contract_id=contract.id)
                return
            seen = set()
            finished = False
            step_error = None
            completion_feedback = None
            for _ in range(contract.constraints.max_steps):
                bundle.assert_frozen()
                # Also check the persisted version, not only the in-memory object.
                current = load_bundle(bundle.id)
                current.assert_frozen()
                if current.digest != run.contract_digest:
                    raise ValueError("Frozen contract changed during execution")
                trace = [r for r in run.trace if r["contract_id"] == contract.id]
                # No discovery round-trip for a reviewed HTTP-only plan.
                if executor.bindings and request.manual_actions_by_contract and (batches or all(a.kind == "http_request" for a in request.manual_actions_by_contract[contract.id])):
                    observation = {}
                else:
                    observation = await executor.observe(trace[-1]['action']['actor'] if trace else 'anonymous')
                if completion_feedback:
                    observation['verification_feedback']=completion_feedback
                event(run, "plan", "Planning from fresh observations", contract_id=contract.id)
                decision = await contract_planner.next(contract, observation, trace)
                event(run, "plan", executor.redact(decision.explanation), contract_id=contract.id, decision=executor.redact(decision.model_dump(mode="json")))
                if decision.finished:
                    gaps=operation_gaps(contract,trace,target)
                    if gaps and not isinstance(contract_planner,ManualPlanner):
                        completion_feedback={'status':'blocked','reason':'Cannot finish with unwitnessed frozen action constraints; do not change the contract','remaining_operation_obligations':gaps}
                        event(run,'replan','Independent verification found missing required operations',contract_id=contract.id,verification_feedback=completion_feedback)
                        continue
                    finished = True
                    break
                action = decision.action
                if action.id in seen:
                    raise ValueError("Planner repeated an action identifier")
                if action.kind in contract.constraints.forbidden_actions:
                    raise ValueError("Planner proposed an action forbidden by the frozen contract")
                if not set(action.depends_on) <= {r["action"]["id"] for r in trace if r["ok"]}:
                    raise ValueError("Action dependencies have not been established")
                seen.add(action.id)
                approved = False
                if executor.needs_approval(action):
                    approved = await approve(run, action)
                event(run, "act", "Executing a bounded tool action", contract_id=contract.id, action=executor.redact(action.model_dump(mode="json")))
                row = await executor.act(action, approved)
                await collect("checkpoint", action, row['ok'])
                event(run, "replan" if not row["ok"] else "observe", "Tool failed; next decision will receive actual error" if not row["ok"] else "Tool action completed", contract_id=contract.id, action_id=action.id, ok=row["ok"])
                if observer and executor.bindings and batches:
                    await observer(executor,contract,actions,row)
                if executor.bindings and not row["ok"]:
                    step_error = row["error"]["message"]
                    break
            await collect("after")
            await collect("always")
            trace = [r for r in run.trace if r["contract_id"] == contract.id]
            result = decide(contract, observations, trace, invariant_results,target=target)
            if not finished:
                # A partial exploration is not a completed verification.
                result.update(verdict="blocked", reason=step_error or "Execution step budget exhausted before the planner finished", fingerprint="")
            run.results.append(result)
            event(run, "verify", "Independent oracle: " + result["verdict"], contract_id=contract.id)

        if not batches:
            async with asyncio.timeout(request.max_seconds):
                for contract in bundle.contracts:
                    await execute_contract(contract)
        else:
            current_batch = None
            for contract in bundle.contracts:
                if current_batch != batch_by_id[contract.id]:
                    current_batch = batch_by_id[contract.id]
                    event(run, "batch", "开始执行批次", number=current_batch, total=len(batches))
                # Timeouts apply to one independent case. Never replay an uncertain write.
                timer = asyncio.timeout(request.max_seconds)
                try:
                    async with timer:
                        await execute_contract(contract)
                except TimeoutError:
                    if not timer.expired() or run.pending_approval:
                        raise
                    run.results.append(dict(contract_id=contract.id, title=contract.title,
                                            verdict="blocked", assertions=[], fingerprint="",
                                            reason="用例执行超时，未重放已发出的操作"))
                    event(run, "verify", "用例超时，继续独立检查", contract_id=contract.id)
        run.status = "completed"
    except asyncio.CancelledError:
        run.status, run.error = "cancelled", "Execution cancelled; unfinished checks have no acceptance verdict"
    except Exception as exc:
        run.status, run.error = "error", executor.redact(type(exc).__name__ + ": " + str(exc))[:800]
        for contract in bundle.contracts:
            if not any(r['contract_id']==contract.id for r in run.results):
                run.results.append({'contract_id':contract.id,'title':contract.title,'verdict':'blocked','assertions':[], 'fingerprint':'','reason':run.error})
        event(run, "error", run.error)
    finally:
        try:
            await asyncio.wait_for(executor.close(), timeout=10)
        except Exception as exc:
            event(run, "cleanup", "Cleanup incomplete: " + type(exc).__name__)
        run.pending_approval = None
        run.finished_at = now()
        run.graph = evidence_graph(run.evidence, run.results, run.trace)
        run.usage = model.usage() if model else {"calls":[],"prompt_tokens":0,"completion_tokens":0,"mode":"explicit_manual","estimated_cost_usd":0}
        run.usage["wall_time_ms"] = round((time.monotonic()-started)*1000)
        run.usage['oracle_version'] = 'strict-values-checkpoints/2'
        if not model:run.usage['manual_plan_scope']='per_contract' if request.manual_actions_by_contract else 'shared'
        save_run(run)
        from .exports import export
        export(run)
    return run
