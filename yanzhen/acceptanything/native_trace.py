"""Check native tool receipts without importing a runtime or executing guest code."""

import hashlib
import json
from collections import Counter


def digest(value):
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
    ).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sealed(row):
    return digest({k: v for k, v in row.items() if k != "receipt"}) == row.get(
        "receipt"
    )


def check_events(ledger, phase="business"):
    previous = None
    rounds = {r["session"]: r for r in ledger["rounds"] if r["phase"] == phase}
    require(rounds and all(sealed(r) for r in rounds.values()), "原生决策会话缺损")
    require(
        len(rounds) == sum(r["phase"] == phase for r in ledger["rounds"]),
        "原生会话标识重复",
    )
    used = Counter()
    previous_after = -1
    for call in ledger["calls"]:
        if call["phase"] == phase:
            require(
                call["session"] in rounds
                and sealed(call)
                and call["status"] == "returned"
                and rounds[call["session"]]["started"]
                <= call["started"]
                <= call["finished"]
                <= rounds[call["session"]]["finished"]
                and type(call["after"]) is int
                and previous_after <= call["after"] <= len(ledger["steps"])
                and call["requested"] == [item[0] for item in call["requests"]],
                "模型请求未完成或回执不符",
            )
            previous_after = call["after"]
    for i, step in enumerate(ledger["steps"]):
        if step["phase"] != phase:
            continue
        require(
            sealed(step) and step["previous"] == previous, "操作回执或前序证据不一致"
        )
        previous = step["receipt"]
        idx = step["call"]
        require(
            type(idx) is int and 0 <= idx < len(ledger["calls"]), "操作缺少模型决策"
        )
        call = ledger["calls"][idx]
        request = [step["tool"], digest(step["arguments"])]
        require(
            call["phase"] == phase
            and call["session"] == step["session"]
            and call["after"] <= i
            and (
                idx + 1 == len(ledger["calls"]) or ledger["calls"][idx + 1]["after"] > i
            )
            and step["finished"] <= rounds[step["session"]]["finished"]
            and call["finished"] <= step["started"] <= step["finished"]
            and step["tool"] in rounds[call["session"]]["tools"],
            "操作时序或工具越权",
        )
        used[idx, digest(request)] += 1
        require(
            used[idx, digest(request)] <= call["requests"].count(request),
            "工具操作与原生模型选择不符或重复消费",
        )
    return previous


def web(state, phase):
    p = state["plan"]
    report = state["pilot" if phase == "browser" else "followup"]
    h = report["native"]
    policy = p["pilot"]
    require(
        policy["native_version"] == 1
        and policy["native_discovery"] == digest(state["harness"])
        and state["request"]["authorized"] is True
        and state["approval"]["approved"] is True
        and state["approval"]["digest"] == digest(p)
        and h["engine"] == "openjiuwen.harness.DeepAgent"
        and h["model"] == state["harness"]["model"]
        and h["snapshot"]
        == p["project"]["source_sha256"]
        == state["harness"]["snapshot"],
        "原生浏览器会话未绑定审批或源快照",
    )
    check_events(h, phase)
    require(
        all(
            row["phase"] == phase
            for group in ("calls", "rounds", "steps")
            for row in h[group]
        )
        and all(
            row["policy"] == policy["native_policies"][phase] for row in h["rounds"]
        ),
        "未知阶段或工具策略",
    )
    if phase == "browser":
        batches = [s["goals"] for s in h["steps"] if "goals" in s]
        require(
            batches == [b["goals"] for b in report["batches"]],
            "选择的目标与执行批次不一致",
        )
        rows = [
            (r["call"], r["input_digest"], r.get("move"), None) for r in report["steps"]
        ]
    else:
        rows = sorted(
            (t["call"], t["input"], t["decision"], n)
            for n, r in enumerate(report["tasks"], 1)
            for t in r["turns"]
        )
    actions = [s for s in h["steps"] if "decision" in s]
    calls = report["usage"]["calls"]
    require(len(calls) == len(rows) == len(actions), "原生回执数不一致")
    for i, ((n, prompt, choice, num), step, call) in enumerate(
        zip(rows, actions, calls), 1
    ):
        args = step["arguments"]
        if phase == "browser":
            selected = json.loads(args["decision"])
            require(step["tool"] == "act", "需要浏览器操作")
        else:
            selected = {k: args[k] for k in ("action", "reason")}
            require(
                step["tool"] == "operate" and args["task"] == num, "补查对象发生变化"
            )
        require(
            n == i
            and (
                choice == selected
                or (
                    phase == "browser"
                    and choice is None
                    and report["steps"][i - 1]["status"] == "blocked"
                )
            )
            and step["decision"] == dict(number=i, **call)
            and call["session"] == step["session"]
            and call["request"] == step["call"]
            and call["input_digest"] == prompt
            and call["decision"] == digest(selected),
            "决定、目标或现场与模型选择不符",
        )


def adapters(state):
    plan = state["plan"]
    pilot = plan.get("pilot") or {}
    bindings = {}
    for h in state.get("native_actions", []):
        require(
            pilot.get("native_version") == 1
            and sealed(h)
            and h["parent"] == digest(plan) == state["approval"]["digest"]
            and state["approval"]["approved"] is True
            and h["snapshot"] == plan["project"]["source_sha256"]
            and h["model"] == state["harness"]["model"],
            "服务操作与授权不符",
        )
        phase = h["phase"]
        options = {
            "service": {"surface", "continuation", "children", "collaboration"},
            "editor": {"private_editor"},
            "readback": {"readback"},
        }
        require(
            phase in options and set(h["entries"]) <= options[phase], "未知服务操作"
        )
        if not h["rounds"]:
            require(
                phase == "readback" and not h["steps"] and not h["calls"],
                "服务操作缺少原生决策",
            )
            continue
        check_events(h, phase)
        require(
            all(x["policy"] == pilot["native_policies"]["actions"] for x in h["rounds"])
            and all(
                row["phase"] == phase
                for k in ("rounds", "steps", "calls")
                for row in h[k]
            ),
            "服务复核策略或阶段不符",
        )
        for step in h["steps"]:
            if "binding" not in step:
                continue
            receipt = step["binding"]
            key = receipt["call_record"]
            require(
                key not in bindings
                and step["tool"] == "decide"
                and step["entry"] in h["entries"]
                and receipt["session"] == step["session"]
                and receipt["request"] == step["call"]
                and receipt["model_receipt"] == h["calls"][step["call"]]["receipt"]
                and receipt["answer_digest"]
                == digest(json.loads(step["arguments"]["decision"])),
                "服务工具选择与回执不符",
            )
            bindings[key] = receipt
    used = {}
    for report in [
        *state.get("live_decisions", []),
        *(
            state.get(k) or {}
            for k in (
                "scenario_execution",
                "surface_report",
                "child_report",
                "share_report",
                "editor_report",
            )
        ),
    ]:
        for call in report.get("usage", {}).get("calls", []):
            leaf = call.get("underlying_call") or {}
            if leaf.get("profile") == "native-tool/1":
                require(leaf["call_record"] not in used, "重复引用服务选择")
                used[leaf["call_record"]] = leaf
            elif pilot.get("native_version") == 1:
                raise ValueError("未授权的独立服务决策")
    require(used == bindings, "服务决策与操作记录无法逐项匹配")
