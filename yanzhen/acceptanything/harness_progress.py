"""Stop recycling a question, not the search for independent business goals."""

from __future__ import annotations

import re
import time

from . import harness_goals as goals

# Require an identifier bound to an actual import, signature or use. Incidental
# prose, page counts and reordered query terms are not new executable evidence.
_NAME = re.compile(r"[A-Za-z][A-Za-z_0-9]*")
_BINDING = re.compile(
    r"\b([A-Za-z][A-Za-z_0-9]*)\s*(?=[(.])|(?:\bimport\s+|\.)([A-Za-z][A-Za-z_0-9]*)\b"
)


def bindings(query, lines):
    wanted = set(_NAME.findall(query))
    return {
        a or b
        for line in lines
        if isinstance(line, str)
        for a, b in _BINDING.findall(line)
        if (a or b) in wanted
    }


class Progress:
    """One task. New API bindings justify more reading; real observations break cycles."""

    def __init__(self):
        self.since = time.monotonic()
        self.opened = self.since
        self.symbols = set()
        self.searching = False
        self.request_action = False
        self.observations = set()
        self.operative_sites = set()
        self.rejections = set()
        self.transitions = set()
        self.blockers = set()
        self.missing_at = set()
        self.no_entry_progress = False
        self.inference = 0.0
        self.since_effect = 0.0
        self.stale_turns = 0

    def inference_finished(self, started):
        """Keep task latency observable. A slow turn is not a failed correction."""
        now = time.monotonic()
        elapsed = max(0.0, now - started)
        self.inference += elapsed
        self.since_effect += elapsed
        self.stale_turns += 1
        self.since += elapsed
        self.opened += elapsed

    def no_observation(self):
        # Time alone must not discard an expensive single model response.
        # Require multiple unproductive turns plus evidence of a loop.
        return (self.since_effect >= 180 and self.stale_turns >= 3
                and (bool(self.rejections) or self.request_action or self.searching))

    def observed_effect(self):
        self.since_effect = 0.0
        self.stale_turns = 0

    def new_blocker(self, key):
        """Give the model a chance to respond to new diagnostics, not paraphrases."""
        if key in self.blockers:
            return False
        self.blockers.add(key)
        self.request_action = False
        return True

    def overdue(self):
        # A sustained absence of observations requires a change of strategy,
        # even if the planner keeps discovering different names in prose.
        return time.monotonic() - self.since >= 180

    def stalled(self):
        # Probe novelty is useful but cannot keep a goal from ever being tested.
        return time.monotonic() - self.opened >= 180

    def read(self, query, lines):
        found = bindings(query, lines)
        new = found - self.symbols
        self.symbols.update(found)
        if self.request_action:
            return "stop"
        if self.searching and not new:
            self.request_action = True
            return "act"
        self.searching = True
        return "continue"

    def rejected(self, family, route):
        # A new page or a new literal cannot rehabilitate a rejected call.
        k = (family, route)
        if k in self.rejections:
            return True
        self.rejections.add(k)
        return False

    def transition(self, previous, current):
        """An error resolved or replaced with a new one is actionable progress.
        Changes of identifiers or alternating errors do not buy endless time.
        """
        before = previous.get("error") or ""
        after = current.get("error") or ""
        if (
            not before
            or before == after
            or (before, after) in self.transitions
            or (not after and "value" not in current)
        ):
            return False
        if after:
            old_sites = {c.get("function") for c in previous.get("calls", ())}
            sites = {c.get("function") for c in current.get("calls", ())} - {None}
            if not sites - old_sites - self.operative_sites:
                return False
            self.operative_sites.update(sites)
        self.no_entry_progress = False
        if "value" in current:
            self.missing_at.clear()
        self.observed_effect()
        self.transitions.add((before, after))
        self.opened = self.since = time.monotonic()
        self.request_action = False
        return True

    def observe(self, code, obs):
        # Different guessed members on an unchanged receiver can repeatedly
        # fail before any new call reaches the project. Count actual entries,
        # not line numbers, arbitrary program changes or diagnostic text.
        self.no_entry_progress = False
        if obs.get("error") == "AttributeError":
            match = re.fullmatch(
                r"'([a-zA-Z][a-zA-Z0-9_]*)' object has no attribute '[a-zA-Z][a-zA-Z0-9_]*'",
                str(obs.get("detail", "")),
            )
            if match:
                site = (
                    match[1],
                    tuple(c.get("function") for c in obs.get("calls", ())),
                )
                if site in self.missing_at:
                    self.no_entry_progress = True
                    self.request_action = True
                    return False
                self.missing_at.add(site)
        elif "value" in obs:
            self.missing_at.clear()
        shape = goals.shape(obs.get("value"))
        sig = (
            goals.call_route(code),
            obs.get("error"),
            repr(shape),
            repr(obs.get("usage_shape")),
        )
        if sig in self.observations:
            self.request_action = True
            return False
        self.observations.add(sig)
        sites = {c.get("function") for c in obs.get("calls", ())} - {None}
        if "value" in obs or sites - self.operative_sites:
            self.observed_effect()
            self.rejections.clear()
        self.operative_sites.update(sites)
        self.since = time.monotonic()
        self.searching = self.request_action = False
        return True


def comparison_context(steps, current):
    """Return the frozen contract and the observed key set, never a new target."""
    record=current.get("execution")
    if not record:
        return None
    original=next((row for row in steps if row.get("phase")==current["phase"]
                   and row.get("tool")=="execute"
                   and (row.get("execution")or{}).get("task")==record["task"]),None)
    if not original or "arguments" not in original:
        return None
    from .native_proof import frozen
    claim=frozen(original["arguments"])
    obs=record.get("observed",{}).get("value")
    values=sorted(obs) if isinstance(obs,dict) else []
    required=sorted(claim["expected"])
    return dict(goal=claim["goal"][:240],ref=claim["ref"],condition=claim["condition"][:240],
                expected=claim["expected"],operators=claim.get("operators","eq"),
                observed_keys=values,missing_keys=sorted(set(required)-set(values)),
                additional_keys=sorted(set(values)-set(required)))


def native_feedback(steps, current):
    """Return advice only. A deadline or similarity must not close a goal."""
    from .harness_proof import digest

    def effect(row):
        if "receipt" not in row and row is not current:
            return None
        if attempt:=row.get("execution"):
            obs=attempt["observed"]
            return digest([attempt["task"],attempt["program"],attempt["image"],
                           obs.get("error"),obs.get("detail"),obs.get("value"),
                           obs.get("journal",{}).get("sha256"),attempt["verdict"],attempt["reasons"]])
        if row["tool"] in {"lookup","sources","evidence","catalog","inspect","status"}:
            result = row["result"]
            if row["tool"] == "sources" and "rows" in result:
                result = result["rows"]
            return digest([row["tool"],row["arguments"],result])
        return None
    key=effect(current)
    if key is None:
        return None
    prior=[r for r in steps[:-1] if r["phase"]==current["phase"]]
    repeated = bool(prior and effect(prior[-1]) == key)
    if current.get("execution",{}).get("verdict") in {"review","blocked","fail"}:
        context=comparison_context(steps,current)
        if context:
            import json
            count=1
            for row in reversed(prior):
                if effect(row)!=key:
                    break
                count+=1
            notice = (f"相同操作已连续 {count} 次得到相同证据。" if repeated else "")
            if context["missing_keys"]:
                notice+="实际结果缺少冻结字段。repair 只运行新程序，reason 中的文字不会修改比较方式或读数键。"
            notice+="已保留实际执行结果。可按原条件修正程序，或保留待核并探索其他目标。新目标不会冲销原记录。"
            return notice + "原条件与本次实际字段 " + json.dumps(context,ensure_ascii=False,separators=(",",":"))
    if repeated:
        return "相同操作仍得到相同证据。请自行决定改变方法、环境、目标或结束。"
    if attempt := current.get("execution"):
        obs = attempt["observed"]
        if "value" in obs and attempt["verdict"] == "review":
            return (
                "程序已执行，原始值已保存。待核表示证据还不能独立证明目标。"
                "可保留有效的业务操作，检查正文依据、原始读数如何传递、是否混入调试输出。"
                "不要将复核意见当作目标接口的错误，也不能改变原条件或预期。"
            )
    if current["tool"] in {"lookup","sources","evidence"} and any(
        effect(row)==key for row in prior
    ):
        return "该页之前已读取，完整记录仍在。可根据已有信息直接试验或查询新材料。"
    return None
