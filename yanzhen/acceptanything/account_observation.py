"""Read a model-created record under two already proven, disposable member sessions.

The peer is a read-only witness. It is never registered in the exploration actor pool.
Only reissue GETs on the exact collection already tested by the frozen peer scenario.
"""

from __future__ import annotations

import re
import secrets

from ..verifyagent.schema import digest
from .formats import require
from .marker_scope import scoped_get

# BEGIN ACCOUNT READBACK
ACCOUNT_GUIDE = (
    "identity_sample 是先前用例对两名临时普通成员做的同集合对照，并非当前目标的结果。"
    "member 新建对象后，若出现 compare_accounts，可选它让创建者和另一独立注册成员以新连接各复查两次。"
    "以原写入目标核对，不必切换到匿名用户，不向对照账号写入。peer 只可在此读取，不是可切换身份。"
    "owner_only 仅表示此对象两次都未出现在对方收到的列表中，shared 表示双方两次都见到同一编号。"
    "如无独立业务约定，以上结果都不能证明权限或宣称验收通过。"
)


def account_sources(s, p):
    journal = s.get("peer_result") or {}
    auto = p.get("automation", {})
    d = auto.get("discovery", {})
    permit = auto.get("peer_comparison") or {}
    if (
        p.get("pilot", {}).get("peer_read_version") != 1
        or not permit.get("cases")
        or p.get("target", {}).get("namespace_header")
        or auto.get("environment", {}).get("environment") != "isolated"
        or journal.get("parent") != digest(p)
        or journal.get("state") != "recorded"
        or journal.get("onboarding", {}).get("state") != "verified"
    ):
        return []
    cases = {
        c["id"]: c for c in d.get("cases", []) if c.get("kind") == "collection-flow"
    }
    result = []
    for item in journal["samples"]:
        case = cases.get(item["case"])
        if (
            not case
            or case["id"] not in permit["cases"]
            or not case.get("assumption")
            or item.get("state")
            not in {"not_in_peer_responses", "also_in_peer_responses"}
            or not item.get("identity")
            or item.get("method") != "GET"
            or item.get("digest")
            != digest({k: v for k, v in item.items() if k != "digest"})
        ):
            continue
        idx = case["resource"]
        actions = p["scenarios"][case["id"]]["actions"]
        contract = next(x for x in p["contracts"] if x["id"] == case["id"])
        opt = d["collections"]["candidates"][idx - 1]
        field = contract["probes"][-1]["row_count"]["field"]
        if (
            field not in opt["options"]
            or not re.fullmatch(r"/api/[\w/-]+", opt["path"])
            or "//" in opt["path"]
            or len(actions) != 4
            or [a["method"] for a in actions]
            != ["GET", opt.get("write", "POST"), "GET", "GET"]
            or any(a["actor"] != "member" for a in actions)
            or not any(
                x["actor"] == "member"
                and x["resource"] == idx
                and x.get("observed_collection")
                for x in d["collections"].get("probes", [])
            )
        ):
            continue
        result.append(
            {
                "kind": "identity_sample",
                "case": case["id"],
                "resource": idx,
                "field": field,
                "path": opt["path"],
                "writer": "member",
                "witness": "peer",
                "result": item["state"],
                "scope": "returned_lists",
                "follow_up": "compare_accounts",
            }
        )
    return result


def account_options(sources, actor, steps):
    if actor != "member":
        return []
    attempted = {
        x["action"]["created"]
        for x in steps
        if (x.get("action") or {}).get("kind") == "compare_accounts"
        and x.get("authorization")
    }
    offered = []
    for w in steps:
        a = w.get("action") or {}
        if (
            w.get("actor") != "member"
            or a.get("kind") != "create_api"
            or w.get("status") != "executed"
            or w.get("call") in attempted
            or not re.fullmatch("[0-9a-f]{64}", w.get("created_identity", ""))
            or not w.get("refs")
            or not w.get("goal")
        ):
            continue
        fits = [
            q
            for q in sources
            if all(a.get(k) == q[k] for k in ("path", "field", "resource"))
        ]
        if len(fits) == 1:
            offered.append(
                {
                    "kind": "compare_accounts",
                    "case": fits[0]["case"],
                    "created": w["call"],
                    "ref": a["slot"],
                    "field": a["field"],
                    "path": a["path"],
                    "resource": a["resource"],
                }
            )
    return offered


def account_result(events, identity):
    if len(events) != 4:
        return "incomplete"
    if any(
        e.get("error") or e.get("status") != 200 or not e.get("sample") for e in events
    ):
        return "incomplete"
    matrix = [e["sample"] for e in events]
    if any(t["controls"] for t in matrix):
        return "control_mismatch"

    def same(x):
        return x["hits"] == 1 and x["identities"] == [identity]

    if not (same(matrix[0]) and same(matrix[3])):
        return "owner_mismatch"
    if all(x["hits"] == 0 for x in matrix[1:3]):
        return "owner_only"
    return "shared" if all(map(same, matrix[1:3])) else "peer_mismatch"


def account_summary(trial):
    return {
        "state": trial["state"],
        "ref": trial["slot"],
        "reads": [
            {
                "actor": e["actor"],
                "status": e.get("status"),
                "hits": (e.get("sample") or {}).get("hits"),
            }
            for e in trial["events"]
        ],
    }


def account_witness(row):
    trial = row.get("account_trial") or {}
    return not (
        row.get("status") != "executed"
        or (row.get("action") or {}).get("kind") != "compare_accounts"
        or trial.get("state") not in ("owner_only", "shared")
        or not trial.get("identity")
        or trial.get("chain") != digest(trial.get("events"))
        or [e.get("actor") for e in trial.get("events", [])]
        != ["member", "peer", "peer", "member"]
        or trial["state"] != account_result(trial["events"], trial["identity"])
        or (row.get("after") or {}).get("account") != account_summary(trial)
    )


# END ACCOUNT READBACK


class Reader:
    def __init__(self, job, journal):
        self.job = job
        self.journal = journal
        self.sources = account_sources(job.state, job.state["plan"])
        self.member = job.sandbox.sessions.get("member")
        self.peer = getattr(job, "peer_session", None)

    def options(self, actor):
        if not self.peer or not self.member or self.peer == self.member:
            return []
        return account_options(self.sources, actor, self.journal["steps"])

    async def read(self, controller, option, step):
        from . import peer

        job = self.job
        p = job.state["plan"]
        approval = job.state["approval"]
        earlier = self.journal["steps"][:-1]
        require(
            self.journal["steps"][-1] is step
            and step.get("authorization")
            and controller.actor == "member"
            and job.bundle.frozen
            and approval.get("approved") is True
            and digest(p) == approval["digest"] == self.journal["parent"]
            and account_sources(job.state, p) == self.sources
            and option in account_options(self.sources, controller.actor, earlier)
            and controller.tool.network_budget >= 4,
            "未授权的双人复读",
        )
        w = earlier[option["created"] - 1]
        require(
            w["goal"] == step["goal"]
            and w["action"]["slot"] == option["ref"]
            and controller.markers[option["ref"]] == w["marker"],
            "双人复读需绑定创建目标",
        )
        cid = option["case"]
        spec = peer.spec(p, cid)
        case = next(c for c in p["automation"]["discovery"]["cases"] if c["id"] == cid)
        marker = w["marker"]
        control = "qa-" + secrets.token_hex(8)
        require(
            marker != spec["marker"]
            and control
            not in set(controller.markers.values()) | {spec["marker"], spec["control"]},
            "标记与原样本或对照冲突",
        )
        spec.update(
            path=scoped_get(case, option["path"], marker),
            marker=marker,
            control=control,
        )
        trial = step["account_trial"] = {
            "case": cid,
            "binding": spec["binding"],
            "identity": w["created_identity"],
            "slot": option["ref"],
            "control": control,
            "events": [],
            "state": "reading",
        }
        controller.save()
        for phase, actor in (
            ("first", "member"),
            ("first", "peer"),
            ("again", "peer"),
            ("again", "member"),
        ):
            controller.lease()
            require(
                self.peer is job.peer_session
                and self.member is job.sandbox.sessions["member"]
                and self.peer
                and self.member
                and self.peer != self.member,
                "临时会话发生变化",
            )
            controller.tool.network_budget -= 1
            trial["events"].append(await peer.observe(job, spec, phase, actor))
            controller.save()
        trial["state"] = account_result(trial["events"], trial["identity"])
        trial["chain"] = digest(trial["events"])
        return account_summary(trial)
