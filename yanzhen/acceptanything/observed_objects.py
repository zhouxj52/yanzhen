"""Reopen an object produced by this job. Handles grant one read, never an editable URL."""

from __future__ import annotations

from dataclasses import dataclass
import re

from ..verifyagent.schema import digest
from . import continuation, role_transfer as transport, scenario
from .formats import require


@dataclass(frozen=True)
class Object:
    root: int
    step: int
    trace: str
    object_id: int
    path: str
    scope: str
    form: dict
    actors: tuple[str, ...]
    sample: str

    def choice(self):
        return dict(
            kind="revisit",
            root=self.root,
            step=self.step,
            collection=self.scope,
            sample=self.sample,
        )

    def receipt(self, actor):
        return dict(
            choice=self.choice(),
            actor=actor,
            chain=self.trace,
            object_id=self.object_id,
            method="GET",
            path=self.path,
            expected_sha256=digest(self.form),
        )


def objects(state):
    """Derive read paths again from the approved schema and the bound ID."""
    p = state["plan"].get("automation", {})
    book = p.get("transfers") or {}
    journeys = {
        x["contract"]: x
        for x in (state.get("scenario_execution") or {}).get("flows", [])
    }
    roots = {x["contract"]: x for x in (p.get("continuation") or {}).get("roots", [])}
    for index, case in enumerate(book.get("cases", []), 1):
        key = digest(case["contract"])
        try:
            contract, parent = continuation.verified_root(state, {"contract": key})
            uid = parent["object_id"]
            marker = parent["marker"]
            path = contract["detail"].replace("{id}", str(uid))
            field = contract["field"]
            actors = (contract["writer"], contract["reader"], contract["control"])
            require(
                re.fullmatch(r"qa[a-f0-9]{16}", marker)
                and len(set(actors)) == 3
                and all(
                    e["path"] == path and e["method"] == "GET"
                    for e in parent["events"]
                    if e["phase"]
                    in ("owner_read", "repeat_read", "control_read", "peer_read")
                )
                and all(
                    e.get("value_sha256") == digest(marker)
                    for e in parent["events"]
                    if e["phase"] in ("owner_read", "peer_read", "repeat_read")
                ),
                "父对象不一致",
            )
            yield Object(
                index,
                0,
                parent["chain"],
                uid,
                path,
                contract["path"],
                {field: marker},
                actors,
                "root",
            )
            flow = journeys.get(key)
            if not flow or key not in roots:
                continue
            require(
                flow["parent_id"] == uid
                and flow["parent_chain"] == parent["chain"]
                and state["scenario_execution"]["parent"] == state["digest"]
                and state["scenario_execution"]["chain"]
                == digest(state["scenario_execution"]["flows"]),
                "后续对象未绑定父记录",
            )
            past = []
            for number, row in enumerate(flow["rounds"], 1):
                if row.get("state") == "observed":
                    op = row["operation"]
                    require(
                        row["depends_on"] == digest(past)
                        and row["chain"] == digest(row["events"])
                        and op in scenario.menu(roots[key], past)
                        and continuation.observed(row)["readback"],
                        "未复核子对象",
                    )
                    _, ids, form = scenario.materialize(
                        op, uid, scenario.inventory(past), row["marker"]
                    )
                    dest = scenario.fill(op["detail"], [*ids, row["object_id"]])
                    require(
                        digest(form) == row["form_sha256"]
                        and all(
                            e["path"] == dest and e.get("fields_sha256") == digest(form)
                            for e in row["events"]
                            if e["phase"] in ("writer_repeat", "writer_read")
                        ),
                        "子对象回执与已创建内容不符",
                    )
                    yield Object(
                        index,
                        number,
                        row["chain"],
                        row["object_id"],
                        dest,
                        op["collection"],
                        form,
                        actors,
                        op["sample"],
                    )
                past.append(row)
        except (TypeError, KeyError, IndexError, AttributeError, ValueError):
            # Incomplete history confers no further authority.
            continue


class Reader:
    """The public option is an opaque pair of indices. No credentials or raw responses are shown."""

    def __init__(self, job):
        self.job = job
        self.sources = {(x.root, x.step): x for x in objects(job.state)}
        self.tried = set()

    def options(self, actor):
        return [
            v.choice()
            for k, v in self.sources.items()
            if actor in v.actors and (actor, k) not in self.tried
        ]

    async def observe(self, actor, option):
        job = self.job
        job.check_lease()
        s = job.state
        require(
            type(option.get("root")) is int and type(option.get("step")) is int,
            "无效读取编号",
        )
        key = (option["root"], option["step"])
        proof = self.sources.get(key)
        require(
            proof
            and option == proof.choice()
            and actor in proof.actors
            and (actor, key) not in self.tried,
            "读回不在当前会话范围内",
        )
        policy = s["plan"].get("pilot") or {}
        require(
            type(policy.get("object_reads")) is int
            and policy["object_reads"] == 1
            and policy.get("decision_version") == 2
            and policy.get("handoff_version") == 1
            and actor in policy["actors"]
            and s["approval"]["approved"] is True
            and digest(s["plan"]) == s["digest"] == s["approval"]["digest"]
            and s["plan"]["target"] == job.target.model_dump()
            and transport.proof_prefix(job)
            == s["plan"]["automation"]["transfers"]["actors"]
            and next((v for v in objects(s) if key == (v.root, v.step)), None) == proof,
            "已核验的对象或临时会话发生变化",
        )
        self.tried.add((actor, key))
        meta, body = await transport.request(job, actor, "GET", proof.path)
        job.check_lease()
        comparison = continuation.proof(proof.form, body)
        equal = (
            meta["status"] == 200
            and type(comparison.get("object_id")) is int
            and comparison["object_id"] == proof.object_id
            and comparison["matched"]
        )
        result = proof.receipt(actor)
        result.update(
            status=meta["status"],
            size=meta["size"],
            response_sha256=meta["response_sha256"],
            received_id=comparison.get("object_id"),
            fields_sha256=comparison["fields_sha256"],
            same=bool(equal),
        )
        return result
