"""Reopen an object produced by this job. Handles grant one read, never an editable URL."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..verifyagent.schema import digest
from . import continuation, scenario
from . import role_transfer as transport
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


@dataclass(frozen=True)
class Collection(Object):
    """The one control collection whose full membership was observed during this write."""

    baseline: tuple[int, ...]
    marker: str

    def receipt(self, actor):
        return dict(
            super().receipt(actor), baseline_sha256=digest(sorted(self.baseline))
        )

    def compare(self, actor, meta, body):
        result = dict(
            self.receipt(actor),
            status=meta["status"],
            size=meta["size"],
            response_sha256=meta["response_sha256"],
            same_set=None,
        )
        if meta["status"] != 200 or not meta.get("scope"):
            return result
        try:
            items, _ = continuation.whole_collection(body)
            ids = [transport.key(x) for x in items]
            scope = meta["scope"]
            require(
                scope["partial"] is False
                and all(scenario.rc.ident(v) for v in ids)
                and len(set(ids)) == len(ids)
                and all(n == len(ids) for n in scope["totals"] + scope["http_totals"]),
                "对照集合不完整",
            )
            count = sum(continuation.witness(v, self.form) for v in items)
            tagged = bool(meta["marker_in_body"] or self.marker in str(body))
        except (TypeError, KeyError, ValueError, IndexError, AttributeError):
            return result
        result.update(
            count=len(ids),
            ids=ids,
            matches=count,
            scope=scope,
            marker_in_body=tagged,
            same_set=sorted(ids) == sorted(self.baseline)
            and self.object_id not in ids
            and not tagged
            and count == 0,
        )
        return result


def comparison(index, number, row, past, ids, op, form, contract):
    if not op.get("comparator") or not (
        evidence := continuation.comparison_samples(row)
    ):
        return
    actor = row["selection"]["actor"]
    principal = {"creator": contract["writer"], "participant": contract["reader"]}[
        actor
    ]
    other = scenario.controls(past)[op["comparator"]]
    path = scenario.fill(op["collection"], [*ids[:-1], other["object_id"]])
    require(
        actor in other["readers"]
        and path == row["comparison"]
        and evidence["actor"] == principal
        and path != row["path"]
        and other["object_id"] != ids[-1]
        and re.fullmatch("qa[0-9a-f]{16}", row["marker"]),
        "对照集合未在当前身份下完成采样",
    )
    first = next(e for e in row["events"] if e["phase"] == "sibling_before")
    return Collection(
        index,
        number,
        row["chain"],
        row["object_id"],
        path,
        op["collection"],
        form,
        (principal,),
        "control_collection",
        tuple(first["ids"]),
        row["marker"],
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
                        op,
                        uid,
                        scenario.inventory(
                            past, "second" if op["sample"] == "second" else "target"
                        ),
                        row["marker"],
                        row["selection"].get("sample_text", ""),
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
                    if (state["plan"].get("pilot") or {}).get("control_reads") == 1:
                        entry = comparison(
                            index, number, row, past, ids, op, form, contract
                        )
                        if entry:
                            yield entry
                past.append(row)
        except (TypeError, KeyError, IndexError, AttributeError, ValueError):
            # Incomplete history confers no further authority.
            continue


def reference(option):
    return (
        option["root"],
        option["step"],
        option.get("sample") == "control_collection",
    )


class Reader:
    """The public option is an opaque pair of indices. No credentials or raw responses are shown."""

    def __init__(self, job):
        self.job = job
        self.sources = {reference(x.choice()): x for x in objects(job.state)}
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
        key = reference(option)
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
            and next((v for v in objects(s) if key == reference(v.choice())), None)
            == proof,
            "已核验的对象或临时会话发生变化",
        )
        self.tried.add((actor, key))
        if isinstance(proof, Collection):
            require(
                type(policy.get("control_reads")) is int
                and policy["control_reads"] == 1,
                "没有对照读取授权",
            )
            meta, body = await transport.request(
                job, actor, "GET", proof.path, marker=proof.marker
            )
            job.check_lease()
            return proof.compare(actor, meta, body)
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
