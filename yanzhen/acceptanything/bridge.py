"""Recompute requirements from executor evidence. Never derive a gate from a model verdict."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

from .. import store
from ..verifyagent import repository as repo
from ..verifyagent.coverage import build_coverage
from ..verifyagent.replay import trusted_actions
from ..verifyagent.schema import digest
from .formats import require
from . import gates, results


def sha(data):
    return hashlib.sha256(data).hexdigest()


def policy_hash():
    return sha(Path(__file__).with_name("gates.rego").read_bytes())


def rules_for(project, bundle):
    ids = ["native-" + key for key in project.get("runners", {})]
    ids += ["web-" + c.id for c in bundle.contracts] if bundle else []
    if not ids:
        return []
    return [
        dict(
            id="no-failures",
            kind="metric",
            tasks=ids,
            metric="tests.failed",
            threshold=0,
        )
    ]


def read_archive(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        manifest = json.loads(archive.read("manifest.json"))
        require(
            len(set(names)) == len(names)
            and set(names) == {"manifest.json", *manifest["files"]},
            "归档目录不一致",
        )
        for name, meta in manifest["files"].items():
            data = archive.read(name)
            require(
                meta == {"sha256": sha(data), "size": len(data)},
                "归档哈希不一致 " + name,
            )
        return manifest


def collect_trials(replay, run, directory):
    ids = replay["trial_run_ids"]
    require(
        replay["source_run"] == run.id
        and replay["source_trace_hash"] == digest(run.trace)
        and len(set(ids)) == len(ids) == len(replay["trials"]),
        "复现记录不完整",
    )
    files = {}
    confirmed = 0
    for identifier, trial in zip(ids, replay["trials"]):
        src = repo.path("runs", identifier) / "evidence.zip"
        dest = directory / "trials" / (store.safe_id(identifier) + ".zip")
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src, dest)
        manifest = read_archive(dest)
        with zipfile.ZipFile(dest) as z:
            report = json.loads(z.read("report.json"))
        require(
            manifest["run_id"] == report["id"] == identifier
            and report["parent_run"] == run.id
            and report["target_id"] == run.target_id
            and report["contract_digest"] == run.contract_digest
            and trial["observations"][0]["run_id"] == identifier,
            "复现任务与原始执行不匹配",
        )
        if trial["matched"]:
            require(
                report["status"] == "completed"
                and any(
                    r["verdict"] == "fail"
                    and r["contract_id"] == replay["contract_id"]
                    and r["fingerprint"]
                    == trial["fingerprint"]
                    == replay["fingerprint"]
                    for r in report["results"]
                ),
                "复现指纹不匹配",
            )
            confirmed += int(trial["phase"] == "confirmation")
        files["trials/" + identifier + ".zip"] = sha(dest.read_bytes())
    if replay["status"] == "verified":
        require(
            confirmed >= 2 and confirmed == replay["confirmations"], "缺少独立重复确认"
        )
    return files


def attest(run, bundle, target, directory):
    bundle.assert_frozen()
    expected = {c.id for c in bundle.contracts}
    require(
        run.bundle_id == bundle.id
        and run.target_id == target.id
        and run.contract_digest == bundle.digest,
        "运行与批准的验收标准或环境不匹配",
    )
    require(
        len(run.evidence) == len({e.evidence_id for e in run.evidence}), "重复证据编号"
    )
    require(
        all(
            e.run_id == run.id
            and e.contract_id in expected
            and e.content_hash == digest(e.model_dump(exclude={"content_hash"}))
            for e in run.evidence
        ),
        "观测值与原始哈希不符",
    )
    for cid in expected:
        trusted_actions(run, cid)
    src = repo.path("runs", run.id) / "evidence.zip"
    frozen = directory / "web.zip"
    shutil.copyfile(src, frozen)
    manifest = read_archive(frozen)
    require(
        manifest["run_id"] == run.id and manifest["contract_digest"] == bundle.digest,
        "证据包不属于本次执行",
    )
    coverage = json.loads(json.dumps(build_coverage(bundle, run, target)))
    with zipfile.ZipFile(frozen) as archive:
        for filename, obj in (
            ("report.json", run),
            ("contract.json", bundle),
            ("target.json", target),
        ):
            require(
                json.loads(archive.read(filename)) == obj.model_dump(mode="json"),
                filename + " 与执行快照不符",
            )
        require(
            coverage == json.loads(archive.read("requirement-coverage.json")),
            "归档需求覆盖与复算结果不同",
        )
        require(coverage["integrity_ok"], "冻结标准校验失败")
    return coverage


def business(bundle, run, coverage):
    tasks = []
    checks = {c["id"]: c for r in coverage["requirements"] for c in r["checks"]}
    for contract in bundle.contracts:
        cid = contract.id
        tests = []
        for p in [
            *contract.preconditions,
            *contract.postconditions,
            *contract.invariants,
        ]:
            key = cid + ":" + p.id
            check = checks.get(key, {})
            status = {"pass": "passed", "fail": "failed"}.get(
                check.get("verdict"), "error"
            )
            if (
                check.get("ambiguous")
                or not check.get("evidence")
                or check.get("operation_gaps")
            ):
                status = "error"
            tests.append(dict(id=key, name=key, status=status))
        failed = sum(t["status"] == "failed" for t in tests)
        observed = [r["verdict"] for r in run.results if r["contract_id"] == cid]
        complete = (
            run.status == "completed"
            and all(t["status"] != "error" for t in tests)
            and observed == ["fail" if failed else "pass"]
        )
        tasks.append(
            dict(
                id="web-" + cid,
                state="completed" if complete else "blocked",
                report_ref="web.zip",
                report=dict(
                    complete=complete, tests=tests, metrics={"tests.failed": failed}
                ),
            )
        )
    return tasks


EVIDENCE_POLICY = "grounded-v1"


def requirement_projection(rows):
    """Retain operational observations, but only direct, unambiguous checks
    with verified evidence count towards an independent requirement.
    """
    projected = []
    for row in rows:
        checks = [c for c in row["checks"] if c["group"] != "preconditions"]
        ids = [c["id"] for c in checks]
        missing_basis = (
            not checks
            or bool(row.get("unlinked_text", True))
            or any(
                c.get("basis") != "direct" or c.get("ambiguous", True) for c in checks
            )
        )
        grounded = (
            not missing_basis
            and len(set(ids)) == len(ids)
            and all(
                c["id"] == f"{c['contract_id']}:{c['predicate_id']}"
                and c["verdict"] in {"pass", "fail"}
                and not c.get("operation_gaps")
                and not c.get("verification_note")
                and c.get("evidence")
                and all(e.get("ok") is True and e.get("id") for e in c["evidence"])
                for c in checks
            )
            and row["state"]
            == ("failed" if any(c["verdict"] == "fail" for c in checks) else "verified")
        )
        item = dict(
            id=row["id"],
            title=row["text"],
            quote=row["text"],
            disposition="required" if grounded else "unresolved",
            cases=[dict(id=key) for key in ids],
        )
        if not grounded:
            if missing_basis:
                item.update(
                    gap_category="basis", reason="预期缺少完整、可独立核对的直接依据"
                )
            else:
                item.update(reason="业务执行或断言证据不完整，无法独立复核")
        projected.append(item)
    return projected


def decide(state, directory, bundle, run, coverage):
    plan = state["plan"]
    integrity = (
        digest(plan) == state["digest"] == state["approval"]["digest"]
        and policy_hash() == plan["policy"]
        and state.get("integrity") is True
    )
    rows = coverage.get("requirements", [])
    obligations = requirement_projection(rows)
    ready = bool(obligations) and all(
        r["disposition"] == "required" for r in obligations
    )
    tasks = list(state.get("native", []))
    # The agreed Go protocol belongs to the plan. Do not accept a downgraded
    # report or silently drop its accounting at the policy boundary.
    for task in tasks:
        report = task.get("report")
        key = task["id"].removeprefix("native-")
        if report and ("go_event_contract" in plan or "go_execution_protocol" in plan) and (
            key == "go-test" or key in plan["project"].get("go_modules", {})
        ):
            require(
                report.get("format") == "go-test-json"
                and report.get("event_contract") == plan.get("go_event_contract") == "terminal-v2",
                "Go 自测报告与冻结的事件版本不符",
            )
            if "go_execution_protocol" in plan or "go_execution" in report:
                from ..verifyagent.go_budget import PROTOCOL, valid_execution

                require(
                    plan.get("go_execution_protocol") == PROTOCOL
                    and valid_execution(report, linked=key in plan["project"].get("local_suites", {})),
                    "Go 自测命令或资源凭证与冻结方案不符",
                )
    if run and bundle and coverage:
        tasks.extend(business(bundle, run, coverage))
    rules = gates.evaluate(plan["rules"], tasks) if tasks and plan["rules"] else []
    complete = ready and not state["gaps"] and bool(run and run.status == "completed")
    record = dict(
        id=state["id"],
        status="completed",
        tasks=tasks,
        scope_digest=state["digest"],
        rules_config=plan["rules"],
        rules=rules,
        universal_generation=dict(
            requirements=obligations, evidence_policy=EVIDENCE_POLICY
        ),
        recipe_completion=dict(complete=complete, gaps=state["gaps"]),
        context=dict(snapshot_digest=plan["project"].get("source_sha256")),
        artifacts=[dict(id="policy", name="policy.rego", sha256=plan["policy"])],
    )
    if plan.get("gate_explanation_version") == 1:
        # A missing business archive does not invalidate the native test output.
        record["business_record"] = "present" if (directory / "web.zip").is_file() else "absent"
    payload = dict(
        integrity=integrity,
        recipe_complete=complete,
        tasks=tasks,
        rules=rules,
        contract_ready=not results.gate_blockers(record),
        scope_digest=state["digest"],
    )
    try:
        binary = shutil.which(os.getenv("YZ_OPA_BIN", "opa"))
        require(binary, "未安装 OPA，未作出放行判定")
        record["decision"] = gates.opa_decide(payload, directory, binary)
    except (
        ValueError,
        OSError,
        subprocess.SubprocessError,
        KeyError,
        IndexError,
        TypeError,
    ) as exc:
        record["decision"] = "inconclusive"
        state["gaps"].append(dict(source="OPA", reason=str(exc)[:240]))
        record["recipe_completion"]["complete"] = False
    view = results.project(record, verified=integrity)
    if integrity and run:
        replay = state.get("replay", {})
        findings = []
        for result in run.results:
            if result["verdict"] != "fail":
                continue
            failed = [a for a in result["assertions"] if a.get("verdict") == "fail"]
            confirmed = (
                replay.get("status") == "verified"
                and replay.get("confirmations", 0) >= 2
                and replay.get("fingerprint") == result["fingerprint"]
                and replay.get("contract_id") == result["contract_id"]
                and replay.get("source_trace_hash") == digest(run.trace)
                and bool(failed)
                and all(
                    any(
                        item["disposition"] == "required"
                        and {"id": result["contract_id"] + ":" + a["assertion_id"]}
                        in item["cases"]
                        for item in obligations
                    )
                    for a in failed
                )
                and all(a.get("source", {}).get("basis") == "direct" for a in failed)
                and next(
                    t["report"]["complete"]
                    for t in tasks
                    if t["id"] == "web-" + result["contract_id"]
                )
            )
            findings.append(
                dict(
                    id=result["contract_id"],
                    status="confirmed" if confirmed else "review",
                    assertions=[a["assertion_id"] for a in failed],
                    fingerprint=result["fingerprint"],
                )
            )
        state["findings"] = findings
        record["finding_review"] = {
            "summary": {
                "confirmed": sum(f["status"] == "confirmed" for f in findings),
                "review": sum(f["status"] == "review" for f in findings),
            }
        }
        view = results.project(record, verified=integrity)
    store.write_json(directory / "record.json", record)
    store.write_json(directory / "acceptance-result.json", view)
    return view


def seal(directory, state):
    files = {}
    final = directory / "evidence.zip"
    store.write_json(directory / "workflow.json", state)
    with zipfile.ZipFile(final.with_suffix(".tmp"), "w", zipfile.ZIP_DEFLATED) as z:
        for name in (
            "workflow.json",
            "record.json",
            "web.zip",
            "coverage.json",
            "policy.rego",
            "gate-input.json",
            "gate-result.json",
            "acceptance-result.json",
            "native.json",
            *state.get("trial_archives", {}),
        ):
            if (directory / name).is_file():
                data = (directory / name).read_bytes()
                if name.startswith("trials/"):
                    require(
                        sha(data) == state["trial_archives"][name],
                        "复现证据在封存前变化",
                    )
                z.writestr(name, data)
                files[name] = dict(sha256=sha(data), size=len(data))
        manifest = dict(
            format_version="fusion-v1",
            id=state["id"],
            digest=state.get("digest"),
            files=files,
        )
        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
    temporary = final.with_suffix(".tmp")
    read_archive(temporary)
    checksum = sha(temporary.read_bytes())
    if state.get("workflow_id"):
        store.write_json(directory / "seal-intent.json",
                         dict(id=state["id"], sha256=checksum, workflow=state["workflow_id"]))
    temporary.replace(final)
    return checksum
