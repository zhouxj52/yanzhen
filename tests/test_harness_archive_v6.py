"""Offline checks for v6 document replay and model-designed business trials."""

import asyncio
import copy
import hashlib
import json
import runpy
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_journeys as journeys
from yanzhen.acceptanything import harness_proof as proof

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
REVIEW = runpy.run_path(str(ROOT / SCRIPT))
DOC = b"Storage\nReading a saved value returns its original content.\nMissing keys return null.\n"


def sealed(row, key="receipt"):
    return {**row, key: proof.digest(row)}


def _run(packet, task, actual, yaml_field):
    """A synthetic evidence fixture. No submission code is run during review."""
    goal = {
        "title": "检查持久化读回",
        "why": "文档规定读取返回原写入值",
        "program": "from sample import save, read\nsave('abc')\nx = read()\n{'actual': x}",
        "checks": [{"line": 1, "left": "actual", "op": "eq", "expected": "abc"}],
    }
    if yaml_field:
        goal["checks"][0].update(format="yaml", field="title")
    spec = proof.bind(goal, packet)
    events = [
        {
            "seq": n,
            "line": n + 1,
            "kind": "call",
            "function": "sample/api.py:7:" + name,
            "direct": True,
        }
        for n, name in enumerate(["save", "read"], 1)
    ]
    data = "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events
    )
    obs = {
        "value": {"actual": actual},
        "channel": "value",
        "source_modules": 1,
        "structural": False,
        "journal": {
            "events": events,
            "count": 2,
            "sha256": hashlib.sha256(data.encode()).hexdigest(),
            "complete": True,
        },
        "calls": [{"function": e["function"], "caller": e["line"]} for e in events],
    }
    attempt = sealed(
        dict(
            id=proof.digest([task["id"], spec, None]),
            spec=spec,
            observed=obs,
            image="image",
            snapshot="s",
            task=task["id"],
            previous=None,
            turn=0,
            frozen=3,
            started=4,
            finished=5,
            **proof.assess(spec, obs, packet),
        )
    )
    review = {"action": "accept", "reason": "写入后重新读取并比对原值", "next": ""}
    common = {"model": "m", "packet": packet["id"], "status": "returned"}
    task.update(
        status="finished",
        verdict=attempt["verdict"],
        attempts=[attempt],
        review=review,
        turns=[
            sealed(
                dict(
                    common,
                    action="plan",
                    started=1,
                    finished=2,
                    answer=json.dumps(goal),
                    parent=None,
                )
            ),
            sealed(
                dict(
                    common,
                    action="review",
                    started=6,
                    finished=7,
                    answer=json.dumps(review),
                    parent=attempt["receipt"],
                )
            ),
        ],
    )


def state(actual=None, *, yaml_field=False):
    source = {
        "path": "manual.md",
        "line": 2,
        "quote": DOC.decode().splitlines()[1],
        "sha256": hashlib.sha256(DOC).hexdigest(),
    }
    packet = sealed(
        {
            "topic": "storage",
            "focus": "test",
            "usage": [],
            "packages": ["sample"],
            "sources": [
                source,
                {**source, "line": 3, "quote": "Missing keys return null."},
            ],
        },
        "id",
    )
    task = journeys.work(packet)
    attempts = []
    if actual is not None:
        attempts.append({"state": "ready", "image": "image", "profile": "runtime"})
        _run(packet, task, actual, yaml_field)
    else:
        task.update(status="blocked", gap="运行环境不可用", verdict="blocked")
    tasks = [sealed(task)]
    ledger = {
        "engine": "openjiuwen.harness.DeepAgent",
        "snapshot": "s",
        "model": "m",
        "trials": [],
        "plans": [],
        "inventory": [],
        "agenda": [],
        "continuations": {},
        "compiled": [],
        "rounds": [],
        "steps": [],
        "calls": [],
        "attempts": attempts,
        "overview": {"example_count": 0},
    }
    policy = {
        "engine": ledger["engine"],
        "snapshot": "s",
        "version": 6,
        "cases": [],
        "design": proof.digest(ledger),
        "image": "image" if attempts else None,
        "strategy": "runtime" if attempts else None,
        "journeys": {
            "version": 1,
            "reading": proof.digest([]),
            "packets": [packet["id"]],
        },
    }
    plan = {
        "project": {"source_sha256": "s"},
        "automation": {"harness": policy, "discovery": {"obligations": []}},
    }
    view = proof.projection(tasks, [])
    view.pop("references")
    return {
        "plan": plan,
        "harness": ledger,
        "project_decision": "inconclusive",
        "journeys": dict(version=1, packets=[packet], tasks=tasks, reading=[], **view),
        "acceptance": {"journeys": copy.deepcopy(view)},
        "request": {"authorized": True},
        "approval": {"approved": True},
    }


def verify(s):
    return REVIEW["verify_agent_trials"](s, s["plan"], [])


def test_blocked_is_preserved_when_environment_is_unavailable():
    counts = verify(state())
    assert counts["journey_blocked"] == 1 and counts["journey_executions"] == 0


@pytest.mark.parametrize("actual,status", [("abc", "pass"), ("different", "fail")])
def test_replay_and_check_source(tmp_path, actual, status):
    s = state(actual)
    refs = []
    counts = REVIEW["verify_agent_trials"](s, s["plan"], refs)
    assert counts["journey_" + status] == 1 and counts["journey_executions"] == 1
    assert len(refs) == 1 and refs[0]["basis"][0]["end"] == 2
    (tmp_path / "manual.md").write_bytes(DOC)
    manifest = {
        "manual.md": {"size": len(DOC), "sha256": hashlib.sha256(DOC).hexdigest()}
    }
    REVIEW["verify_source"](tmp_path, manifest, refs)
    refs[0]["basis"][0]["quote"] = "a different guarantee"
    with pytest.raises(ValueError, match="快照引文"):
        REVIEW["verify_source"](tmp_path, manifest, refs)


@pytest.mark.parametrize("lane", ["calls", "rounds", "steps", "trials"])
def test_legacy_extension_in_v6_is_rejected(lane):
    s = state()
    s["harness"][lane].append({"phase": "feedback", "origin": "adaptive"})
    with pytest.raises(ValueError, match="第六版"):
        verify(s)


@pytest.mark.parametrize(
    "mutation", ["downgrade", "missing", "summary", "forged", "attempt"]
)
def test_v6_rejects_missing_or_changed_evidence(mutation):
    s = state()
    if mutation == "downgrade":
        s["plan"]["automation"]["harness"]["version"] = 5
    elif mutation == "missing":
        s["journeys"]["tasks"].clear()
    elif mutation == "summary":
        s["acceptance"]["journeys"]["summary"]["blocked"] = 0
    elif mutation == "forged":
        s["journeys"]["tasks"][0]["gap"] = "another gap"
    else:
        s["journeys"]["tasks"][0]["attempts"].append({})
    with pytest.raises(ValueError):
        verify(s)


def test_sealed_but_falsified_result_cannot_replace_a_failure():
    s = state("different")
    task = s["journeys"]["tasks"][0]
    attempt = task["attempts"][0]
    attempt["verdict"] = "pass"
    for row in [attempt, task]:
        row.pop("receipt")
        row.update(sealed(row))
    with pytest.raises(ValueError, match="读数"):
        verify(s)


@pytest.mark.parametrize("package", ["yanzhen-acceptance-review", "acceptance-mcp"])
def test_packaged_reviewer_uses_only_its_own_modules(tmp_path, package):
    build = runpy.run_path(str(ROOT / "scripts/package_ecosystem.py"))["build"]
    build(tmp_path / "out")
    with zipfile.ZipFile(tmp_path / "out" / (package + ".zip")) as archive:
        archive.extractall(tmp_path)
    (tmp_path / "yanzhen.py").write_text(
        "raise RuntimeError('untrusted')", encoding="utf-8"
    )
    script = next((tmp_path / package).rglob(SCRIPT.name))
    cmd = [
        sys.executable,
        "-I",
        "-S",
        "-B",
        "-c",
        (
            "import json,runpy,sys; r=runpy.run_path(sys.argv[1]); s=json.load(sys.stdin); "
            "print(r['verify_agent_trials'](s,s['plan'],[])['journey_fail'])"
        ),
        str(script),
    ]
    data = json.dumps(state("different"))
    run = subprocess.run(
        cmd, check=False, cwd=tmp_path, input=data, capture_output=True, text=True
    )
    assert run.returncode == 0 and run.stdout.strip() == "1", run.stderr
    (script.parent / "_journey_review/harness_proof.py").unlink()
    run = subprocess.run(
        cmd, check=False, cwd=tmp_path, input=data, capture_output=True, text=True
    )
    assert run.returncode != 0 and "缺少校验模块" in run.stderr


def test_missing_yaml_dependency_is_not_a_failed_assertion(tmp_path):
    s = state("---\ntitle: abc\n---", yaml_field=True)
    assert verify(s)["journey_pass"] == 1
    cmd = [
        sys.executable,
        "-I",
        "-S",
        "-B",
        "-c",
        (
            "import json,runpy,sys; r=runpy.run_path(sys.argv[1]); s=json.load(sys.stdin); "
            "r['verify_agent_trials'](s,s['plan'],[])"
        ),
        str(ROOT / SCRIPT),
    ]
    completed = subprocess.run(
        cmd,
        check=False,
        cwd=tmp_path,
        input=json.dumps(s),
        capture_output=True,
        text=True,
    )
    assert completed.returncode != 0 and "PyYAML" in completed.stderr


def test_swarm_forwards_only_reviewed_counts():
    swarm = runpy.run_path(
        str(ROOT / "skills/yanzhen-acceptance-swarm/scripts/reconcile.py")
    )
    project = swarm["observations"]
    counts = {
        "journey_pass": 8,
        "journey_fail": 1,
        "journey_executions": 15,
        "sdk_observed": 7,
        "sdk_consistent": 3,
    }
    assert project({"scoped_observations": counts}) == {
        "journey": {"pass": 8, "fail": 1, "executions": 15},
        "sdk": {"observed": 7, "consistent": 3},
    }
    for bad in [True, -1, "forged"]:
        with pytest.raises(ValueError, match="计数无效"):
            project({"scoped_observations": {"journey_fail": bad}})


def _save_comparison(path, s):
    """Minimal fixture for the SDK review command, not a full evidence ZIP."""
    s.update(id="test", decision="inconclusive")
    s["approval"]["digest"] = proof.digest(s["plan"])
    raw = json.dumps(s).encode()
    manifest = {
        "format_version": "fusion-v1",
        "id": s["id"],
        "digest": s["approval"]["digest"],
        "files": {
            "workflow.json": {
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        },
    }
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        archive.writestr("workflow.json", raw)
    return path


def _with_replay(root, s):
    from yanzhen.acceptanything import harness_coverage as coverage
    from yanzhen.acceptanything import harness_tools as tools

    (root / "sample").mkdir()
    (root / "sample/__init__.py").write_text("")
    guide = "# 操作\n```python\nfrom sample import read\nread()\n```\n"
    (root / "guide.md").write_text(guide, encoding="utf-8")
    (root / "manual.md").write_bytes(DOC)
    docs = {"guide.md": guide}
    rows, cases = coverage.plan(root, docs, tools.examples(docs))
    ledger = s["harness"]
    ledger.update(
        plans=cases,
        inventory=rows,
        compiled=[c["id"] for c in cases],
        agenda=["sample"],
        overview={"example_count": len(rows)},
    )
    policy = s["plan"]["automation"]["harness"]
    policy.update(cases=cases, design=proof.digest(ledger))
    if policy["image"]:
        obs = {
            "calls": [{"caller": 2, "function": "sample/api.py:7:read"}],
            "structural": False,
            "source_modules": 1,
            "value": "anything",
        }
        ledger["trials"].append(
            sealed(
                {
                    "case": cases[0],
                    "state": "observed",
                    "origin": "planned",
                    "observed": obs,
                    "image": "image",
                    "snapshot": "s",
                }
            )
        )
        ledger["summary"] = {"observed": 1}
    return s


@pytest.mark.parametrize("actual", [None, "different", "abc"])
def test_sdk_comparison_keeps_raw_replays_distinct_from_journeys(tmp_path, actual):
    from yanzhen.acceptanything.harness_review import compare_archive

    s = _with_replay(tmp_path, state(actual))
    status = {None: "blocked", "abc": "pass", "different": "fail"}[actual]
    assert verify(s)["journey_" + status] == 1
    report = compare_archive(_save_comparison(tmp_path / "record.zip", s))
    assert report["journeys"]["summary"][status] == 1
    assert report["examples"] == {
        "planned": 1,
        "not_run": int(actual is None),
        "executed": int(actual is not None),
        "observation_only": 1,
        "with_expectation": 0,
    }
    assert report["summary"] == ({} if actual is None else {"observed": 1})
    assert report["signals"] == ({} if actual is None else {"no_oracle": 1})
    assert len(report["rows"]) == int(actual is not None)
    assert report["decision"] == "inconclusive"


@pytest.mark.parametrize(
    "change", ["dropped", "adaptive", "downgrade", "summary", "model"]
)
def test_comparison_rejects_forged_state_even_after_manifest_update(tmp_path, change):
    from yanzhen.acceptanything.harness_review import compare_archive

    s = _with_replay(tmp_path, state("abc"))
    if change == "dropped":
        s["harness"].update(trials=[], summary={})
    elif change == "adaptive":
        s["harness"]["trials"][0]["origin"] = "adaptive"
    elif change == "downgrade":
        s["plan"]["automation"]["harness"]["version"] = 5
    elif change == "summary":
        s["acceptance"]["journeys"]["summary"]["pass"] = 7
    else:
        s["harness"]["model"] = "replacement"
    with pytest.raises(ValueError):
        compare_archive(_save_comparison(tmp_path / "record.zip", s))


def _simulated_chain(
    monkeypatch,
    *,
    environment=True,
    next_line=2,
    retry=False,
    packet=None,
    incomplete_reviews=0,
    answers=None,
):
    """Exercise registration and the real scheduler using recorded-style fixtures."""
    template = state("abc")["journeys"]["tasks"][0]
    goal = json.loads(template["turns"][0]["answer"])
    corrected = goal["program"].replace("x = read()", "x = await read()")
    invalid = (
        [("repair", {"program": corrected.replace("abc", "changed")})] if retry else []
    )
    incomplete = [
        ("review", {"action": "accept", "reason": "缺少对应的引用"})
    ] * incomplete_reviews
    turns = iter(
        [
            ("plan", goal),
            ("review", {"action": "repair", "reason": "缺少等待", "next": ""}),
            *invalid,
            ("repair", {"program": corrected}),
            *incomplete,
            (
                "review",
                {
                    "action": "accept",
                    "reason": "读回值与原值一致",
                    "support": [
                        {
                            "line": 1,
                            "left": "actual",
                            "quote": "returns its original content",
                            "why": "读回值应与所保存的字符串一致",
                        }
                    ],
                    "next": "核对缺少记录时的结果",
                    "next_line": next_line,
                },
            ),
            ("plan", {"gap": "文档未写明查询参数"}),
        ]
    )
    if answers is not None:
        turns = iter(answers)
    observations = iter(
        [
            {"error": "TypeError", "detail": "missing await"},
            template["attempts"][0]["observed"],
        ]
    )
    s = state("abc" if environment else None)
    page = packet if packet is not None else s["journeys"]["packets"][0]
    s["automation"] = s["plan"]["automation"]
    gaps = []

    async def replay_turn(model, config, task, action, body):
        expected, answer = next(turns)
        assert expected == action
        system = {
            "plan": journeys.planner.DESIGN,
            "review": journeys.planner.REVIEW,
            "repair": journeys.planner.REPAIR,
        }[action]
        now = journeys.now()
        row = sealed(
            {
                "action": action,
                "model": config["model"],
                "started": now,
                "finished": now,
                "packet": task["packet"],
                "status": "returned",
                "answer": json.dumps(answer),
                "parent": task["attempts"][-1]["receipt"] if task["attempts"] else None,
                "instruction": proof.digest(system),
                "input": proof.digest([system, journeys.planner.encode(body)]),
            }
        )
        task["turns"].append(row)
        return row

    async def replay_observation(fn, source, image, code, kind):
        assert fn is journeys.tools.observe and kind == "journey"
        return next(observations)

    monkeypatch.setattr(journeys.planner, "invoke", replay_turn)
    monkeypatch.setattr(journeys.planner, "make_model", lambda cfg: None)
    ctx = SimpleNamespace(
        config={"model": "m"},
        inventory=[],
        ledger=s["harness"],
        image="image",
        probe_source=None,
        progress=lambda: None,
        job=SimpleNamespace(
            state=s,
            scope=SimpleNamespace(report={"obligations": []}),
            thread=replay_observation,
            gap=lambda *a, **kw: gaps.append((a, kw)),
        ),
    )
    journeys.register(ctx, [page], [])
    asyncio.run(journeys.run(ctx, s["automation"]["harness"]))
    s["acceptance"]["journeys"] = {
        k: copy.deepcopy(s["journeys"][k]) for k in ("summary", "links")
    }
    return s


def test_real_scheduler_correction_and_unresolved_followup(monkeypatch):
    s = _simulated_chain(monkeypatch)
    original, followup = s["journeys"]["tasks"]
    assert followup["target"] == 2 and followup["focus"] == original["review"]["next"]
    assert [a["verdict"] for a in original["attempts"]] == ["blocked", "pass"]
    assert original["attempts"][1]["previous"] == original["attempts"][0]["receipt"]
    counts = verify(s)
    assert counts["journey_pass"] == counts["journey_blocked"] == 1
    assert counts["journey_executions"] == 2 and counts["journey_requests"] == 5


def test_invalid_correction_does_not_break_valid_repair_chain(monkeypatch):
    s = _simulated_chain(monkeypatch, retry=True)
    first = s["journeys"]["tasks"][0]
    assert len(first["attempts"]) == 2 and first["diagnostics"][0]["turn"] == 2
    assert first["attempts"][1]["turn"] == 3
    counts = verify(s)
    assert counts["journey_executions"] == 2 and counts["journey_requests"] == 6


def test_real_scheduler_repeated_source_does_not_create_a_task(monkeypatch):
    s = _simulated_chain(monkeypatch, next_line=1)
    counts = verify(s)
    assert counts["journey_total"] == 1 and counts["journey_pass"] == 1


def test_real_scheduler_keeps_proposal_but_never_reports_it_as_executed(monkeypatch):
    s = _simulated_chain(monkeypatch, environment=False)
    task = s["journeys"]["tasks"][0]
    assert task["proposed"]["checks"] and not task["attempts"]
    counts = verify(s)
    assert counts["journey_executions"] == 0 and counts["journey_blocked"] == 1
    task["proposed"]["checks"][0]["expected"] = "replacement"
    task.pop("receipt")
    task.update(sealed(task))
    with pytest.raises(ValueError):
        verify(s)


@pytest.mark.parametrize("change", ["target", "orphan", "review"])
def test_only_cited_followups_are_reviewable(monkeypatch, change):
    s = _simulated_chain(monkeypatch)
    tasks = s["journeys"]["tasks"]
    if change == "orphan":
        child = copy.deepcopy(tasks[1])
        child["focus"] = "其他业务"
        child["id"] = proof.digest([child["packet"], child["focus"]])
        tasks.append(child)
    elif change == "target":
        tasks[1]["target"] = 1
    else:
        tasks[0]["review"]["next_line"] = 1
        turn = tasks[0]["turns"][-1]
        turn["answer"] = json.dumps(tasks[0]["review"])
        turn.pop("receipt")
        turn.update(sealed(turn))
    for task in tasks:
        task.pop("receipt")
        task.update(sealed(task))
    s["journeys"]["summary"] = proof.summarize(tasks)
    s["acceptance"]["journeys"]["summary"] = copy.deepcopy(s["journeys"]["summary"])
    with pytest.raises(ValueError):
        verify(s)


@pytest.mark.parametrize(
    "change",
    ["missing_followup", "unbound_turn", "original", "different_input", "lost_attempt"],
)
def test_resealed_faulty_correction_chain(monkeypatch, change):
    s = _simulated_chain(monkeypatch)
    tasks = s["journeys"]["tasks"]
    t = tasks[0]
    if change == "missing_followup":
        tasks.pop()
    elif change == "lost_attempt":
        t["attempts"].pop(0)
    elif change == "original":
        t["attempts"][0]["observed"] = {"error": "changed"}
        t["attempts"][0].pop("receipt")
        t["attempts"][0] = sealed(t["attempts"][0])
    else:
        turn = t["turns"][2]
        if change == "unbound_turn":
            turn["parent"] = None
        else:
            turn["answer"] = turn["answer"].replace("abc", "new input")
        turn.pop("receipt")
        t["turns"][2] = sealed(turn)
    t.pop("receipt")
    tasks[0] = sealed(t)
    s["journeys"]["summary"] = proof.summarize(tasks)
    s["acceptance"]["journeys"]["summary"] = copy.deepcopy(s["journeys"]["summary"])
    with pytest.raises(ValueError):
        verify(s)


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r"])
@pytest.mark.parametrize("forged", [False, True])
def test_proposed_plan_and_example_input_both_require_source(
    tmp_path, monkeypatch, eol, forged
):
    from yanzhen.acceptanything import harness_inputs

    # Keep the raw document digest, including its BOM and the physical EOLs.
    content = b"\xef\xbb\xbf" + (
        DOC + b"```python\ndef decorate(value):\n    return value.upper()\n```\n"
    ).replace(b"\n", eol)
    path = tmp_path / "manual.md"
    path.write_bytes(content)
    fingerprint = hashlib.sha256(content).hexdigest()
    page = state()["journeys"]["packets"][0]
    for source in page["sources"]:
        source["sha256"] = fingerprint
    if forged:
        page["sources"][0]["quote"] = (
            "Reading a saved value returns a different payload."
        )
    page["inputs"] = harness_inputs.discover(
        path.name, content, page["packages"], lambda text: True
    )
    assert len(page["inputs"]) == 1
    [snippet] = page["inputs"][0]["refs"]
    assert snippet == {
        "path": path.name,
        "line": 5,
        "end": 6,
        "sha256": fingerprint,
        "quote": "def decorate(value):\n    return value.upper()",
    }
    page.pop("id")
    s = _simulated_chain(monkeypatch, environment=False, packet=sealed(page, "id"))
    p = s["plan"]
    manifest = {path.name: {"sha256": fingerprint, "size": len(content)}}
    snapshot = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    p["project"]["source_sha256"] = snapshot
    policy = p["automation"]["harness"]
    s["harness"]["snapshot"] = policy["snapshot"] = snapshot
    policy["design"] = proof.digest(s["harness"])
    refs = []
    counts = REVIEW["verify_agent_trials"](s, p, refs)
    assert counts["journey_blocked"] == 1 and counts["journey_executions"] == 0
    assert not s["acceptance"]["journeys"]["links"]
    assert sorted(r["basis"][0]["line"] for r in refs) == [2, 5]
    if forged:
        with pytest.raises(ValueError, match="快照引文"):
            REVIEW["scoped_source"](tmp_path, p, refs)
    else:
        assert REVIEW["scoped_source"](tmp_path, p, refs)["citations"] == 2


@pytest.mark.parametrize("line", [True, 1.0])
def test_review_support_must_preserve_json_types(monkeypatch, line):
    s = _simulated_chain(monkeypatch)
    task = s["journeys"]["tasks"][0]
    turn = task["turns"][-1]
    raw = json.loads(turn["answer"])
    raw["support"][0]["line"] = line
    assert proof.support_gap(task["attempts"][-1], raw)
    turn.update(answer=json.dumps(raw))
    for row in [turn, task]:
        row.pop("receipt")
        row.update(sealed(row))
    with pytest.raises(ValueError):
        verify(s)


@pytest.mark.parametrize("missing,expected", [(1, "pass"), (2, "review")])
def test_retry_of_support_only_keeps_the_same_observation(
    monkeypatch, missing, expected
):
    s = _simulated_chain(monkeypatch, incomplete_reviews=missing)
    root = s["journeys"]["tasks"][0]
    attempt = root["attempts"][-1]
    reviews = root["turns"][attempt["turn"] + 1 :]
    assert len(reviews) == 2 and len(root["attempts"]) == 2
    assert all(
        row["action"] == "review" and row["parent"] == attempt["receipt"]
        for row in reviews
    )
    assert root["verdict"] == expected
    assert verify(s)["journey_" + expected] == 1


def test_plan_can_split_unblocked_work_before_any_execution(monkeypatch):
    # Use enough separate statements that a fixed follow-up count would be detected.
    pack = state()["journeys"]["packets"][0]
    refs = [
        dict(pack["sources"][0], line=i + 2, quote=f"Operation {i} saves its own key.")
        for i in range(90)
    ]
    packet = sealed(
        {**{k: v for k, v in pack.items() if k != "id"}, "sources": refs}, "id"
    )
    goals = [{"line": i, "goal": f"核对第 {i} 个操作"} for i in range(1, 91)]
    turns = [
        (
            "plan",
            {
                "gap": "主任务暂时需要外部服务",
                "also": goals + [goals[0], {"line": 91, "goal": "越界"}],
            },
        )
    ]
    turns += [("plan", {"gap": "缺少公开入口"}) for _ in goals]
    s = _simulated_chain(monkeypatch, answers=turns, packet=packet)
    tasks = s["journeys"]["tasks"]
    assert len(tasks) == 91
    assert [q["target"] for q in tasks[1:]] == list(range(1, 91))
    assert all(q["parent"] == tasks[0]["id"] and q["from_turn"] == 0 for q in tasks[1:])
    assert proof.verify(s)["summary"]["blocked"] == 91
    child = tasks[-1]
    child["parent"] = tasks[1]["id"]
    child.pop("receipt")
    child.update(sealed(child))
    with pytest.raises(ValueError):
        proof.verify(s)


def test_support_retry_evidence_is_bound_even_before_last_answer(monkeypatch):
    s = _simulated_chain(monkeypatch, incomplete_reviews=1)
    task = s["journeys"]["tasks"][0]
    review = task["turns"][-2]
    review.update(parent=None)
    review.pop("receipt")
    review.update(sealed(review))
    task.pop("receipt")
    task.update(sealed(task))
    with pytest.raises(ValueError, match="原始读数"):
        verify(s)
