"""Parallel transport fixtures run through the real openJiuwen graph. No model network."""

import asyncio
import json
import runpy
import uuid
from copy import deepcopy

import pytest

from yanzhen import store
from yanzhen.acceptanything import blueprints, exploration, parallel_read
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent import codex_sol, jiuwen
from yanzhen.verifyagent.planning import ModelClient
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


@pytest.fixture
def enabled(monkeypatch, tmp_path):
    monkeypatch.setenv("YZ_READING_CONCURRENCY", "3")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "codex_sol")
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path / "out")
    monkeypatch.setattr(
        jiuwen,
        "availability",
        lambda: {
            "installed": True,
            "enabled": True,
            "configured": True,
            "model_provider": "codex_sol",
        },
    )

    def groups(*args, **kwargs):
        for row in args[0]:
            yield {1: row}

    monkeypatch.setattr(exploration, "reading_groups", groups)
    monkeypatch.setattr(blueprints, "packs", groups)
    return tmp_path


def setup(tmp_path, monkeypatch, numbers):
    scope = Scope(tmp_path)
    scope.report["obligations"] = []
    src = [
        {"path": "docs.md", "line": n, "text": f"用户可以新建记录并核对编号{n}。"}
        for n in numbers
    ]
    monkeypatch.setattr(exploration, "blocks", lambda _: src)
    return scope, ModelClient("openjiuwen", max_calls=0)


class Transport:
    def __init__(self):
        self.active = 0
        self.peak = 0
        self.started = []
        self.finished = []
        self.failed = set()
        self.retry = set()
        self.wait = False
        self.all_started = asyncio.Event()
        self.reverse = False
        self.released = {i: asyncio.Event() for i in (1, 2, 3)}

    async def generate(self, instruction, task, data, schema, entry):
        assert task in ("business_outline", "interpret_requirements")
        n = data["passages"][1]["line"]
        stage = "read" if task == "interpret_requirements" else "draft"
        key = (stage, n)
        self.started.append(key)
        self.active += 1
        self.peak = max(self.peak, self.active)
        entry.update(outcome="unknown", request_id=str(uuid.uuid4()), request_sent=True)
        try:
            if self.active == 3:
                self.all_started.set()
            if self.wait:
                await asyncio.Event().wait()
            if self.reverse and stage == "read" and n in (1, 2, 3):
                await asyncio.wait_for(self.all_started.wait(), 10)
                if n != 3:
                    await asyncio.wait_for(self.released[n + 1].wait(), 10)
                self.released[n].set()
            else:
                await asyncio.sleep(0.015)
            if key in self.failed:
                raise TimeoutError()
            if stage == "read":
                out = {
                    "claims": [
                        {
                            "source": 1,
                            "quote": "",
                            "role": "用户",
                            "entity": "记录",
                            "condition": "已登录",
                            "action": "新建",
                            "effect": f"可查看编号{n}",
                            "polarity": "allow",
                            "counterexample": "无法查看",
                        }
                    ]
                }
            else:
                out = {
                    "flows": [
                        {
                            "sources": [
                                999 if n in self.retry and not data["correction"] else 1
                            ],
                            "title": f"查看记录{n}",
                            "roles": ["用户"],
                            "preconditions": [],
                            "steps": ["新建记录", "按照编号查看"],
                            "expected": "看到同一记录",
                            "counterexample": "找不到记录",
                        }
                    ]
                }
            self.finished.append(key)
            entry.update(terminal_source="event", turn_status="completed")
            return json.dumps(out), {"prompt_tokens": n, "completion_tokens": 2}
        finally:
            self.active -= 1


def audited(model, report):
    calls = model.calls
    receipts = [
        json.loads(
            (
                store.ARTIFACTS
                / "verifyagent"
                / "model-calls"
                / r["underlying_call"]["call_record"]
            ).read_text()
        )
        for r in calls
    ]
    assert all(c["underlying_call"] == r["metadata"] for c, r in zip(calls, receipts))
    for name in ("call_id", "request_id"):
        assert len({r["metadata"][name] for r in receipts}) == len(calls)
    assert len({r["runtime"]["workflow_id"] for r in calls}) == len(calls)
    assert all(c["runtime"]["model_provider"] == "codex_sol" for c in calls)
    assert len(calls) == model.max_calls == model.dispatched_call_count()
    state = {"model": model.usage(), "design_review": receipts}
    report["reading_gaps"] = [
        {"state": b["state"], "rejected": b.get("rejected", 0), "sources": b["sources"]}
        for b in report["reading"]
        if b["state"] != "read" or b.get("rejected")
    ]
    review["verify_reading"](state, report)
    review["verify_drafts"](state, report)
    return state


def test_parallel_out_of_order_and_retry(enabled, monkeypatch):
    pytest.importorskip("openjiuwen")
    scope, model = setup(enabled, monkeypatch, [1, 2, 3, 4, 5])
    provider = Transport()
    provider.retry.add(1)
    provider.reverse = True
    monkeypatch.setattr(codex_sol, "generate", provider.generate)
    snapshots = []

    def save():
        snapshots.append(deepcopy((model.usage(), scope.report)))

    async def run():
        await exploration.interpret(scope, model, save)
        await blueprints.plan(scope, model, save)

    asyncio.run(run())
    assert provider.peak == 3 and provider.active == 0
    assert [x[1] for x in provider.finished[:3]] == [3, 2, 1]
    d = scope.report
    assert [c["item"] for c in d["semantics"]] == [i["id"] for i in d["obligations"]]
    assert [i["line"] for i in d["obligations"]] == [1, 2, 3, 4, 5]
    assert [r["call"] for r in d["reading"]] == [1, 2, 3, 4, 5]
    assert [r["call"] for r in d["draft_batches"]] == [6, 7, 8, 9, 10, 11]
    assert [r["call"] for r in d["blueprints"]] == [7, 8, 9, 10, 11]
    assert [r["flow"]["title"] for r in d["blueprints"]] == [
        f"查看记录{n}" for n in range(1, 6)
    ]
    assert model.usage()["prompt_tokens"] == 31
    assert len(snapshots) > 11
    for usage, report in snapshots:
        known = [
            row["call"]
            for row in report.get("reading", []) + report.get("draft_batches", [])
            if type(row.get("call")) is int
        ]
        assert known == list(range(1, len(usage["calls"]) + 1))
        for row in report.get("draft_batches", []):
            if row.get("call"):
                assert (
                    row["input_digest"]
                    == usage["calls"][row["call"] - 1]["input_digest"]
                )
        for row in report.get("blueprints", []):
            assert row["id"] == digest(
                [
                    usage["calls"][row["call"] - 1]["underlying_call"]["answer_digest"],
                    row["index"],
                    row["refs"],
                ]
            )
    state = audited(model, d)
    state["model"]["calls"][-2:] = reversed(state["model"]["calls"][-2:])
    with pytest.raises(ValueError):
        review["verify_drafts"](state, d)


def test_unknown_no_resend_or_cross_batch_stop(enabled, monkeypatch):
    pytest.importorskip("openjiuwen")
    scope, model = setup(enabled, monkeypatch, [1, 2, 2, 3, 4])
    provider = Transport()
    provider.all_started.set()
    provider.failed.update([("read", 2), ("draft", 3)])
    monkeypatch.setattr(codex_sol, "generate", provider.generate)

    async def run():
        await exploration.interpret(scope, model)
        await blueprints.plan(scope, model, lambda: None)

    asyncio.run(run())
    d = scope.report
    assert [x["state"] for x in d["reading"]] == [
        "read",
        "unavailable",
        "deferred",
        "read",
        "read",
    ]
    assert [x["state"] for x in d["draft_batches"]] == ["read", "unavailable", "read"]
    assert d["reading"][2]["unknown"] and d["draft_batches"][1]["unknown"]
    assert len(set(provider.started)) == len(provider.started) == 7
    assert [x["flow"]["title"] for x in d["blueprints"]] == ["查看记录1", "查看记录4"]
    audited(model, d)


def test_cancel_drains_all_inflight_and_keeps_receipts(enabled, monkeypatch):
    pytest.importorskip("openjiuwen")
    scope, model = setup(enabled, monkeypatch, [1, 2, 3, 4])
    provider = Transport()
    provider.wait = True
    monkeypatch.setattr(codex_sol, "generate", provider.generate)

    async def run():
        future = asyncio.create_task(exploration.interpret(scope, model))
        await asyncio.wait_for(provider.all_started.wait(), 10)
        future.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(future, 5)
        await asyncio.sleep(0.05)
        assert provider.active == 0

    asyncio.run(run())
    assert len(model.calls) == len(provider.started) == model.max_calls == 3
    assert all(call["underlying_call"]["outcome"] == "unknown" for call in model.calls)
    assert [r["call"] for r in scope.report["reading"]] == [1, 2, 3]


@pytest.mark.parametrize(
    ("name", "expected"), [("0", 1), ("1", 1), ("2", 2), ("3", 3), ("4", 1), ("bad", 1)]
)
def test_opt_in_only(enabled, monkeypatch, name, expected):
    model = ModelClient("openjiuwen")
    monkeypatch.setenv("YZ_READING_CONCURRENCY", name)
    assert parallel_read.width(model) == expected
    assert parallel_read.width(ModelClient("codex_sol")) == 1
    monkeypatch.delenv("YZ_READING_CONCURRENCY")
    assert parallel_read.width(model) == 1
    monkeypatch.setenv("YZ_READING_CONCURRENCY", "3")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "openbmb_free")
    assert parallel_read.width(model) == 1


@pytest.mark.parametrize("workers", [2, 3])
def test_host_limit_is_shared_by_concurrent_jobs(enabled, monkeypatch, workers):
    pytest.importorskip("openjiuwen")
    monkeypatch.setenv("YZ_READING_CONCURRENCY", str(workers))
    provider = Transport()
    provider.all_started.set()
    monkeypatch.setattr(codex_sol, "generate", provider.generate)
    first, a = setup(enabled, monkeypatch, [1, 2, 3])
    second, b = setup(enabled, monkeypatch, [1, 2, 3])

    async def run():
        await asyncio.gather(
            exploration.interpret(first, a), exploration.interpret(second, b)
        )

    asyncio.run(run())
    assert provider.peak == workers
    assert len({x["underlying_call"]["call_id"] for x in a.calls + b.calls}) == 6
    assert a.calls != b.calls
    assert first.report["reading"] == second.report["reading"]
    assert len(a.calls) == len(b.calls) == 3


def test_parallel_matches_serial_with_saved_and_unresolved_batches(
    enabled, monkeypatch
):
    pytest.importorskip("openjiuwen")
    provider = Transport()
    provider.all_started.set()
    provider.retry.add(3)
    monkeypatch.setattr(codex_sol, "generate", provider.generate)

    async def run(width, previous=None, prior_design=None):
        monkeypatch.setenv("YZ_READING_CONCURRENCY", str(width))
        scope, model = setup(enabled, monkeypatch, [1, 2, 3, 4, 5, 6])
        await exploration.interpret(scope, model, previous=previous)
        await blueprints.plan(scope, model, lambda: None, previous=prior_design)
        return scope.report, model

    original, basis = asyncio.run(run(1))
    prev = {}
    for n in [1, 3]:
        leaf = basis.calls[n]["underlying_call"]
        entry = json.loads(
            (
                store.ARTIFACTS / "verifyagent" / "model-calls" / leaf["call_record"]
            ).read_text()
        )
        prev[digest(original["reading"][n]["sources"])] = {
            "record": entry,
            "call": n + 1,
        }
    prev[digest(original["reading"][-1]["sources"])] = {"unknown": True}
    history = original["draft_batches"][0]
    prior = {
        history["input_digest"]: {
            "answer": blueprints.Blueprints.model_validate(
                {"flows": [original["blueprints"][0]["flow"]]}
            ),
            "receipt": {"parent": "example"},
        }
    }
    prior["pending:" + original["draft_batches"][-2]["material"]] = {
        "pending_origin": {"job": "previous"}
    }
    provider.started.clear()
    one, serial = asyncio.run(run(1, prev, prior))
    before = sorted(provider.started)
    provider.started.clear()
    many, parallel = asyncio.run(run(3, prev, prior))
    assert (
        serial.max_calls
        == parallel.max_calls
        == len(serial.calls)
        == len(parallel.calls)
        == 7
    )
    assert (
        sorted(provider.started)
        == before
        == [
            ("draft", 2),
            ("draft", 3),
            ("draft", 3),
            ("draft", 4),
            ("read", 1),
            ("read", 3),
            ("read", 5),
        ]
    )
    assert one == many
    assert many["reading"][-1]["state"] == "deferred"
    assert many["draft_batches"][-1]["state"] == "deferred"
    assert many["draft_batches"][0]["call"].startswith("sealed:")
    assert [x["call"] for x in many["draft_batches"][1:-1]] == [4, 5, 6, 7]
    assert many["draft_batches"][2]["correction"] == []
    assert many["draft_batches"][3]["correction"]


def test_serial_default_and_no_client_bypass(enabled, monkeypatch):
    probe = ModelClient("openjiuwen", client=object())
    assert parallel_read.width(probe) == 1
    for variable in ("YZ_OPENJIUWEN_MODEL_PROVIDER", "YZ_ENABLE_MODEL"):
        with monkeypatch.context() as m:
            m.delenv(variable)
            assert parallel_read.width(ModelClient("openjiuwen")) == 1
    assert parallel_read.width(ModelClient("openjiuwen", max_calls=-1)) == 1
    assert parallel_read.width(object()) == 1
