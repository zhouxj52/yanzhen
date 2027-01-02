"""No model or container. Run only the temporary local synthetic fixture."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_setup as setup
from yanzhen.acceptanything import harness_tools as tools
from yanzhen.verifyagent import source_runner

SOURCE = """
import asyncio

class Client:
    def records(self, count):
        return ["private"]*count

    async def lookup(self, count):
        await asyncio.sleep(0)
        return self.records(count)

async def connect():
    await asyncio.sleep(0)
    return Client()

def fetch(n):
    return [n]

def empty():
    return None

def internal():
    raise TypeError("object list can't be used in 'await' expression")

async def async_internal():
    await fetch(1)

class Rejecting:
    def __await__(self):
        raise TypeError("object list can't be used in 'await' expression")

def reject():
    return Rejecting()
"""

FLOW = """import sample
client = await sample.connect()
values = await client.records(2)
{'count':len(values)}"""


@pytest.fixture
def probe(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text(SOURCE)
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("dummy")
    )

    def run(code, mode="journey"):
        work = root.parent / "work"
        driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
            "/tmp/work", str(work)
        )
        raw = subprocess.check_output(
            [sys.executable, "-I", "-B", "-c", driver, code, mode],
            stderr=subprocess.PIPE,
        )
        monkeypatch.setattr(
            tools, "docker", lambda *a, **kw: SimpleNamespace(returncode=0, stdout=raw)
        )
        return tools.observe(root, "sha256:" + "0" * 64, code, mode), json.loads(raw)

    return run


def test_preserves_prior_await_and_operation_arguments(probe):
    obs, raw = probe(FLOW)
    before = copy.deepcopy(obs)
    receipt = obs["await_error"]
    assert receipt == raw["await_error"]
    assert obs["error"] == "TypeError" and "value" not in obs
    assert receipt["returned_type"] == "list" and "private" not in str(obs)
    assert receipt["seq"] == 2
    assert receipt["program_sha256"] == hashlib.sha256(FLOW.encode()).hexdigest()
    assert receipt["journal_sha256"] == obs["journal"]["sha256"]
    assert (receipt["line"], receipt["column"]) == (3, 15)
    fixed = FLOW.replace("await client.records", "client.records")
    assert setup.redundant_await(FLOW, fixed, obs)
    for changed in [
        FLOW,
        fixed.replace("await ", ""),
        FLOW.replace("await sample", "sample"),
        fixed.replace("records(2)", "records(3)"),
        fixed.replace("records", "lookup"),
        fixed.replace("len(values)", "0"),
        fixed.replace("'count'", "'other'"),
        fixed.replace("values =", "sample.fetch(1)\nvalues ="),
    ]:
        assert not setup.redundant_await(FLOW, changed, obs)
    assert obs == before


@pytest.mark.parametrize(
    "body",
    [
        "a=await sample.fetch(4)\n{'count':len(a)}",
        "{'values': await sample.fetch(1)}",
        "await sample.empty()\n{'state':'returned'}",
        "name='测试'; out=await sample.fetch(name)\n{'got':out}",
        "out=await sample.fetch(\n  2\n)\n{'got':out}",
        "{'out':len(await sample.fetch(9))}",
    ],
)
def test_multiple_instruction_layouts(probe, body):
    code = "import sample\n" + body
    obs, _ = probe(code)
    assert setup.redundant_await(code, code.replace("await ", ""), obs)


def test_same_line_identical_calls_are_resolved_by_location(probe):
    code = "import sample\nfirst=await sample.fetch(1); second=await sample.fetch(1)\n{'first':first,'second':second}"
    obs, _ = probe(code)
    assert setup.redundant_await(code, code.replace("await ", "", 1), obs)
    assert not setup.redundant_await(
        code, code.replace("second=await ", "second="), obs
    )
    assert not setup.redundant_await(code, code.replace("await ", ""), obs)


@pytest.mark.parametrize(
    "expr",
    [
        "sample.internal()",
        "sample.async_internal()",
        "sample.reject()",
        "list()",
    ],
)
def test_similar_message_without_direct_return_has_no_authority(probe, expr):
    code = f"import sample\nout=await {expr}\n{{'out':out}}"
    obs, _ = probe(code)
    assert obs["error"] == "TypeError" and "await_error" not in obs
    assert not setup.redundant_await(code, code.replace("await ", ""), obs)


@pytest.mark.parametrize("mode", ["value", "transcript", "observe"])
def test_nonjourney_receipts_do_not_change(probe, mode):
    obs, raw = probe(FLOW, mode)
    assert "await_error" not in raw and "await_error" not in obs


def test_unawaited_other_call_remains_unresolved(probe):
    code = "import sample\nunrelated=sample.connect()\nout=await sample.fetch(1)\n{'out':out}"
    obs, _ = probe(code)
    assert "await_error" not in obs and any(
        e["kind"] == "unawaited" for e in obs["journal"]["events"]
    )


def test_tampered_or_legacy_observation_cannot_authorize(probe):
    obs, _ = probe(FLOW)
    fixed = FLOW.replace("await client.records", "client.records")
    assert not setup.redundant_await(
        FLOW.replace("(2)", "(3)"), fixed.replace("(2)", "(3)"), obs
    )
    for key in ["await_error", "calls", "journal", "error", "detail"]:
        altered = copy.deepcopy(obs)
        del altered[key]
        assert not setup.redundant_await(FLOW, fixed, altered)
    for key in ["raw", "value", "usage_shape", "operation_error", "missing_readouts"]:
        altered = copy.deepcopy(obs)
        altered[key] = None
        assert not setup.redundant_await(FLOW, fixed, altered)
    for field, value in [
        ("line", 2),
        ("seq", True),
        ("column", 1),
        ("returned_type", "str"),
        ("journal_sha256", ""),
        ("extra", 1),
    ]:
        altered = copy.deepcopy(obs)
        altered["await_error"][field] = value
        assert not setup.redundant_await(FLOW, fixed, altered)
        assert not tools._journey_error(altered, FLOW, altered)
    for change in ("complete", "digest", "direct", "caller", "position"):
        altered = copy.deepcopy(obs)
        if change == "complete":
            altered["journal"]["complete"] = False
        if change == "digest":
            altered["journal"]["sha256"] = "0" * 64
        if change == "direct":
            altered["journal"]["events"][-1]["direct"] = False
        if change == "caller":
            altered["calls"][-1]["caller"] = 1
        if change == "position":
            altered["journal"]["events"][-1]["column"] = 1
        assert not setup.redundant_await(FLOW, fixed, altered)


def test_recovery_reuses_corrected_synthetic_operation(probe):
    fixed = FLOW.replace("await client.records", "client.records")
    obs, _ = probe(fixed)
    assert obs["value"] == {"count": 2}
    assert not setup.redundant_await(FLOW, fixed, obs)


def test_await_removal_binds_only_with_new_protocol_and_receipt(probe):
    from yanzhen.acceptanything import harness_proof as proof

    packet = {
        "id": "p",
        "packages": ["sample"],
        "sources": [
            {
                "quote": "The records method returns a list containing the requested number of items."
            }
        ],
        "usage": [],
    }
    plan = {
        "title": "Read the requested records",
        "why": "Compare the actual number of returned items to the requested count.",
        "program": FLOW,
        "checks": [{"line": 1, "op": "eq", "left": "count", "expected": 2}],
    }
    observed, _ = probe(FLOW)
    proposal = dict(
        plan, program=FLOW.replace("await client.records", "client.records")
    )
    original = proof.bind(plan, packet, version=4)
    corrected = proof.bind(proposal, packet, original, observation=observed, version=4)
    assert corrected["checks"] == original["checks"]
    assert corrected["sources"] == original["sources"]
    assert proof.assess(original, observed, packet)["verdict"] == "blocked"
    for version, receipt in [
        (3, observed),
        (4, {k: v for k, v in observed.items() if k != "await_error"}),
    ]:
        with pytest.raises(ValueError):
            proof.bind(
                proposal,
                packet,
                proof.bind(plan, packet, version=version),
                observation=receipt,
                version=version,
            )
