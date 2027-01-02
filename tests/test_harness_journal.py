"""Ordered business receipts, using only a synthetic local guest fixture."""

import ast
import copy
import hashlib
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_tools as tools
from yanzhen.acceptanything.harness_witness import witness


@pytest.fixture
def execute(tmp_path):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text(
        """import asyncio
class Ticket:
    def __init__(self):
        self.count = 0
    def __str__(self):
        self.count += 1
        return 'shown:' + str(self.count)
    def current(self):
        return self.count
def fetch(x):
    print('library debug')
    return x
async def write(x):
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    return x
async def response():
    return {'received': 1}
def fail():
    raise RuntimeError("test failure")
"""
    )

    def run(body, mode="journey"):
        code = "import sample\n" + body
        guest = tools.DRIVER.replace("/tmp/project", str(root)).replace(
            "/tmp/work", str(root.parent / "guest")
        )
        raw = subprocess.check_output(
            [sys.executable, "-I", "-c", guest, code, mode], stderr=subprocess.PIPE
        )
        assert len(raw) <= 65536
        return code, json.loads(raw)

    return run


def test_ordered_receipt_preserves_each_direct_write(execute):
    code, obs = execute(
        'x=sample.Ticket()\nprint(x)\na=x.current()\nprint(x, x, sep="|",end="!")\nb=x.current()\n{"a":a,"b":b}'
    )
    assert obs["value"] == {"a": 1, "b": 3}
    assert obs["constructors"] == [{"file": "sample.py", "type": "Ticket", "caller": 2}]
    assert obs["journal"]["complete"]
    events = obs["journal"]["events"]
    assert [x["kind"] for x in events if x["kind"] != "call"] == [
        "construct",
        "print",
        "print",
    ]
    assert [x["text"] for x in events if x["kind"] == "print"] == [
        "shown:1\n",
        "shown:2|shown:3!",
    ]
    assert [
        x["line"] for x in events if x.get("function", "").endswith(":Ticket.current")
    ] == [4, 6]
    # An exploration print is evidence for manual review only. The separate
    # journey proof intentionally accepts explicit raw dictionary fields.
    assert tools._checked_journal(obs["journal"], code)
    assert witness(
        code, [{"left": "b", "op": "gt", "right": "a", "line": 1}], ["sample"], obs
    )


@pytest.mark.parametrize("mode", ["transcript", "observe"])
def test_old_final_channel_stays_separate(mode, execute):
    code, obs = execute("print(sample.fetch(2))\nprint(sample.fetch(3))", mode)
    assert obs["value"] == "3"
    journal = obs["journal"]
    assert [
        (e["text"], e["final"]) for e in journal["events"] if e["kind"] == "print"
    ] == [("2\n", False), ("3\n", True)]
    assert [e["kind"] for e in journal["events"]] == ["call", "print", "call", "print"]
    assert len(obs["calls"]) == 1 and obs["calls"][0]["caller"] == 3
    assert "library debug" not in str(obs)
    assert tools._checked_journal(journal, code) == {"journal": journal}


@pytest.mark.parametrize("mode", ["journey", "loop-journey"])
def test_async_await_is_bound_to_call_once(mode, execute):
    code, obs = execute(
        'v="中文"; z=sample.write(v); a=await z\n{"first":a,"second":await sample.write(sample.fetch(7))}',
        mode,
    )
    assert obs["value"] == {"first": "中文", "second": 7}
    events = obs["journal"]["events"]
    assert [e["function"].split(":")[-1] for e in events] == ["write", "fetch", "write"]
    assert all(e["direct"] for e in events)
    assert [
        ast.get_source_segment(
            code,
            ast.Name(
                id="test",
                ctx=ast.Load(),
                lineno=e["line"],
                end_lineno=e["end_line"],
                col_offset=e["column"],
                end_col_offset=e["end_column"],
            ),
        )
        for e in events
    ] == ["sample.write(v)", "sample.fetch(7)", "sample.write(sample.fetch(7))"]
    assert tools._checked_journal(obs["journal"], code)


def test_two_calls_same_line_are_disambiguated(execute):
    code, obs = execute("a=sample.fetch(1); b=sample.fetch(2)\n{'a':a,'b':b}")
    events = obs["journal"]["events"]
    assert len(events) == 2 and events[0]["column"] != events[1]["column"]
    assert not witness(
        code, [{"left": "a", "op": "ne", "right": "b", "line": 1}], ["sample"], obs
    )


@pytest.mark.parametrize(
    "mode", ["observe", "journey", "loop-journey", "value", "transcript"]
)
def test_unawaited_call_blocks_instead_of_reusing_stale_value(mode, execute):
    code, obs = execute('sample.write("pending")\n{"state":sample.fetch(7)}', mode)
    assert obs["error"] == "UnawaitedCoroutine"
    assert (
        obs["journal"]["events"][-1]["kind"] == "unawaited"
        and obs["journal"]["events"][-1]["line"] == 2
    )
    assert obs["raw"]["value"] == (
        "{'state': 7}" if mode == "transcript" else {"state": 7}
    )
    assert tools.result({"expected": '{"state":7}'}, obs) == "unresolved"
    assert tools._checked_journal(obs["journal"], code)


def test_async_function_as_final_readout(execute):
    _, obs = execute("sample.response()")
    assert obs["value"] == {"received": 1}
    assert obs["journal"]["events"][0]["line"] == 2


@pytest.mark.parametrize(
    "expression", ["sample.fetch(5)", "sample.fetch({})", "sample.fetch({1:'text'})"]
)
def test_journey_requires_named_results(expression, execute):
    _, obs = execute(expression)
    assert obs["error"] == "InvalidJourney"


def test_oversized_text_never_becomes_a_predicate_value(execute):
    code, obs = execute('print("x"*2000000)\n{"n":sample.fetch(3)}')
    assert obs["value"] == {"n": 3}
    j = obs["journal"]
    e = j["events"][0]
    assert not j["complete"] and not e["exact"] and "text" not in e
    assert e["sha256"] == hashlib.sha256(b"x" * 2000000 + b"\n").hexdigest()
    assert tools._checked_journal(j, code)
    assert witness(
        code, [{"left": "n", "op": "eq", "expected": 3, "line": 1}], ["sample"], obs
    )


def test_many_prints_do_not_truncate_the_final_value(execute):
    code, obs = execute(
        'for i in range(3000):print(sample.fetch(i))\n{"n":sample.fetch(7)}'
    )
    assert obs["value"] == {"n": 7}
    j = obs["journal"]
    assert j["count"] == 6001 and not j["complete"]
    assert len(j["events"]) < j["count"]
    assert tools._checked_journal(j, code)


@pytest.mark.parametrize("damage", ["step", "text", "count", "hash"])
def test_tampering_rejected(execute, damage):
    code, obs = execute('print("data")\n{"n":sample.fetch(3)}')
    j = copy.deepcopy(obs["journal"])
    if damage == "step":
        j["events"][1]["line"] = 1
    elif damage == "text":
        j["events"][0]["text"] = "fake"
    elif damage == "count":
        j["count"] += 1
    elif damage == "hash":
        j["sha256"] = "e" * 64
    with pytest.raises(ValueError):
        tools._checked_journal(j, code)


@pytest.mark.parametrize("broken", [False, True])
def test_redact_intermediate_writes_even_on_error(
    tmp_path, execute, monkeypatch, broken
):
    from contextlib import nullcontext

    from yanzhen.verifyagent import source_runner

    code, obs = execute(
        'print("pass",end="")\nprint("word:",end="")\nprint("dummy-test-value")\n{"n":'
        + ("sample.fail()" if broken else "sample.fetch(3)")
        + "}"
    )
    raw = json.dumps(obs).encode()
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("test")
    )
    monkeypatch.setattr(
        tools, "docker", lambda *a, **k: SimpleNamespace(returncode=0, stdout=raw)
    )
    result = tools.observe(tmp_path, "sha256:" + "0" * 64, code, "journey")
    assert "dummy-test-value" not in str(result)
    assert all(
        e.get("redacted") is True and not e["exact"] and "text" not in e
        for e in result["journal"]["events"]
        if e["kind"] == "print"
    )
    assert not result["journal"]["complete"]
    if broken:
        assert result["error"] == "RuntimeError"
    else:
        assert result["value"] == {"n": 3}


def test_explicit_loop_runner_requires_attested_inner_call(execute):
    code, obs = execute(
        "import asyncio\na=asyncio.run(sample.response())\n{'count':a['received']}"
    )
    checks = [dict(left="count", op="eq", expected=1, line=1)]
    assert obs["value"] == {"count": 1}
    assert witness(code, checks, ["sample"], obs) == []
    modified = code.replace(
        "sample.response()", "asyncio.sleep(0, result={'received':1})"
    )
    assert witness(modified, checks, ["sample"], obs)
    spoof = code.replace("import asyncio", "import asyncio\nasyncio=sample")
    assert witness(spoof, checks, ["sample"], obs)


@pytest.mark.parametrize(
    "body,result",
    [
        (
            'try:\n    sample.fail()\nexcept RuntimeError:\n    {"value":sample.fetch(9)}',
            9,
        ),
        (
            'try:\n    {"value":sample.fetch(3)}\nexcept RuntimeError:\n    {"value":sample.fetch(4)}',
            3,
        ),
        (
            'if False:\n    {"value":sample.fetch(2)}\nelse:\n    {"value":await sample.write(5)}',
            5,
        ),
        (
            'try:\n    sample.fetch(1)\nexcept RuntimeError:\n    {"value":sample.fetch(7)}\nelse:\n    {"value":sample.fetch(6)}',
            6,
        ),
    ],
)
def test_native_terminal_statement_records_only_taken_branch(execute, body, result):
    code, obs = execute(body, "native-journey")
    assert obs["value"] == {"value": result}
    assert any(event["kind"] == "call" for event in obs["journal"]["events"])
    assert tools._checked_journal(obs["journal"], code)


def test_terminal_statements_do_run_without_a_readout(execute):
    _, obs = execute("answer=sample.fetch(1)", "native-journey")
    assert obs["error"] == "InvalidJourney" and obs["calls"]


def test_terminal_readout_does_not_mask_finally_failure(execute):
    _, obs = execute(
        'try:\n    {"v":sample.fetch(1)}\nfinally:\n    sample.fail()', "native-journey"
    )
    assert obs["error"] == "RuntimeError" and "value" not in obs
