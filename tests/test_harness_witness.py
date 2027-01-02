"""Proof of observation origin, independent of oracle semantics."""

import copy
import hashlib
import json

import pytest

from yanzhen.acceptanything.harness_witness import inspect_program, witness


def rules(*keys):
    return [{"left": k, "op": "eq", "expected": 7, "line": 1} for k in keys]


def seal(events):
    data = b"".join(
        json.dumps(
            x, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode()
        + b"\n"
        for x in events
    )
    return {
        "events": events,
        "count": len(events),
        "sha256": hashlib.sha256(data).hexdigest(),
        "complete": True,
    }


def observation(values, entries):
    events = []
    for line, name in entries:
        events.append(
            {
                "seq": len(events) + 1,
                "line": line,
                "kind": "call",
                "function": "src/sample/service.py:7:" + name,
                "direct": True,
            }
        )
    calls = {m["function"]: m["line"] for m in events}
    return {
        "value": values,
        "channel": "value",
        "source_modules": 1,
        "structural": False,
        "journal": seal(events),
        "calls": [{"function": k, "caller": v} for k, v in calls.items()],
    }


def test_multistep_readback():
    program = """from sample.client import store as write, fetch
name = 'value'
payload, code = write(name)
loaded = await fetch(code)
again = await fetch(code)
{"original": name, "saved": payload, "id":code, "read":loaded["name"], "n":len(again)}
"""
    checks = rules("saved", "n")
    checks += [
        {"left": "read", "op": "eq", "right": "original", "line": 2},
        {"left": "saved", "op": "eq", "right": "id", "line": 3},
    ]
    assert not inspect_program(program, checks, ["sample"])
    obs = observation(
        {"original": "value", "saved": "value", "id": 2, "read": "value", "n": 1},
        [(3, "store"), (4, "fetch"), (5, "fetch")],
    )
    assert not witness(program, checks, ["sample"], obs)
    missing = observation(obs["value"], [(3, "store"), (5, "fetch")])
    assert witness(program, checks, ["sample"], missing)
    assert witness(program, checks, ["other"], obs)
    for key, val in (("complete", False), ("count", 42), ("sha256", "x")):
        bad = copy.deepcopy(obs)
        bad["journal"][key] = val
        assert witness(program, checks, ["sample"], bad)
    invalid = copy.deepcopy(obs)
    del invalid["value"]["id"]
    assert witness(program, checks, ["sample"], invalid)


@pytest.mark.parametrize(
    "program",
    [
        "class Fake:\n    def load(self): return 7\n{'x':Fake().load()}",
        "def fake(): return 7\n{'x':fake()}",
        "f=lambda:7\n{'x':f()}",
        "assert sample.read()\n{'x':7}",
        "x=sample.read()\nx=7\n{'x':x}",
        "sample.read()\n{'x':len('1234567')}",
        "{'x': sample.read() and 7}",
        "{'x': sample.read() == 7}",
        "{'x': sample.read() * 0 + 7}",
        "{'x': str(sample.read())[:0]+'7'}",
        "{'x': [sample.read(),7][1]}",
        "{'x': sample.read(), 'x': 7}",
        "{'x': 7, 'x': sample.read()}",
        "{'x':sample.read().get('missing', 7)}",
        "sample.output=7\n{'x':sample.output}",
        "x=sample.read()\nx['answer']=7\n{'x':x['answer']}",
        "x=sample.read()\n{'x':len([x])}",
        "x=sample.read()\n{'x':type(x).__name__}",
        "import unittest.mock\n{'x':sample.read()}",
        "{'x':sample.read.__name__}",
        "import other\n{'x':other.read()}",
        "sample.read()\n{'x':sample.VALUE}",
        "sample.read()\n{'x':sample}",
        "x=sample.read()\n{'x':x,**dict(x=7)}",
        "if True:\n    x=sample.read()\n{'x':x}",
        "sample.read()\n('x',7)",
        "1/0",
        "",
    ],
)
def test_no_fabricated_outputs(program):
    assert inspect_program("import sample\n" + program, rules("x"), ["sample"])


def test_alias_of_same_observation_not_independent():
    p = """import sample
row=sample.fetch()
alias=row
{"x":row[0],"y":alias[0]}
"""
    assert inspect_program(
        p, [{"left": "x", "op": "eq", "right": "y", "line": 4}], ["sample"]
    )


def test_called_unrelated_project_or_class_only():
    p = """from sample import Client
c=Client(verbose=True)
c.send()
{'x':c.verbose}
"""
    obs = observation({"x": True}, [(2, "Client.__init__"), (3, "Client.send")])
    assert witness(p, rules("x"), ["sample"], obs)
    p = p.replace("c.verbose", "c.status()")
    assert witness(p, rules("x"), ["sample"], obs)
    obs = observation(
        {"x": "done"},
        [(2, "Client.__init__"), (3, "Client.send"), (4, "Client.status")],
    )
    assert not witness(p, rules("x"), ["sample"], obs)
    for field, val in [
        ("function", "other/service.py:8:Client.status"),
        ("kind", "unawaited"),
        ("line", 2),
        ("seq", 12),
        ("direct", False),
    ]:
        copy_obs = copy.deepcopy(obs)
        ev = copy_obs["journal"]["events"]
        ev[-1][field] = val
        copy_obs["journal"] = seal(ev)
        assert witness(p, rules("x"), ["sample"], copy_obs)


def test_no_cross_attribution_on_shared_line():
    p = "import sample\nfirst=sample.read(); second=sample.read()\n{'x':second}"
    obs = observation({"x": 7}, [(2, "read")])
    assert witness(p, rules("x"), ["sample"], obs)


def test_computed_self_comparison_is_not_a_second_read():
    p = "import sample\nx=sample.read()\n{'x':x,'y':x+0}"
    assert inspect_program(
        p, [{"left": "x", "op": "eq", "right": "y", "line": 2}], ["sample"]
    )


def test_driver_binding_in_isolated_python(tmp_path):
    import subprocess
    import sys

    from yanzhen.acceptanything.harness_tools import DRIVER

    project = tmp_path.resolve() / "project"
    project.mkdir()
    (project / "sample.py").write_text(
        """class Counter:
    def __init__(self): self.value = 7
    def write(self, number): self.value = number
    def read(self): return self.value
    @property
    def active(self): return self.value > 0

async def fetch(n):
    return {"value": n}
"""
    )
    p = """from sample import Counter, fetch
c=Counter()
first=c.read()
c.write(9)
saved=await fetch(c.read())
{'before':first, 'after': saved.get('value'), 'active':c.active, 'current':c.read()}
"""
    driver = DRIVER.replace("/tmp/", str(tmp_path.resolve()) + "/")
    result = subprocess.run(
        [sys.executable, "-I", "-c", driver, p, "journey"],
        capture_output=True,
        check=True,
    )
    obs = json.loads(result.stdout)
    assert obs["value"] == {"before": 7, "after": 9, "active": True, "current": 9}
    checks = rules("before", "after", "active", "current")
    assert not witness(p, checks, ["sample"], obs)
    wrong = copy.deepcopy(obs)
    events = wrong["journal"]["events"]
    read = next(e for e in events if e["function"].endswith(":Counter.read"))
    read["column"] += 1
    wrong["journal"] = seal(events)
    assert witness(p, checks, ["sample"], wrong)


def test_guest_result_cannot_be_patched_by_test_program():
    p = "import sample\nx=sample.read()\nother=x\nother.update({'value':7})\n{'x':x['value']}"
    obs = observation({"x": 7}, [(2, "read")])
    assert witness(p, rules("x"), ["sample"], obs)
    genuine = observation({"x": 7}, [(2, "read"), (4, "Record.update")])
    assert not witness(p, rules("x"), ["sample"], genuine)


def test_no_unbound_expectation_or_mutating_setup():
    p = "import sample\na='input'\nx=sample.read(a)\n{'x':x, 'b':len(a)}"
    assert inspect_program(
        p, [{"left": "x", "op": "eq", "right": "b", "line": 2}], ["sample"]
    )
    p = "import sample\nx=sample.read(setattr(sample, 'foo', 7))\n{'x':x}"
    assert inspect_program(p, rules("x"), ["sample"])


def _binding(program):
    from yanzhen.acceptanything.harness_proof import bind

    packet = {
        "id": "p",
        "packages": ["sample"],
        "sources": [
            {
                "path": "manual.md",
                "line": 6,
                "quote": "New records retain their saved value.",
            }
        ],
    }
    spec = {
        "title": "检查写入后读取",
        "why": "记录保留已写入的值",
        "program": program,
        "checks": rules("saved"),
    }
    return bind(spec, packet), spec, packet


@pytest.mark.parametrize(
    "change",
    [
        "{'saved': sample.clear('abc')}",
        "{'saved': sample.fetch('def')}",
        "{'saved': sample.fetch('abc', version=2)}",
        "{'saved': sample.fetch('abc'), 'other':sample.clear()}",
        "{'saved': sample.fetch('abc')[sample.clear()]}",
        "{'saved': x}",
    ],
)
def test_repair_never_replaces_inline_action(change):
    from yanzhen.acceptanything.harness_proof import bind

    setup = "import sample\nx=sample.fetch('xyz')\n"
    prior, spec, packet = _binding(setup + "{'saved': sample.fetch('abc')}")
    with pytest.raises(ValueError):
        bind(dict(spec, program=setup + change), packet, prior)


def test_repair_preserves_observation_origin_and_source_but_allows_correcting_projection():
    from yanzhen.acceptanything.harness_proof import bind

    setup = "import sample\nx=sample.fetch('abc')\ny=sample.fetch('xyz')\n"
    prior, spec, packet = _binding(setup + "{'saved':x['old']}")
    bind(dict(spec, program=setup + "{'saved':x.payload[0]}"), packet, prior)
    with pytest.raises(ValueError):
        bind(dict(spec, program=setup + "{'saved':y['old']}"), packet, prior)
    with pytest.raises(ValueError):
        bind(spec, dict(packet, id="other"), prior)
    with pytest.raises(ValueError):
        bind(
            spec,
            dict(
                packet, sources=[dict(packet["sources"][0], quote="An unrelated rule")]
            ),
            prior,
        )
    with pytest.raises(ValueError):
        bind(dict(spec, why="换一条依据"), packet, prior)


def test_repair_allows_adding_await_but_not_moving_or_removing_it():
    from yanzhen.acceptanything.harness_proof import bind

    setup = "import sample\nx=await sample.fetch('abc')\ny=sample.fetch('abc')\n"
    prior, spec, packet = _binding(setup + "{'saved': sample.fetch('abc')['old']}")
    fixed = setup + "{'saved': (await sample.fetch('abc')).payload}"
    bind(dict(spec, program=fixed), packet, prior)
    for code in [
        fixed.replace("x=await ", "x="),
        fixed.replace("x=await ", "x=").replace("y=", "y=await "),
    ]:
        with pytest.raises(ValueError, match="等待"):
            bind(dict(spec, program=code), packet, prior)


@pytest.mark.parametrize(
    "mutation",
    [
        "sample.prepare(row.update({'answer': 7}))",
        "override=row.update\noverride({'answer':7})",
        "other=[row.update({'answer':7})]",
    ],
)
def test_result_mutation_inside_ignored_call_or_alias(mutation):
    program = "import sample\nrow=sample.read()\n" + mutation + "\n{'x':row['answer']}"
    calls = [(2, "read")]
    if "prepare" in mutation:
        calls.append((3, "prepare"))
    obs = observation({"x": 7}, calls)
    assert witness(program, rules("x"), ["sample"], obs)


@pytest.mark.parametrize("accessor", ["get()", "get(key)", "get(key, timeout=1)"])
def test_get_is_also_a_real_project_method(accessor):
    program = "import sample\nkey='name'\nc=sample.Client()\n{'x':c." + accessor + "}"
    obs = observation({"x": 7}, [(3, "Client.__init__"), (4, "Client.get")])
    assert not witness(program, rules("x"), ["sample"], obs)
    assert witness(
        program, rules("x"), ["sample"], observation({"x": 7}, [(3, "Client.__init__")])
    )


@pytest.mark.parametrize(
    "expr",
    [
        "cfg.tp",
        "another.tp",
        "another['tp']",
        "cfg.get('tp')",
        "len(cfg.tp)",
        "sample.Config(tp='abc').tp",
        "sample.Config(**{'tp': 'abc'}).tp",
    ],
)
def test_explicit_configuration_cannot_establish_documented_default(expr):
    p = (
        "import sample\nvalue='abc'\ncfg=sample.Config(tp=value)\n"
        "another=cfg\nchecked=sample.fetch()\n"
        + "{'configured':"
        + expr
        + ",'checked':checked}"
    )
    checks = rules("checked") + [
        {"line": 2, "op": "eq", "left": "configured", "expected": "abc"}
    ]
    assert "同名输入回显" in inspect_program(p, checks, ["sample"])[0]
    obs = observation(
        {"configured": "abc", "checked": 7}, [(3, "Config.__init__"), (5, "fetch")]
    )
    assert witness(p, checks, ["sample"], obs)


def test_distinct_transformed_field_and_unspecified_field_are_not_echoes():
    p = "import sample\ncfg=sample.create(tp='ABC')\n{'formatted':cfg.tp,'value':cfg.value}"
    checks = rules("value") + [
        {"line": 2, "op": "eq", "left": "formatted", "expected": "abc"}
    ]
    assert not inspect_program(p, checks, ["sample"])
    obs = observation({"formatted": "abc", "value": 7}, [(2, "create")])
    assert not witness(p, checks, ["sample"], obs)
