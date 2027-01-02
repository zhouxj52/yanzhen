"""Field-presence receipts from temporary, isolated synthetic Python fixtures."""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_tools as tools
from yanzhen.verifyagent import source_runner

SAMPLE = """
import asyncio
def record(action):
    with open("log","a") as log:
        log.write(action+"\\n")

def fetch():
    record("fetch")
    return {"null": None, "false": False, "zero":0, "empty":"", "nested":{"real":None}, "hidden":"sensitive"}

async def read():
    await asyncio.sleep(0)
    return fetch()

class Container:
    @property
    def data(self):
        record("getter")
        return fetch()

class Custom:
    def get(self, key):
        record("custom")
        return None

class Subclass(dict):
    def get(self, key):
        record("subclass")
        return "ordinary"

class Original(dict):
    pass

class Foreign:
    @property
    def get(self):
        record("prop")
        return {}.get

class Error:
    def get(self, key):
        raise ValueError("failed")

class EqualKey:
    def __hash__(self):
        return hash("missing")
    def __eq__(self,other):
        record("compare")
        return False

def keyed():
    return {EqualKey(): 1}

def accept(x):
    record("accepted" if x is None else "changed")
    return 42

def failure():
    raise RuntimeError("independent error")
"""


@pytest.fixture
def probe(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text(SAMPLE)
    work = root.parent / "guest"
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("dummy")
    )
    driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
        "/tmp/work", str(work)
    )

    def run(body, mode="journey"):
        code = "import sample\n" + body
        raw = subprocess.check_output(
            [sys.executable, "-I", "-B", "-c", driver, code, mode],
            stderr=subprocess.PIPE,
        )
        monkeypatch.setattr(
            tools,
            "docker",
            lambda *args, **kw: SimpleNamespace(returncode=0, stdout=raw),
        )
        result = tools.observe(root, "sha256:" + "0" * 64, code, mode)
        logs = (
            (work / "log").read_text().splitlines() if (work / "log").exists() else []
        )
        return result, json.loads(raw), code, logs

    return run


def segments(records, code):
    return [
        ast.get_source_segment(
            code,
            ast.Name(
                lineno=x["line"],
                col_offset=x["column"],
                end_lineno=x["end_line"],
                end_col_offset=x["end_column"],
            ),
        )
        for x in records
    ]


@pytest.mark.parametrize("mode", ["journey", "loop-journey"])
def test_await_nested_attribute_and_dictionary(probe, mode):
    obs, raw, code, logs = probe(
        """original=await sample.read()
box=sample.Container()
result=box.data.get('nested')
{'数量': result.get('missing'), 'other': original.get('zero')}""",
        mode,
    )
    assert obs["error"] == "MissingReadout"
    assert "value" not in obs and "usage_shape" not in obs
    assert obs["missing_readouts"] == raw["missing_readouts"]
    assert segments(obs["missing_readouts"], code) == ["result.get('missing')"]
    assert segments(obs["present_readouts"], code) == [
        "box.data.get('nested')",
        "original.get('zero')",
    ]
    assert logs == ["fetch", "getter", "fetch"]
    assert "sensitive" not in str(raw) and "hidden" not in str(raw)
    assert obs["missing_readouts"][0]["output"] == "数量"
    assert obs["journal"]["complete"]


def test_null_and_false_like_are_observations(probe):
    obs, _, code, _ = probe("""x=sample.fetch()
{'a':x.get('null'),'b':x.get('false'),'c':x.get('zero'),'d':x.get('empty'),'n':x.get('nested').get('real')}""")
    assert obs["value"] == {"a": None, "b": False, "c": 0, "d": "", "n": None}
    assert "error" not in obs and "missing_readouts" not in obs
    assert len(obs["present_readouts"]) == 6
    assert segments(obs["present_readouts"], code)[-1] == "x.get('nested').get('real')"


@pytest.mark.parametrize(
    "body",
    [
        "r=sample.fetch().get('missing')\ny=r\n{'a':y}",
        "r=sample.fetch()\ny=r.get('missing')\n{'a':y.get('x')}",
        "r=sample.fetch()\n{'a':r.get('missing')['field']}",
        "r=sample.fetch()\n{'a':r.get('missing').field}",
        "r=sample.fetch()\n{'a':len(r.get('missing'))}",
        "r=sample.fetch()\n{'a':r.get('missing').get('other')}",
        "r=sample.fetch()\n{'a':r['nested'].get('missing')}",
        "r=sample.fetch()\n{'a':r.get('nested').get('missing')}",
        "r=sample.fetch()\n{'a':(r.get('missing'),)}",
        "r={'wrapped':sample.fetch().get('missing')}\n{'a':r['wrapped']}",
        "r=sample.fetch()\n{'a':r.get(\n 'missing'\n)}",
        "r=sample.fetch()\n{'a':(await sample.read()).get('missing')}",
    ],
)
def test_missing_reaching_outputs(probe, body):
    obs, _, _, _ = probe(body)
    assert obs["error"] == "MissingReadout"
    assert (
        len(obs["missing_readouts"]) == 1
        and obs["missing_readouts"][0]["output"] == "a"
    )
    assert "value" not in obs


def test_multiple_outputs_alias_one_lookup(probe):
    # CPython can compare a colliding key twice in one lookup. Compare to an
    # uninstrumented lookup on the very same dict, in this process.
    obs, _, _, logs = probe(
        "x=sample.keyed()\nx.get('missing')\nsample.record('break')\na=x.get('missing')\n{'first':a,'second':a}"
    )
    split = logs.index("break")
    assert split > 0 and logs[:split] == logs[split + 1 :]
    assert [e["output"] for e in obs["missing_readouts"]] == ["first", "second"]


@pytest.mark.parametrize(
    "cls,expected,logs",
    [
        ("Custom", None, ["custom"]),
        ("Subclass", "ordinary", ["subclass"]),
        ("Original", None, []),
        ("Foreign", None, ["prop"]),
    ],
)
def test_non_builtin_receiver_is_untouched(probe, cls, expected, logs):
    obs, _, _, got = probe(f"r=sample.{cls}()\n{{'a':r.get('missing')}}")
    assert got == logs
    assert obs["value"] == {"a": expected}
    assert "missing_readouts" not in obs and "present_readouts" not in obs
    if cls in ("Custom", "Subclass"):
        assert any(
            e.get("direct") and e.get("function", "").endswith(cls + ".get")
            for e in obs["journal"]["events"]
        )


@pytest.mark.parametrize(
    "body,expected",
    [
        ("r=sample.fetch()\nunused=r.get('missing')\n{'v':r['zero']}", 0),
        ("r=sample.fetch()\na=r.get('missing')\na=r.get('zero')\n{'v':a}", 0),
        ("r=sample.fetch()\n{'v':r.get('missing',1)}", 1),
        ("r=sample.fetch()\nkey='missing'\n{'v':r.get(key)}", None),
        ("r=sample.fetch()\n{'v':sample.accept(r.get('missing'))}", 42),
        (
            "r=sample.fetch()\nx={'first':r.get('missing'),'second':r.get('zero')}\n{'v':x['second']}",
            0,
        ),
    ],
)
def test_unobserved_get_does_not_block_business_operations(probe, body, expected):
    obs, _, _, logs = probe(body)
    assert obs["value"] == {"v": expected} and "error" not in obs
    assert "missing_readouts" not in obs
    assert "changed" not in logs


@pytest.mark.parametrize("mode", ["value", "observe"])
def test_nonjourney_unchanged(probe, mode):
    obs, raw, _, _ = probe("r=sample.fetch()\n{'v':r.get('missing')}", mode)
    assert obs["value"] == {"v": None} and "missing_readouts" not in raw


def test_keep_separate_failure(probe):
    obs, _, _, _ = probe(
        "r=sample.fetch()\n{'a':r.get('missing'),'b':sample.failure()}"
    )
    assert (
        obs["error"] == "RuntimeError" and obs["missing_readouts"][0]["output"] == "a"
    )


def test_multi_call_same_line_provenance_and_tamper(probe):
    obs, raw, code, _ = probe(
        "r=sample.fetch()\n{'a':r.get('null'),'b':r.get('missing')}"
    )
    assert obs["error"] == "MissingReadout"
    for name, value in [
        ("column", 0),
        ("end_column", True),
        ("output", "a"),
        ("value", 1),
    ]:
        data = copy.deepcopy(raw)
        data["missing_readouts"][0][name] = value
        with pytest.raises(ValueError):
            tools._checked_readouts(data, code)
    bad = copy.deepcopy(raw)
    bad["value"] = {"a": None}
    with pytest.raises(ValueError):
        tools._checked_readouts(bad, code)
    bad = copy.deepcopy(raw)
    bad["present_readouts"].extend(bad["missing_readouts"])
    with pytest.raises(ValueError):
        tools._checked_readouts(bad, code)


def test_tuple_assignments_and_rebinding(probe):
    obs, _, _, _ = probe(
        "r=sample.fetch()\nleft, right=r.get('missing'),r.get('zero')\n{'selected':right}"
    )
    assert obs["value"] == {"selected": 0}
    assert obs["present_readouts"][0]["output"] == "selected"


def test_aliased_business_name_not_builtin(probe):
    obs, _, _, logs = probe(
        "from sample import accept as len\nr=sample.fetch()\n{'got':len(r.get('missing'))}"
    )
    assert obs["value"] == {"got": 42}
    assert "accepted" in logs


def test_native_missing_and_other_output_failure(probe):
    obs, _, _, _ = probe("r=sample.fetch()\n{'a':r.get('missing'),'b':r['bad']}")
    assert obs["error"] == "KeyError"
    assert obs["missing_readouts"][0]["output"] == "a"


def test_direct_get_method_failure_has_original_exception(probe):
    obs, _, _, _ = probe("r=sample.Error()\n{'a':r.get('missing')}")
    assert obs["error"] == "ValueError"
    assert "missing_readouts" not in obs


def test_old_observation_is_not_upgraded():
    old = {"value": {"a": None}}
    assert tools._checked_readouts(old, "{'a':r.get('k')}") == {}
    assert old == {"value": {"a": None}}


def test_linked_outputs_do_not_contradict_each_other(probe):
    _, raw, code, _ = probe("r=sample.fetch().get('missing')\n{'first':r,'second':r}")
    tampered = copy.deepcopy(raw)
    tampered["present_readouts"] = [tampered["missing_readouts"].pop()]
    with pytest.raises(ValueError):
        tools._checked_readouts(tampered, code)
    raw["missing_readouts"].pop()
    with pytest.raises(ValueError):
        tools._checked_readouts(raw, code)
