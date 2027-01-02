"""Run synthetic readouts in the isolated local fixture process only."""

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
from external import Data
class Payload(Data):
    result:dict

async def read():
    return Payload(dict(zip(["output","unknown_key"],["private_value","private_secret"])))

class Failure:
    def __init__(self):
        self.result={"output":"private_value"}
    def get(self, key):
        raise AttributeError("'Failure' object has no attribute 'get'")

class Descriptor:
    def __init__(self):
        self.result={"output":"private_value"}
    @property
    def get(self):
        raise AttributeError("'Descriptor' object has no attribute 'get'")

class Plain:
    def __init__(self):
        self.response={"output":"private_value"}

class FalseOrigin(Data):
    result:dict
    def __getattr__(self,name):
        raise AttributeError("get", name="get", obj=self.result)
"""

BASE = """
class Data:
    def __init__(self,result):
        self.result=result
        self.external="private"
    def __getattr__(self,name):
        with open("lookup", "a") as f:
            f.write(name+"\\n")
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")
"""


@pytest.fixture
def synthetic(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    vendor = root.parent / "vendor"
    vendor.mkdir()
    (vendor / "external.py").write_text(BASE)
    (root / "sample.py").write_text(SAMPLE)
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("dummy")
    )
    work = root.parent / "guest"
    driver = (
        tools.DRIVER.replace("/tmp/project", str(root))
        .replace("/opt/vendor", str(vendor))
        .replace("/tmp/work", str(work))
    )

    def run(expr, operation="await sample.read()", mode="journey"):
        code = f'import sample\nresult = {operation}\n{{"value": {expr}}}'
        raw = subprocess.check_output(
            [sys.executable, "-I", "-B", "-c", driver, code, mode],
            stderr=subprocess.PIPE,
        )
        monkeypatch.setattr(
            tools,
            "docker",
            lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=raw),
        )
        return (
            tools.observe(root, "sha256:" + "0" * 64, code, mode),
            json.loads(raw),
            code,
        )

    return run


@pytest.mark.parametrize("expr", ["result.get('output')", "result.output"])
def test_nested_dynamic_field_uses_only_literal_query(synthetic, expr, tmp_path):
    obs, raw, _ = synthetic(expr)
    assert obs["error"] == "AttributeError"
    hint = obs["usage_shape"]
    assert hint == raw["usage_shape"]
    assert hint.get("missing_get") == ("output" if ".get" in expr else None)
    assert (hint["line"], hint["column"], hint["output"], hint["root"]) == (
        3,
        10,
        "value",
        "result",
    )
    assert hint["shape"] == {
        "kind": "object",
        "fields": {
            "result": {"kind": "mapping", "fields": {"output": {"kind": "str"}}}
        },
    }
    assert "value" not in obs and "operation_error" not in obs
    assert "private" not in str(hint) and "unknown_key" not in str(hint)
    lookups = (tmp_path / "guest" / "lookup").read_text().splitlines()
    assert lookups.count("get" if ".get" in expr else "output") == 1


@pytest.mark.parametrize(
    "expr",
    [
        "result.get('output', None)",
        "result.get('output',default=1)",
        "result.get(**{'key':'output'})",
        "result.get(*['output'])",
        "result.get('out'+'put')",
        "result.get(result.unknown)",
        "result.get(key='output')",
        "result.get(1)",
        "result.get('secret')",
        "result.get('_hidden')",
        "result.get()",
        "result.get('output').strip()",
        "result.get('output') or 0",
        "result.get",
        "str(result.get('output'))",
    ],
)
def test_missing_get_does_not_relax_other_calls(synthetic, expr):
    obs, raw, _ = synthetic(expr)
    assert all("usage_shape" not in row for row in (obs, raw))


@pytest.mark.parametrize(
    "operation",
    ["sample.Descriptor()", "sample.Failure()", "sample.FalseOrigin({'output':42})"],
)
def test_error_from_inside_method_or_descriptor_is_not_absence(synthetic, operation):
    obs, raw, _ = synthetic("result.get('output')", operation)
    assert obs["error"] == "AttributeError"
    assert "usage_shape" not in obs and "usage_shape" not in raw


@pytest.mark.parametrize("channel", ["value", "observe", "transcript"])
def test_no_hint_on_older_modes(synthetic, channel):
    obs, raw, _ = synthetic("result.get('output')", "sample.Plain()", channel)
    assert all("usage_shape" not in row for row in (obs, raw))


def test_host_cross_checks_lookup_and_origin(synthetic):
    obs, raw, code = synthetic("result.get('output')", "sample.Plain()")
    assert obs["usage_shape"]["missing_get"] == "output"
    for key, change in [
        ("error", "KeyError"),
        ("detail", "'Plain' object has no attribute 'read'"),
    ]:
        assert not tools._journey_error(dict(raw, **{key: change}), code, raw)
    for key, change in [
        ("missing_get", "bad"),
        ("line", 2),
        ("column", 9),
        ("output", "bad"),
        ("root", "wrong"),
    ]:
        altered = copy.deepcopy(raw)
        altered["usage_shape"][key] = change
        assert not tools._journey_error(altered, code, raw)
    for expression in (
        "result.get('output', None)",
        "result.foo('output')",
        "result.get('other')",
        "result.get('output').x",
        "result.data.get('output')",
    ):
        assert not tools._journey_error(
            raw, code.replace("result.get('output')", expression), raw
        )
    altered = copy.deepcopy(raw)
    del altered["usage_shape"]["missing_get"]
    assert not tools._journey_error(altered, code, raw)
    altered = copy.deepcopy(raw)
    altered["journal"]["events"][-1]["direct"] = False
    assert not tools._journey_error(raw, code, altered)


def test_framework_storage_and_missing_lookups_without_values(tmp_path, monkeypatch):
    pytest.importorskip("pydantic")
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text("""
from pydantic import BaseModel
class Response(BaseModel):
    data:dict
async def read():
    return Response(data={"output":"private","password":"private"})
""")
    code = """import sample
result=await sample.read()
{'output':result.get('output')}"""
    driver = tools.DRIVER.replace("/tmp/project", str(root)).replace(
        "/tmp/work", str(root.parent / "guest")
    )
    raw = subprocess.check_output(
        [sys.executable, "-I", "-B", "-c", driver, code, "journey"],
        stderr=subprocess.PIPE,
    )
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("dummy")
    )
    monkeypatch.setattr(
        tools, "docker", lambda *a, **kw: SimpleNamespace(returncode=0, stdout=raw)
    )
    obs = tools.observe(root, "sha256:" + "0" * 64, code, "journey")
    assert obs["error"] == "AttributeError"
    assert obs["usage_shape"]["shape"]["fields"] == {
        "data": {"kind": "mapping", "fields": {"output": {"kind": "str"}}}
    }
    assert "private" not in str(obs)
