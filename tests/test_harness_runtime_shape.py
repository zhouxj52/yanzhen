"""Synthetic temporary guest fixture. No test project, model or container."""

import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_tools as tools
from yanzhen.verifyagent import source_runner

FIXTURE = """
import os
import asyncio

class RefusalError(Exception): pass
class ConfigurationError(Exception): pass
def setup():
    raise ConfigurationError("configuration missing")

class Result:
    def __init__(self):
        self.result = {"state": "never disclose", "items": [{"quantity": 11}], "password": "never disclose password"}
        self._private = "internal"
    @property
    def bad(self):
        open("getter-ran","w").close()
        raise TypeError("getter")
    def __repr__(self):
        open("repr-ran","w").close()
        raise RuntimeError("repr")

def run():
    return Result()

def mapping():
    return {"result": {"state": "private"}, "private".upper(): "not a field"}

def across():
    import payload
    return payload.Data()

def dangerous():
    import payload
    return payload.Odd()

def misleading():
    try:
        raise TypeError()
    except TypeError:
        raise ValueError("not direct")

def helper():
    raise ValueError("not from the requested operation")

def reject():
    raise RefusalError("this request is invalid")

def callback(fn):
    fn()

def indirect():
    helper()

def runtime():
    raise RuntimeError("not a business exception")

class Store:
    status = "empty"
    def add(self, n):
        if n < 0:
            raise ValueError("invalid count")
        return n

async def later():
    await asyncio.sleep(0)
    raise ValueError("invalid count")
"""


@pytest.fixture
def probe(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text(FIXTURE)
    (root / "payload.py").write_text("""
class Data:
    __slots__=("output",)
    def __init__(self):
        self.output={"nested":{"value":True}}

class Odd:
    @property
    def __dict__(self):
        open("dict-getter-ran","w").close()
        raise RuntimeError("getter")
""")
    monkeypatch.setattr(
        source_runner, "removable_container", lambda: nullcontext("test")
    )

    def execute(body, mode="journey"):
        code = "import sample\n" + body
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

    return execute


@pytest.mark.parametrize(
    "expr,exc",
    [
        ("x.unknown", "AttributeError"),
        ("x['state']", "TypeError"),
        ("x.result['missing']", "KeyError"),
    ],
)
def test_only_failed_object_fields(probe, tmp_path, expr, exc):
    result, raw = probe(f'other=sample.mapping()\nx=sample.run()\n{{"status":{expr}}}')
    assert raw["error"] == exc
    hint = raw["usage_shape"]
    assert (hint["output"], hint["root"], hint["line"], hint["column"]) == (
        "status",
        "x",
        4,
        10,
    )
    assert hint["shape"] == {
        "kind": "object",
        "fields": {
            "result": {
                "kind": "mapping",
                "fields": {
                    "state": {"kind": "str"},
                    "items": {
                        "kind": "list",
                        "items": {
                            "kind": "mapping",
                            "fields": {"quantity": {"kind": "int"}},
                        },
                    },
                },
            }
        },
    }
    assert "other" not in str(hint) and "never disclose" not in str(hint)
    assert not (tmp_path / "work" / "getter-ran").exists()
    assert not (tmp_path / "work" / "repr-ran").exists()
    assert result["usage_shape"] == hint and "value" not in result


def test_direct_exception(probe):
    result, raw = probe('s=sample.Store()\ns.add(-1)\n{"status":s.status}')
    e = raw["journal"]["events"][-1]
    assert e["direct"] and e["kind"] == "call"
    operation = raw["operation_error"]
    assert operation["function"] == "Store.add" and operation["type"] == "ValueError"
    assert operation["file"] == "sample.py"
    assert operation["line"] == 3 and operation["column"] == 0
    assert operation["end_column"] == 9 and operation["end_line"] == 3
    assert operation["seq"] == e["seq"] and operation["prior_complete"]
    assert (
        FIXTURE.splitlines()[operation["raised"] - 1]
        .strip()
        .startswith("raise ValueError")
    )
    assert result["operation_error"] == operation
    assert result["error"] == "ValueError" and "value" not in result


@pytest.mark.parametrize(
    "op,name",
    [("sample.reject()", "RefusalError"), ("await sample.later()", "ValueError")],
)
def test_rejection_kind(probe, op, name):
    result, raw = probe(op + '\n{"status":1}')
    assert raw["operation_error"]["type"] == name
    assert result["operation_error"] == raw["operation_error"]


@pytest.mark.parametrize(
    "body",
    [
        'sample.misleading()\n{"ok":True}',
        'sample.runtime()\n{"ok":True}',
        'sample.indirect()\n{"ok":True}',
        'sample.callback(sample.helper)\n{"ok":True}',
        'sample.reject()\nx=sample.run()\n{"x":x.result}',
        'x=sample.run()\n{"ok":sample.reject()}',
        'sample.run()\nx={"unrelated":1}\n{"status":x["wrong"]}',
        'sample.run()\nx=__import__("os").environ\n{"status":x.invalid}',
    ],
)
def test_no_signal_for_other_failures(probe, body):
    result, raw = probe(body)
    assert "error" in result
    for item in (result, raw):
        assert "operation_error" not in item and "usage_shape" not in item


@pytest.mark.parametrize("mode", ["value", "observe", "transcript"])
def test_non_journey_unchanged(probe, mode):
    result, raw = probe('x=sample.run()\n{"status":x.unknown}', mode)
    assert "usage_shape" not in raw and "usage_shape" not in result


def test_cross_module_slot(probe):
    result, _ = probe('x=sample.across()\n{"status":x.bad}')
    shape = result["usage_shape"]["shape"]
    assert shape["fields"]["output"]["fields"]["nested"]["fields"]["value"] == {
        "kind": "bool"
    }


def test_no_custom_dict_getter(probe, tmp_path):
    result, _ = probe('x=sample.dangerous()\n{"status":x.bad}')
    assert "usage_shape" not in result
    assert not (tmp_path / "work" / "dict-getter-ran").exists()


def test_no_dynamic_mapping_keys(probe):
    result, _ = probe('x=sample.mapping()\n{"status":x.bad}')
    assert set(result["usage_shape"]["shape"]["fields"]) == {"result"}


def test_host_discards_mismatched_operation(probe):
    code = 's=sample.Store()\ns.add(-1)\n{"status":s.status}'
    _, raw = probe(code)
    raw["operation_error"]["line"] = 1
    assert not tools._journey_error(raw, "import sample\n" + code, raw)


def test_host_discards_literals_in_usage(probe):
    code = 'x=sample.mapping()\n{"status":x.bad}'
    _, raw = probe(code)
    raw["usage_shape"]["shape"]["value"] = "not allowed"
    assert not tools._journey_error(raw, "import sample\n" + code, raw)


def test_platform_filters_project_setup_error(probe):
    result, _ = probe('sample.setup()\n{"ok":True}')
    assert result["error"] == "ConfigurationError"
    assert "operation_error" not in result
