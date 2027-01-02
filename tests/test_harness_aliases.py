"""Cross-check readout identity, input echo and mutations via local containers."""

import json
import subprocess
import sys

import pytest

from yanzhen.acceptanything import harness_proof as proof
from yanzhen.acceptanything import harness_tools as tools
from yanzhen.acceptanything.harness_witness import inspect_program

PACKAGES = ["sample"]
CHECK = [{"line": 1, "left": "actual", "op": "eq", "expected": "alice"}]


@pytest.mark.parametrize(
    "argument",
    [
        "{'owner':'alice'}",
        "payload",
        "data=payload",
        "data={'request': payload}",
        "[payload]",
        "dict(owner=value)",
        "**payload",
        "*[payload]",
        "data=dict(**payload)",
        "payload, metadata={'owner': 'different'}",
    ],
)
@pytest.mark.parametrize(
    "lookup,extra",
    [
        ("row['owner']", {}),
        ("row.data['owner']", {}),
        ("row", {"field": "owner", "format": "json"}),
    ],
)
def test_echo_of_explicit_field_is_not_a_default(argument, lookup, extra):
    code = (
        "import sample\nvalue='alice'\npayload={'owner':value}\n"
        f"row = sample.create({argument})\n{{'actual':{lookup}}}"
    )
    errors = inspect_program(code, [CHECK[0] | extra], PACKAGES)
    assert errors and "同名输入回显" in errors[0]


@pytest.mark.parametrize(
    "arg", ["{'owner':'ALICE'}", "data={'name':'alice'}", "", "**{'name':'alice'}"]
)
def test_transformed_or_unspecified_field_is_allowed(arg):
    code = f"import sample\nrow=sample.create({arg})\n{{'actual':row.owner}}"
    assert not inspect_program(code, CHECK, PACKAGES)


@pytest.mark.parametrize(
    "right, same",
    [
        ("row['id']", True),
        ("row.id", True),
        ("alias.get('id')", True),
        ("alias['other']", False),
        ("sample.read()['id']", False),
    ],
)
def test_json_selector_identity(right, same):
    code = (
        "import sample\nrow=sample.read()\nalias=row\n"
        + f"{{'raw':row, 'right':{right}}}"
    )
    checks = [
        {
            "left": "raw",
            "op": "eq",
            "right": "right",
            "line": 1,
            "format": "json",
            "field": "id",
        },
        {"left": "right", "op": "prefix", "expected": "id_", "line": 2},
    ]
    errors = inspect_program(code, checks, PACKAGES)
    if same:
        assert errors and "同一读数" in errors[0]
    else:
        assert not errors


@pytest.mark.parametrize(
    "expr", ["box[0]", "box.get('item')", "box['item']", "box[-1]"]
)
def test_local_container_is_not_a_new_business_read(expr):
    code = "import sample\nrow=sample.read()\nbox=[row]\nbox.clear()\nbox.append({'owner':'alice'})\n"
    if "item" in expr:
        code = "import sample\nrow=sample.read()\nbox={'item':row}\nbox.update(item={'owner':'alice'})\n"
    assert inspect_program(code + f"{{'actual':{expr}['owner']}}", CHECK, PACKAGES)


@pytest.mark.parametrize(
    "operation",
    [
        "cache=[row]\ncache[0].update(owner='alice')",
        "cache=(row,)\ncache[-1].update(owner='alice')",
        "cache={'item':row}\ncache.get('item').update(owner='alice')",
        "cache={'item':[row]}\nalias=cache['item'][0]\nalias.update(owner='alice')",
        "cache=dict(item=row)\nalias,=(cache['item'],)\nalias.update(owner='alice')",
        "cache=[row.update]\ncache[0](owner='alice')",
        "cache={'item':row}\nf=cache['item'].update\nf(owner='alice')",
    ],
)
@pytest.mark.parametrize("project_method", [True, False])
def test_container_mutation_needs_actual_project_method(
    tmp_path, operation, project_method
):
    # Run a tiny synthetic module through the real local journal driver.
    root = tmp_path.resolve() / "project"
    root.mkdir()
    (root / "sample.py").write_text(
        "class Row(dict):\n"
        "    def update(self, **values):\n"
        "        super().update(**values)\n"
        "def read():\n"
        + (
            "    return Row(owner='bob')\n"
            if project_method
            else "    return dict(owner='bob')\n"
        )
    )
    code = (
        "import sample\nrow=sample.read()\n" + operation + "\n{'actual':row['owner']}"
    )
    guest = tools.DRIVER.replace("/tmp/", str(tmp_path.resolve()) + "/")
    raw = subprocess.check_output([sys.executable, "-I", "-c", guest, code, "journey"])
    observed = json.loads(raw)
    assert observed["value"] == {"actual": "alice"}
    result = proof.assess(
        {"program": code, "checks": CHECK}, observed, {"packages": PACKAGES}
    )
    if project_method:
        assert result["verdict"] == "pass", result
    else:
        assert result["verdict"] == "blocked", result
        assert "非项目方法修改" in result["reasons"][0]


@pytest.mark.parametrize(
    "setup",
    [
        "cache=[]\ncache.append(row)\ncache[0].update(owner='alice')",
        "cache=list()\ncache.append(row)\ncache[0].update(owner='alice')",
        "cache=[{}]\nother=cache\nother.insert(0,row)\ncache[0].update(owner='alice')",
        "cache={}\nother=cache.update\nother(new=row)\ncache['new'].update(owner='alice')",
        "cache=[{}]\ncache.extend([row])\ncache[-1].update(owner='alice')",
    ],
)
def test_modified_local_carrier_cannot_hide_a_write(setup):
    code = "import sample\nrow=sample.read()\n" + setup + "\n{'actual':row['owner']}"
    assert inspect_program(code, CHECK, PACKAGES)


def test_omitted_nested_default_is_allowed():
    code = "import sample\nrow=sample.create(data={'name':'alice'})\n{'actual':row.data.owner}"
    assert not inspect_program(code, CHECK, PACKAGES)
