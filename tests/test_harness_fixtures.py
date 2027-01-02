"""Inputs may only be lifted intact from a single public document."""

import ast

import pytest

from yanzhen.acceptanything.harness_fixtures import catalog


def test_callback_and_class_use_only_needed_imports():
    # The module is intentionally absent. Admission must never import it.
    rows = catalog(
        [
            "from nonexistent_example.api import Component as Base, unused\nfrom typing import Any\nimport os",
            """class Increment(Base):
    async def invoke(self, inputs: dict, session: Any):
        current = inputs.get("count", 0)
        session.update_global_state({"result": current + 1})
        return {"count": current + 1}

instance=Increment()
print('never replay this')
""",
            "def on_event(event):\n    return event.get('status')",
        ],
        ["nonexistent_example.api"],
    )
    assert [q["name"] for q in rows] == ["Increment", "on_event"]
    code = rows[0]["code"]
    assert code == ast.unparse(ast.parse(code))
    assert "import Component as Base" in code and "from typing import Any" in code
    assert (
        "unused" not in code and "never replay" not in code and "import os" not in code
    )
    assert [type(n) for n in ast.parse(code).body] == [
        ast.ImportFrom,
        ast.ImportFrom,
        ast.ClassDef,
    ]
    assert "import" not in rows[1]["code"]
    assert not catalog([code], ["other"])


def test_repeated_identical_definition_merged_conflicts_excluded():
    a = "def get_label(event):\n    return event['name']"
    assert len(catalog([a, a + " # same"], [])) == 1
    assert catalog([a, a.replace("name", "label")], []) == []
    assert catalog([a, "get_label = None"], []) == []
    source = "class Handler(Base):\n    def invoke(self, value): return value"
    assert not catalog(
        [source, "from example.one import Base", "from example.two import Base"],
        ["example"],
    )


@pytest.mark.parametrize(
    "code",
    [
        "def helper(x): return missing",
        "from outside import Base\nclass Helper(Base):\n def run(self): return 1",
        "def test(x): import time; return x",
        "def test(x): return open(x)",
        "def helper(x): return x.write_text('changed')",
        "def test(x): return x.request('https://somewhere.invalid')",
        "def test(x): return x.connect()",
        "def test(x): return x.system('cmd')",
        "def test(x): return x.__class__",
        "def test(x): return x._callbacks()",
        "def test(x): return getattr(x,'attr')",
        "def test(x): return x.environ.get('VALUE')",
        "def test(x): return __import__('something')",
        "def test(a=print('side effect')): return a",
        "def test(a: print('side effect')): return a",
        "class Test(print('side effect').Parent):\n def invoke(self): return 1",
        "class Test:\n print('side effect')\n def invoke(self): return 1",
        "class Test:\n config = print('side effect')\n def invoke(self): return 1",
        "class Test:\n @classmethod\n def invoke(cls): return 1",
        "@decorator(1)\ndef helper(): return 1",
        "def helper(value):\n def inner():return 1\n return value",
        "def helper(value): return ...",
        "def helper(x): global state; state=x",
        "def helper(x): print('secret', file=x)",
        "def helper(x): return eval(x)",
        "def broken",
    ],
)
def test_ineligible_or_unbound_inputs_excluded(code):
    assert catalog([code], ["example"]) == []


def test_multiple_classes_are_independent():
    inputs = [
        "class Callback:\n def __init__(self): self.events=[]\n def __call__(self, e): self.events.append(e)",
        "class Fake:\n def read(self): return missing",
        "async def report(values): return sum(values)",
    ]
    assert [row["name"] for row in catalog(inputs, [])] == ["Callback", "report"]


def test_offline_single_definition_uses_named_public_type_only():
    rows = catalog(
        [
            "from typing import Any, List",
            "from example import Component",
            "class Log(Component):\n def __init__(self): super().__init__()\n async def run(self, x:Any): return x.get('value')",
        ],
        ["example"],
    )
    assert len(rows) == 1
    assert "from typing import Any" in rows[0]["code"]
    assert "List" not in rows[0]["code"]


@pytest.mark.parametrize(
    "source",
    [
        "def helper(client, url): return client.get(url)",
        "def helper(session, url): return session.get(url)",
        "def helper(x): return x.replace('tmp')",
        "def helper(value,options): print(value,**options)",
        "def helper(x): pass",
        "def helper(x): return x.environb",
        "def helper(x): return x.__dict__",
    ],
)
def test_unsupported_callbacks_stay_out(source):
    assert not catalog([source], [])
