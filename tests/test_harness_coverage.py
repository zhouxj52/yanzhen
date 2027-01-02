import asyncio
import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import harness_coverage as coverage
from yanzhen.acceptanything import harness_tools as tools


def sample(root, examples):
    (root / "sample").mkdir(exist_ok=True)
    (root / "sample" / "__init__.py").write_text("")
    body = "\n".join(f"```python\n{code}\n```" for code in examples)
    (root / "README.md").write_text(body)
    docs = {"README.md": body}
    items = tools.examples(docs)
    rows, queue = coverage.plan(root, docs, items)
    return SimpleNamespace(
        inventory=rows,
        queue=queue,
        groups=coverage.topics(rows),
        examples=items,
        ledger=dict(
            overview=dict(example_count=len(items)),
            plans=[],
            rounds=[],
            trials=[],
            steps=[],
        ),
    )


def test_all_examples(tmp_path):
    c = sample(tmp_path, [f"import sample\nprint(sample.add({i}))" for i in range(810)])
    coverage.freeze(c)
    assert len(c.inventory) == len(c.ledger["plans"]) == 810
    assert all(x["expected"] is None for x in c.queue)


def test_linked_fragments_and_truth(tmp_path):
    c = sample(
        tmp_path,
        [
            "from sample import create\nx=create()",
            "import sample\nassert sample.check(x) == 2",
            "import sample\nsample.use(y)",
            "import sample\nsample.open('https://example.com')",
        ],
    )
    (check,) = [s for s in c.queue if s["expected"]]
    assert check["expected"] == "2" and "x = create()" in check["program"]
    assert any(r.get("context") == [2] for r in c.inventory)
    assert any(r.get("missing") == ["y"] for r in c.inventory)
    assert any(r["reason"] == "external" for r in c.inventory)
    assert tools.result(check, {"value": True}) == "difference"


def test_async_and_duplicate(tmp_path):
    c = sample(
        tmp_path,
        [
            "import sample\nawait sample.run()",
            "import sample\nawait sample.run() # again",
        ],
    )
    coverage.freeze(c)
    assert len(c.queue) == 1 and c.inventory[1]["reason"] == "duplicate"
    with pytest.raises(ValueError):
        coverage.validate(c, c.queue[0])
    assert coverage.missing("async def f(x):\n return await x(missing)") == ["missing"]


def test_unresolved_does_not_block_another_topic(tmp_path):
    c = sample(
        tmp_path,
        ["from sample.a import inc\ninc(0)", "from sample.b import dec\ndec(1)"],
    )
    c.ledger.update(priority=["sample.b"])
    coverage.freeze(c)

    async def trial(spec, origin):
        c.ledger["trials"].append(
            dict(
                case=spec,
                observed={"error": "TypeError"},
                origin=origin,
                state="unresolved",
            )
        )
        await asyncio.sleep(0)

    async def reason(phase, goal):
        c.ledger["rounds"].append(dict(phase=phase, goal=goal))

    c.trial, c.reason = trial, reason
    asyncio.run(coverage.execute(c))
    assert [r["topic"] for r in c.ledger["rounds"] if r["kind"] == "explore"] == [
        "sample.b",
        "sample.a",
    ]
    assert len(c.ledger["rounds"]) == 4
    verifier = runpy.run_path(
        str(
            Path(__file__).parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )
    policy = dict(cases=c.ledger["plans"], image="i", strategy="full")
    verifier["verify_worklist"](c.ledger, policy)
    c.ledger["rounds"].pop(0)
    with pytest.raises((ValueError, RuntimeError, AssertionError, SystemExit)):
        verifier["verify_worklist"](c.ledger, policy)


def test_signal_is_not_an_import_or_an_opaque_object():
    spec = {"expected": None}
    data = {"source_modules": 1, "value": "fake", "calls": []}
    assert coverage.qualify(spec, data)["error"] == "MissingCall"
    data["calls"] = [{"function": "example.py:1:step", "caller": 2}]
    assert coverage.qualify(spec, dict(data, structural=True))["error"] == "ObjectView"
    assert coverage.qualify(spec, dict(data, value=None))["error"] == "NoReadout"
    assert coverage.qualify(spec, dict(data, value=False))["value"] is False


def test_no_self_generated_exception(tmp_path):
    c = sample(tmp_path, ["import sample\nsample.session()"])
    c.active = {"paths": {"README.md"}}
    spec = dict(
        c.queue[0],
        program="import sample\nclass Double:\n def invoke(self): raise RuntimeError('fake')\nsample.session()\nDouble().invoke()",
    )
    with pytest.raises(ValueError, match="异常"):
        coverage.validate(c, spec)


def test_context_keeps_mutations_and_excludes_stale_construction(tmp_path):
    c = sample(
        tmp_path,
        [
            "from sample import Object\norphan = Object(unknown)",
            "from sample import Container\nbox=Container()",
            "item=Object('key')\nbox.register(item)",
            "item.configure('value')",
            "from sample import read\nassert read(box) == 'value'",
        ],
    )
    (spec,) = [s for s in c.queue if s["expected"]]
    assert "orphan" not in spec["program"]
    assert "item.configure('value')" in spec["program"]
    assert "box.register(item)" in spec["program"]
    assert not coverage.missing(spec["program"])


def test_never_uses_later_or_overwritten_context(tmp_path):
    c = sample(
        tmp_path,
        [
            "from sample import Object\nx=Object(1)\nx.configure(5)",
            "x=Object(2)",
            "import sample\nassert sample.read(x) == 2",
            "x.configure(11)",
        ],
    )
    (spec,) = [s for s in c.queue if s["expected"]]
    assert "Object(2)" in spec["program"]
    assert "configure" not in spec["program"]
    assert "Object(1)" not in spec["program"]
