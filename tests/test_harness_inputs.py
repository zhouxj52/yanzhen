"""Document-defined inputs only run inside the disposable environment."""

import copy
import pytest

from yanzhen.acceptanything import harness_inputs as inputs
from yanzhen.acceptanything import harness_journeys as jobs
from yanzhen.acceptanything import harness_proof as proof
from yanzhen.acceptanything import harness_tools as tools

DOC = b"""Processing an event calls the handler and returns its output.
```python
def decorate(line):
    return line.upper()
```
"""


def page():
    return dict(
        packages=["sample"],
        id="abc",
        inputs=inputs.discover("spec.md", DOC, ["sample"], lambda s: True),
        sources=[{"quote": DOC.decode().splitlines()[0]}],
    )


def goal(expr="dispatch(decorate, 'plain')"):
    return dict(
        program="from sample import dispatch\nvalue=" + expr + "\n{'output':value}",
        title="事件处理",
        why="处理器接收原始事件",
        checks=[{"line": 1, "left": "output", "op": "eq", "expected": "PLAIN"}],
    )


def test_bind_only_referenced_components_and_validate_original():
    p = page()
    inputs.validate(p)
    assert p["inputs"][0]["refs"][0]["line"] == 3
    spec = jobs.design(goal(), p)
    assert list(spec["inputs"]) == ["decorate"]
    assert "inputs" not in jobs.design(goal("dispatch(None, 'plain')"), p)
    assert inputs.select(p, "from sample import decorate\ndecorate()") == {}
    forged = copy.deepcopy(p)
    forged["inputs"][0]["code"] += "\nprint(1)"
    with pytest.raises(ValueError):
        inputs.validate(forged)
    with pytest.raises(ValueError):
        jobs.design(goal("decorate('plain')"), p)
    assert not inputs.discover("spec.md", DOC, ["sample"], lambda s: False)
    assert inputs.available([*p["inputs"], dict(name="decorate", code="new")]) == {}


def test_missing_placeholder_never_passes():
    with pytest.raises(ValueError):
        jobs.design(goal("dispatch(unknown_input,'abc')"), page())
    assert (
        proof.assess(jobs.design(goal(), page()), {"error": "NameError"}, page())[
            "verdict"
        ]
        == "blocked"
    )


def test_guest_receives_separate_namespace(tmp_path, monkeypatch):
    import os

    if os.getenv("YZ_TEST_CACHE_GUEST") != "1":
        pytest.skip("Requires installed isolated runner")
    from yanzhen.verifyagent.source_runner import image_id

    (tmp_path / "sample.py").write_text(
        "def dispatch(fn, value):\n    return fn(value)\n"
    )
    from yanzhen.acceptanything.harness_snapshot import stage

    p = page()
    spec = jobs.design(goal(), p)
    image = image_id()
    with stage(tmp_path, image) as root:
        obs = tools.observe(root, image, spec["program"], "journey", spec["inputs"])
    assert obs["value"] == {"output": "PLAIN"}
    assert proof.assess(spec, obs, p)["verdict"] == "pass"
    assert all(
        "decorate" not in row["function"]
        for row in obs["journal"]["events"]
        if row["kind"] == "call"
    )
