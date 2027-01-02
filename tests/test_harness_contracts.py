import copy
import json
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from yanzhen.acceptanything import harness_contracts as contracts
from yanzhen.acceptanything import harness_coverage as coverage
from yanzhen.acceptanything import harness_tools as tools


@pytest.fixture(scope="module")
def audit():
    return runpy.run_path(
        str(
            Path(__file__).parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )


def project(root, body):
    (root / "sample").mkdir()
    (root / "sample/__init__.py").write_text("")
    (root / "guide.md").write_text(body)
    docs = {"guide.md": body}
    items = tools.examples(docs)
    items += list(contracts.supplements(docs, items))
    return coverage.plan(root, docs, items)


def test_transcript_outputs_and_physical_lines(tmp_path, audit):
    rows, cases = project(
        tmp_path,
        """# 批量入库
    ```pycon
    >>> import sample
    >>> count = sample.add(2)
    >>> count
    2
    >>> print(sample.report(count))
    rows
    2
    ```
""",
    )
    assert len(rows) == 1 and len(cases) == 2
    first, last = cases
    assert first["source"]["line"] == 6 and last["source"]["end"] == 9
    assert first["goal"]["section"]["quote"] == "# 批量入库"
    assert first["expected"] == "    2" and last["expected"] == "    rows\n    2"
    assert tools.result(first, {"value": 2}) == "difference"
    assert tools.result(first, {"value": "2"}) == "consistent"
    assert tools.result(last, {"value": "rows\n2"}) == "consistent"
    assert audit["matches_goal_v5"](last, dict(channel="transcript", value="rows\n2"))
    assert not audit["matches_goal_v5"](last, dict(channel="transcript", value="rows"))
    with pytest.raises(ValueError):
        audit["matches_goal_v5"](
            dict(last, expected="rows"), dict(channel="transcript", value="rows")
        )


def test_no_implicit_expectation(tmp_path):
    _, cases = project(
        tmp_path,
        """```python
>>> import sample
>>> sample.add(5)
```
```python
>>> import sample
>>> sample.tell()
<Thing object at 0xdeadbeef>
```
""",
    )
    assert len(cases) == 1 and cases[0]["expected"] is None


def test_fragment_preserves_setup_and_integer_oracle(tmp_path, audit):
    rows, cases = project(
        tmp_path,
        """```py
from sample import Ledger
x=Ledger()
```
```python
x.deposit(2)
print(f"余额 {x.balance}")  # 2
```
""",
    )
    a, b = cases
    assert b["goal"]["prerequisites"] == [2] and "deposit(2)" in b["program"]
    assert contracts.continuations(rows, cases) == {a["id"]: [b["id"]]}
    for v in (True, "2", 2, 2.0):
        data = dict(value=v, channel="value")
        assert (tools.result(b, data) == "consistent") == (type(v) is int)
        assert audit["matches_goal_v5"](b, data) == (type(v) is int)


def test_independent_side_effects_and_assertions(tmp_path):
    _, cases = project(
        tmp_path,
        """```python
import sample
assert sample.add(1) == True
assert sample.size() == 1
```
""",
    )
    a, b = cases
    assert "sample.add(1)" in b["program"] and "True" not in b["program"]
    assert tools.result(a, dict(value="True")) == "difference"


def witness(tmp_path, program, mode):
    # A local synthetic guest. No repository code executes in this test.
    work = tmp_path / "work"
    package = tmp_path / "project"
    package.mkdir()
    (package / "sample.py").write_text("""import asyncio
class Record:
    def __init__(self):
        self.value=7
def size():
    print('library log')
    return 7
def ready():
    return asyncio.get_running_loop().is_running()
""")
    script = tools.DRIVER.replace("/tmp/work", str(work)).replace(
        "/tmp/project", str(package)
    )
    return json.loads(
        subprocess.check_output(
            [sys.executable, "-I", "-c", script, "import sample\n" + program, mode]
        )
    )


@pytest.mark.parametrize(
    ("code", "mode", "expected"),
    [
        ("print(sample.size())\nprint(sample.size())", "transcript", "7"),
        ("def run():\n print(2*sample.size())\nrun()", "observe", "14"),
        ("def run():\n sample.size()\n print('ok')\nrun()", "observe", None),
        ("sample.ready()", "loop-value", True),
        ("sample.Record().value", "value", 7),
    ],
)
def test_guest_channel(tmp_path, code, mode, expected):
    data = witness(tmp_path, code, mode)
    assert data["value"] == expected and data["calls"]
    if "Record" in code:
        assert data["constructors"] == [
            {"type": "Record", "file": "sample.py", "caller": 2}
        ]


def test_construction_only():
    record = dict(
        value={"size": 4},
        structural=False,
        constructors=[{"type": "Cart", "file": "a.py", "caller": 2}],
        calls=[],
    )
    spec = {"expected": None}
    assert tools.result(spec, coverage.qualify(spec, record)) == "constructed"


@pytest.mark.parametrize(
    "damage", ["operation", "extra_argument", "input", "citation", "oracle", "field"]
)
def test_revision_keeps_goal(tmp_path, audit, damage):
    _, cases = project(tmp_path, "```py\nimport sample\nsample.create(7)\n```")
    orig = cases[0]
    obs = dict(
        error="ObjectView",
        raw=dict(calls=[1], structural=True, value=dict(readable_fields=["total"])),
    )
    trial = dict(case=orig, observed=obs, state="unresolved")
    child = contracts.derived(orig, "查看金额", *contracts.refine(trial, ".total"))

    def verify(c):
        audit["verify_derivation_v5"](
            c,
            {orig["id"]: trial},
            dict(kind="repair", parent=orig["id"]),
            [dict(tool="refine", arguments=dict(selection=".total"))],
            {},
        )

    verify(child)
    broken = copy.deepcopy(child)
    if damage == "citation":
        broken["source"]["line"] += 1
    elif damage == "oracle":
        broken["expected"] = "7"
    else:
        a, b = {
            "operation": ("create", "remove"),
            "extra_argument": ("7", "7, 0"),
            "input": ("7", "9"),
            "field": ("total", "count"),
        }[damage]
        broken["program"] = broken["program"].replace(a, b)
    with pytest.raises(ValueError):
        verify(broken)


def test_new_input_not_a_retest(tmp_path, audit):
    _, cases = project(
        tmp_path, "```py\nimport sample\nassert sample.fee(7,2)==14\n```"
    )
    orig = cases[0]
    trial = dict(case=orig, state="consistent", origin="planned")
    child = contracts.derived(orig, "零数量", *contracts.variant(orig, 2, "0"))
    args = dict(plan=1, slot=2, value="0")

    def verify(spec):
        audit["verify_derivation_v5"](
            spec,
            {orig["id"]: trial},
            dict(kind="explore"),
            [dict(tool="vary", arguments=args)],
            dict(cases=cases),
        )

    verify(child)
    assert child["expected"] is None and child["source"] == orig["source"]
    with pytest.raises(ValueError):
        verify(dict(child, program="import sample\nsample.fee(4, 0)"))
    with pytest.raises(ValueError):
        contracts.variant(orig, 2, "true")
    with pytest.raises(ValueError):
        contracts.variant(orig, 2, "2")


@pytest.mark.parametrize(
    ("text", "actual"),
    [('""', ""), ("", ""), ('"123"', "123"), ("123", "123"), ('"\\"\\""', '""')],
)
def test_string_encoding_replay(tmp_path, audit, text, actual):
    _, cases = project(tmp_path, "```py\nimport sample\nsample.get('abc')\n```")
    orig = cases[0]
    trial = dict(case=orig, state="observed", origin="planned")
    child = contracts.derived(orig, "改变输入", *contracts.variant(orig, 1, text))
    assert child["lineage"]["new"] == actual
    args = dict(plan=1, slot=1, value=text)
    audit["verify_derivation_v5"](
        child,
        {orig["id"]: trial},
        dict(kind="explore"),
        [dict(tool="vary", arguments=args)],
        dict(cases=cases),
    )


def test_cache_release_and_no_symlink(tmp_path, monkeypatch):
    import io

    from yanzhen.acceptanything import harness_snapshot as cache

    ops = []
    monkeypatch.setattr(cache, "docker", lambda *args, **kw: ops.append(args))
    monkeypatch.setattr(
        cache,
        "populate",
        lambda *args: (_ for _ in ()).throw(ValueError("not verified")),
    )
    with pytest.raises(RuntimeError):
        with cache.stage(tmp_path, "sample") as source:
            assert source == tmp_path and "readonly" in cache.mount(source)
            raise RuntimeError("interrupted")
    assert ops[0][-1] == ops[1][-1] and ops[1][1] == "rm"
    (tmp_path / "a").symlink_to(tmp_path / "b")
    with pytest.raises(ValueError):
        cache.pack(tmp_path, io.BytesIO())


def test_stream_is_finished_and_verified_without_truncation(tmp_path, audit):
    import hashlib

    text = ("7\n" * 12000) + "done 7"
    data = witness(
        tmp_path,
        "def run():\n for _ in range(12000):print(sample.size())\n print('done',sample.size())\nrun()",
        "transcript",
    )
    assert data["channel"] == "transcript_stream"
    assert data["value"]["tail"].endswith("done 7\n")
    assert data["value"]["sha256"] == hashlib.sha256((text + "\n").encode()).hexdigest()
    spec = dict(goal=dict(basis="transcript"), expected=text, source=dict(quote=text))
    assert tools.result(spec, data) == "consistent" and audit["matches_goal_v5"](
        spec, data
    )
    data["value"]["bytes"] -= 1
    assert tools.result(spec, data) == "difference" and not audit["matches_goal_v5"](
        spec, data
    )


def test_no_dedup_before_binding(tmp_path):
    rows, cases = project(
        tmp_path,
        "```py\nimport sample\nx=sample.load(1)\n```\n```py\nx.read()\n```\n```py\nimport sample\nx=sample.load(2)\n```\n```py\nx.read()\n```\n",
    )
    checks = [c for c in cases if c["goal"]["readout"] == "x.read()"]
    assert len(checks) == 2 and len({c["goal"]["execution"] for c in checks}) == 2
    assert contracts.ends_with_display(
        "print(x.read())"
    ) and not contracts.ends_with_display("print('ok')")


def test_exploration_pages_cover_all_eligible_cases(tmp_path):
    from types import SimpleNamespace

    path = tmp_path / "guide.md"
    cases_text = "\n".join(
        f"```py\nimport sample\nassert sample.cost({i}, 5)=={5 * i}\n```"
        for i in range(140)
    )
    rows, cases = project(tmp_path, cases_text)
    c = SimpleNamespace(
        ledger=dict(
            trials=[dict(case=t, state="consistent") for t in cases],
            plans=cases,
            agenda=["sample"],
        ),
        groups=coverage.topics(rows),
        inventory=rows,
    )
    pages = list(contracts.boundary_pages(c))
    offered = [y["plan"] for _, options in pages for y in options]
    assert len(pages) > 1 and len(cases) == len(offered) == len(set(offered)) == 140
    assert path.is_file()
