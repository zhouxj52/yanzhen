import asyncio
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import (
    harness_env,
    harness_tools,
    jiuwen_harness,
    python_package,
)


def test_path_preservation_and_pagination(tmp_path):
    name = "README.zh.md"
    body = "\n".join("one " + str(i) for i in range(105))
    (tmp_path / name).write_text(body)
    index = harness_tools.Index(tmp_path, SimpleNamespace(docs={name: body}))
    assert index.lookup("files", "Read")["rows"] == [name]
    assert index.lookup("read", name)["rows"][0] == "1 one 0"
    assert index.lookup("read", name, 90)["rows"][-1] == "105 one 104"
    assert index.lookup("docs", "ONE", 104)["rows"] == [name + ":105 one 104"]
    with pytest.raises(ValueError):
        index.lookup("read", "../" + name)


@pytest.mark.parametrize(
    "uri",
    [
        "git+https://github.com/a/b@main",
        "git+http://gitlab.com/a/b@" + "b" * 40,
        "git+https://name:token@github.com/a/b@" + "c" * 40,
        "git+https://github.com/a/b@" + "c" * 40 + "#subdirectory=../bad",
        "git+https://github.com.invalid/a/b@" + "c" * 40,
        "file:///etc/hosts",
    ],
)
def test_pin_refuses_ambiguous_origin(uri):
    with pytest.raises(ValueError):
        harness_env.pinned("abc @ " + uri)


def test_resolve_cannot_drop_pin(tmp_path):
    url = "git+https://gitlab.com/a/b.git@" + "b" * 40 + "#subdirectory=pkg"
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="sample"\ndependencies=["lib @ ' + url + '","attrs"]'
    )
    with pytest.raises(ValueError):
        python_package.resolve(tmp_path)
    pins = []
    package = python_package.resolve(tmp_path, pins=pins)
    assert b"attrs" in package.manifest and url.encode() not in package.manifest
    assert pins[0]["commit"] == "b" * 40 and pins[0]["directory"] == "pkg"


def test_observation_not_release(tmp_path):
    name = "README.md"
    (tmp_path / name).write_text("a\nb\nOutput: 25")
    args = dict(path=name, line=3, title="小样例", code="import math\nmath.pow(5,2)")
    spec = harness_tools.case(tmp_path, {name}, args)
    assert harness_tools.result(spec, {"value": 25}) == "observed"
    assert harness_tools.result(spec, {"error": "ImportError"}) == "unresolved"
    bound = harness_tools.case(tmp_path, {name}, dict(args, expected="25"))
    assert harness_tools.result(bound, {"value": 25}) == "consistent"
    assert harness_tools.result(bound, {"value": 3}) == "difference"
    for change in [
        dict(expected="42"),
        dict(line=0),
        dict(code="import math\nmath.sqrt(25)\n25"),
    ]:
        with pytest.raises(ValueError):
            harness_tools.case(tmp_path, {name}, {**args, **change})


def test_duplicate_feedback_does_not_rerun(tmp_path):
    async def run():
        controller = object.__new__(jiuwen_harness.Controller)
        controller.root = tmp_path
        controller.phase = "feedback"
        controller.image = "image"
        controller.index = SimpleNamespace(docs={"README.md": "a"})
        (tmp_path / "README.md").write_text("a")
        args = dict(
            path="README.md", line=1, title="test", code="import os\nos.getcwd()"
        )
        controller.ledger = {"trials": [{"case": {"program": args["code"]}}]}
        with pytest.raises(ValueError):
            await controller.action("probe", args)

    asyncio.run(run())


def test_examples_come_from_all_docs_and_have_real_lines():
    docs = {
        f"docs/{i}.md": f"# heading\n```python\nfrom sample import count\nassert count({i}) == {i}\n```\n"
        for i in range(107)
    }
    docs["docs/secret.md"] = (
        "```python\nimport sample\nsample.get(token='value')\n```\n"
    )
    rows = harness_tools.examples(docs)
    assert len(rows) == 107
    for row in rows:
        assert row["line"] == 4
        assert (
            docs[row["path"]].splitlines()[row["line"] - 1]
            == row["code"].splitlines()[-1]
        )


def test_model_tool_uses_authorized_local_config(monkeypatch):
    req = SimpleNamespace(authorized=True, brief="", resume_reading=None)
    job = SimpleNamespace(req=req, auto=True)
    monkeypatch.setenv("YZ_ENABLE_MODEL", "1")
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "local")
    assert jiuwen_harness.enabled(job)
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "remote")
    assert not jiuwen_harness.enabled(job)
    monkeypatch.setenv("YZ_OPENJIUWEN_MODEL_PROVIDER", "local")
    req.authorized = False
    assert not jiuwen_harness.enabled(job)


@pytest.mark.parametrize(
    ("actual", "expected", "matches"),
    [
        (True, "True", True),
        (True, "true", True),
        (1, "True", False),
        (None, "None", True),
        (None, "null", True),
        ("true", "True", False),
        ({"b": 42, "a": "中"}, "{'a':'中', 'b':42}", True),
        ({"a": "1"}, "{'a':1}", False),
        ("hello", "hello", True),
    ],
)
def test_literal_types(actual, expected, matches):
    assert harness_tools.matches(actual, expected) == matches


def test_context_reduction_keeps_complete_pairs():
    pytest.importorskip("openjiuwen")
    history = [
        dict(role="system", content="policy"),
        dict(role="user", content="start"),
    ]
    for i in range(180):
        history.extend(
            [
                dict(role="assistant", content=str(i) * 100),
                dict(role="tool", content=str(i) * 100),
            ]
        )
    compacted, dropped = jiuwen_harness.compact(
        history, dict(attempts=[], plans=[], trials=[])
    )
    assert dropped and dropped % 2 == 0
    assert compacted[:2] == history[:2] and compacted[3:] == history[2 + dropped :]
    assert len(history) == 362


def test_reporting_dependencies_are_explicit(tmp_path):
    plugins = python_package.requested_plugins(
        tmp_path, b"pytest-html\npytest-asyncio\n"
    )
    assert plugins["providers"] == ["pytest-asyncio", "pytest-html", "pytest-metadata"]
    assert plugins["required"] == plugins["providers"]


def test_print_is_not_an_observation():
    with pytest.raises(ValueError, match="print"):
        harness_tools.check_program("import math\nprint(math.sqrt(25))")


def test_monitor_independent_of_platform_emulation(monkeypatch):
    import os
    import runpy
    from pathlib import Path

    hook = runpy.run_path(
        str(Path(__file__).parents[1] / "scripts/fusion-runner/yz_subtests.py")
    )
    received = []
    monkeypatch.setattr(
        Path, "write_text", lambda self, text: received.append((str(self), text))
    )
    monkeypatch.setattr(Path, "replace", lambda self, path: None)
    with monkeypatch.context() as ctx:
        ctx.setattr(os, "name", "nt" if os.name == "posix" else "posix")
        hook["pytest_runtest_logreport"](SimpleNamespace(when="call", outcome="passed"))
    assert any("yz-milestones" in name for name, _ in received)


def test_read_backtracks_without_repeating_a_tool(tmp_path):
    from yanzhen.acceptanything.jiuwen_harness import Controller

    async def go():
        c = object.__new__(Controller)
        c.phase = "feedback"
        c.repeated = c.paging = 0
        c.lookups = set()
        c.read_ranges = {}
        c.seen = set()
        c.examples = [dict(path="example.md", line=4)]
        c.ledger = dict(steps=[], trials=[], plans=[])
        c.progress = lambda: None

        async def action(name, args):
            return {"rows": ["original"]}

        c.action = action
        args = dict(kind="read", query="README.md")
        assert "original" in await c.dispatch("lookup", args)
        assert "revisited" in await c.dispatch("lookup", dict(args, offset=0))
        assert c.repeated == 1
        assert "original" in await c.dispatch("lookup", dict(args, offset=20))
        await c.dispatch("lookup", dict(kind="docs", query="password=privatevalue"))
        assert "privatevalue" not in str(c.ledger)

    asyncio.run(go())


@pytest.fixture(scope="module")
def verifier():
    import runpy
    from pathlib import Path

    return runpy.run_path(
        str(
            Path(__file__).parents[1]
            / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
        )
    )


def signed_sample(verifier):
    digest = verifier["digest"]
    shot = "abcd"
    image = "sha256:" + "3" * 64
    example = dict(
        title="公开取值",
        source=dict(path="README.md", quote="Output: True", line=2),
        expected="True",
        program="import sample\nsample.available()",
    )
    example["id"] = digest(example)
    request = dict(authorized=True)
    project = dict(source_sha256=shot, runners={"pytest": image})
    start = dict(
        started="10:52", image=image, project=digest(project), request=digest(request)
    )
    ledger = dict(
        engine="openjiuwen.harness.DeepAgent",
        snapshot=shot,
        calls=[],
        steps=[],
        rounds=[],
        plans=[example],
        trials=[],
        attempts=[dict(profile="full", state="ready", image=image)],
    )
    policy = dict(
        version=2,
        engine=ledger["engine"],
        snapshot=shot,
        cases=[example],
        native_start=start.copy(),
        design=digest(ledger),
        image=image,
        strategy="full",
    )
    trial = dict(
        case=example,
        origin="planned",
        snapshot=shot,
        image=image,
        state="consistent",
        observed={"value": True, "source_modules": 1},
    )
    trial["receipt"] = digest(trial)
    ledger["trials"].append(trial)
    ledger["summary"] = {"consistent": 1}
    state = dict(
        harness=ledger,
        request=request,
        approval=dict(approved=True),
        project_decision="inconclusive",
        native_start=start,
        native_finished="11:00",
    )
    return state, dict(automation=dict(harness=policy), project=project)


@pytest.mark.parametrize(
    "change",
    [
        "image",
        "snapshot",
        "start",
        "design",
        "removed",
        "recalculated",
        "replay",
        "authorization",
        "decision",
        "counter",
        "type",
    ],
)
def test_evidence_must_match_frozen_scope(verifier, change):
    state, plan = signed_sample(verifier)
    verify = verifier["verify_agent_trials"]
    refs = []
    assert verify(state, plan, refs) == {"sdk_consistent": 1}
    assert refs[0]["basis"][0]["line"] == 2
    h = state["harness"]
    t = h["trials"][0]
    if change == "image":
        t["image"] = "other"
    elif change == "snapshot":
        h["snapshot"] = "other"
    elif change == "start":
        state["native_start"]["project"] = "other"
    elif change == "design":
        h["steps"].append(dict(phase="discovery"))
    elif change == "removed":
        h["trials"].clear()
    elif change == "replay":
        h["trials"].append(t.copy())
    elif change == "authorization":
        state["request"]["authorized"] = False
    elif change == "decision":
        state["project_decision"] = "allow"
    elif change == "counter":
        h["summary"]["consistent"] = 2
    else:
        t["observed"]["value"] = 1 if change == "type" else False
        t["receipt"] = verifier["digest"](
            {k: v for k, v in t.items() if k != "receipt"}
        )
    with pytest.raises(ValueError):
        verify(state, plan, [])


@pytest.mark.parametrize(
    ("actual", "literal", "expected"),
    [
        ("abc", '"abc"', True),
        ("xyz", "'xyz'", True),
        ("0", "0", True),
        (0, '"0"', False),
        ("1", "2", False),
        ("'abc'", '"abc"', False),
        ("abc", "ABC", False),
        ("False", "true", False),
    ],
)
def test_quoted_text_matches_only_as_text(verifier, actual, literal, expected):
    assert harness_tools.matches(actual, literal) == expected
    assert verifier["matches_harness"](actual, literal, 3) == expected
    assert not verifier["matches_harness"]("abc", '"abc"', 2)


def test_expand_declared_extra_without_installing_self():
    project = dict(
        name="sample-project",
        **{
            "optional-dependencies": {
                "web": ["sample_project[cache]", "aiohttp>=3"],
                "cache": ["redis>=5"],
                "loop": ["sample-project[loop]"],
                "opaque": ["pkg @ file:///outside"],
            }
        },
    )
    assert harness_env.extras_manifest(project, ["cache", "web"]) == [
        "aiohttp>=3",
        "redis>=5",
    ]
    for bad in ("loop", "opaque", "missing"):
        with pytest.raises(ValueError):
            harness_env.extras_manifest(project, [bad])


def test_optional_evidence_is_from_test_imports(tmp_path):
    project = dict(
        name="example",
        **{
            "optional-dependencies": {
                "foo": ["sample-duck", "another"],
                "unrelated": ["never"],
            }
        },
    )
    (tmp_path / "test_use.py").write_text("import sample_duck\nfrom another import x\n")
    (tmp_path / "another.py").write_text("x=1\n")
    (tmp_path / "application.py").write_text("import never\n")
    assert harness_env.extra_signals(tmp_path, project) == {
        "foo": {"sample_duck": "test_use.py:1"}
    }


def test_feedback_keeps_actionable_failure_and_original_imports():
    ref = dict(path="usage.md", line=3, quote="Output: 3")
    spec = dict(
        program="from sample import length\nlength('abc')",
        source=ref,
        title="长度",
        expected="3",
    )
    bad = dict(spec, program="from sample.internal import length\nlength('abc')")
    a = dict(case=spec, state="consistent", observed=dict(value=3))
    b = dict(
        case=bad,
        state="unresolved",
        observed=dict(error="ImportError", detail="missing import"),
    )
    feedback = harness_tools.pending_feedback(
        [a, b], {"usage.md": "from sample import length\nlength('abc')\nOutput: 3"}
    )
    first = feedback["focus"][0]
    assert first["index"] == 1 and first["observation"] == "missing import"
    assert (
        first["document_imports"]
        == first["related_imports"]
        == ["from sample import length"]
    )
    assert harness_tools.behavior(spec) == harness_tools.behavior(
        dict(spec, program=spec["program"] + "\n# comment")
    )
    assert harness_tools.behavior(spec) != harness_tools.behavior(bad)


def test_quiet_subtests_need_primary_counts_and_xfail(verifier):
    from yanzhen.acceptanything.native import checked_junit

    report = b'<testsuite name="pytest" tests="6"><testcase name="a"/><testcase name="b"><skipped type="pytest.xfail"/></testcase><testcase name="err"><error/></testcase></testsuite>'
    text = b"= 1 passed, 1 xfailed, 1 error in 2.37s ="
    output = checked_junit(report, b'{"passed": 3}', text, 1)
    verifier["verify_pytest_totals"](output)
    assert len(output["tests"]) == 3
    for bad in (
        b"1 passed, 1 error in 3.5s",
        b"1 passed, 1 xfailed, 1 error, 1 subtest passed in 5s",
        b"1 passed, 1 xfailed, 1 error",
        b"1 passed, 1 passed, 1 xfailed, 1 error in 1s",
    ):
        with pytest.raises(ValueError):
            checked_junit(report, b'{"passed": 3}', bad, 1)
    output["pytest_counters"]["passed"] += 1
    with pytest.raises(ValueError):
        verifier["verify_pytest_totals"](output)


def test_platform_commands_from_imports_only(tmp_path):
    (tmp_path / "test_one.py").write_text(
        "import alpha\nimport beta\nif 0: import optional\nimport subprocess\nsubprocess.run(['git','--version'])\nsubprocess.Popen(['ps'])\nsubprocess.run(['git; ls'])\nsubprocess.call(['docker','ps'])\n"
    )
    tools, required = {}, {}
    project = {
        "name": "sample",
        "optional-dependencies": {"foo": ["alpha", "beta"], "bar": ["optional"]},
    }
    harness_env.extra_signals(tmp_path, project, tools=tools, required=required)
    assert required == {"foo": {"alpha", "beta"}}
    assert set(tools) == {"git", "ps"}
    assert "git procps" in harness_env.system_layer(tools)
    with pytest.raises(ValueError):
        harness_env.system_layer(["git; ls"])


@pytest.mark.parametrize("failure", ["none", "first", "addon", "apt"])
def test_replan_during_setup(failure):
    async def run():
        c = object.__new__(jiuwen_harness.Controller)
        c.ledger = {"attempts": []}
        c.progress = lambda: None
        c.root = "unused"
        c.additions = set()
        c.pending = c.selected = c.image = None
        c.summary = {
            "distribution": "library",
            "extras": ["abc", "new", "suggested"],
            "collection_imports": {"suggested": ["one", "two"]},
            "system_tools": {"git": "tests/test_1.py:44"},
        }
        launched = []

        async def launch():
            launched.append(c.image)

        async def prepare(fn, root, profile, extras, row):
            await asyncio.sleep(0)
            if failure == "first" and "suggested" in extras:
                raise ValueError("conflict")
            if failure == "addon" and "new" in extras:
                raise ValueError("conflict")
            if failure == "apt" and row["system_tools"]:
                row["diagnostic"] = "apt-get failed"
                raise ValueError("apt")
            row["image"] = ",".join(extras)
            return row["image"]

        c.job = SimpleNamespace(
            host_slot=True, thread=prepare, gap=lambda *a, **kw: None
        )
        c.start_native = launch
        c.bind_runners = lambda: None
        assert (await c.action("prepare", dict(profile="full", extras=["abc"])))[
            "extras"
        ] == ["abc", "suggested"]
        with pytest.raises(ValueError):
            await c.action("prepare", dict(profile="full", extras=["undeclared"]))
        a = await c.action("prepare", dict(profile="full", extras=["new"]))
        assert a["queued"] == ["new"]
        last = await c.wait()
        assert last["state"] == "ready"
        assert last["image"] == c.image and launched == [c.image]
        assert ("new" in last["extras"]) == (failure != "addon")
        assert ("suggested" in last["extras"]) == (failure != "first")
        assert bool(last["system_tools"]) == (failure != "apt")
        assert sum(x["state"] == "ready" for x in c.ledger["attempts"]) == 1
        assert sum(x["state"] == "blocked" for x in c.ledger["attempts"]) == int(
            failure != "none"
        )
        assert (await c.action("prepare", dict(profile="full", extras=[])))[
            "extras"
        ] == last["extras"]

    asyncio.run(run())


def test_bilingual_examples_do_not_hide_other_modules():
    docs = {
        "a.md": "```python\nfrom a import add\nadd(1)\n```",
        "en.md": "```python\nfrom a import add\nadd(2)\n```",
        "b.md": "```python\nfrom b import long_name\nlong_name(3)\n```",
    }
    order = [row["path"] for row in harness_tools.examples(docs)]
    assert len(order) == 3 and "b.md" in order[:2]
