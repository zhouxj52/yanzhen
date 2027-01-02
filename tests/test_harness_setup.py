"""A retry may prepare a missing context. Its assertions and data stay frozen."""

import subprocess
import sys
from pathlib import Path

import pytest

from yanzhen.acceptanything.harness_setup import corrected

BEFORE = """from lib import run
payload = {'n': 3}
saved = run(payload, session=None)
{'read': saved.value}
"""
AFTER = """from lib import run, Session as SessionType
payload = {'n': 3}
trial = SessionType()
saved = run(payload, session=trial)
{'read': saved.value}
"""


def test_fresh_import_and_context():
    assert corrected(BEFORE, AFTER, ["lib"])
    assert corrected(BEFORE.replace(", session=None", ""), AFTER, ["lib"])
    assert corrected(
        BEFORE,
        AFTER.replace("Session as SessionType", "new_session as SessionType").replace(
            "trial = SessionType()", "trial = await SessionType()"
        ),
        ["lib"],
    )


def test_methods_async_and_repeated_use():
    original = """import lib as project
obj = project.Store()
obj.put(1)
obj.put(2)
result = await obj.read(ctx=None)
{'read': result.value}
"""
    fixed = """import lib as project
obj = project.Store()
s = project.session.create_session()
obj.put(1, session=s)
obj.put(2, session=s)
c = project.Context()
result = await obj.read(ctx=c)
{'read': result.value}
"""
    assert corrected(original, fixed, ["lib"])
    assert not corrected(original, fixed.replace("await ", ""), ["lib"])
    assert not corrected(original, fixed.replace("put(1", "put(2"), ["lib"])
    assert not corrected(original, fixed.replace("put(2", "put(1"), ["lib"])
    assert not corrected(original, fixed.replace("session=s", "ctx=s"), ["lib"])
    assert not corrected(original, fixed.replace("ctx=c", "ctx=c, context=c"), ["lib"])


@pytest.mark.parametrize(
    "bad",
    [
        AFTER.replace("n': 3", "n': 4"),
        AFTER.replace("saved.value", "trial.value"),
        AFTER.replace("saved.value", "saved.other"),
        AFTER.replace("saved.value", "saved.value, 'bonus':trial"),
        AFTER.replace("run(payload", "SessionType(payload"),
        AFTER.replace("session=trial", "result=trial"),
        AFTER.replace("session=trial", "session=trial.value"),
        AFTER.replace("session=trial", "session=trial, value=3"),
        AFTER.replace("session=trial", "**{'session': trial}"),
        AFTER.replace("session=trial", "session=trial, session=trial"),
        AFTER.replace("session=trial", "session=trial or payload"),
        AFTER.replace("session=trial", "session=trial()"),
        AFTER.replace("trial = SessionType()", "trial = SessionType(payload)"),
        AFTER.replace("trial = SessionType()", "trial = SessionType(token='input')"),
        AFTER.replace("trial = SessionType()", "trial = SessionType(**{})"),
        AFTER.replace("trial = SessionType()", "trial = run()"),
        AFTER.replace("trial = SessionType()", "trial = object()"),
        AFTER.replace("trial = SessionType()", "trial = (lambda: SessionType())()"),
        AFTER.replace("trial = SessionType()", "trial = payload"),
        AFTER.replace("trial = SessionType()", "trial = payload.Session()"),
        AFTER.replace("trial = SessionType()", "trial = run(payload).Session()"),
        AFTER.replace("Session as SessionType", "reset as SessionType"),
        AFTER.replace("Session as SessionType", "Session as SessionType, other"),
        AFTER.replace(
            ", Session as SessionType",
            "\nfrom lib._private import Session as SessionType",
        ),
        AFTER.replace(
            ", Session as SessionType", "\nfrom external import Session as SessionType"
        ),
        AFTER.replace(", Session as SessionType", "\nfrom lib import *"),
        AFTER.replace("trial", "len"),
        AFTER.replace("trial", "payload"),
        AFTER.replace("trial", "saved"),
        AFTER.replace("trial", "__builtins__"),
        AFTER.replace("trial", "run"),
        AFTER.replace(
            "trial = SessionType()", "trial = SessionType()\ntrial = SessionType()"
        ),
        AFTER.replace("saved =", "trial.clear()\nsaved ="),
        AFTER.replace("saved =", "payload.clear()\nsaved ="),
        AFTER.replace("saved =", "extra=SessionType()\nsaved ="),
        AFTER.replace("saved =", "payload['n']=0\nsaved ="),
        AFTER.replace("saved =", "extra=run(payload)\nsaved ="),
        AFTER.replace("trial = SessionType()", "payload = trial = SessionType()"),
        AFTER.replace("trial = SessionType()\n", "") + "trial = SessionType()\n",
        AFTER.replace("trial = SessionType()\n", "").replace(
            "{'read':", "trial = SessionType()\n{'read':"
        ),
        AFTER.replace("trial = SessionType()", "trial = await trial"),
        AFTER.replace("saved =", "import os\nsaved ="),
        AFTER.replace("saved =", "exec('pass')\nsaved ="),
        "not valid!",
        "import lib",
        "",
        None,
        [],
        BEFORE,
    ],
)
def test_never_changes_the_case_or_adds_arbitrary_setup(bad):
    assert not corrected(BEFORE, bad, ["lib", "external"])


@pytest.mark.parametrize(
    "prior",
    [
        BEFORE.replace("session=None", "session='abc'"),
        BEFORE.replace("session=None", "session=payload"),
        BEFORE.replace("session=None", "session=False"),
        BEFORE.replace("session=None", "None"),
        BEFORE.replace("session=None", "session=0"),
        BEFORE.replace("session=None", "context=None"),
        BEFORE.replace("session=None", "**{}"),
        BEFORE.replace("session=None", "session=dict()"),
    ],
)
def test_nonempty_or_untyped_slots_are_not_candidates(prior):
    assert not corrected(prior, AFTER, ["lib"])


def test_no_positional_or_expansion_ambiguity():
    assert not corrected(
        BEFORE.replace("session=None", "None"),
        AFTER.replace("session=trial", "trial"),
        ["lib"],
    )
    for args in ("*payload", "payload, **{}"):
        old = BEFORE.replace("payload, session=None", args)
        new = AFTER.replace("payload, session=trial", args + ", session=trial")
        assert not corrected(old, new, ["lib"])


def test_context_depends_on_the_original_target_package():
    assert not corrected(BEFORE, AFTER, ["other"])
    assert not corrected(BEFORE, AFTER, "lib")
    before = "import other\n" + BEFORE
    mixed = "import other\n" + AFTER.replace(", Session as SessionType", "").replace(
        "SessionType()", "other.Session()"
    )
    assert not corrected(before, mixed, ["other", "lib"])
    for statement in ("run = len", "run = 'value'", "from other import run"):
        assert not corrected(
            BEFORE.replace("saved =", statement + "\nsaved ="),
            AFTER.replace("saved =", statement + "\nsaved ="),
            ["lib"],
        )


def test_isolated_no_target_imports():
    path = (
        Path(__file__).resolve().parents[1]
        / "yanzhen"
        / "acceptanything"
        / "harness_setup.py"
    )
    source = "import runpy,sys; assert runpy.run_path(sys.argv[1])['corrected'](sys.argv[2],sys.argv[3],['lib'])"
    subprocess.run(
        [sys.executable, "-I", "-S", "-c", source, str(path), BEFORE, AFTER], check=True
    )


def test_same_rule_replayed_in_real_isolated_driver(tmp_path):
    import json

    from yanzhen.acceptanything import harness_proof
    from yanzhen.acceptanything.harness_tools import DRIVER

    root = tmp_path.resolve()
    project = root / "project"
    project.mkdir()
    (project / "lib.py").write_text("""
class Session:
    pass

def run(payload, session=None):
    if session is None:
        raise ValueError("no session")
    session.value = payload["n"] + 1
    return session
""")
    packet = {
        "id": "p",
        "packages": ["lib"],
        "sources": [{"quote": "返回输入值加一的结果。"}],
    }
    request = {
        "title": "输入值加一",
        "why": "依据要求对输入加一",
        "program": BEFORE,
        "checks": [{"line": 1, "left": "read", "op": "eq", "expected": 4}],
    }

    def run(spec):
        work = root / ("first" if spec["program"] == BEFORE else "second")
        driver = DRIVER.replace("/tmp/work", str(work)).replace(
            "/tmp/project", str(project)
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", driver, spec["program"], "journey"],
            capture_output=True,
            check=True,
        )
        obs = json.loads(proc.stdout)
        return harness_proof.assess(spec, obs, packet)

    first = harness_proof.bind(request, packet)
    result = run(first)
    assert result["verdict"] == "blocked"
    assert "no session" in str(result["reasons"])
    fixed = harness_proof.bind({**request, "program": AFTER}, packet, first)
    assert run(fixed)["verdict"] == "pass"
    with pytest.raises(ValueError):
        harness_proof.bind(
            {
                **request,
                "program": AFTER,
                "checks": [{**request["checks"][0], "expected": 3}],
            },
            packet,
            first,
        )
