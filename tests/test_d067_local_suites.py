"""Declared test prerequisites. Never run a wrapper, reuse a server or infer delivery from readiness."""

from copy import deepcopy
import json
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import local_suites as ls
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
key = "jest-12"
front = "sha256:" + "1" * 64
back = "sha256:" + "2" * 64
token = "internal_fixture"
suite = "tests/functional"


@pytest.fixture
def profile(tmp_path):
    root = tmp_path / "snapshot"
    base = root / suite
    base.mkdir(parents=True)
    (root / "main.go").write_text("package main\nfunc main() {}\n")
    (root / "go.mod").write_text("module test.invalid/service\ngo 1.24\n")
    (root / "go.sum").write_text("test\n")
    (root / "Dockerfile").write_text("FROM scratch\nEXPOSE 4321 1938\n")
    (base / "package.json").write_text('{"scripts":{"test":"jest *.test.js"}}')
    (base / "a.test.js").write_text(
        "const url='http://localhost:4321';path.join(__dirname,'../../storage/data');"
    )
    (base / "b.test.js").write_text("test('ok',()=>{})")
    (base / "run.sh").write_text(
        "#!/bin/sh\nset -e\n. ../support.sh\nnpm ci\nboot\npublish\nsleep 1\nnpm test\n"
    )
    (base.parent / "support.sh").write_text("""ROOT=$(git rev-parse --show-toplevel)
boot() {
 cd "$ROOT"
 go build ./
 ./server &
 curl -f 'http://127.0.0.1:4321/status'
 mkdir -p storage/test
}
publish() {
 ../signal.sh &
 curl -f 'http://localhost:4321/status' | grep -q '"active":true'
}
""")
    (
        base.parent / "signal.sh"
    ).write_text(f"""SINK="rtmp://localhost:1938/input/{token}"
ffmpeg -f lavfi -i testsrc=size=640x360:rate=25 "$SINK"
""")
    pr = dict(
        workdirs={key: suite, "go-test": "."},
        runners={key: front, "go-test": back},
        nested_tests={key: dict(tool="jest", args=["*.test.js"])},
        source_sha256="a" * 64,
    )
    service = dict(
        entry="go build ./.",
        port=4321,
        image=back,
        source_readonly=True,
        container="f" * 64,
        name="app",
    )
    return root, pr, key, service


def bound(profile):
    root, proj, k, service = profile
    binding, endpoint = ls.compile_suite(*profile)
    proj["local_suites"] = {k: binding}
    options = [binding]
    env = {
        "services": [service],
        "recovery": [dict(state="scheduled", options=options, selection={"choice": 1})],
    }
    p = dict(project=proj, automation=dict(environment=env))
    return p, binding, endpoint


def sample(profile):
    root, pr, k, service = profile
    p, b, _ = bound(profile)
    proof = dict(**ls.evidence(pr, k))
    proof.update(
        state="ready",
        container="0" * 64,
        network="none",
        shared=["storage"],
        build_exit=0,
        before=dict(response="a" * 64, online=False, probe="/status"),
        after=dict(response="b" * 64, online=True, probe="/status"),
        signal=dict(width=640, height=360, fps=25),
    )
    report = dict(
        format="jest",
        image=front,
        preparation=[dict(command=["local", "service"], exit_code=0, record=proof)],
        command=[
            "node_modules/.bin/jest",
            *b["arguments"],
            "--runInBand",
            "--json",
            "--outputFile=/tmp/result.xml",
        ],
    )
    t = dict(id="native-" + k, report=report, state="completed")
    return p, t, proof


def test_declared_binding(profile):
    p, b, url = bound(profile)
    assert url.endswith(token) and token not in json.dumps(b)
    assert b["shared"] == ["storage"] and b["media"]["fps"] == 25
    assert b["arguments"] == ["--runTestsByPath", "a.test.js", "b.test.js"]
    assert b["transport"] == "none" and b["probe"] == "/status"
    assert "go.sum" in b["files"]
    assert ls.evidence(p["project"], key)["binding"] == digest(b)


def test_service_only(profile):
    root, pr, k, svc = profile
    file = root / suite / "run.sh"
    file.write_text(file.read_text().replace("publish\n", ""))
    b, endpoint = ls.compile_suite(*profile)
    assert b["media"] is endpoint is None
    (root / "storage").mkdir()
    assert not ls.compile_suite(*profile)[0]["shared"]


@pytest.mark.parametrize(
    "file,old,new",
    [
        ("tests/support.sh", "/status'", "/status/debug'"),
        ("tests/support.sh", "127.0.0.1", "test.invalid"),
        ("tests/support.sh", "/status", "/ready?token=x"),
        ("tests/support.sh", "127.0.0.1:4321", "127.0.0.1:5555"),
        ("tests/support.sh", "active", "active field"),
        ("tests/support.sh", "./server &", "curl https://test.invalid/remoteseed"),
        ("tests/signal.sh", "localhost", "example.invalid"),
        ("tests/signal.sh", ":1938", ":10000"),
        ("tests/signal.sh", "640x360", "9999x9999"),
        ("tests/signal.sh", "640x360", "321x641"),
        ("tests/signal.sh", "rate=25", "rate=25.6"),
        ("tests/signal.sh", "rate=25", "rate=0"),
        ("tests/functional/run.sh", "npm ci", "cp /tmp/data ."),
        ("tests/functional/run.sh", "npm ci", "node setup.js"),
        ("tests/functional/run.sh", "boot\npublish", "publish\nboot"),
        ("tests/functional/run.sh", "boot\n", "boot\nboot\n"),
        ("tests/functional/run.sh", "npm test", "npm test -- only.test.js"),
        ("tests/functional/run.sh", "npm test", "npm test\nincomplete"),
        ("tests/functional/package.json", "*.test.js", "a.test.js"),
        ("tests/functional/a.test.js", ":4321", ":43210"),
        ("Dockerfile", "EXPOSE", "ARG"),
        ("main.go", "package main", "package part"),
    ],
)
def test_no_assumptions(profile, file, old, new):
    f = profile[0] / file
    assert old in f.read_text()
    f.write_text(f.read_text().replace(old, new))
    try:
        assert not ls.compile_suite(*profile)
    except ValueError:
        pass


@pytest.mark.parametrize(
    "path",
    [
        "run.sh",
        "a.test.js",
        "package.json",
        "../support.sh",
        "../signal.sh",
        "../../go.sum",
    ],
)
def test_links(profile, path):
    target = profile[0] / suite / path
    other = profile[0].parent / "changed"
    target.rename(other)
    target.symlink_to(other)
    with pytest.raises(ValueError):
        ls.compile_suite(*profile)


def test_retry_rebind_before_start(profile, monkeypatch):
    p, _, _ = bound(profile)
    monkeypatch.setattr(
        ls, "docker", lambda *a, **kw: pytest.fail("unexpected container")
    )
    (profile[0] / suite / "b.test.js").write_text("drift")
    with pytest.raises(ls.NotReady) as caught:
        with ls.start(profile[0], p["project"], key):
            pytest.fail()
    assert caught.value.facts["failed_at"] == "pending"
    assert token not in str(caught.value.facts)


def test_unbound(profile):
    with ls.start(*profile[:3]) as proof:
        assert proof is None


def test_safely_expanded_arguments(profile):
    d = profile[0] / suite
    assert ls.suite_args(d, ["--testRegex", "a.*"]) == ["--testRegex", "a.*"]
    assert ls.suite_args(d, ["../*.test.js"]) == ["../*.test.js"]
    (d / "--arg.test.js").write_text("test")
    with pytest.raises(ValueError):
        ls.suite_args(d, ["*.test.js"])


def test_prepared_report(profile):
    p, task, proof = sample(profile)
    check = review["verify_local_suites"]
    check([task], p, profile[0])
    check([task], p, None)
    for bad in ([], [task, deepcopy(task)]):
        with pytest.raises(ValueError):
            check(bad, p, None)
    task["state"] = "blocked"
    task.pop("report")
    task["service_trial"] = dict(proof, state="blocked", failed_at="publishing")
    check([task], p, profile[0])
    task["state"] = "completed"
    with pytest.raises(ValueError):
        check([task], p, profile[0])


@pytest.mark.parametrize(
    "field,value",
    [
        ("state", "completed"),
        ("container", "f" * 64),
        ("build_exit", False),
        ("protocol", True),
        ("shared", []),
        ("before.online", 0),
        ("after.online", False),
        ("after.response", "a" * 64),
        ("signal.width", 641),
        ("network", "bridge"),
        ("binding", "f" * 64),
        ("snapshot", "f" * 64),
        ("after.probe", "/ready"),
    ],
)
def test_reject_swapped(profile, field, value):
    p, t, proof = sample(profile)
    target = proof
    for name in field.split(".")[:-1]:
        target = target[name]
    target[field.split(".")[-1]] = value
    with pytest.raises(ValueError):
        review["verify_local_suites"]([t], p, profile[0])


def test_do_not_follow_mismatched_instance(monkeypatch):
    monkeypatch.setattr(
        ls,
        "docker",
        lambda *a, **kw: SimpleNamespace(
            stdout=f"{'3' * 64} bridge {back} true".encode()
        ),
    )
    with pytest.raises(ValueError):
        ls.isolated_id("name", back)


@pytest.mark.parametrize(
    "output,online",
    [(b'{"active":1}', None), (b'{"active":false}', False), (b'{"active":true}', True)],
)
def test_signal_requires_boolean(profile, monkeypatch, output, online):
    _, b, _ = bound(profile)
    monkeypatch.setattr(
        ls, "docker", lambda *a, **kw: SimpleNamespace(stdout=output, returncode=0)
    )
    assert ls.probe("copy", b)["online"] is online
