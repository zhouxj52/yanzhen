"""Counterexamples for JS tool remediation and scoped reads."""

import asyncio
from copy import deepcopy
import hashlib
import json
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import build_cache, test_tools, continuation
from yanzhen.acceptanything import observed_objects as obs
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
SCOPE = dict(shape=[], totals=[], http_totals=[], partial=False)
HASH = digest("example")


def test_build_budgets_are_only_applied_to_bundles():
    assert build_cache.build_env(None, large=False) == ()
    with_assets = build_cache.build_env(object(), large=True)
    assert with_assets[0] == "-e" and len(with_assets) == 2
    assert (
        "--require=/yz-build-workers.cjs" in with_assets[1]
        and "--require=/yz-build-cache/offline.cjs" in with_assets[1]
    )
    worker = build_cache.worker_budget()
    review["verify_build_assets"](dict(format="build", worker_budget=worker))
    for override in (
        dict(scope="application"),
        dict(cpu_quota=3),
        dict(preload_sha256=HASH),
    ):
        with pytest.raises(ValueError):
            review["verify_build_assets"](
                dict(format="build", worker_budget={**worker, **override})
            )
    with pytest.raises(ValueError):
        review["verify_build_assets"](dict(format="jest", worker_budget=worker))


def test_pinned_toolchain_and_declared_versions():
    assert (
        hashlib.sha256(
            (test_tools.TOOLS / "package-lock.json").read_bytes()
        ).hexdigest()
        == test_tools.LOCK_SHA
    )
    valid = dict(tool="jest", versions=test_tools.VERSIONS)
    spec = dict(
        scripts={"test": "jest"}, devDependencies={"babel-jest": "27", "vue": "2"}
    )
    assert test_tools.compatible(valid, spec)
    for invalid in [
        dict(tool="vitest"),
        dict(versions=dict(test_tools.VERSIONS, vue="3.1.0")),
        dict(versions={}),
        dict(versions=dict(test_tools.VERSIONS, jest="27.0.1")),
    ]:
        assert not test_tools.compatible({**valid, **invalid}, spec)
    for cmd in ("other", "jest --runTestsByPath file.js", "custom-jest", "jest && cmd"):
        assert not test_tools.compatible(valid, dict(spec, scripts=dict(test=cmd)))


def test_supplemental_cannot_replace_missing_executable(tmp_path, monkeypatch):
    (tmp_path / "ui").mkdir()
    (tmp_path / "ui/package.json").write_text(
        '{"scripts":{"test":"jest"},"devDependencies":{"babel-jest":"27"}}'
    )
    (tmp_path / "ui/yarn.lock").write_text("locked")
    (tmp_path / "ui/jest.config.js").write_text(
        "module.exports={ transform: {\n'.vue': 'vue-jest',\n}}"
    )
    image = "sha256:" + HASH
    project = dict(
        runners={"jest-a": image},
        workdirs={"jest-a": "ui"},
        nested_tests={"jest-a": {"tool": "jest"}},
    )
    calls = []

    def runner(*args, **kwargs):
        calls.append(args)
        if "test" in args:
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(stdout=json.dumps(test_tools.VERSIONS))

    def extra(*args):
        return dict(
            protocol="assisted-jest/v1",
            tool_lock=test_tools.LOCK_SHA,
            gate_eligible=False,
            warnings=["component"],
            state="recorded",
            suites=dict(assertions=1, issues=[], total=1, runtime=0, success=True),
            command=[
                "node",
                "/tmp/yz-test-tools/node_modules/jest/bin/jest.js",
                "--runInBand",
                "--json",
                "--outputFile=/tmp/yz-assist.json",
            ],
            assertions=[dict(key=HASH, status="passed")],
            log_prefix_sha256=HASH,
            exit_code=0,
            report_sha256=HASH,
        )

    monkeypatch.setattr(test_tools, "assist", extra)
    with pytest.raises(test_tools.Unavailable) as info:
        test_tools.check(
            "jest",
            "node_modules/.bin/jest",
            "/tmp/project/ui",
            "cid",
            ("exec", "cid"),
            tmp_path / "ui",
            image,
            runner,
            supplemental=True,
        )
    assert "原生测试未启动" in str(info.value) and "仅供诊断" in str(info.value)
    receipt = info.value.evidence
    assert receipt["unresolved"] == ["jest", "vue-jest"]
    row = dict(id="native-jest-a", state="blocked", tool_diagnostic=receipt)

    def check(r):
        review["verify_native_context"]([r], dict(project=project), tmp_path)

    check(row)
    for change in (
        dict(state="completed"),
        dict(report={"complete": True}),
        dict(report_ref="native.json"),
    ):
        with pytest.raises(ValueError):
            check({**row, **change})
    for change in (
        dict(tool_lock=HASH),
        dict(gate_eligible=True),
        dict(command=["npm"]),
        dict(state="no_report"),
        dict(assertions=[]),
        dict(warnings=["unsafe"]),
    ):
        r = deepcopy(row)
        r["tool_diagnostic"]["diagnostic"].update(change)
        with pytest.raises(ValueError):
            check(r)
    (tmp_path / "ui/yarn.lock").write_text("changed")
    with pytest.raises(ValueError):
        check(row)


def test_missing_version_probe_or_tooling_does_not_change_failure_kind(
    tmp_path, monkeypatch
):
    runner = lambda *args, **kw: SimpleNamespace(returncode=1, stdout=b"invalid")
    with pytest.raises(test_tools.Unavailable) as info:
        test_tools.check(
            "vitest", "bin", "/tmp/project", "w", ("exec", "w"), tmp_path, "img", runner
        )
    assert info.value.evidence["probe_failure"] == "JSONDecodeError"
    assert not info.value.evidence.get("diagnostic")
    (tmp_path / "package-lock.json").write_text("{}")
    monkeypatch.setattr(test_tools, "TOOLS", tmp_path)
    with pytest.raises(ValueError):
        test_tools.install(tmp_path)


def example():
    contract = dict(writer="publisher", reader="editor", control="outside")
    op = dict(
        comparator="folder",
        collection="workspace/<int:workspace>/folders/<int:folder>/entries",
    )
    row = dict(
        comparison="/workspace/7/folders/3/entries",
        path="/workspace/7/folders/2/entries",
        marker="qa" + "1" * 16,
        object_id=15,
        selection=dict(actor="participant"),
        readback=True,
    )
    row["events"] = [
        dict(
            actor="editor",
            phase="sibling_" + phase,
            status=200,
            method="GET",
            path=row["comparison"],
            scope=dict(SCOPE),
            state="observed",
            count=0,
            ids=[],
            marker_in_body=False,
            hits=0,
        )
        for phase in ("before", "after", "repeat")
    ]
    row["chain"] = digest(row["events"])
    past = [
        dict(
            operation=dict(sample="control", collection="folder"),
            object_id=3,
            readers=["participant"],
            readback=True,
        )
    ]
    return row, past, op, contract


def test_control_handles_require_original_actor_complete_samples_and_bound_path():
    row, past, op, c = example()

    def entry():
        return obs.comparison(1, 4, row, past, [7, 2], op, {}, c)

    proof = entry()
    assert (
        proof.actors == ("editor",)
        and proof.path == row["comparison"]
        and "path" not in proof.choice()
    )
    assert obs.reference(proof.choice()) != obs.reference(
        dict(root=1, step=4, sample="target")
    )
    before = continuation.comparison_samples(row)
    assert [v["phase"] for v in before["samples"]] == ["before", "after", "repeat"]
    for update in [
        dict(method="POST"),
        dict(scope=dict(SCOPE, partial=True)),
        dict(path="/else"),
        dict(hits=1),
        dict(marker_in_body=True),
        dict(actor="outside"),
        dict(ids=[15]),
        dict(ids=[True]),
        dict(state="missing"),
    ]:
        bad = deepcopy(row)
        bad["events"][1].update(update)
        assert not continuation.comparison_samples(bad)
    past[0]["object_id"] = 2
    with pytest.raises(ValueError):
        entry()


@pytest.mark.parametrize(
    "body,code,scope,same",
    [
        ([], 200, SCOPE, True),
        ([{"id": 8, "note": "different"}], 200, SCOPE, False),
        ([{"id": 15}], 200, SCOPE, False),
        ([{"id": 1}, {"id": 1}], 200, SCOPE, None),
        ([], 200, dict(SCOPE, http_totals=[1]), None),
        ([], 403, None, None),
        ([], 200, None, None),
    ],
)
def test_control_collection_feedback_is_not_a_pass(body, code, scope, same):
    row, past, op, c = example()
    h = obs.comparison(1, 4, row, past, [7, 2], op, {"note": "value"}, c)
    meta = dict(
        status=code, scope=scope, response_sha256=HASH, size=4, marker_in_body=False
    )
    receipt = h.compare("editor", meta, body)
    assert receipt["same_set"] is same
    assert "same" not in receipt and "verdict" not in receipt


def test_credential_grant_cannot_be_reused_for_a_control_read(monkeypatch):
    row, past, op, c = example()
    h = obs.comparison(1, 4, row, past, [7, 2], op, {"note": "v"}, c)
    monkeypatch.setattr(obs, "objects", lambda state: [h])
    reader = obs.Reader(SimpleNamespace(state={}, check_lease=lambda: None))
    assert reader.options("outside") == []
    with pytest.raises(ValueError):
        asyncio.run(reader.observe("outside", h.choice()))
    with pytest.raises(ValueError):
        asyncio.run(reader.observe("editor", dict(h.choice(), path="/other")))
