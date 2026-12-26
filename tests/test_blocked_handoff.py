import asyncio
import runpy
from types import SimpleNamespace
import pytest

from yanzhen.acceptanything import assets, exploration, sandbox, source_wheels, triage


def test_advisory_handoff_cannot_exclude_batches(monkeypatch):
    verify = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
    calls = []
    receipts = []

    async def complete(task, request, cls):
        leaf = dict(index=len(calls), status="completed", request_sent=True, task=task)
        calls.append(
            dict(
                task=task,
                status="completed",
                underlying_call=leaf,
                runtime={"framework": "openjiuwen"},
            )
        )
        if cls is triage.Handoff:
            value = cls(
                diagnosis="无法确定入口", next_evidence="运行时版本", batches=[2]
            )
        else:
            assert "serving" not in str(request)
            value = cls(claims=[])
        receipts.append(
            dict(metadata=leaf, unvalidated_model_candidate=value.model_dump())
        )
        return value

    report = {"obligations": []}
    model = SimpleNamespace(complete=complete, calls=calls, max_calls=0)
    groups = [
        {1: dict(path=p, line=1, text="Sort items by price")}
        for p in ("other.md", "guide.md", "guide2.md")
    ]
    groups[-1][1]["item"] = "formal"
    monkeypatch.setattr(exploration, "reading_groups", lambda _: groups)
    asyncio.run(
        exploration.interpret(
            SimpleNamespace(report=report),
            model,
            executable=False,
            blocked_facts=dict(serving=False),
        )
    )
    assert [b["state"] for b in report["reading"]] == ["read"] * 3
    assert [c["task"] for c in calls] == ["interpret_requirements"] * 3 + [
        "environment_handoff"
    ]
    assert report["handoff"]["selection"]["batches"] == [2]
    state = dict(model=dict(calls=calls), design_review=receipts)
    verify["verify_reading"](state, report)
    report["reading"][1]["sources"][0]["path"] = "other.md"
    with pytest.raises(ValueError):
        verify["verify_reading"](state, report)


@pytest.mark.parametrize("ids", [[1, 1], [0], [3], [True]])
def test_unknown_batch_is_never_executed(ids):
    async def complete(task, request, cls):
        return cls(diagnosis="环境缺失", next_evidence="端口", batches=ids)

    report = {}
    assert not asyncio.run(
        triage.handoff(
            report,
            [{}],
            {},
            SimpleNamespace(complete=complete, calls=[], max_calls=0),
            lambda: None,
        )
    )
    assert report["handoff"]["state"] == "unavailable"


def test_extra_requires_exact_active_dependency(monkeypatch):
    def metadata(name, version):
        return dict(
            name=name, version=version, requires_dist=['driver==1.5; extra == "fast"']
        ), "a" * 64

    monkeypatch.setattr(source_wheels, "_metadata", metadata)
    manifest = b"base[fast]==1.0"
    assert (
        source_wheels.authority(manifest, "driver==1.5")["parent"] == "base[fast]==1.0"
    )
    for bad in (b"base==1.0", b"base[slow]==1.0", b"base[fast]>=1.0"):
        assert source_wheels.authority(bad, "driver==1.5") is None
    assert source_wheels.authority(manifest, "driver==1.6") is None


def test_yarn_never_falls_back_to_npm(tmp_path):
    (tmp_path / "package.json").write_text('{"packageManager":"yarn@4.2.0"}')
    with pytest.raises(ValueError, match="Yarn"):
        sandbox.dependency_files(tmp_path, "js")
    assert (
        triage.inventory(SimpleNamespace(root=tmp_path, info={}))["manager"]
        == "yarn@4.2.0"
    )


def test_only_inert_workspace_settings():
    assert assets.workspace_settings(
        {
            "ignoreScripts": True,
            "savePrefix": "",
            "updateNotifier": False,
            "verifyDepsBeforeRun": False,
        },
        {},
    ) == assets.workspace_settings({}, {})
    with pytest.raises(ValueError):
        assets.workspace_settings({"ignoreScripts": False}, {})


def test_diagnosis_reveals_category_but_not_raw_errors(tmp_path):
    sb = SimpleNamespace(
        root=tmp_path,
        info={},
        issues=["private_component 没有静态 Python 依赖声明", "unrelated host output"],
    )
    facts = triage.inventory(sb)
    assert facts["dependencies"] == [
        {"stage": "install", "tool": "Python", "failure": "没有静态 Python 依赖声明"}
    ]
    assert "private_component" not in str(facts) and "unrelated" not in str(facts)


def test_successful_image_does_not_hide_failed_service(tmp_path):
    info = dict(
        services=[{"name": "app"}],
        dependencies=[dict(source="blocked", reason="缺少可安装发行包 driver==1")],
        recovery=[
            dict(
                state="blocked",
                builds=[
                    dict(state="ready", requirement="driver==1", image="sha256:abc")
                ],
            )
        ],
    )
    sb = SimpleNamespace(
        root=tmp_path,
        info=info,
        liveness=lambda: [dict(running=False)],
        diagnostics=lambda: [],
    )
    facts = triage.inventory(sb)
    assert not facts["dependencies"] and facts["resolved_packages"] == ["driver==1"]
    assert not facts["processes"][0]["running"] and not facts["serving"]
    info["recovery"][0]["builds"][0]["state"] = "blocked"
    assert triage.inventory(sb)["dependencies"][0]["tool"] == "pip"
