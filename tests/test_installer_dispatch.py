"""Keep first-use planning isolated from ordinary account preparation."""

import asyncio
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import bootstrap, installer_sequence, recovery


@pytest.mark.parametrize("wizard", ("stop", "completed", "absent", "not-ready", "other"))
def test_dispatch_preserves_normal_onboarding_without_replaying_setup(monkeypatch, wizard):
    model = object()
    save = lambda: None
    events = []
    info = {"recovery": [{"options": [{"kind": "another_choice"}]}]}
    if wizard != "other":
        info["php_initialization"] = {
            "state": "not_ready" if wizard == "not-ready" else "service_responded",
            "profile": {"mode": "isolated_new_database"},
        }
    sb = SimpleNamespace(info=info, sessions=[], library=False, origin=None)

    async def sequence(target, planner, persist):
        assert target is sb and planner is model and persist is save
        events.append("sequence")
        if wizard != "absent":
            info["recovery"].append({"options": [{"kind": "installer_sequence"}]})
        return wizard != "stop"

    async def prepare(target, on_verified, setup_planner=None):
        assert target is sb and callable(on_verified)
        if setup_planner:
            assert setup_planner == (model, save)
        events.append("account_setup" if setup_planner else "identity")
        target.sessions.append(object())

    monkeypatch.setattr(installer_sequence, "prepare", sequence)
    monkeypatch.setattr(bootstrap, "prepare", prepare)
    asyncio.run(recovery.onboard(sb, model, save))
    assert events == {
        "stop": ["sequence"],
        "completed": ["sequence", "identity"],
        "absent": ["sequence", "account_setup"],
        "not-ready": ["account_setup"],
        "other": ["identity"],
    }[wizard]


@pytest.mark.parametrize("choice", (0, 1, 2))
def test_installer_planner_decision_is_scoped_and_saved(choice):
    class Planner:
        calls = ()
        max_calls = 0

        async def complete(self, task, request, schema):
            assert task == "restore_environment"
            assert "首次安装引导" in request["instruction"]
            assert "不重发" in request["instruction"]
            return schema(choice=choice, purpose="根据安装页面核对步骤")

    options = [{"kind": "installer_sequence"}]
    log, saved = [], []
    answer = asyncio.run(recovery.choose(
        Planner(), log, {}, options, lambda: saved.append(log[-1]["state"])
    ))
    assert saved == ["planning", ("declined", "selected", "unavailable")[choice]]
    assert answer == (options[0] if choice == 1 else None)
