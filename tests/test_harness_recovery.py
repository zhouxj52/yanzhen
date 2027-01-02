"""Do not repeat business effects when a disposable runner is being removed."""

from types import SimpleNamespace as D
import pytest
from yanzhen.verifyagent import source_runner as src
from yanzhen.acceptanything import harness_journeys as j


@pytest.mark.parametrize("remaining", [True, False])
def test_engine_timeout_never_repeats_operation(monkeypatch, remaining):
    called = []

    def docker(*args, **kw):
        called.append(args)
        if len(called) == 1:
            raise ValueError("Docker 执行器操作超时 rm")
        return D(returncode=0, stdout=b"guest" if remaining else b"")

    monkeypatch.setattr(src, "docker", docker)
    effects = []
    with src.removable_container() as cid:
        effects.append(cid)
    assert effects == [cid]
    assert [a[0] for a in called] == (["rm", "ps", "rm"] if remaining else ["rm", "ps"])
    assert called[1][-1] == f"name=^/{cid}$"
    assert all(a[-1] == cid for a in called if a[0] == "rm")


def test_unresolved_cleanup_does_not_pass(monkeypatch):
    def docker(*a, **kw):
        if a[0] == "rm":
            raise ValueError("Docker 执行器操作超时 rm")
        return D(returncode=0, stdout=b"guest")

    monkeypatch.setattr(src, "docker", docker)
    with pytest.raises(ValueError, match="清理"):
        with src.removable_container():
            pass


def test_no_renaming_or_moving_lines_to_repeat_same_diagnosis():
    assert j.failure_key(
        "x 需要来自项目公开调用的返回值、字段或长度，不能是输入或自行计算的结论"
    ) == j.failure_key(
        "y 需要来自项目公开调用的返回值、字段或长度，不能是输入或自行计算的结论"
    )
    assert j.failure_key("第 13 行只允许直接导入") == j.failure_key(
        "第 6 行只允许直接导入"
    )
    assert j.failure_key("缺少定义 Cursor") != j.failure_key("缺少定义 Setting")
