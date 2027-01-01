import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything.lookup import sources, targets
from yanzhen.verifyagent.schema import digest


def test_requires_title_search_not_an_engineering_mention(tmp_path):
    doc = tmp_path / "Usage.md"
    lines = [
        "Search by title.",
        "Cannot search by title.",
        "Search by date.",
        "不支持搜索标题。",
        "可搜索所有字段。",
    ]
    doc.write_text("\n".join(lines))
    scope = SimpleNamespace(
        root=tmp_path, refs=[("Usage.md", i, x) for i, x in enumerate(lines, 1)]
    )
    assert [x["line"] for x in sources(scope)] == [1, 5]
    assert targets(["Books", "Books", "Contact", "name@site.invalid"]) == [
        dict(hash=digest("Contact"), length=7)
    ]


def test_independent_readback_rejects_echo_partial_and_shared_context():
    script = (
        Path(__file__).resolve().parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    verify = runpy.run_path(str(script))["verify_lookup_reads"]
    obj = digest("Manual")
    phases = ["miss", "hit", "repeat"]
    control = "qa" + "0" * 24
    option = {"actor": "anonymous", "form": {"path": "/"}}
    reads = [
        dict(
            phase=k,
            context=str(i) * 20,
            actor="anonymous",
            http=200,
            path="/",
            term=obj if i else digest(control),
            response=digest(i),
            before=[obj],
            after=[obj] if i else [],
        )
        for i, k in enumerate(phases)
    ]
    option["objects"] = [{"link": digest("/record/2")}]
    for i, r in enumerate(reads):
        r.update(
            before_links=[digest("/record/2")], links=[digest("/record/2")] if i else []
        )
    row = dict(verdict="pass", reads=reads, control=control)
    verify(row, option, phases, obj)
    reads[2]["links"] = [digest("/unrelated")]
    with pytest.raises(ValueError):
        verify(row, option, phases, obj)
    reads[2]["links"] = [digest("/record/2")]
    reads[0]["links"] = [digest("/record/2")]
    reads[0]["after"] = [obj]
    with pytest.raises(ValueError):
        verify(row, option, phases, obj)
    reads[0]["after"] = []
    reads[0]["links"] = []
    reads[-1]["context"] = reads[1]["context"]
    with pytest.raises(ValueError):
        verify(row, option, phases, obj)
    reads.pop()
    with pytest.raises(ValueError):
        verify(row, option, phases, obj)
