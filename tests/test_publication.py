import json
import runpy
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import syndication as pub
from yanzhen.acceptanything.exploration import reading_priority
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
fixtures = runpy.run_path("scripts/fusion-runner/declared_data.py")


def test_reference_only(tmp_path):
    (tmp_path / "tasks.py").write_text("""def load_data():
    call_command("loaddata","public.json")
    call_command("loaddata","sensitive.json")
    call_command("loaddata","dupe.json")
    call_command("loaddata", variable)
    call_command("loaddata","../escape.json")
    raise AssertionError
""")
    for name in ("public", "sensitive", "dupe"):
        f = tmp_path / "app/fixtures" / (name + ".json")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(
            json.dumps(
                [
                    {
                        "model": "catalog.country",
                        "fields": {"token" if name == "sensitive" else "title": "abc"},
                    }
                ]
            )
        )
    f = tmp_path / "other/fixtures/dupe.json"
    f.parent.mkdir(parents=True)
    f.write_text("[]")
    calls = []
    rows = fixtures["load"](
        tmp_path, lambda *a, **k: calls.append(a), SimpleNamespace(atomic=nullcontext)
    )
    assert [x["status"] for x in rows] == [
        "invoked",
        "excluded",
        "missing_or_ambiguous",
    ]
    assert calls == [("loaddata", str(tmp_path / "app/fixtures/public.json"))]


def test_publication_basis_and_binding(tmp_path):
    path = "community_test_plan.md"
    text = "- [ ] Create a new post.\n- [ ] Expected: Atom feeds show the new post."
    assert reading_priority(path, "", text) == "behaviour"

    def options(raw):
        (tmp_path / path).write_text(raw)
        return list(
            pub.requirements(
                SimpleNamespace(
                    root=tmp_path,
                    refs=[(path, 2, raw.splitlines()[1])],
                    docs={path: raw},
                )
            )
        )

    assert options(text)[0][1] == ["atom"]
    assert not options(text.replace("show", "must not show"))
    url = "http://localhost/new"
    html = '<form method="post"><input name="title"><textarea name="body"></textarea><button type="submit">Publish</button></form>'
    assert pub.binding(url, html)["body"] == "body"
    for extra in [
        '<input name="id" value="1">',
        '<input type="password">',
        '<input type="file">',
    ]:
        assert not pub.binding(url, html.replace("</form>", extra + "</form>"))
    assert not pub.binding(url, html + html)
    assert not pub.binding(
        url, html.replace("<form ", '<form action="https://remote.example/" ')
    )
    for href in ("//external.test", "/edit", "/x?token=value", "/remove", "/a#x"):
        assert pub.route(url, href) is None


def test_feed_format():
    data = b"<rss><channel><title>noise</title><item><title>a</title></item></channel></rss>"
    assert pub.titles(data, "rss") == ["a"]
    with pytest.raises(ValueError):
        pub.titles(data, "atom")
    with pytest.raises(ValueError):
        pub.titles(b"<rss/>", "rss")
    assert pub.titles(
        b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>z</title></entry></feed>',
        "atom",
    ) == ["z"]


@pytest.mark.parametrize(
    "fault",
    ["", "missing", "forged", "roles", "contract", "model", "control", "response"],
)
def test_review_checks(fault):
    opt = {
        "actor": "writer",
        "editor": "/new",
        "basis": {"quote": "Add new item", "sha256": "1" * 64, "line": 1, "end": 1},
        "feeds": {"rss": "/feed"},
    }
    sel = {"choice": 1, "order": ["rss"]}
    contract = {
        "source": "2" * 64,
        "binding": digest(opt),
        "selection": digest(sel),
        "actor": "writer",
        "reader": "anonymous",
        "order": ["rss"],
        "counts": [0, 1, 1],
        "negative": [0, 0, 0],
    }
    p = {
        "project": {"source_sha256": contract["source"]},
        "automation": {
            "publication": {
                "options": [opt],
                "selection": sel,
                "call": 1,
                "contract": contract,
            }
        },
    }
    m, n = ["qa-" + i * 20 for i in "ab"]
    result = {
        "marker": m,
        "control": n,
        "verdict": "pass",
        "contract": digest(contract),
        "parent": digest(p),
        "reads": [],
        "write": {"actor": "writer", "state": "received", "http": 302, "path": "/new"},
    }
    for phase in ["before", "after", "repeat"]:
        items = [] if phase == "before" else [m]
        result["reads"].append(
            {
                "actor": "anonymous",
                "kind": "rss",
                "phase": phase,
                "path": "/feed",
                "http": 200,
                "digest": "0" * 64,
                "total": len(items),
                "matches": items,
                "title_digests": list(map(digest, items)),
                "matched": len(items),
                "negative": 0,
            }
        )
    meta = {"status": "completed", "request_sent": True}
    c = {
        "task": "publication_plan",
        "status": "completed",
        "runtime": {"framework": "openjiuwen"},
        "underlying_call": meta,
    }
    s = {
        "publication_result": result,
        "model": {"calls": [c]},
        "approval": {"approved": True, "digest": digest(p)},
        "design_review": [
            {"metadata": meta, "unvalidated_model_candidate": sel.copy()}
        ],
    }
    last = result["reads"][-1]
    if fault == "missing":
        result["reads"].pop()
    if fault == "forged":
        last["title_digests"] = [digest("other")]
    if fault == "roles":
        last["actor"] = "writer"
    if fault == "contract":
        contract["order"] = []
    if fault == "model":
        s["design_review"][0]["unvalidated_model_candidate"]["choice"] = 0
    if fault == "control":
        result["control"] = m
    if fault == "response":
        result["write"]["http"] = 422
    with pytest.raises(ValueError) if fault else nullcontext():
        review["verify_publication"](s, p)
