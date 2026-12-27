"""Read-only, scoped samples never imply a whole repository passed."""

import asyncio
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import documented_pairs as dp
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")

CATALOG = """### GET /api/chapters

List all chapters.
#### GET /api/chapters/{chapter_id}

Read a single chapter.
"""
PATH = "/api/chapters"
ACTOR = "reader"
A = dict(id=41, title="record-one", description="other")
B = dict(id=42, title="record-two", description="another")
COLL = {"data": {"results": [A, B], "total": 400}}
CASE = dict(
    choice=1,
    title="两份章节的编号与标题",
    expectation="首项与详情一致",
    counterexample="返回恒定记录",
    actor=ACTOR,
)


def make_scope(tmp_path, text=CATALOG):
    (tmp_path / "docs").mkdir(exist_ok=True)
    file = tmp_path / "docs" / "api.md"
    file.write_text(text)
    return SimpleNamespace(root=tmp_path, docs={"docs/api.md": text})


def test_referenced_rows(tmp_path):
    scope = make_scope(tmp_path)
    items = dp.catalog(scope)
    assert len(items) == 1 and items[0]["path"] == PATH
    assert [r["line"] for r in items[0]["basis"]] == [1, 4]
    assert [r["end"] for r in items[0]["basis"]] == [3, 6]
    review["verify_pair_catalog"](items[0], {"documents": list(scope.docs)})
    other = deepcopy(items[0])
    other["detail"] = "/api/chapters/{outcome_id}"
    with pytest.raises(ValueError):
        review["verify_pair_catalog"](other, {"documents": list(scope.docs)})


@pytest.mark.parametrize(
    "text",
    [
        "<!--\n" + CATALOG + "-->",
        "~~~md\n" + CATALOG + "~~~",
        CATALOG + CATALOG,
        CATALOG.replace("GET", "PUT"),
        CATALOG.replace("GET", "POST"),
        CATALOG.replace("{chapter_id}", "{customer_id}"),
        CATALOG.replace("api", "admin"),
        CATALOG.replace("api", "logout"),
        CATALOG.replace("api", "auth"),
        CATALOG.replace("chapter", "member"),
        CATALOG.replace("chapter", "subscriber"),
        CATALOG.replace("chapter", "profile"),
        CATALOG.replace("chapter", "payment"),
        CATALOG.replace("chapter", "session"),
        CATALOG.replace("chapter", "attachment"),
        CATALOG.replace("List all", "List unsupported"),
        CATALOG.replace("single", "specific but deprecated"),
        CATALOG.replace("single", "fictional"),
        CATALOG.replace("Read a single chapter", "Read a single page"),
        CATALOG.replace("GET /api", "GET https://example.invalid"),
        CATALOG.replace("{chapter_id}", "{id}?filter=42"),
        CATALOG.replace("{chapter_id}", "{id}/stats"),
        CATALOG.replace("Read a single", "Example: read a specific"),
        CATALOG.replace("chapters", "../../chapters"),
        CATALOG.replace("single chapter", "single chapter or delete it"),
    ],
)
def test_reject_documents_without_positive_semantics(tmp_path, text):
    assert not dp.catalog(make_scope(tmp_path, text))


@pytest.mark.parametrize(
    "data",
    [
        None,
        False,
        {"results": None},
        {"result": [A, B]},
        [A, A],
        {"results": [A, B], "items": [A, B]},
        {"data": [A], "results": [A, B]},
        [dict(A, id=False)],
        [dict(A, id=0)],
        [dict(A, id="7")],
        [dict(A, id=-1)],
        {"id": 9, "data": [A, B]},
        {"data": {"data": [A, B]}},
        [A, {"name": "untagged"}],
        ["text"],
        [1, 2],
    ],
)
def test_ambiguous_items_and_non_numeric_ids_are_not_bound(data):
    assert dp.collection(data) is None


def test_sample_is_not_user_input():
    assert dp.samples([A]) is None
    assert dp.samples([A, dict(A, id=43)]) is None
    assert dp.detail(dict(data=A, id=9), "title") is None
    assert dp.detail(dict(data=A, title="other"), "title") is None
    assert dp.detail(dict(A, title=False), "title") is None
    assert dp.detail(dict(A, id=True), "title") is None
    sample = dp.samples([A, dict(A, id=43), B])
    assert [x["id"] for x in sample["items"]] == [41, 42]
    assert "record-one" not in str(sample)
    assert dp.collection({"items": [A, B]}) == dp.collection(COLL) == [A, B]


@pytest.mark.parametrize(
    "case",
    [
        dict(CASE, actor="admin"),
        dict(CASE, choice=0),
        dict(CASE, choice=2),
        dict(CASE, choice=True),
        dict(CASE, expectation=""),
        dict(CASE, counterexample="not enough"),
    ],
)
def test_model_selection_is_binding(case, tmp_path):
    opts = dp.catalog(make_scope(tmp_path))
    with pytest.raises(ValueError):
        dp.contract(opts, [ACTOR], dict(reason="有独立依据", cases=[case]), "s")
    with pytest.raises(ValueError):
        dp.contract(opts, [ACTOR], dict(reason="重复操作", cases=[CASE, CASE]), "s")


def sample_job(tmp_path):
    scope = make_scope(tmp_path)
    items = dp.catalog(scope)
    actors = [ACTOR, "anonymous"]
    answer = dict(reason="给出了实体读取要求", cases=[deepcopy(CASE)])
    project = dict(source_sha256=digest(scope.docs))
    proposed = dict(
        input_digest=digest(dp.inputs(items, actors)),
        call=1,
        state="bound",
        actors=actors,
        selection=answer,
        options=items,
        contract=dp.contract(items, actors, answer, project["source_sha256"]),
    )
    plan = dict(
        project=project,
        automation=dict(pairs=proposed),
        target=dict(identities={ACTOR: {}}),
    )
    data = dict(
        plan=plan,
        digest=digest(plan),
        approval=dict(approved=True, digest=digest(plan)),
        gaps=[],
    )
    return SimpleNamespace(
        scope=scope,
        project=project,
        target=SimpleNamespace(identities={ACTOR: {}}),
        state=data,
        check_lease=lambda: None,
        gap=lambda label, reason, **kw: data["gaps"].append(
            dict(source=label, reason=reason, **kw)
        ),
    )


def demo(job, monkeypatch, answers):
    calls = []

    async def respond(bound, actor, method, path):
        assert bound == job and actor == ACTOR and method == "GET"
        result = answers[len(calls)]
        calls.append(path)
        if result is None:
            raise TimeoutError()
        status, body = result if isinstance(result, tuple) else (200, result)
        return dict(
            status=status, response_sha256=digest(body), size=len(json.dumps(body))
        ), body

    monkeypatch.setattr(dp, "request", respond)
    asyncio.run(dp.run(job, lambda: None))
    scope = job.state["plan"]["automation"]["pairs"]["contract"]["subjects"][0]
    result = job.state["pairs_result"]
    row = result["trials"][0]
    review["verify_pair_rows"](row, scope, PATH)
    assert row["chain"] == digest(row["events"]) and result["chain"] == digest(
        result["trials"]
    )
    assert [v["path"] for v in row["events"]] == calls
    assert "record-one" not in str(result) and "record-two" not in str(result)
    assert dp.summary(result)["trials"][0]["steps"] == len(calls)
    return row


@pytest.mark.parametrize(
    "answers,state",
    [
        ([COLL, A, B, A, COLL], "consistent"),
        ([COLL, dict(data=A), dict(data=B), dict(data=A), [B, A]], "consistent"),
        ([COLL, A, A, A, COLL], "difference"),
        ([COLL, A, B, B, COLL], "difference"),
        ([COLL, A, B, dict(A, title="crossed"), COLL], "difference"),
        ([COLL, A, B, A, [B]], "unstable"),
        ([COLL, A, B, A, [A, dict(B, title="renamed")]], "unstable"),
        ([COLL, A, B, dict(A, id=False), COLL], "unsupported"),
        ([COLL, A, B, A, {}], "unsupported"),
        ([{}], "unsupported"),
        ([[]], "insufficient"),
        ([[A]], "insufficient"),
        ([[A, dict(A, id=99)]], "insufficient"),
        ([COLL, None], "unavailable"),
        ([(401, {})], "identity"),
        ([COLL, A, (403, {})], "identity"),
        ([COLL, (302, {})], "unavailable"),
        ([COLL, (500, {})], "unavailable"),
    ],
)
def test_replay_and_controls(tmp_path, monkeypatch, answers, state):
    job = sample_job(tmp_path)
    row = demo(job, monkeypatch, answers)
    assert row["state"] == state and len(row["events"]) == len(answers)
    assert bool(job.state["gaps"]) == (state != "consistent")
    assert [v["path"] for v in row["events"]] == [
        PATH,
        PATH + "/41",
        PATH + "/42",
        PATH + "/41",
        PATH,
    ][: len(answers)]
    with pytest.raises(ValueError):
        asyncio.run(dp.run(job, lambda: None))


@pytest.mark.parametrize(
    "key",
    [
        "path",
        "state",
        "hash",
        "id",
        "role",
        "method",
        "repeat",
        "missing",
        "duplicate",
        "event",
        "inverted",
        "control",
        "count",
    ],
)
def test_review_is_independent_even_if_digests_rewritten(tmp_path, monkeypatch, key):
    job = sample_job(tmp_path)
    row = demo(job, monkeypatch, [COLL, A, B, A, COLL])
    items = row["events"]
    if key == "path":
        items[2]["path"] += "/preview"
    elif key == "state":
        row["state"] = "difference"
    elif key == "hash":
        items[1]["response_sha256"] = ""
    elif key == "id":
        items[0]["sample"]["items"][0]["id"] = True
    elif key == "role":
        items[2]["actor"] = "anonymous"
    elif key == "method":
        items[0]["method"] = "POST"
    elif key == "repeat":
        items[3]["observed"] = items[2]["observed"]
    elif key == "missing":
        items.pop()
    elif key == "duplicate":
        items.append(deepcopy(items[-1]))
    elif key == "event":
        items[2]["state"] = "unknown"
    elif key == "inverted":
        items.reverse()
    elif key == "control":
        items[4]["items"].reverse()
    elif key == "count":
        items[0]["count"] = False
    row["chain"] = digest(items)
    scope = job.state["plan"]["automation"]["pairs"]["contract"]["subjects"][0]
    with pytest.raises((ValueError, KeyError, TypeError)):
        review["verify_pair_rows"](row, scope, PATH)


@pytest.mark.parametrize(
    "key", ["source", "actor", "plan", "catalog", "lease", "approval"]
)
def test_no_requests_before_rechecking_authorization(tmp_path, monkeypatch, key):
    job = sample_job(tmp_path)
    if key == "source":
        (job.scope.root / "docs/api.md").write_text("drift")
    elif key == "catalog":
        job.scope.docs.clear()
    elif key == "actor":
        job.target.identities["other"] = {}
    elif key == "approval":
        job.state["approval"]["approved"] = False
    elif key == "plan":
        job.state["plan"]["automation"]["pairs"]["selection"]["cases"][0]["actor"] = (
            "other"
        )
    elif key == "lease":
        job.check_lease = lambda: (_ for _ in ()).throw(ValueError())
    monkeypatch.setattr(dp, "request", lambda *a: pytest.fail("unexpected request"))
    with pytest.raises(ValueError):
        asyncio.run(dp.run(job, lambda: None))
    assert "pairs_result" not in job.state
