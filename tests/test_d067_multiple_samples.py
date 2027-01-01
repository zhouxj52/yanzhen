"""Two separately writable examples and a third, untouched sibling."""

import asyncio
import runpy
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import continuation as execute
from yanzhen.acceptanything import scenario
from yanzhen.acceptanything.response_scope import whole_collection
from yanzhen.verifyagent.schema import digest

AUDIT = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
BASE = "folders/<int:folder>"
ITEM = BASE + "/items"
COLOR = BASE + "/colors"
LINK = ITEM + "/<int:item>/links"
ACTORS = {"maker": {"subject": "a"}, "colleague": {"subject": "b"}}
ROOT = {
    "path": "/folders",
    "detail": "/folders/{id}",
    "writer": "maker",
    "reader": "colleague",
    "control": "anonymous",
}


def catalogue():
    def item(entity, fields):
        return [{"entity": "app." + entity, "fields": fields}]

    def relation(entity):
        return {
            "required": True,
            "kind": "PrimaryKeyRelatedField",
            "relation": "app." + entity,
        }

    catalog = {
        ITEM: item("Item", {"name": {"kind": "CharField", "required": True}}),
        COLOR: item("Color", {"title": {"kind": "CharField", "required": True}}),
        LINK: item("Link", {"item": relation("Item"), "color": relation("Color")}),
    }
    paths = [
        BASE,
        ITEM,
        COLOR,
        LINK,
        ITEM + "/<int:item>",
        COLOR + "/<int:c>",
        LINK + "/<int:link>",
    ]
    root = {
        "paired_samples": 1,
        "operations": scenario.operations(ROOT, paths, catalog),
    }
    AUDIT["continuation_catalog"](root, ROOT, set(paths))
    return root


class Local:
    def __init__(self, monkeypatch):
        self.items = {}
        self.root = catalogue()
        self.history = []
        self.alter = None
        self.posted = []
        self.subject = NS(target=NS(model_dump=dict), check_lease=lambda: None)
        plan = {"target": {}, "automation": {"transfers": {"actors": ACTORS}}}
        self.subject.state = {
            "plan": plan,
            "digest": digest(plan),
            "approval": {"approved": True, "digest": digest(plan)},
        }
        monkeypatch.setattr(execute.transfer, "proof_prefix", lambda _: ACTORS)
        monkeypatch.setattr(execute.transfer, "request", self.request)

    async def request(self, job, actor, method, path, body=None, marker=None):
        if actor == "anonymous":
            status, data = 403, {}
        elif method == "POST":
            self.posted.append((path, body))
            key = 100 + len(self.posted)
            data = {"id": key, **body}
            self.items[path + "/" + str(key)] = data
            status = 201
            if self.alter == "after":
                self.items["/folders/7/items/101"]["name"] = "not-the-original"
        elif path in self.items:
            status, data = 200, self.items[path]
        else:
            status = 200
            data = [v for u, v in self.items.items() if u.rsplit("/", 1)[0] == path]
        proof = {
            "status": status,
            "marker_in_body": marker in str(data),
            "response_sha256": digest(data),
            "size": len(str(data)),
        }
        if isinstance(data, list):
            _, proof["scope"] = whole_collection(data)
        return proof, data

    def menu(self):
        _, _, checked = AUDIT["scenario_menu"](self.root, self.history)
        live = scenario.menu(self.root, self.history)
        assert checked == live
        return live

    def audit(self, row):
        prev, controls, opts = AUDIT["scenario_menu"](self.root, self.history)
        assert row["operation"] in opts
        AUDIT["scenario_transaction"](
            ROOT, 7, ACTORS, prev, controls, row, set(), history=self.history
        )

    def add(self, path, sample="target", actor="creator", text=""):
        op = next(
            o for o in self.menu() if o["collection"] == path and o["sample"] == sample
        )
        assert actor in op["actors"]
        row = {
            "call": len(self.history) + 1,
            "operation": op,
            "selection": {"actor": actor, "sample_text": text},
            "events": [],
            "depends_on": digest(self.history),
        }
        parent = {"object_id": 7, "events": [], "chain": digest([])}
        try:
            asyncio.run(
                execute.transaction(
                    self.subject, ROOT, parent, self.history, row, lambda: None
                )
            )
        except ValueError as exc:
            row["error"] = str(exc)
        row.update(**execute.observed(row))
        row.update(
            chain=digest(row["events"]),
            paired=execute.comparison_state(row),
            state="observed" if row["readback"] else "unverified",
        )
        if sample == "second":
            row.update(initial=execute.initial_state(row))
        self.audit(row)
        self.history.append(row)
        return row


def test_no_implicit_reuse_of_control_or_other_example(monkeypatch):
    run = Local(monkeypatch)
    run.add(ITEM)
    control = run.add(ITEM, "control")
    run.add(COLOR)
    assert all(o["sample"] == "target" for o in run.menu() if o["collection"] == LINK)
    one = run.add(LINK, actor="participant")
    assert one["paired"] == "unchanged_ids"
    second = run.add(ITEM, "second")
    assert second["previous"]["object_id"] == 101 and second["object_id"] == 105
    assert not any(o["collection"] == LINK for o in run.menu())
    run.add(COLOR, "second")
    two = run.add(LINK, "second", "participant")
    assert two["initial"] == "retained" and two["paired"] == "unchanged_ids"
    assert two["cross_role"] and two["contrast"]
    assert run.posted[3] == ("/folders/7/items/101/links", {"item": 101, "color": 103})
    assert run.posted[-1] == ("/folders/7/items/105/links", {"item": 105, "color": 106})
    assert (
        control["object_id"] == 102
        and two["comparison"] == "/folders/7/items/102/links"
    )
    assert all("/102/" not in path for path, _ in run.posted)
    assert not run.menu()
    run.history.pop()
    for key, value in (
        ("path", "/wrong"),
        ("object_id", 107),
        ("fields_sha256", two["form_sha256"]),
        ("chain", "0" * 64),
    ):
        tamper = deepcopy(two)
        tamper["previous"][key] = value
        with pytest.raises(ValueError):
            run.audit(tamper)
    for phase in ["previous_before", "previous_after", "previous_repeat"]:
        for key, value in [
            ("object_id", 999),
            ("actor", "intruder"),
            ("path", two["path"]),
            ("matched", False),
        ]:
            tamper = deepcopy(two)
            next(e for e in tamper["events"] if e["phase"] == phase)[key] = value
            for i, event in enumerate(tamper["events"]):
                event["prior"] = digest(tamper["events"][:i])
            tamper["chain"] = digest(tamper["events"])
            with pytest.raises(ValueError):
                run.audit(tamper)


@pytest.mark.parametrize("when", ["before", "after"])
def test_detect_first_record_change_and_never_promote_unconfirmed_reference(
    monkeypatch, when
):
    run = Local(monkeypatch)
    run.add(ITEM)
    run.alter = when
    if when == "before":
        run.items["/folders/7/items/101"]["name"] = "changed"
    result = run.add(ITEM, "second")
    assert len(run.posted) == (1 if when == "before" else 2)
    assert result["initial"] == ("incomplete" if when == "before" else "difference")
    assert not scenario.inventory(run.history, "second")
    assert all(
        row["sample"] != "second" for row in run.menu() if row["collection"] == LINK
    )


def test_legacy_plan_and_unknown_write_never_acquire_new_permission(monkeypatch):
    run = Local(monkeypatch)
    row = run.add(ITEM)
    del run.root["paired_samples"]
    assert not any(o["sample"] == "second" for o in run.menu())
    run.root["paired_samples"] = 1
    row["events"] = [{"method": "POST", "state": "unknown"}]
    row["readback"] = False
    assert not any(o["collection"] == ITEM for o in run.menu())


def test_sample_meaning_follows_its_receipt_not_just_the_object_id(monkeypatch):
    run = Local(monkeypatch)
    one = run.add(ITEM, text="晨光明亮")
    two = run.add(ITEM, "second", text="夜色昏暗")
    assert run.posted[0][1] == {"name": "晨光明亮 " + one["marker"]}
    assert run.posted[1][1] == {"name": "夜色昏暗 " + two["marker"]}
    assert two["initial"] == "retained"
    run.history.pop()
    two["selection"]["sample_text"] = "另一条样本"
    with pytest.raises(ValueError, match="子对象输入"):
        run.audit(two)


@pytest.mark.parametrize(
    "value",
    ["a.example", "10", "a\nx", "密码", "<img>", "账号@x", " a", "a ", "x" * 81, "x/y"],
)
def test_invalid_sample_is_never_interpolated(value):
    op = {"markers": ["title"], "text_capacity": 80}
    assert not scenario.valid_text(op, value)


def test_capacity_is_calculated_from_declared_limits_only():
    def sample(kind, field, limit):
        return scenario.descriptor(
            {
                "entity": "items.Sample",
                "fields": {
                    field: {
                        "kind": kind,
                        "required": True,
                        "maximum": limit,
                    }
                },
            }
        )

    assert "text_capacity" not in sample("CharField", "name", 18)
    assert "text_capacity" not in sample("SlugField", "title", 80)
    assert "text_capacity" not in sample("CharField", "code", 40)
    case = sample("CharField", "text", 24)
    assert case["text_capacity"] == 5
    assert scenario.valid_text(case, "abcde")
    assert not scenario.valid_text(case, "abcdef")
    assert scenario.valid_text(case, "")


def test_same_phrase_cannot_become_a_new_meaning_by_changing_the_marker(monkeypatch):
    run = Local(monkeypatch)
    one = run.add(ITEM, text="Bright Sky")
    assert not scenario.distinct_text("BRIGHT SKY", one)
    two = run.add(ITEM, "second", text="Dark sky")
    run.history.pop()
    two["selection"]["sample_text"] = "Bright Sky"
    with pytest.raises(ValueError, match="跨组区分"):
        run.audit(two)


def test_late_control_cannot_reuse_either_positive(monkeypatch):
    run = Local(monkeypatch)
    run.add(ITEM)
    other = run.add(ITEM, "second")
    readers = other["readers"]
    other["readers"] = ["creator"]
    option = next(o for o in run.menu() if o["collection"] == ITEM)
    assert option["sample"] == "control" and option["actors"] == ["creator"]
    other["readers"] = readers
    del run.items["/folders/7/items/102"]
    refused = run.add(ITEM, "control")
    assert len(run.posted) == 2
    assert not refused["readback"]
    assert "同范围" in refused["error"]


@pytest.mark.parametrize("phase", ["control_read", "control_repeat"])
def test_denied_response_with_a_record_id_is_inconclusive(monkeypatch, phase):
    run = Local(monkeypatch)
    row = run.add(ITEM)
    run.history.pop()
    assert row["contrast"]
    for i, event in enumerate(row["events"]):
        if event["phase"] == phase:
            assert event["status"] == 403
            event["object_id"] = 999
        event["prior"] = digest(row["events"][:i])
    row["chain"] = digest(row["events"])
    assert not execute.observed(row)["contrast"]
    with pytest.raises(ValueError):
        run.audit(row)
    row.update(**execute.observed(row))
    run.audit(row)


def independent_pair(monkeypatch):
    from yanzhen.acceptanything.observed_objects import Object

    run = Local(monkeypatch)
    for sample, item, color in (("target", "晨光", "金色"), ("second", "暮色", "紫色")):
        run.add(ITEM, sample, text=item)
        run.add(COLOR, sample, text=color)
        run.add(LINK, sample, actor="participant")
    rows = run.history
    witnesses = {}
    visits = []
    for i, r in enumerate(rows, 1):
        r.update(goal="one")
        writer = next(step for step in r["events"] if step["phase"] == "writer_read")
        op = r["operation"]
        obj = Object(
            1,
            i,
            r["chain"],
            r["object_id"],
            writer["path"],
            op["collection"],
            run.posted[i - 1][1],
            tuple(ACTORS),
            op["sample"],
        )
        witnesses[1, i] = obj
        visits.append(
            dict(
                call=i,
                action=obj.choice(),
                goal="one",
                actor="maker",
                authorization="ok",
                http=200,
                status="executed",
                after=dict(same_object=True),
                object_receipt=dict(
                    obj.receipt("maker"),
                    received_id=obj.object_id,
                    status=200,
                    fields_sha256=digest(obj.form),
                    same=True,
                ),
            )
        )
    flow = dict(contract=digest(ROOT), rounds=rows)
    return flow, witnesses, visits


@pytest.mark.parametrize(
    "change,expected",
    [
        ("none", "matched"),
        ("one_missing", "incomplete"),
        ("alias", "difference"),
        ("network", "incomplete"),
        ("goal", "incomplete"),
        ("other_role", "incomplete"),
        ("target_goal", None),
        ("broken_contrast", None),
        ("different_writer", None),
    ],
)
def test_relation_projection_requires_one_independent_common_observer(
    monkeypatch, change, expected
):
    from yanzhen.acceptanything import relationship_review as rr

    flow, witnesses, visits = independent_pair(monkeypatch)
    first = visits[0]
    if change == "one_missing":
        visits.pop()
    elif change in ("alias", "network"):
        first["http"] = 200 if change == "alias" else 502
        first["object_receipt"].update(
            status=first["http"],
            received_id=991 if change == "alias" else None,
            fields_sha256=None,
            same=False,
        )
        first["after"].update(same_object=False)
    elif change == "goal":
        first["goal"] = "two"
    elif change == "other_role":
        first["actor"] = first["object_receipt"]["actor"] = "colleague"
    elif change == "target_goal":
        flow["rounds"][0]["goal"] = "another"
    elif change == "broken_contrast":
        flow["rounds"][1]["contrast"] = False
    elif change == "different_writer":
        flow["rounds"][-1]["selection"]["actor"] = "creator"
    state = {
        "scenario_execution": {"flows": [flow], "protocol": "dependent-creation/4"},
        "pilot": {"steps": visits},
        "workflow_state": "COMPLETED",
    }
    plan = {"automation": {"transfers": {"cases": [{"contract": ROOT}]}}}
    by_action = {(1, st["action"]["step"]): [st] for st in visits}
    row = rr.group(flow, 1, 5, witnesses, by_action, list(ACTORS))
    assert (row and row["state"]) == expected
    checked = AUDIT["reviewed_relationships"](state, plan)
    assert checked == ({"relationship_1_6": expected} if expected else {})
    if expected == "matched":
        assert row["readers"] == ["maker"]
        assert [v["cells"][1]["text"] for v in row["records"]] == ["暮色", "紫色", ""]
        assert [v["cells"][0]["call"] for v in row["records"]] == [1, 2, 3]
