"""Two separately writable examples and a third, untouched sibling."""

import asyncio
from copy import deepcopy
import runpy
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
        self.subject = NS(target=NS(model_dump=lambda: {}), check_lease=lambda: None)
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

    def add(self, path, sample="target", actor="creator"):
        op = next(
            o for o in self.menu() if o["collection"] == path and o["sample"] == sample
        )
        assert actor in op["actors"]
        row = {
            "call": len(self.history) + 1,
            "operation": op,
            "selection": {"actor": actor},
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
        control["object_id"] == 102 and two["comparison"] == "/folders/7/items/102/links"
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
