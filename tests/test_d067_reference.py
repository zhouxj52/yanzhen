"""Declared reference data and one-use form execution."""

import json
import runpy
from copy import deepcopy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import prepared_forms as forms
from yanzhen.acceptanything import reference_groups as groups
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
PATH = "/ledger/new"
SAMPLE = "qa-0123456789abcdef"
REF = dict(
    form=dict(path=PATH, actor="member", fields=[dict(field="section", available=2)]),
    evidence="f" * 64,
)
SOURCE = r"""<?php
namespace Local\DataFixtures;
use Local\Entity\Section;
use Doctrine\Bundle\FixturesBundle\Fixture;
use Doctrine\Persistence\ObjectManager;
final class DirectoryFixtures extends Fixture
{
    public function load(ObjectManager $manager): void {
        $record = new Section();
        $manager->persist($record);
        $manager->flush();
    }
}
"""


def declare(root, src=SOURCE):
    for file, value in {
        "bin/console": "<?php",
        "composer.lock": "{}",
        "composer.json": json.dumps(
            {"require-dev": {"doctrine/doctrine-fixtures-bundle": "^3.1"}}
        ),
        "config/bundles.php": r"Doctrine\Bundle\FixturesBundle\DoctrineFixturesBundle::class => ['dev' => true],",
        "src/DataFixtures/DirectoryFixtures.php": src,
        "src/Entity/Section.php": r"#[ORM\Table(name: 'sample_sections')]",
    }.items():
        dest = root / file
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(value)
    return list(groups.definitions(root))


def test_only_named_template_and_empty_database(tmp_path):
    result = declare(tmp_path)
    assert len(result) == 1
    spec = result[0]
    assert spec["tables"] == {"Section": "sample_sections"}
    review["verify_reference_sources"](tmp_path, spec)
    before = {"sample_sections": 0, "history": 11}
    pending = deepcopy(REF["form"])
    pending["fields"][0]["available"] = 0

    def lookup(form, rows):
        return list(groups.options(tmp_path, {}, result, form, rows))

    selected = lookup(pending, before)
    assert len(selected) == 1 and selected[0]["before"]["other_counts"] == digest(
        {"history": 11}
    )
    assert not lookup(pending, {"sample_sections": 2}) and not lookup(pending, {})
    assert not lookup(REF["form"], before)
    pending["fields"].append({"field": "issuer", "available": 0})
    assert not lookup(pending, before)
    (tmp_path / "bin/console").write_text("different")
    with pytest.raises(ValueError):
        review["verify_reference_sources"](tmp_path, spec)


@pytest.mark.parametrize(
    "key",
    [
        "throw new RuntimeException();",
        "$manager->remove($record);",
        "$manager->getRepository();",
        "new Account();",
        "new $x();",
        "exec('run');",
        "$this->addReference('a', $record);",
        "new \\Local\\Entity\\Personnel();",
        "$em->getConnection();",
        "$bus->dispatch($record);",
    ],
)
def test_external_services_updates_and_dynamic_targets_have_no_authority(tmp_path, key):
    assert not declare(
        tmp_path, SOURCE.replace("$manager->flush();", key + "$manager->flush();")
    )


@pytest.mark.parametrize(
    "old,new",
    [
        ("Section", "Member"),
        ("Section", "Credential"),
        ("Section", "Invoice"),
        ("Section", "Order"),
        ("Section", "GroupPermission"),
        ("Section", "AuthSession"),
        ("Section", "Role"),
        ("extends Fixture", "extends Fixture implements Composite"),
        ("final class DirectoryFixtures", "class Report"),
        ("ObjectManager", "MyRegistry"),
        ("namespace Local", "namespace Another"),
        ("use Local", r"use Vendor"),
        ("$record = new Section();", "$record = build();"),
    ],
)
def test_unrelated_or_mixed_fixtures_not_offered(tmp_path, old, new):
    assert declare(tmp_path, SOURCE.replace(old, new)) == []


def test_skip_when_undeclared_and_reject_aliased_sources(tmp_path):
    assert declare(tmp_path)
    f = tmp_path / "src/Entity/Section.php"
    redirected = tmp_path / "other.php"
    f.rename(redirected)
    f.symlink_to(redirected)
    with pytest.raises(ValueError):
        list(groups.definitions(tmp_path))
    (tmp_path / "composer.json").write_text("{}")
    assert list(groups.definitions(tmp_path)) == []


@pytest.mark.parametrize("kind,sep", [("mysql", "\t"), ("postgres", "|")])
def test_provider_names_are_validated_before_query(kind, sep, monkeypatch):
    issued = []

    def fake(*args, **kwargs):
        sql = args[-1]
        issued.append(sql)
        assert args[3:5] == ("-ec", groups.QUERIES[kind].replace('"SELECT 1"', '"$1"'))
        return "bin\nshelf" if len(issued) == 1 else f"bin{sep}0\nshelf{sep}9"

    monkeypatch.setattr(groups, "call", fake)
    assert groups.inventory(dict(driver=kind, database="id")) == {"bin": 0, "shelf": 9}
    assert len(issued) == 2
    monkeypatch.setattr(groups, "call", lambda *a, **k: "bin\nbad;invalid")
    with pytest.raises(ValueError):
        groups.inventory(dict(driver=kind, database="id"))


@pytest.mark.parametrize(
    "case", ["prior", "zero", "different", "other", "extra", "status", "more"]
)
def test_successful_exit_alone_is_insufficient(case):
    before = dict(rows={"a": 0}, other_counts="b", table_count=2)
    result = dict(
        after=dict(rows={"a": 4}, other_counts="b", table_count=2),
        commands=[dict(exit_code=0)],
        selected_only=True,
    )
    assert groups.changed(before, result)
    if case == "prior":
        before["rows"]["a"] = 1
    elif case == "zero":
        result["after"]["rows"]["a"] = 0
    elif case == "different":
        result["after"]["rows"] = {"b": 5}
    elif case == "other":
        result["after"]["other_counts"] = "c"
    elif case == "extra":
        result["selected_only"] = False
    elif case == "status":
        result["commands"][0]["exit_code"] = 1
    elif case == "more":
        result["after"]["table_count"] = 3
    assert not groups.changed(before, result)


def field(name, typ="text", val="", **extra):
    item = dict(
        name=name,
        type=typ,
        value=val,
        required=False,
        valid=True,
        defaulted=True,
        label="",
        options=[],
        multiple=False,
        min=-1,
        max=-1,
    )
    return {**item, **extra}


def card():
    return dict(
        path=PATH,
        valid=False,
        inputs=[
            field("record[start_date]", val="12/18/2025", required=True),
            field("record[section]", "select-one", options=["6", "7"], required=True),
            field("record[note]", "textarea"),
            field("record[labels][]", "select-multiple"),
            field("record[_token]", "hidden", "private-anti-forgery"),
            field("", "submit", label="Save"),
        ],
    )


def test_traces_have_no_values_and_default_clock_is_bound():
    raw = card()
    public, expected, options = forms.inspect(raw, REF)
    assert options == [["record[section]", "6"]]
    assert (
        public["shape"]
        and "private-" not in str(public)
        and "12/18/" not in str(public)
    )
    assert not any(x[0].endswith("[]") for x in expected)
    raw["valid"] = True
    raw["inputs"][1]["value"] = "6"
    raw["inputs"][2]["value"] = SAMPLE
    after, fields, _ = forms.inspect(raw, REF, SAMPLE)
    assert after == public and dict(fields)["record[note]"] == SAMPLE
    raw["inputs"][1]["value"] = "7"
    assert not forms.inspect(raw, REF, SAMPLE)


@pytest.mark.parametrize(
    "name,value",
    [
        ("user", ""),
        ("space[admin]", ""),
        ("type", "new"),
        ("owner", ""),
        ("recipient[email]", ""),
        ("note", ""),
        ("record[section]", ""),
        ("record[section][]", ""),
        ("record[secret]", ""),
        ("record[method]", "put"),
        ("read[]", ""),
        ("payload[redirect]", ""),
    ],
)
def test_extra_input_refuses_submission(name, value):
    example = card()
    example["inputs"].append(field(name, val=value))
    assert not forms.inspect(example, REF)


@pytest.mark.parametrize(
    "index,change",
    [
        (0, {"value": "2026-12-01 @ 12:34"}),
        (0, {"value": "2025-12-12", "defaulted": False}),
        (0, {"valid": False}),
        (1, {"options": ["1", "1"]}),
        (1, {"options": ["1", "a"]}),
        (1, {"value": "6"}),
        (1, {"options": []}),
        (1, {"name": "item[shelf]"}),
        (2, {"max": 5}),
        (2, {"value": "not empty"}),
        (2, {"name": "body"}),
        (2, {"type": "file"}),
        (2, {"name": "record[id]"}),
        (3, {"multiple": True}),
        (4, {"name": "id"}),
        (4, {"defaulted": False}),
        (5, {"label": "Submit payment"}),
        (5, {"name": "submit"}),
        (5, {"label": "Remove"}),
    ],
)
def test_changes_are_not_silently_applied(index, change):
    example = card()
    example["inputs"][index].update(change)
    assert not forms.inspect(example, REF)


@pytest.mark.parametrize(
    "options,val,allowed",
    [
        (["6", "7"], "6", True),
        (["8", "7", "6"], "6", True),
        (["7"], "6", False),
        (["7", "6", "6"], "6", False),
        (["8", "7", "6"], "8", False),
        (["6", "a"], "6", False),
    ],
)
def test_dependent_select_reorder_is_not_a_substitution(options, val, allowed):
    raw = card()
    changed = deepcopy(raw)
    changed["inputs"][1].update(value=val, options=options)
    assert bool(forms.reconcile(raw, changed, [["record[section]", "6"]])) == allowed


def test_no_existing_record_or_outside_session(monkeypatch):
    origin = "http://127.0.0.1:1234"
    monkeypatch.setattr(forms, "MANAGED_ORIGINS", {origin})
    assert forms.leased(origin + PATH, REF, "member")
    for url in [
        origin + PATH + "?entry=9",
        origin + PATH + "#edit",
        origin + "/ledger/edit",
        "http://localhost:1234" + PATH,
    ]:
        assert not forms.leased(url, REF, "member")
    assert not forms.leased(origin + PATH, REF, "anonymous")
    assert not forms.leased(origin + PATH, REF, "admin")


def test_out_of_scope_no_work(tmp_path):
    import asyncio

    async def never(*args):
        pytest.fail("out-of-scope preparation")

    sb = SimpleNamespace(project={}, root=tmp_path)
    asyncio.run(groups.prepare(sb, None, {}, None, never, lambda: None))


@pytest.mark.parametrize(
    "wrapper, count",
    [
        ("<table><tbody><tr><td>{}</td></tr></tbody></table>", 1),
        ("<table><tbody><tr><td hidden>{}</td></tr></tbody></table>", 1),
        ("<table><tbody><tr><td><input value='{}'></td></tr></tbody></table>", 0),
        ("<table><tbody><tr><td>hello {}</td></tr></tbody></table>", 0),
        ("<table><tbody><tr><td><script>{}</script></td></tr></tbody></table>", 0),
        ("<table><thead><tr><td>{}</td></tr></thead></table>", 0),
        ("<nav><table><tbody><tr><td>{}</td></tr></tbody></table></nav>", 0),
        ("<form><table><tbody><tr><td>{}</td></tr></tbody></table></form>", 0),
        ("<div>{}</div>", 0),
    ],
)
def test_returned_cells_do_not_grant_visible_credit(wrapper, count):
    doc = wrapper.format(SAMPLE).encode()
    fields = forms.cell_counts(doc, SAMPLE, "qa-absent")
    assert fields["matches"] == count and "visible" not in fields
    item = {"status": 200, "cells": fields}
    assert forms.table_state([item]) == "unavailable"
    assert (forms.table_state([item, item]) == "returned") == bool(count)
    assert forms.table_state([item, {**item, "status": 403}]) == "unavailable"
    assert (
        forms.table_state([item, dict(item, cells=dict(fields, absent=1))])
        == "inconclusive"
    )


def test_distinguish_duplicate_markers():
    doc = (
        "<table><tbody>"
        + "<tr><td>"
        + SAMPLE
        + "</td></tr>"
        + "<tr><td>"
        + SAMPLE
        + "</td></tr>"
        + "</tbody></table>"
    )
    item = dict(status=200, cells=forms.cell_counts(doc, SAMPLE, "qa-none"))
    assert forms.table_state([item, item]) == "inconclusive"
