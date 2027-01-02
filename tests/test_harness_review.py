import copy

import pytest

from yanzhen.acceptanything.harness_review import (
    compare_repeats,
    operation_id,
    report_signal,
)
from yanzhen.verifyagent.schema import digest


def trial(text, actual, initial="print('你好')"):
    spec = dict(
        program=initial + "\nrun()", goal={"basis": "transcript"}, expected=text
    )
    spec["id"] = digest(spec)
    base = dict(
        case=spec,
        observed=dict(value=actual, channel="transcript"),
        snapshot="source",
        state="difference",
        origin="planned",
        image="image",
    )
    base["receipt"] = digest(base)
    return base


@pytest.mark.parametrize(
    "want,actual,signal",
    [
        ("hello", "hello\nmore", "additional_lines"),
        ("hello", "helloworld", "different_value"),
        ('["a", 1]', "['a',1]", "display_notation"),
        ('"x y"', "'xy'", "different_value"),
        ("[1]", "[True]", "different_value"),
        ('status="hello"', "status='hello'", "display_notation"),
        ("a=1\n", "a=1", "different_value"),
        ("id_xxxxxxxxxx", "id_24", "possible_placeholder"),
    ],
)
def test_rendering_never_overrides_result(want, actual, signal):
    t = trial(want, actual)
    snap = copy.deepcopy(t)
    assert report_signal(t) == signal
    assert t == snap


def test_only_ignore_nonfinal_display_text_for_grouping():
    a, b, c, d = [
        trial("3", "2", p)["case"]
        for p in (
            "print(f'name {x}')",
            "print(f'名称 {x}')",
            "print(f'name {y}')",
            "call('name')",
        )
    ]
    assert operation_id(a) == operation_id(b)
    assert len({operation_id(a), operation_id(c), operation_id(d)}) == 3
    assert operation_id(a) != operation_id(dict(a, expected="other"))
    assert operation_id(a) != operation_id(
        dict(a, program="print(f'name {x}')\nread()")
    )


def test_opaque_display():
    base = trial("3", "<example.Thing object at 0x01234>")
    base["state"] = "observed"
    base["case"]["expected"] = None
    assert report_signal(base) == "object_display"


def repeat():
    t = trial("3", "2")
    record = dict(
        run="local",
        index=1,
        attempt=1,
        case=t["case"]["id"],
        original=t["receipt"],
        snapshot=t["snapshot"],
        image=t["image"],
        observed=dict(value="3", channel="transcript"),
        state="consistent",
    )
    record["receipt"] = digest(record)
    return dict(trials=[t], snapshot="source"), record


def test_non_reproducible_output_keeps_both_receipts():
    ledger, row = repeat()
    check = compare_repeats(ledger, "local", [row])[0]
    assert check["states"] == ["difference", "consistent"]
    assert check["distinct_values"] == 2
    assert check["references"] == [ledger["trials"][0]["receipt"], row["receipt"]]
    with pytest.raises(ValueError):
        compare_repeats(ledger, "local", [row, row])


@pytest.mark.parametrize(
    "field,value",
    [
        ("index", False),
        ("index", 2),
        ("snapshot", "another"),
        ("image", "other"),
        ("original", "invalid"),
        ("case", "swapped"),
        ("state", "difference"),
        ("run", "remote"),
        ("attempt", 0),
        ("observed", {"value": "4", "channel": "transcript"}),
    ],
)
def test_reject_rebound_repeats_even_after_rehash(field, value):
    ledger, row = repeat()
    row[field] = value
    row["receipt"] = digest({k: v for k, v in row.items() if k != "receipt"})
    with pytest.raises(ValueError):
        compare_repeats(ledger, "local", [row])


def test_compare_archive_checks_baseline_and_keeps_original_state(tmp_path):
    import hashlib
    import json
    import zipfile

    from yanzhen.acceptanything.harness_review import compare_archive

    ledger, row = repeat()
    ledger["summary"] = {"difference": 1}
    base = ledger["trials"][0]
    policy = dict(version=5, snapshot="source", image="image", cases=[base["case"]])
    plan = {"automation": {"harness": policy}}
    manifest = dict(format_version="fusion-v1", id="local", digest=digest(plan))
    state = dict(
        id="local",
        plan=plan,
        approval=dict(approved=True, digest=digest(plan)),
        harness=ledger,
        decision="inconclusive",
    )
    archive = tmp_path / "workflow.zip"

    def save():
        data = json.dumps(state).encode()
        manifest["files"] = {
            "workflow.json": dict(
                size=len(data), sha256=hashlib.sha256(data).hexdigest()
            )
        }
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("manifest.json", json.dumps(manifest))
            z.writestr("workflow.json", data)

    save()
    data = compare_archive(archive, [row])
    assert data["decision"] == "inconclusive"
    assert data["summary"] == {"difference": 1} and data["repeat_groups"] == 1
    assert data["rows"][0]["recheck"]["states"] == ["difference", "consistent"]
    assert compare_archive(archive)["repeat_groups"] == 0
    ledger["summary"] = {"consistent": 1}
    save()
    with pytest.raises(ValueError):
        compare_archive(archive)
    ledger["summary"] = {"difference": 1}
    state["approval"]["approved"] = False
    save()
    with pytest.raises(ValueError):
        compare_archive(archive)
