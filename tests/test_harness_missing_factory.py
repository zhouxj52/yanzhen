"""A missing prerequisite may be repaired. The target operation stays frozen."""

import ast
import hashlib
import json

import pytest

from yanzhen.acceptanything.harness_setup import missing_factory

FIXTURE = """from sample.client import Store
store = Store()
bucket = store.get_or_create_bucket(name="one")
await bucket.put("abc")
result = bucket.read()
{'loaded':result}
"""
REPAIR = FIXTURE.replace("store.get_or_create_bucket", "await store.create_bucket")
USAGE = """from sample.client import Store as Client
s = Client()
b = await s.create_bucket(name='demo')
"""


def evidence(before=FIXTURE, *, add=None, **overrides):
    ctor = ast.parse(before).body[1].value
    event = {
        "seq": 1,
        "kind": "construct",
        "line": ctor.lineno,
        "column": ctor.col_offset,
        "end_line": ctor.end_lineno,
        "end_column": ctor.end_col_offset,
        "function": "src/sample/client.py:Store",
        "direct": True,
        **overrides,
    }
    events = [event] + ([add] if add else [])
    data = "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events
    )
    return {
        "error": "AttributeError",
        "detail": "'Store' object has no attribute 'get_or_create_bucket'",
        "journal": {
            "events": events,
            "complete": True,
            "count": len(events),
            "sha256": hashlib.sha256(data.encode()).hexdigest(),
        },
    }


def test_same_project_constructor_same_resources_unchanged_calls():
    assert missing_factory(FIXTURE, REPAIR, evidence(), [USAGE])
    old = FIXTURE.replace(
        "store.get_or_create_bucket", "await store.get_or_create_bucket"
    )
    assert missing_factory(old, REPAIR, evidence(old), [USAGE])
    assert missing_factory(
        FIXTURE,
        REPAIR.replace("await store", "store"),
        evidence(),
        [USAGE.replace("await ", "")],
    )
    assert missing_factory(
        FIXTURE, REPAIR, evidence(function="sample/client/__init__.py:Store"), [USAGE]
    )


@pytest.mark.parametrize(
    "field",
    [
        {"error": "ValueError"},
        {"detail": "not found"},
        {"detail": "'Other' object has no attribute 'get_or_create_bucket'"},
        {"detail": "another 'Store' object has no attribute 'get_or_create_bucket'"},
        {"detail": "'Store' object has no attribute 'get_or_create_other'"},
        {"journal": {}},
    ],
)
def test_only_explicit_evidence_for_the_exact_error(field):
    assert not missing_factory(FIXTURE, REPAIR, {**evidence(), **field}, [USAGE])


@pytest.mark.parametrize(
    "change",
    [
        {"function": "other/client.py:Store"},
        {"function": "sample/client.py:Other"},
        {"kind": "call"},
        {"column": 4},
        {"line": 1},
        {"seq": 2},
        {"direct": False},
        {
            "add": {
                "seq": 2,
                "kind": "call",
                "line": 3,
                "function": "sample/client.py:9:Store.get_or_create_bucket",
            }
        },
    ],
)
def test_requires_a_verified_constructor_not_just_a_name(change):
    assert not missing_factory(FIXTURE, REPAIR, evidence(**change), [USAGE])
    stale = evidence()
    stale["journal"]["sha256"] = "0" * 64
    assert not missing_factory(FIXTURE, REPAIR, stale, [USAGE])
    stale = evidence()
    stale["journal"]["complete"] = False
    assert not missing_factory(FIXTURE, REPAIR, stale, [USAGE])


@pytest.mark.parametrize(
    "usage",
    [
        [],
        [""],
        ["from sample.client import Store"],
        ["await Store.create_bucket(name)"],
        [USAGE.replace("sample.client", "sample.other")],
        [USAGE.replace("Store", "Elsewhere")],
        [USAGE.replace("await ", "")],
        [USAGE.replace("s.create_bucket", "other.create_bucket")],
        [USAGE.replace("b = ", "s = Other()\nb = ")],
        [USAGE.replace("s = Client()", "s = custom()")],
        [USAGE.replace("s = Client()", "s = Client()\ns = custom()")],
        [USAGE.replace("s = Client()", "# s = Client()")],
        [repr(USAGE)],
        [USAGE.replace("b = ", "# b = ")],
        [USAGE.replace("create_bucket", "create_store")],
    ],
)
def test_usage_must_demonstrate_the_same_receiver_and_call(usage):
    assert not missing_factory(FIXTURE, REPAIR, evidence(), usage)


@pytest.mark.parametrize(
    "changed",
    [
        REPAIR.replace("one", "two"),
        REPAIR.replace("name=", "other="),
        REPAIR.replace("store.create_bucket", "other.create_bucket"),
        REPAIR.replace("bucket.put", "bucket.overwrite"),
        REPAIR.replace("await bucket", "bucket"),
        REPAIR.replace("result = bucket.read()", "result = bucket.first()"),
        REPAIR.replace("loaded", "other"),
        REPAIR.replace("':result", "':result[0]"),
        REPAIR.replace("Store()", "Store('abc')"),
        REPAIR.replace("Store", "NewStore"),
        REPAIR.replace("result =", "other = bucket.read()\nresult ="),
        REPAIR.replace("abc", "test"),
        REPAIR.replace("bucket = await", "another = await"),
        REPAIR.replace("create_bucket", "delete_bucket"),
        REPAIR.replace("create_bucket", "create_user"),
        REPAIR.replace("create_bucket", "get_bucket"),
        REPAIR.replace("create_bucket", "build_payload"),
        "not python!",
        FIXTURE,
    ],
)
def test_never_relaxes_the_action_inputs_or_output(changed):
    assert not missing_factory(FIXTURE, changed, evidence(), [USAGE, changed])


@pytest.mark.parametrize(
    "tail",
    [
        "{'x':bucket}",
        "{'x':bucket.name}",
        "x=bucket\n{'x':x}",
        "x=bucket.id\n{'x':x}",
        "bucket.save()\n{'x':store.read()}",
        "bucket.save()\n{'x':bucket.name}",
        "bucket=store.other()\n{'x':bucket.read()}",
        "x=bucket.read()\nx=store.read()\n{'x':x}",
        "x=bucket.read()\n{'x':x,'y':bucket.name}",
        "from sample import other as bucket\n{'x':bucket.read()}",
        "other=store.get_or_create_bucket(name='b')\n{'x':bucket.read()}",
    ],
)
def test_factory_return_cannot_directly_supply_observations(tail):
    old = FIXTURE.split("await bucket")[0] + tail
    revised = REPAIR.split("await bucket")[0] + tail
    assert not missing_factory(old, revised, evidence(), [USAGE])


def test_no_prior_wait_may_be_removed_and_no_original_read_may_be_replaced():
    old = FIXTURE.replace(
        "store.get_or_create_bucket", "await store.get_or_create_bucket"
    )
    assert not missing_factory(
        old,
        REPAIR.replace("await store", "store"),
        evidence(old),
        [USAGE.replace("await ", "")],
    )
    old = FIXTURE.replace("get_or_create_bucket", "fetch_bucket")
    obs = evidence()
    obs["detail"] = obs["detail"].replace("get_or_create_bucket", "fetch_bucket")
    assert not missing_factory(old, REPAIR, obs, [USAGE])


def test_example_scoped_imports_have_to_be_resolved_within_an_async_entrypoint():
    wrapped = """from sample.client import Store

async def main():
    manager = Store()
    trial = await manager.create_bucket(name="example")
    await trial.put("sample")

asyncio.run(main())
"""
    assert missing_factory(FIXTURE, REPAIR, evidence(), [wrapped])
    assert not missing_factory(
        FIXTURE, REPAIR, evidence(), [wrapped.replace("main():", "main(Store):")]
    )
    assert not missing_factory(
        FIXTURE,
        REPAIR,
        evidence(),
        [wrapped.replace("manager = Store()", "manager = Other()")],
    )
