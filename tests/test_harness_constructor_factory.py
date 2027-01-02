"""A context repair must keep the same operation, input, role and evidence."""

import ast
import copy
import hashlib
import json

import pytest

from yanzhen.acceptanything.harness_setup import constructor_factory

OLD = """from sample.store import Basket, Options
from sample.store.runtime import Session
b = Basket()
session = Session()
opts = Options()
saved = await b.submit({"id": 10}, session, opts=opts, role="customer")
{"status": saved.status}
"""
NEW = OLD.replace(
    "Options\nfrom sample.store.runtime import Session",
    "Options, create_basket_session",
).replace("session = Session()", "session = create_basket_session()")
EXAMPLE = """from sample.store import Basket as Cart
from sample.store import create_basket_session as make
cart = Cart()
await cart.submit({"id": 7}, make())
"""
INLINE = OLD.replace("session = Session()\n", "").replace(", session,", ", Session(),")
INLINE_NEW = NEW.replace("session = create_basket_session()\n", "").replace(
    ", session,", ", create_basket_session(),"
)


def error(program=OLD, *, event=None, **changes):
    recipient = next(
        stmt.value
        for stmt in ast.parse(program).body
        if isinstance(stmt, ast.Assign) and stmt.targets[0].id == "b"
    )
    events = [
        {
            "seq": 1,
            "kind": "construct",
            "direct": True,
            "function": "src/sample/store/impl.py:Basket",
            "line": recipient.lineno,
            "column": recipient.col_offset,
            "end_line": recipient.end_lineno,
            "end_column": recipient.end_col_offset,
            **(event or {}),
        }
    ]
    raw = json.dumps(events[0], sort_keys=True, separators=(",", ":")) + "\n"
    return {
        "error": "TypeError",
        "detail": "Session.__init__() missing 1 required positional argument: 'session'",
        "journal": {
            "complete": True,
            "count": 1,
            "events": events,
            "sha256": hashlib.sha256(raw.encode()).hexdigest(),
        },
        **changes,
    }


def test_real_import_and_slot_can_be_demonstrated_inline_or_via_a_variable():
    usage = [EXAMPLE]
    obs = error()
    original = copy.deepcopy((obs, usage))
    assert constructor_factory(OLD, NEW, obs, usage)
    assert (obs, usage) == original
    usage = [EXAMPLE.replace("make()", "s").replace("await", "s = make()\nawait")]
    assert constructor_factory(OLD, NEW, obs, usage)
    assert constructor_factory(
        OLD,
        NEW.replace("create_basket_session", "new_session"),
        obs,
        [EXAMPLE.replace("create_basket_session", "new_session")],
    )
    # The original import may stay when no longer referenced.
    assert constructor_factory(
        OLD,
        NEW.replace(
            "b = Basket()", "from sample.store.runtime import Session\nb = Basket()"
        ),
        obs,
        usage,
    )


def test_named_context_and_existing_import():
    old = (
        OLD.replace("Session", "Context")
        .replace("session", "ctx")
        .replace(", ctx,", ", context=ctx,")
    )
    old = "from sample.store import make_context as fresh\n" + old
    new = old.replace("ctx = Context()", "ctx = fresh()")
    usage = EXAMPLE.replace("create_basket_session", "make_context").replace(
        ", make()", ", context=make()"
    )
    message = "Context.__init__() missing 1 required positional argument: 'context'"
    obs = error(old, detail=message)
    assert constructor_factory(old, new, obs, [usage])
    assert not constructor_factory(
        old, new, obs, [usage.replace("context=make", "role=make")]
    )


def test_factory_exported_from_the_context_module_is_also_documented():
    fresh = "from sample.store.runtime import create_basket_session"
    new = OLD.replace("from sample.store.runtime import Session", fresh).replace(
        "Session()", "create_basket_session()"
    )
    example = EXAMPLE.replace("from sample.store import create_basket_session", fresh)
    assert constructor_factory(OLD, new, error(), [example])
    assert not constructor_factory(OLD, new, error(), [EXAMPLE])


def test_ambiguous_original_symbol_or_overwritten_business_method():
    alias = "another = Session\nsession = "
    old = OLD.replace("session = ", alias)
    new = old.replace("session = Session()", "session = create_basket_session()")
    new = "from sample.store import create_basket_session\n" + new
    assert not constructor_factory(old, new, error(old), [EXAMPLE])
    reassigned = "b.submit = b.list\nsaved = "
    assert not constructor_factory(
        OLD.replace("saved = ", reassigned),
        NEW.replace("saved = ", reassigned),
        error(),
        [EXAMPLE],
    )
    doc = EXAMPLE.replace("await cart", "cart.submit = cart.list\nawait cart")
    assert not constructor_factory(OLD, NEW, error(), [doc])


@pytest.mark.parametrize(
    "update",
    [
        {"error": "AttributeError"},
        {"detail": "Session.__init__() missing 1 required positional argument: 'role'"},
        {
            "detail": "Context.__init__() missing 1 required positional argument: 'context'"
        },
        {"detail": "Session.run() missing 1 required positional argument: 'session'"},
        {
            "detail": "Session.__init__() missing 1 required positional argument: 'session'\n"
        },
        {"value": None},
        {"operation_error": {}},
        {"usage_shape": {}},
        {"await_error": {}},
        {"raw": ""},
        {"journal": None},
        {"journal": {}},
    ],
)
def test_missing_or_ambiguous_error_is_not_permission(update):
    assert not constructor_factory(OLD, NEW, error(**update), [EXAMPLE])


@pytest.mark.parametrize(
    "change",
    [
        {"function": "sample/store.py:Order"},
        {"function": "unrelated/store.py:Basket"},
        {"line": 4},
        {"column": 0},
        {"seq": 2},
        {"direct": False},
        {"kind": "call"},
    ],
)
def test_exact_receiver_provenance(change):
    assert not constructor_factory(OLD, NEW, error(event=change), [EXAMPLE])
    for invalid in ({"sha256": ""}, {"count": 0}, {"complete": False}):
        obs = error()
        obs["journal"].update(invalid)
        assert not constructor_factory(OLD, NEW, obs, [EXAMPLE])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("await cart.submit", "cart.submit"),
        ("cart.submit", "cart.list"),
        ("await cart", "# await cart"),
        ("await cart", "if False: await cart"),
        ("await cart", "make = unknown\nawait cart"),
        ("await cart", "cart = other\nawait cart"),
        ("make()", "make(user='operator')"),
        (", make()", ", session=make()"),
        ('{"id": 7}, make()', 'make(), {"id": 7}'),
        ("store import create", "wrong import create"),
        ("Basket as", "Account as"),
        ("cart = Cart()", "cart = another.Cart()"),
    ],
)
def test_only_same_receiver_method_and_argument_slot_count(old, new):
    assert old in EXAMPLE
    assert not constructor_factory(OLD, NEW, error(), [EXAMPLE.replace(old, new)])


@pytest.mark.parametrize(
    "change",
    [
        ('"customer"', '"manager"'),
        ("10", "11"),
        ("saved.status", "saved.id"),
        ("saved.status", "session"),
        ("submit", "lookup"),
        ("await ", ""),
        ("opts=opts", "opts=None"),
        ("create_basket_session()", "create_basket_session(token='new')"),
        ("Options,", "Options, Replace,"),
        ("session = ", "session = await "),
        ("opts =", "b.reset()\nopts ="),
        ("b = Basket()", "b = Basket(role='staff')"),
    ],
)
def test_no_extra_behavior_or_observation_change(change):
    original, replacement = change
    assert original in NEW
    assert not constructor_factory(
        OLD, NEW.replace(original, replacement), error(), [EXAMPLE]
    )


@pytest.mark.parametrize(
    "name", ["login", "create_admin_session", "make_context", "load_session"]
)
def test_even_an_example_does_not_certify_a_change_of_role_or_resource(name):
    assert not constructor_factory(
        OLD,
        NEW.replace("create_basket_session", name),
        error(),
        [EXAMPLE.replace("create_basket_session", name)],
    )


@pytest.mark.parametrize(
    "change",
    [
        ("saved.status", "session"),
        ("saved.status", "b.status"),
        ('{"status":', 'saved = opts\n{"status":'),
        ("opts = Options()", "opts = Options(session)"),
        ('{"id": 10}, session', 'session, {"id": 10}'),
        (", session,", ", role_data=session,"),
    ],
)
def test_context_cannot_be_a_payload_or_independent_readout(change):
    old, new = OLD.replace(*change), NEW.replace(*change)
    example = EXAMPLE.replace('{"id": 7}, make()', 'make(), {"id": 7}').replace(
        ", make()", ", role_data=make()"
    )
    assert not constructor_factory(old, new, error(old), [EXAMPLE, example])


def test_no_repair_on_partial_evidence_or_wrong_package():
    assert not constructor_factory(OLD, NEW, error(), [])
    assert not constructor_factory(OLD, NEW, error(), [EXAMPLE.split("await")[0]])
    assert not constructor_factory(
        OLD.replace("sample.store.runtime", "unrelated"), NEW, error(), [EXAMPLE]
    )
    assert not constructor_factory(
        OLD.replace("Session()", "Session('viewer')"), NEW, error(), [EXAMPLE]
    )
    assert not constructor_factory(
        OLD.replace("opts = Options()", "opts = Session()"),
        NEW.replace("opts = Options()", "opts = Session()"),
        error(),
        [EXAMPLE],
    )


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("documented_local", [True, False])
def test_inline_repair_is_bound_to_documented_slot(named, documented_local):
    old, new, usage = INLINE, INLINE_NEW, EXAMPLE
    if named:
        old = old.replace(", Session()", ", session=Session()")
        new = new.replace(
            ", create_basket_session()", ", session=create_basket_session()"
        )
        usage = usage.replace(", make()", ", session=make()")
    if documented_local:
        usage = usage.replace("make()", "s").replace("await", "s = make()\nawait")
    assert constructor_factory(old, new, error(old), [usage])
    assert not constructor_factory(old, new, error(old), [])
    assert not constructor_factory(
        old, new, error(old), [usage.replace("submit", "read")]
    )
    assert not constructor_factory(
        old, new, error(old), [usage.replace("Basket", "Review")]
    )
    assert not constructor_factory(
        old, new, error(old), [usage.replace("sample.store", "wrong.store")]
    )


def test_inline_is_distinct_from_assigned_preserving_evaluation_order():
    assert not constructor_factory(INLINE, NEW, error(INLINE), [EXAMPLE])
    assert not constructor_factory(OLD, INLINE_NEW, error(), [EXAMPLE])
    assert not constructor_factory(
        INLINE,
        INLINE_NEW,
        error(INLINE),
        [
            EXAMPLE.replace(", make()", ", session=make()"),
            EXAMPLE.replace('{"id": 7}, make()', 'make(), {"id": 7}'),
        ],
    )
    assert constructor_factory(
        INLINE.replace('{"id": 10}, ', '{"id": 10},\n  '),
        INLINE_NEW,
        error(INLINE),
        [EXAMPLE],
    )


@pytest.mark.parametrize(
    "change",
    [
        ("customer", "manager"),
        ("opts=opts", "opts=None"),
        ('"id": 10', '"id": 11'),
        ("await b.submit", "await b.pay"),
        ("await b.submit", "await c.submit"),
        ("await ", ""),
        ("saved.status", "saved.token"),
        ("opts = Options()", "opts = Options()\nb.clear()"),
        ("create_basket_session()", "create_basket_session(role='staff')"),
        ("create_basket_session()", "await create_basket_session()"),
        ("create_basket_session()", "wrap(create_basket_session())"),
        ("create_basket_session()", "session=create_basket_session()"),
        ("create_basket_session()", "create_basket_session(), create_basket_session()"),
        ('opts=opts, role="customer"', 'role="customer", opts=opts'),
    ],
)
def test_inline_only_replaces_a_single_zero_arg_callee(change):
    assert change[0] in INLINE_NEW
    assert not constructor_factory(
        INLINE, INLINE_NEW.replace(*change), error(INLINE), [EXAMPLE]
    )


@pytest.mark.parametrize(
    "arg",
    [
        "Session('manager')",
        "wrap(Session())",
        "Session(), Session()",
        "await Session()",
    ],
)
def test_inline_constructor_is_unique_and_direct(arg):
    before = INLINE.replace("Session()", arg)
    assert not constructor_factory(before, INLINE_NEW, error(before), [EXAMPLE])


def test_inline_requires_proven_scope_and_unambiguous_prior_execution():
    for patch in ["other()", "b.read()", "(x := opts)", "*args"]:
        old = INLINE.replace('{"id": 10}', patch)
        new = INLINE_NEW.replace('{"id": 10}', patch)
        assert not constructor_factory(old, new, error(old), [EXAMPLE])
    for update in [
        {"operation_error": {}},
        {"raw": 0},
        {"journal": {}},
        {"detail": "Session.__init__() missing 1 required positional argument: 'role'"},
        {"event": {"line": 5}},
        {"event": {"function": "sample/other.py:Basket"}},
    ]:
        assert not constructor_factory(
            INLINE, INLINE_NEW, error(INLINE, **update), [EXAMPLE]
        )
    old = INLINE.replace("sample.store.runtime", "another")
    assert not constructor_factory(old, INLINE_NEW, error(old), [EXAMPLE])


def test_inline_does_not_authorize_a_role_or_primary_business_argument():
    for slot in ["role", "account", "data"]:
        old = INLINE.replace(", Session()", f", {slot}=Session()").replace(
            ', role="customer"', ""
        )
        new = INLINE_NEW.replace(
            ", create_basket_session()", f", {slot}=create_basket_session()"
        ).replace(', role="customer"', "")
        usage = EXAMPLE.replace(", make()", f", {slot}=make()")
        assert not constructor_factory(old, new, error(old), [usage])
    old = INLINE.replace('{"id": 10}, Session()', 'Session(), {"id": 10}')
    new = INLINE_NEW.replace(
        '{"id": 10}, create_basket_session()', 'create_basket_session(), {"id": 10}'
    )
    usage = EXAMPLE.replace('{"id": 7}, make()', 'make(), {"id": 7}')
    assert not constructor_factory(old, new, error(old), [usage])
    assert not constructor_factory(
        INLINE,
        INLINE_NEW.replace("create_basket_session", "create_manager_session"),
        error(INLINE),
        [EXAMPLE.replace("create_basket_session", "create_manager_session")],
    )
