"""Documented access syntax only. No project execution or observed values."""

import ast
import json

import pytest

from yanzhen.acceptanything import harness_access
from yanzhen.verifyagent.schema import digest


def packet(*usage, signatures=""):
    return {
        "topic": "shop",
        "packages": ["shop"],
        "sources": [{"path": "guide.md", "sha256": "a" * 64, "line": 30}],
        "usage": list(usage),
        "signatures": signatures,
    }


def plan(program, path="guide.md"):
    return {
        "program": program,
        "expected": "example answer can never be evidence here",
        "source": {"path": path, "sha256": "a" * 64},
        "goal": {"topic": "shop", "execution": digest(ast.dump(ast.parse(program)))},
    }


PACKAGE = "from shop.io import Store\n"
PAGE = packet(PACKAGE + "store = Store()\nstore.read()")


def test_public_api_bound_through_async_aliases_without_sample_input_or_output():
    page = packet("from shop.runtime import Flow\nf = Flow()\nawait f.invoke()")
    case = plan("""from shop.runtime import Flow as Job
import asyncio as loop
job = Job('sampleKey')
resp = loop.run(job.invoke('sampleInput'))
alias = resp.result
print('display-value', alias['output'])
resp.state""")
    case["goal"]["readout"] = "print('invented')"
    before = json.dumps([page, case])
    assert harness_access.hints(page, [case, case]) == [
        "shop.runtime.Flow.invoke → out.result['output']",
        "shop.runtime.Flow.invoke → out.state",
    ]
    assert json.dumps([page, case]) == before


def test_fully_qualified_class_method_and_direct_function_are_independent():
    page = packet("import shop.io as io\nio.Store.read()\nio.read()")
    cases = [
        plan("import shop.io\nshop.io.Store.read().record.name"),
        plan("from shop.io import read as load\n(await load())['count']"),
    ]
    assert set(harness_access.hints(page, cases)) == {
        "shop.io.Store.read → out.record.name",
        "shop.io.read → out['count']",
    }


def test_signature_order_and_homonyms_do_not_bind_a_different_module():
    primary = "from shop.io import Store\n"
    other = "from shop.files import Store\n"
    page = packet(
        signatures=primary + "from shop.io import Config\nawait Store.read(key)"
    )
    cases = [
        plan(primary + "Store().read().record.name"),
        plan(primary + "Store().write().other"),
        plan(other + "Store().read().other"),
        plan("from other.io import Store\nStore().read().sibling"),
        plan("from shop.io import Another\nAnother().read().different"),
    ]
    assert harness_access.hints(page, cases) == ["shop.io.Store.read → out.record.name"]
    page["signatures"] += "\n" + other
    assert not harness_access.hints(page, cases)
    page["usage"] = PAGE["usage"]
    assert harness_access.hints(page, cases) == ["shop.io.Store.read → out.record.name"]


def test_explicit_symbols_only_do_not_follow_reassignment_or_shadowing():
    case = plan(PACKAGE + "x = Store().read()\nx = 3\nx.record.name")
    assert not harness_access.hints(PAGE, [case])
    case = plan(PACKAGE + "Store = something_else\nStore().read().other")
    assert not harness_access.hints(PAGE, [case])
    assert not harness_access.hints(
        packet("unbound.read()"), [plan(PACKAGE + "Store().read().x")]
    )


@pytest.mark.parametrize(
    "tail",
    [
        "r.__dict__",
        "r._private",
        "r['__builtins__']",
        "r['accessToken']",
        "r['api_key']",
        "r.value.cookie",
        "r.password",
        "r.credential",
        "r.Authorization",
        "r.get('SECRET')",
        "r.get('one;bad')",
        "r.get(key)",
        "r[1]",
        "r[True]",
        "r[key].name",
        "r['name' + part]",
        "getattr(r, 'data')",
        "assert r.data == 'some value'",
        "print(r.data is not None)",
        "if r:\n    print(r.name)",
        "r.name = 'default'",
        "r.get('expected')",
        "r.status == 'ok'",
        "r.私有",
        "r.__class__.name",
        "exec('r.data')",
        "r.format().value",
        "r['customerName']",
        "r['orderReference']",
        "r['secret_code']",
        "r['exampleValue']",
    ],
)
def test_no_private_dynamic_judgment_or_caller_supplied_input_keys(tail):
    code = (
        PACKAGE
        + "r = Store('customerName').read({'orderReference': 1}, name='exampleValue')\n"
    )
    assert not harness_access.hints(PAGE, [plan(code + tail)])


def test_untrusted_syntax_digest_and_snapshot_drift_do_not_supply_paths():
    case = plan(PACKAGE + "Store().read().name")
    assert not harness_access.hints(
        PAGE,
        [
            {},
            None,
            {"source": []},
            {"source": {"path": "guide.md"}, "program": "[:!"},
            {**case, "program": PACKAGE + "Store().read().forged"},
            {**case, "source": {"path": "guide.md", "sha256": "x"}},
            {**case, "source": {"path": "source.py"}},
            {**case, "goal": {"topic": "shop2"}},
            {**case, "goal": {"topic": ["shop"]}},
            plan("from shop.io import *\nStore().read().data"),
        ],
    )
    assert not harness_access.hints({**PAGE, "packages": ["other"]}, [case])


def test_short_readout_is_preserved_when_nested_key_was_supplied_by_the_example():
    case = plan(
        PACKAGE + "r = Store().read({'customInput': 'other'})\nr.record['customInput']"
    )
    assert harness_access.hints(PAGE, [case]) == ["shop.io.Store.read → out.record"]


def test_usage_path_matching_and_nested_get_suppress_literals():
    page = {**packet(), "usage_paths": [{"usage": PACKAGE + "Store().read()"}]}
    case = plan(
        PACKAGE
        + "row = Store().read(119)\nprint(f'output: {row.get(\"record\").name}')"
    )
    assert harness_access.hints(page, [case]) == [
        "shop.io.Store.read → out.get('record').name"
    ]


def test_context_budget_is_deterministic_and_considers_late_documents():
    cases = [
        plan(PACKAGE + f"Store().read().field_{i}", "sibling.md") for i in range(200)
    ]
    cases.append(plan(PACKAGE + "Store().read().preferred"))
    first = harness_access.hints(PAGE, cases)
    assert first == harness_access.hints(PAGE, reversed(cases))
    assert first[0] == "shop.io.Store.read → out.preferred"
    assert len(json.dumps(first, ensure_ascii=False)) <= 480


def test_last_assignment_is_read_before_rebinding():
    case = plan(PACKAGE + "response = Store().read()\nresponse = response.entry")
    assert harness_access.hints(PAGE, [case]) == ["shop.io.Store.read → out.entry"]


def test_omit_input_record_identifiers_and_values():
    case = plan(
        PACKAGE + "k = 'customName'\nx = Store().read(dict(knownName=k))\n"
        "(x['customName'], x.knownName)"
    )
    assert not harness_access.hints(PAGE, [case])


def test_no_program_or_inputs_cached_across_pages():
    marker = "uniqueSampleInput7822"
    case = plan(PACKAGE + f"x = Store().read('{marker}')\nx.entry")
    before = harness_access.hints(PAGE, [case])
    assert before == ["shop.io.Store.read → out.entry"]
    assert marker not in repr(harness_access._CACHE)
    assert not harness_access.hints(PAGE, [{**case, "goal": {"execution": "0" * 64}}])
    assert not harness_access.hints(
        packet("from shop.io import Store\nStore().write()"), [case]
    )


def test_callback_return_and_method_parameter_are_not_user_authored_result_keys():
    sample = plan(
        PACKAGE
        + "class Entry:\n    def produce(self):\n        return {'output': 'secret-input'}\n"
        "r = Store().read(offset=2)\n(r.result.get('output',{}),r['offset'])"
    )
    assert set(harness_access.hints(PAGE, [sample])) == {
        "shop.io.Store.read → out.result.get('output')",
        "shop.io.Store.read → out['offset']",
    }
