"""Moving an invalid keyword to a documented constructor must conserve inputs."""

import hashlib
import json

import pytest

from yanzhen.acceptanything.harness_setup import relocate_keyword

PRE = """from sample.render import Renderer
options = {'theme':'plain'}
result = await Renderer.render("hello", locale="en", options=options)
{'output': result.text}
"""
POST = """from sample.render import Renderer
options = {'theme':'plain'}
client = Renderer(options=options)
result = await client.render("hello", locale="en")
{'output': result.text}
"""
DOC = """from sample.render import Renderer as Driver
settings = {'theme':'blue'}
r = Driver(options=settings)
"""
DETAIL = "Renderer.render() got an unexpected keyword argument 'options'"


def evidence(*events):
    data = "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events
    )
    return {
        "error": "TypeError",
        "detail": DETAIL,
        "journal": {
            "events": list(events),
            "count": len(events),
            "complete": True,
            "sha256": hashlib.sha256(data.encode()).hexdigest(),
        },
    }


def test_one_rejected_keyword_only():
    assert relocate_keyword(PRE, POST, evidence(), [DOC])
    assert relocate_keyword(
        PRE,
        POST,
        evidence(),
        [
            DOC.replace(
                "r = Driver(options=settings)",
                "builder.add('step', Driver(options=settings))",
            )
        ],
    )
    assert relocate_keyword(
        PRE.replace("options=options", "options={'theme':'plain'}"),
        POST.replace("options=options", "options={'theme':'plain'}"),
        evidence(),
        [DOC],
    )
    assert relocate_keyword(
        PRE.replace("await ", ""), POST.replace("await ", ""), evidence(), [DOC]
    )
    assert relocate_keyword(
        PRE.replace("Renderer", "Renderer as R", 1).replace(
            "Renderer.render", "R.render"
        ),
        POST.replace("Renderer", "Renderer as R", 1).replace(
            "Renderer(options", "R(options"
        ),
        evidence(),
        [DOC],
    )


@pytest.mark.parametrize(
    "changed",
    [
        PRE,
        POST.replace("hello", "bye"),
        POST.replace("theme", "color"),
        POST.replace('en"', 'fr"'),
        POST.replace("options=options", "options={}"),
        POST.replace("options=options", "options=options.copy()"),
        POST.replace("options=options", "settings=options"),
        POST.replace("options=options", "options=options, style='bold'"),
        POST.replace("options=options", "options"),
        POST.replace("options=options", "**{'options':options}"),
        POST.replace("client.render", "client.reset"),
        POST.replace("client.render", "Renderer.render"),
        POST.replace("client.render", "other.render"),
        POST.replace("await ", ""),
        POST.replace("client = Renderer", "client = Fake"),
        POST.replace("client", "options"),
        POST.replace("client", "result"),
        POST.replace("client", "len"),
        POST.replace("client", "Renderer"),
        POST.replace("client", "__test"),
        POST.replace("client = Renderer", "client = other = Renderer"),
        POST.replace("client = Renderer", "client = await Renderer"),
        POST.replace("result.text", "result.other"),
        POST.replace("result.text", "client.text"),
        POST.replace("output", "different"),
        POST.replace("result =", "client.prepare()\nresult ="),
        POST.replace("result =", "result = client.render('hello')\nresult ="),
        POST.replace("result =", "options = {}\nresult ="),
        POST.replace("client =", "import elsewhere\nclient ="),
        POST.replace("sample.render", "other.render"),
        POST.replace("locale=", "options=options,locale="),
        None,
        "",
        "x =",
    ],
)
def test_input_and_observation_drift_is_rejected(changed):
    assert not relocate_keyword(PRE, changed, evidence(), [DOC, changed])


@pytest.mark.parametrize(
    "sample",
    [
        "",
        "Renderer(options=...)",
        "from sample.render import Renderer\nRenderer(options=...)",
        "from sample.render import Renderer\nRenderer(options=unknown)",
        "from sample.render import Renderer\n'Renderer(options={})'",
        "from sample.render import Renderer\n# Renderer(options={})",
        DOC.replace("Driver(options=settings)", "Driver()"),
        DOC.replace("Driver(options=settings)", "Driver(configuration=settings)"),
        DOC.replace("Driver(options=settings)", "Driver(**dict(options=settings))"),
        DOC.replace("sample.render", "other.render"),
        DOC.replace("sample.render", "sample.other"),
        DOC.replace("Renderer", "OtherClass"),
        DOC.replace("r = Driver", "Driver = Other\nr = Driver"),
        DOC.replace("r = Driver", "if False: r = Driver"),
        DOC.replace("r = Driver", "def example(Driver): r = Driver"),
        DOC.replace("r = Driver", "r = another.Driver"),
    ],
)
def test_usage_requires_explicit_public_class_and_parameter(sample):
    assert not relocate_keyword(PRE, POST, evidence(), [sample])


@pytest.mark.parametrize(
    "override",
    [
        {"error": "AttributeError"},
        {"detail": "unexpected keyword argument 'options'"},
        {"detail": DETAIL.replace("Renderer", "Another")},
        {"detail": DETAIL.replace("render()", "save()")},
        {"detail": DETAIL.replace("options", "locale")},
        {"detail": "nested: " + DETAIL},
        {"journal": None},
    ],
)
def test_failure_must_describe_the_exact_argument(override):
    assert not relocate_keyword(PRE, POST, {**evidence(), **override}, [DOC])


def test_ambiguous_sites_and_hidden_side_effects():
    assert not relocate_keyword(
        PRE.replace("{'theme':'plain'}", "load()"),
        POST.replace("{'theme':'plain'}", "load()"),
        evidence(),
        [DOC],
    )
    assert not relocate_keyword(
        PRE.replace('"hello"', "options"),
        POST.replace('"hello"', "options"),
        evidence(),
        [DOC],
    )
    for prefix in [
        "x=Renderer.render('earlier',options={})",
        "x=Other.render('earlier',options={})",
        "Renderer=Other",
        "from other import Renderer",
    ]:
        assert not relocate_keyword(
            PRE.replace("result =", prefix + "\nresult ="),
            POST.replace("client =", prefix + "\nclient ="),
            evidence(),
            [DOC],
        )
    assert not relocate_keyword(
        PRE.replace("options=options", "options=get_options()"),
        POST.replace("options=options", "options=get_options()"),
        evidence(),
        [DOC],
    )
    assert not relocate_keyword(
        PRE.replace('"hello"', "fetch()"),
        POST.replace('"hello"', "fetch()"),
        evidence(),
        [DOC],
    )
    assert not relocate_keyword(
        PRE, POST, evidence({"seq": 1, "kind": "call", "line": 3}), [DOC]
    )
    for field, value in [("complete", False), ("sha256", ""), ("count", 1)]:
        changed = evidence()
        changed["journal"][field] = value
        assert not relocate_keyword(PRE, POST, changed, [DOC])
