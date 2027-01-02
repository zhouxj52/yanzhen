"""All examples are parsed offline. No generated program or repository is run."""

import ast

import pytest

from yanzhen.acceptanything.harness_normalize import program
from yanzhen.acceptanything.harness_proof import anchor


def tree(text):
    return ast.dump(ast.parse(text))


SETUP = """from package import Session
session = Session(options={'name':'测试'})
response = session.read('x', include=False)
"""
WRAPPED = """import asyncio
from package import Session

async def main():
    session = Session(options={'name':'测试'})
    response = await session.read('x', include=False)
    return {'data':response}
"""
ASYNC = SETUP.replace("response = ", "response = await ") + "{'data':response}"


@pytest.mark.parametrize("suffix", ["result", "print(result)"])
def test_result_binding(suffix):
    raw = SETUP + "result = {'data':response['field'], 'ok':response.ready}\n" + suffix
    converted = program(raw)
    assert tree(converted) == tree(
        SETUP + "{'data':response['field'], 'ok':response.ready}"
    )
    assert program(converted) == converted


@pytest.mark.parametrize(
    "suffix",
    [
        "result = asyncio.run(main())\nresult",
        "out = asyncio.run(main())\nprint(out)",
        "print(asyncio.run(main()))",
        "asyncio.run(main())",
    ],
)
def test_wrapper_preserves_goal_and_arguments(suffix):
    raw = WRAPPED + suffix
    converted = program(raw)
    assert tree(converted) == tree(ASYNC)
    assert program(converted) == converted
    prior = SETUP + "{'data':response}"
    assert anchor(converted) == anchor(prior)
    assert not anchor(prior, with_waits=True)[1]
    assert sum(anchor(converted, with_waits=True)[1].values()) == 1


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "a =",
        "a = {}; a",
        "return {'x': 1}",
        "from x import *\nresult = {'x':1}\nresult",
        "from x import print\nresult = {'x':1}\nprint(result)",
        "print = other\nresult = {'x':1}\nprint(result)",
        "from x import y as print\nresult = {'x':1}\nprint(result)",
        SETUP + "{'data':response}",
        SETUP + "print({'data':response})",
        SETUP + "result = {'data':response}",
        SETUP + "result = {'data':response}\nprint(result, flush=True)",
        SETUP + "result = {'data':response}\nprint(result, result)",
        SETUP + "result = {'data':response}\nresult.get('data')",
        SETUP + "result = {'data':response}\nside_effect()\nresult",
        SETUP + "result = {'data':response}\nprint(result)\nresult",
        SETUP + "result = {'data':response}\nprint(result)\nother",
        SETUP + "result = {'data':response}\ndisplay(result)",
        SETUP + "result = {'data':response}\nprint(*[result])",
        SETUP + "result = {'data':response}\nprint(result)\nprint(result)",
        SETUP + "result = {'data':response}\nprint('x')",
        SETUP + "a = result = {'data':response}\nresult",
        SETUP + "a.result = {'data':response}\na.result",
        SETUP + "result: dict = {'data':response}\nresult",
        SETUP + "result = dict(data=response)\nresult",
        SETUP + "result = {'data':response, 'data':response}\nresult",
        SETUP + "result = {'data':response, **response}\nresult",
        SETUP + "result = {'data':(x:=response)}\nresult",
        SETUP + "result = {'data':locals()}\nresult",
        SETUP + "result = {'data':lambda: response}\nresult",
        SETUP + "result = {'data':[x for x in response]}\nresult",
        SETUP + "result = {'data':response.__dict__}\nresult",
        SETUP + "result = {'data':result}\nresult",
        SETUP + "result = response\nresult = {'data':result}\nresult",
        SETUP + "if response:\n    result = {'x':response}\nresult",
        SETUP + "__out = {'x':response}\n__out",
        SETUP + "print = {'x':response}\nprint",
    ],
)
def test_retain_ambiguous_or_other_forms(raw):
    assert program(raw) == raw


@pytest.mark.parametrize(
    "change,replacement",
    [
        ("import asyncio\n", ""),
        ("import asyncio", "from pkg import asyncio"),
        ("import asyncio", "import other as asyncio"),
        ("import asyncio", "import asyncio as runner"),
        ("import asyncio", "import asyncio, pkg"),
        ("import asyncio", "import asyncio\nimport asyncio"),
        ("from package import Session", "from package import Session, main"),
        ("from package import Session", "from package import Session, print"),
        (
            "from package import Session",
            "from package import Session\nasyncio.run=Session",
        ),
        ("async def main():", "@Session\nasync def main():"),
        ("async def main():", "async def main(x=Session()):"),
        ("async def main():", "async def main(**kwargs):"),
        ("async def main():", "async def main() -> Session():"),
        ("async def main():", "async def nested():"),
        ("async def main():", "async def main():\n    import package"),
        ("async def main():", "async def main():\n    global response"),
        ("async def main():", "async def main():\n    if False: return {}"),
        ("async def main():", "async def main():\n    async def nested(): pass"),
        ("async def main():", "async def main():\n    print('x')"),
        ("async def main():", "async def main():\n    await main()"),
        ("async def main():", "async def main():\n    yield 1"),
        ("async def main():", "async def main():\n    await asyncio.sleep(0)"),
        ("async def main():", "async def main():\n    Session = Session"),
        ("async def main():", "async def main():\n    result = 1"),
        ("async def main():", "async def main():\n    x = response"),
        ("async def main():", "async def main():\n    y = globals()"),
        ("await session", "session"),
        ("return {'data':response}", "return {'data':response}\n    session.close()"),
        ("return {'data':response}", "return response"),
        ("return {'data':response}", "return {'data':response,'secret':main}"),
        ("asyncio.run(main())", "asyncio.run(main(), debug=True)"),
        ("asyncio.run(main())", "asyncio.run(main(1))"),
        ("asyncio.run(main())", "other.run(main())"),
        ("asyncio.run(main())", "asyncio.run(main()) or {}"),
        (
            "result = asyncio.run(main())",
            "session.close()\nresult = asyncio.run(main())",
        ),
        (
            "result = asyncio.run(main())",
            "result = asyncio.run(main())\nresult.update({})",
        ),
        ("print(result)", "print(result, file=Session)"),
    ],
)
def test_no_conversion_when_unwrapping_changes_scope_or_effects(change, replacement):
    raw = (WRAPPED + "result = asyncio.run(main())\nprint(result)").replace(
        change, replacement
    )
    assert program(raw) == raw


def test_output_calls_survive_exactly_once_in_source_order():
    raw = """from package import request
response = request(4)
result = {"before":response.fetch(), "after":response.fetch()}
print(result)
"""
    converted = program(raw)
    assert tree(converted) == tree(
        """from package import request
response = request(4)
{"before":response.fetch(), "after":response.fetch()}"""
    )


def test_probe_with_only_return_await():
    raw = """import asyncio
from package import request
async def main():
    return {'before':await request(index=0), 'after':await request(index=1)}
print(asyncio.run(main()))
"""
    assert tree(program(raw)) == tree(
        """from package import request
{'before':await request(index=0), 'after':await request(index=1)}"""
    )


def test_awaited_envelope_does_not_drop_or_relabel_any_readout():
    src = WRAPPED.replace("{'data':response}", "{'data':response,'count':len(response)}")
    src += "output = asyncio.run(main())\n"
    last = "{'data':output['data'],'count':output['count']}"
    assert tree(program(src+last))==tree(ASYNC.replace("{'data':response}", "{'data':response,'count':len(response)}"))
    for altered in ("{'data':output['data']}", "{'data':output['count'],'count':output['data']}",
                    "{'data':output['data'],'count':1}", "{'count':output['count'],'data':output['data']}"):
        assert program(src+altered)==src+altered
    single=WRAPPED.replace("{'data':response}", "response")
    assert tree(program(single+"response = asyncio.run(main())\n{'data':response}")) == tree(single+"response = asyncio.run(main())\n{'data':response}")
    assert tree(program(single+"value = asyncio.run(main())\n{'data':value}")) == tree(ASYNC)
