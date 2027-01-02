"""Business goals stay independent from exploration, setup, and execution."""

import json
import subprocess
import sys
import tempfile

import pytest

from yanzhen.acceptanything import harness_build
from yanzhen.acceptanything import harness_env as env
from yanzhen.acceptanything import harness_goals as goals
from yanzhen.acceptanything import harness_proof as proof
from yanzhen.acceptanything import harness_tools as tools
from yanzhen.acceptanything.sandbox import landing_query


@pytest.fixture
def guest(tmp_path):
    site = tmp_path.resolve() / "project"
    site.mkdir()
    (site / "sample.py").write_text("""
def read_text(filename):
    with open(filename,encoding='utf-8') as f:return f.read()
class Journal:
    def __init__(self):self.data={}
    def store(self, value):self.data["n"]=value
    @property
    def record(self):return self.data
class Pair:
    def combine(self,n):return n+n
class Score:
    def __init__(self, rate):
        if rate>1: raise ValueError("above")
class Base:
    def dump(self, name): return {'kind': name.lower()}
class Session(Base):
    def __enter__(self):return self
    def __exit__(self,*args):pass
class Payload:
    def __init__(self,body,read):
        self._content = body
        self.read=read
    def json(self):return self.read
def fetch(): return Payload(b'{"num":23}',{'num':23})
def inconsistent(): return Payload(b'{"num":20}',{'num':23})
class Name: pass
def values(): return [1,2]
def empty(): return []
def copy(items): return items[:]
def read(): return {"item":1}
""")

    def invoke(code):
        with tempfile.TemporaryDirectory(dir=tmp_path) as folder:
            driver = tools.DRIVER.replace("/tmp/project", str(site)).replace(
                "/tmp/work", folder + "/work"
            )
            raw = subprocess.check_output(
                [sys.executable, "-I", "-c", driver, code, "journey"]
            )
            return json.loads(raw)

    return invoke


def program(code, expected, op="eq"):
    return dict(
        title="测试独立操作",
        why="直接对照",
        program="import sample\n" + code,
        checks=[dict(line=1, op=op, left="outcome", expected=expected)],
    )


PAGE = dict(
    id="p",
    packages=["sample"],
    sources=[
        {"quote": "An out-of-range rate in Score outside [0, 1] raises ValueError."}
    ],
)


def test_constructor(guest):
    plan = program(
        "sample.Score(rate=2)\n{'outcome':'returned'}", "ValueError", "raises"
    )
    with pytest.raises(ValueError):
        proof.bind(plan, PAGE, version=5)
    spec = proof.bind(plan, PAGE, version=6)
    result = guest(spec["program"])
    assert proof.assess(spec, result, PAGE)["verdict"] == "pass", result
    assert (
        tools._journey_error(result, spec["program"], result)["operation_error"]
        == result["operation_error"]
    )
    with pytest.raises(ValueError):
        proof.bind(
            dict(plan, program=plan["program"].replace("=2", "=1")), PAGE, version=6
        )


@pytest.mark.parametrize(
    ("code", "quote", "expected", "verdict"),
    [
        (
            "a=sample.values()\nb=sample.copy(a)\n{'outcome':b is a}",
            "Copy returns a different object.",
            False,
            "pass",
        ),
        (
            "a=sample.values()\n{'outcome':a[0] if a else None}",
            "Values returns 1 then 2.",
            1,
            "pass",
        ),
        (
            "a=sample.empty()\n{'outcome':a[0] if a else None}",
            "Returns no values on empty.",
            None,
            "blocked",
        ),
        (
            "class Record(sample.Base):\n    name=sample.Name()\nr=Record().dump('A')\n{'outcome':r['kind']}",
            "The dump returns a lowercase kind a.",
            "a",
            "pass",
        ),
    ],
)
def test_readout(guest, code, quote, expected, verdict):
    page = dict(PAGE, sources=[dict(quote=quote)])
    spec = proof.bind(program(code, expected), page, version=6)
    result = guest(spec["program"])
    evaluation = proof.assess(spec, result, page)
    assert evaluation["verdict"] == verdict, (evaluation, result)


def test_wrong_item_with_same_length_and_lost_check_cannot_pass():
    aim = dict(
        when="添加甲乙", then="删除最新对象", risk="删错对象", wrong={"outcome": 1}
    )
    plan = program("a=sample.values()\n{'outcome':len(a)}", 1)
    old = dict(
        plan,
        aim=aim,
        checks=[*plan["checks"], dict(left="item", op="eq", expected=2, line=1)],
    )
    vote = {
        "action": "accept",
        "coverage": {"complete": True, "evidence": "数量正确", "missing": []},
    }
    task = dict(
        focus="",
        turns=[
            dict(action="plan", status="returned", answer=json.dumps(old), receipt="r")
        ],
        attempts=[dict(spec=plan, turn=0, verdict="pass")],
        review=vote,
    )
    record = proof.business_record(task, PAGE)
    assert record["changes"][1]["state"] == "removed"
    assert record["status"] == "partial" and not record["counterexample"]
    assert len(record["gaps"]) == 3
    assert proof.final(task["attempts"][0], vote, version=6, record=record) == "review"


def test_environment():
    project = {
        "name": "my_app",
        "optional-dependencies": {
            "feature-X": ["lib", "my-app[more]"],
            "more": ["pkg"],
        },
    }
    assert env.expand_local_groups(project, ["my_app[Feature_x]", "lib"]) == (
        ["lib", "pkg"],
        ["feature-X"],
    )
    for ref in (
        "my_app",
        "my-app[x]",
        "my-app[more]>=1",
        "my-app[more] @ https://example.invalid/pkg",
    ):
        with pytest.raises(ValueError):
            env.expand_local_groups(project, [ref])
    harness_build.literal("__version__='1.0.1'")
    with pytest.raises(ValueError):
        harness_build.literal("__version__='1.0.1'\nextra()")
    assert landing_query("controller=SessionController&action=login")
    for query in (
        "action=delete",
        "action=login&action=clear",
        "page=login&key=abc",
        "route=//example.com",
        "next=https://example.com",
    ):
        assert not landing_query(query)


def test_exploratory_values_cannot_be_oracles():
    assert goals.shape(dict(name="secret", count=42, data=[2, 5])) == dict(
        name="str", count="int", data=["int"]
    )
    with pytest.raises(ValueError):
        goals.inspect_probe("import os\n{'n':os.getcwd()}", ["sample"])


def test_decompose_before_code():
    source = {"quote": "Calling delete removes only the most recently saved record."}
    page = dict(PAGE, sources=[*PAGE["sources"], source])
    turn = dict(
        action="plan",
        purpose="decomposition",
        status="returned",
        answer=json.dumps(
            {
                "primary": {"line": 2, "goal": "删除最近保存的对象"},
                "also": [{"line": 1, "goal": "越界拒绝"}],
            }
        ),
    )
    root = dict(turns=[turn], attempts=[], focus="", id="parent")
    assert goals.intent(root, page, proof.decode)["line"] == 2
    (child,) = proof.related_goals(root, page, set(), set(), version=6)
    assert goals.intent(child, page, proof.decode) == {"line": 1, "goal": "越界拒绝"}
    assert proof.business_record(root, page)["intent"]["goal"] == "删除最近保存的对象"


def test_input_callback_must_be_a_projection():
    page = dict(PAGE, sources=[dict(quote="Dump returns the lowercase kind a.")])
    source = "class Record(sample.Base):\n    name=sample.Name()\n    def pick(self,obj): return READ\nr=Record().dump('A')\n{'outcome':r['kind']}"
    proof.bind(program(source.replace("READ", "obj['key']"), "a"), page, version=6)
    for bad in ("'a'", "obj.lower()", "self.key", "obj['code']+1"):
        with pytest.raises(ValueError):
            proof.bind(program(source.replace("READ", bad), "a"), page, version=6)


def test_plain_fixtures_and_context(guest):
    page = dict(PAGE, sources=[dict(quote="Dump returns the lowercase kind a.")])

    def bind(prefix, action):
        return proof.bind(program(prefix + "\n" + action, "a"), page, version=6)

    signature = "class Data:\n    def __init__(self,name): self.name=name\n    def sample(self, value): pass\nitem=Data('A')"
    check = "r=sample.Base().dump(item.name)\n{'outcome':r['kind']}"
    spec = bind(signature, check)
    assert proof.assess(spec, guest(spec["program"]), page)["verdict"] == "pass"
    with pytest.raises(ValueError):
        bind(signature, "{'outcome':item.name}")
    with pytest.raises(ValueError):
        bind(signature.replace("=name", "='a'"), check)
    with pytest.raises(ValueError):
        bind("with sample.Base():\n    r='a'", "{'outcome':r}")
    spec = bind(
        "with sample.Session() as manager:\n    r=manager.dump('A')",
        "{'outcome':r['kind']}",
    )
    assert proof.assess(spec, guest(spec["program"]), page)["verdict"] == "pass"


def test_rst_preserves_physical_lines_and_excludes_prose():
    from yanzhen.acceptanything import harness_inputs, harness_contracts

    doc = "Read\n====\n\n.. code-block:: python\n    :linenos:\n\n    import sample\n    sample.values()\n\nProse here.\n\n.. code:: pycon\n\n    >>> import sample\n    >>> sample.values()\n    [1,2]\n\nEnd."
    docs = {"guide.rst": doc}
    items = tools.examples(docs)
    assert len(items) == 1 and items[0]["start"] == 7
    (repl,) = harness_contracts.supplements(docs, items)
    assert repl["start"] == 14 and repl["line"] == 16
    assert len(list(harness_inputs.python_blocks(doc))) == 1
    assert (
        list(
            harness_inputs.python_blocks(
                ".. code:: javascript\n    import sample\n    sample.values()"
            )
        )
        == []
    )


def test_declared_bundle(tmp_path):
    from yanzhen.acceptanything.web_bundle import choices

    pkg = tmp_path / "frontend"
    pkg.mkdir()
    (pkg / "package.json").write_text(
        json.dumps(
            {
                "scripts": {
                    "release": "vite build --mode release --outDir ../server/dist --emptyOutDir"
                }
            }
        )
    )
    server = tmp_path / "server"
    (server / "dist").mkdir(parents=True)
    (server / "assets.go").write_text(
        "package svc\n//go:embed all:dist\nvar web embed.FS"
    )
    project = dict(
        workdirs={"npm-build-a": "frontend"}, runners={"npm-build-a": "image"}
    )
    (choice,) = choices(tmp_path, server, project)
    assert choice["output"] == "server/dist" and choice["script"] == "release"
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    assert list(choices(alias, alias / "server", project)) == [choice]
    assert list(choices(alias, tmp_path.parent, project)) == []
    (server / "assets.go").write_text("package svc\n//go:embed somethingElse")
    assert not list(choices(tmp_path, server, project))


def test_version_alias():
    harness_build.literal("__version__ = VERSION = '0.9.0'")
    for invalid in (
        "other = VERSION = '0.0.1'",
        "version = version = '1'",
        "version = x.y = '2'",
        "VERSION = version = run()",
    ):
        with pytest.raises(ValueError):
            harness_build.literal(invalid)


def test_project_response_projections_only():
    from yanzhen.acceptanything import harness_coverage as cov

    assert cov.offline_inputs("a = require_origin('https://example.org')")
    assert not cov.offline_inputs("a = require_origin('https://other.org')")
    assert not cov.offline_inputs("requests.get('https://example.org')")
    page = dict(PAGE, sources=[dict(quote="Dump returns the lowercase kind a.")])

    def bind(read):
        text = (
            "from sample import Response\nasync def echo(req): return Response({'x':"
            + read
            + "})\nr=sample.Base().dump('A')\n{'outcome':r['kind']}"
        )
        return proof.bind(program(text, "a"), page, version=6)

    bind("req.client.address")
    for bad in ("'ok'", "req.user()", "req.uid==1"):
        with pytest.raises(ValueError):
            bind(bad)


def test_declared_test_plugins_only(tmp_path):
    from yanzhen.acceptanything import python_package as pk

    manifest = b"anyio>=4\npytest-codspeed\n"
    assert pk.requested_plugins(tmp_path, manifest)["providers"] == ["pytest-codspeed"]
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\nanyio_mode="auto"\n'
    )
    req = pk.requested_plugins(tmp_path, manifest)
    assert req["providers"] == ["anyio", "pytest-codspeed"]
    assert pk.bind_plugins(
        req,
        [],
        json.dumps(
            [
                {
                    "anyio": ["anyio.pytest_plugin"],
                    "pytest-codspeed": ["pytest_codspeed.plugin"],
                },
                {},
            ]
        ),
    ) == ["-p", "anyio.pytest_plugin", "-p", "pytest_codspeed.plugin"]


def test_json_projection_has_to_match_original_bytes(guest):
    page = dict(
        PAGE, sources=[dict(quote="Fetch returns a record with num equal to 23.")]
    )
    for name, expected in [("fetch", "pass"), ("inconsistent", "blocked")]:
        test = program("r=sample." + name + "().json()\n{'outcome':r['num']}", 23)
        spec = proof.bind(test, page, version=6)
        obs = guest(spec["program"])
        outcome = proof.assess(spec, obs, page)
        assert outcome["verdict"] == expected, (obs, outcome)


def test_ephemeral_inputs_only_in_guest(guest):
    code = """from sample import read_text
fixture_files = {'data/a.txt': '标题','assets': None}
r=read_text('data/a.txt')
{'outcome':r}"""
    page = dict(
        PAGE,
        sources=[dict(quote="Reading a text file returns its unmodified content.")],
    )
    spec = proof.bind(dict(program(code, "标题"), program=code), page, version=6)
    observed = guest(spec["program"])
    assert observed["value"] == {"outcome": "标题"}
    assert (
        guest(
            code.replace("fixture_files = {'data/a.txt': '标题','assets': None}", "")
        )["error"]
        == "FileNotFoundError"
    )
    for path in ("/tmp/a", "../a", "a//c", "a/../b", "a\\b", "X:/a"):
        with pytest.raises(ValueError):
            goals.inspect_probe(code.replace("'data/a.txt'", repr(path)), ["sample"])
    for stmt in (
        "fixture_files={'test':None,'test':'hi'}",
        "fixture_files={'one':'a','one/two':'b'}",
        "fixture_files={'f':read_text('x')}",
    ):
        with pytest.raises(ValueError):
            goals.inspect_probe(
                "import sample\n" + stmt + "\n{'x':sample.read()}", ["sample"]
            )


def test_observed_receiver_binding_keeps_arguments_and_checks(guest):
    src = "from sample import Pair\nr=Pair.combine(4)\n{'outcome':r}"
    plan = dict(program(src, 8), program=src)
    page = dict(PAGE, sources=[dict(quote="Combine returns twice the input number.")])
    spec = proof.bind(plan, page, version=6)
    obs = guest(src)
    assert obs["error"] == "TypeError"
    fixed = goals.bind_receiver(src, obs, page["packages"])
    assert "Pair().combine(4)" in fixed
    retry = proof.bind(
        dict(plan, program=fixed), page, spec, observation=obs, version=6
    )
    assert guest(retry["program"])["value"] == {"outcome": 8}
    for other in [
        fixed.replace("(4)", "(5)"),
        fixed.replace("Pair()", "Pair(42)"),
        fixed.replace("combine", "combine_new"),
    ]:
        with pytest.raises(ValueError):
            proof.bind(
                dict(plan, program=other), page, spec, observation=obs, version=6
            )
    assert not goals.bind_receiver(src, dict(obs, calls=[1]), page["packages"])
    assert not goals.bind_receiver(src, dict(obs, value={}), page["packages"])
    assert not goals.bind_receiver(src, obs, ["foreign"])


def test_progress_requires_changed_call_or_new_independent_inputs():
    assert goals.call_route("x=make(23)\nx.save(1)") == goals.call_route(
        "obj=make(56)\nobj.save(2)"
    )
    assert goals.call_route("x=make(23)\nx.save(1)") != goals.call_route(
        "x=make(23)\nx.load(1)"
    )
    assert goals.call_route("x=make(23)\nx.save(1)") != goals.call_route(
        "x=make(23)\nx.save(1,mode=2)"
    )
    assert not goals.call_route("x=((")
    assert goals.unsupported_input(
        {"op": "eq", "expected": "hello"},
        "read text content",
        "fixture_files={'one':'hello'}\nx=read('two')",
    )
    assert not goals.unsupported_input(
        {"op": "eq", "expected": "hello"},
        "read text content",
        "fixture_files={'one':'hello'}\nx=read('one')",
    )


def test_read_after_action_preserves_getter_but_not_foreign_writes(guest):
    page = dict(
        PAGE, sources=[dict(quote="Reading a record returns the last number stored.")]
    )
    for target, want in (("x", "pass"), ("other", "blocked")):
        plan = program(
            f"x=sample.Journal()\nother=sample.Journal()\n{target}.store(8)\nv=x.record['n']\n{{'outcome':v}}",
            8,
        )
        spec = proof.bind(plan, page, version=6)
        obs = guest(spec["program"])
        assert proof.assess(spec, obs, page)["verdict"] == want


def test_distinct_pages_keep_sources_and_remap_indices():
    from yanzhen.acceptanything import harness_journeys as jobs

    def group(offset, amount, topic):
        page = dict(
            PAGE,
            topic=topic,
            usage=[str(offset)],
            inputs=[],
            registered=[2],
            actions=[3],
            usage_paths=[],
            sources=[
                dict(quote=f"n={i}", sha256="abc", path="notes.txt", line=i)
                for i in range(offset, offset + amount)
            ],
        )
        page["id"] = proof.digest(page)
        return page

    expanded = jobs.unique_material(
        [group(1, 47, "q"), group(31, 25, "q"), group(1, 47, "b")]
    )
    assert sum(len(p["sources"]) for p in expanded) == 102
    assert all(proof.sealed(p, "id") for p in expanded)

    def all_rows(label):
        return {
            (p["topic"], p["sources"][i - 1]["line"])
            for p in expanded
            for i in p[label]
        }

    assert all_rows("registered") == {("q", 2), ("q", 32), ("b", 2)}
    assert all_rows("actions") == {("q", 3), ("q", 33), ("b", 3)}


def test_timeout_for_shared_client():
    from yanzhen.acceptanything import harness_planner as planner
    import asyncio

    class Probe:
        async def invoke(self, messages, *, timeout):
            assert timeout == 240
            raise TimeoutError("local")

    t = dict(packet="test", attempts=[], turns=[])
    turn = asyncio.run(
        planner.invoke(
            Probe(),
            dict(model="local"),
            t,
            "plan",
            dict(goal_protocol=6, decompose=True),
        )
    )
    assert (
        turn["causes"] == ["TimeoutError"]
        and turn["status"] == "unknown"
        and proof.sealed(turn)
    )


def test_historical_sources_keep_version_scope():
    assert all(
        goals.historical({"path": x})
        for x in (
            "docs/UPGRADING.rst",
            "CHANGELOG.md",
            "v1/release-notes.rst",
            "docs/Migration.md",
        )
    )
    assert not goals.historical({"path": "docs/database-migrations.md"})
    assert not goals.historical({"path": "docs/current/README.md"})


def test_observation_output_bound_independent_from_database_files(monkeypatch):
    import inspect
    from yanzhen.verifyagent.source_runner import LIMITS

    source = inspect.getsource(tools.observe)
    assert "ulimit -f" not in source
    assert "head -c 65537 /tmp/observation" in source
    assert any(x.startswith("/tmp:rw") and "size=" in x for x in LIMITS)


def test_public_route_search_cannot_add_a_business_source():
    from yanzhen.acceptanything.harness_retrieval import public_routes

    page = dict(
        id="aaa",
        packages=["shop"],
        topic="shop.api",
        sources=[{"quote": "Returns all invoices."}],
    )
    sibling = dict(
        id="bbb",
        topic="shop.storage",
        public_entries=[
            "from shop.storage import Archive",
            "Archive.list_invoices(order)",
            "Archive.add_invoice(order)",
            "Archive.clear_cache()",
        ],
    )
    unrelated = dict(
        id="ccc", topic="external.storage", public_entries=["Archive.get_invoice()"]
    )
    pages = [page, unrelated, sibling, dict(sibling, id="ddd")]
    found = set()
    first = public_routes(page, pages, "invoice invoices", found, window=1)
    second = public_routes(page, pages, "invoice invoices", found, window=1)
    assert len(first) == len(second) == 1
    assert first[0]["entries"][0] == "from shop.storage import Archive"
    assert found == {"Archive.list_invoices(order)", "Archive.add_invoice(order)"}
    assert not public_routes(page, pages, "invoice invoices", found)
    assert len(page["sources"]) == 1


def test_correction_only_before_observation_and_only_changes_wrong():
    from copy import deepcopy
    from yanzhen.acceptanything import harness_planner as planner

    aim = dict(when="写入两项", then="返回两项", risk="少了一项", wrong={"outcome": 2})
    spec = dict(
        program("a=sample.values()\n{'outcome':len(a)}", 2), sources=PAGE["sources"]
    )
    body = goals.control_request(aim, spec)
    messages, uid = planner.conversation("plan", body, [])
    assert messages[0].content == goals.CONTROL
    assert uid == proof.digest(
        [
            goals.CONTROL,
            goals.control_wire(json.loads(json.dumps(body, sort_keys=True))),
        ]
    )
    original = dict(
        action="plan",
        status="returned",
        answer=json.dumps(dict(spec, aim=aim)),
        finished=2,
        receipt="p",
    )
    replacement = dict(
        action="plan",
        status="returned",
        purpose="counterexample",
        parent=None,
        started=3,
        finished=4,
        receipt="ctrl",
        answer=json.dumps({"wrong": {"outcome": 1}, "reason": "少了一项"}),
    )
    task = dict(
        focus="",
        turns=[original, replacement],
        attempts=[dict(turn=0, spec=spec, verdict="pass", frozen=5)],
        review={
            "action": "accept",
            "coverage": {"complete": True, "missing": [], "evidence": "实测条目数"},
        },
    )
    result = proof.business_record(task, PAGE)
    assert result["original"]["aim"] == aim
    assert result["control_change"]["origin"] == "ctrl"
    assert result["counterexample"] == [1]
    assert result["status"] == "checked"
    for variant in [
        dict(finished=6),
        dict(started=1),
        dict(parent="other"),
        dict(status="unknown"),
        *(
            dict(answer=json.dumps({"reason": "理由", "wrong": v}))
            for v in [{"outcome": 2}, {"outcome": True}, {"other": 1}]
        ),
        dict(
            answer=json.dumps({"reason": "理由", "wrong": {"outcome": 1}, "checks": []})
        ),
    ]:
        broken = deepcopy(task)
        broken["turns"][1].update(variant)
        assert proof.business_record(broken, PAGE)["status"] == "partial"
    task["probes"] = [{"turn": 0}]
    assert not proof.business_record(task, PAGE)["counterexample"]


def test_transport_setup_cannot_satisfy_own_check():
    from yanzhen.acceptanything import harness_witness as witness

    def errors(handler, field="headers['cache-control']", expected="fresh"):
        body = (
            "from sample import Reply, Client\nasync def endpoint(req):\n    "
            + handler
            + "\nclient=Client(endpoint)\nresult=client.get('/')\n{'outcome':result."
            + field
            + "}"
        )
        return witness.inspect_program(
            body,
            [dict(left="outcome", op="eq", expected=expected)],
            ["sample"],
            advanced=True,
        )

    assert not errors("return Reply('data')")
    assert not errors(
        "body=b'x'*10\n    return Reply(content=body,media_type='text/example')"
    )
    assert not errors(
        "peer=req.peer\n    return Reply({'name':peer.name})", "body['name']"
    )
    assert errors("body='fresh'\n    return Reply(content=body)")
    assert errors(
        "body='fresh'\n    return Reply(content=body)", "body", expected="old"
    )
    assert errors("peer=req.peer\n    peer='answer'\n    return Reply(peer)")
    assert errors("Reply=req.peer\n    return Reply('x')")
    assert errors("return Reply('x',body='x')")
    assert errors("return Reply(body=req.compute())")
    assert not errors(
        "return Reply(b'x'*10, media_type='text/plain')", "status_code", 413
    )
    assert not errors("req.session['x']='data'\n    return Reply({'done':True})")
    for callback in (
        "return Reply('fresh')",
        "return Reply('ok',headers={'cache-control':'fresh'})",
        "req.headers['x']='data'\n    return Reply('ok')",
        "global state\n    return Reply('ok')",
    ):
        assert errors(callback)
    assert errors("return Reply('x')", "status_code", 200)
    assert errors("return Reply('x')", "body")
    assert errors("return Reply('x')", "headers.get('name','fresh')")


def test_delegated_project_result_must_be_same_object(guest, tmp_path):
    site = tmp_path / "project"
    # The outer library is installed outside the project, as for inherited clients.
    parent = tmp_path / "outside.py"
    parent.write_text(
        "class Parent:\n def get(self,key): return self.request(key)\n def fake(self,key): self.request(key); return self.replacement\n"
    )
    with (site / "sample.py").open("a") as f:
        f.write(f"""
import runpy
Parent=runpy.run_path({str(parent)!r})['Parent']
class Client(Parent):
    def request(self,key):return Reply()
    replacement=Payload(b'{{}}',{{}})
    replacement.status_code=413
class Reply:
    status_code=413
""")
    page = dict(
        PAGE,
        sources=[
            dict(quote="The client returns status 413 when the request is too long.")
        ],
    )
    for method, verdict in [("get", "pass"), ("fake", "blocked")]:
        code = f"client=sample.Client()\nresult=client.{method}('/path')\n{{'outcome':result.status_code}}"
        spec = proof.bind(program(code, 413), page, version=6)
        obs = guest(spec["program"])
        assert any(e["kind"] == "handoff" for e in obs["journal"]["events"]) == (
            verdict == "pass"
        ), obs
        assert proof.assess(spec, obs, page)["verdict"] == verdict


def test_goal_alignment_validates_operation_and_all_checks():
    import asyncio
    from types import SimpleNamespace
    from yanzhen.acceptanything import harness_planner as planner

    original = {
        "aim": {
            "when": "打开页面",
            "then": "另一身份可见",
            "risk": "读取本地缓存",
            "wrong": {"outcome": "old"},
        }
    }
    record = dict(status="checked", gaps=[], original=original)
    last = dict(
        receipt="observed",
        spec=dict(
            program=program("x=sample.fetch()\n{'outcome':x}", "new")["program"],
            checks=[dict(left="outcome", op="eq", expected="new", line=1)],
            sources=PAGE["sources"],
        ),
        evaluation={"rows": [{"actual": "new", "verdict": "pass"}]},
        observed={"calls": [{"function": "sample.py:1:fetch", "caller": 2}]},
    )
    body = goals.alignment_input(record, last)

    class Agent:
        async def invoke(self, messages, *, timeout):
            assert len(messages) == 2 and "review" not in json.loads(
                messages[1].content
            )
            return SimpleNamespace(
                content=json.dumps(
                    dict(
                        complete=True,
                        missing=[],
                        links=[dict(check=1, operation=2, effect="用户读取结果")],
                    )
                )
            )

    task = dict(packet="p", turns=[{"finished": "2000"}], attempts=[last])
    call = asyncio.run(
        planner.invoke(
            Agent(), dict(model="local"), dict(task, turns=[]), "review", body
        )
    )
    task["alignment"] = call
    from unittest.mock import patch

    with patch.object(proof, "needs_alignment", return_value=True):
        assert (
            proof.verify_alignment(task, record, True, "local")["status"] == "checked"
        )
        with pytest.raises(ValueError):
            proof.verify_alignment(task, record, False, "local")
        with pytest.raises(ValueError):
            proof.verify_alignment(
                dict(task, alignment=dict(call, parent="a")), record, True, "local"
            )
        with pytest.raises(ValueError):
            proof.verify_alignment(
                dict(task, attempts=[dict(last, observed={"calls": []})]),
                record,
                True,
                "local",
            )
    for change in [
        dict(missing=["未切换读者身份"]),
        dict(complete=False),
        dict(links=[]),
        dict(links=[dict(check=1, operation=3, effect="输出")]),
        dict(links=[dict(check=2, operation=2, effect="读取")]),
    ]:
        report = dict(json.loads(call["answer"]), **change)
        changed = dict(call, answer=json.dumps(report))
        assert (
            goals.apply_alignment(record, last, changed, proof.decode)["status"]
            == "partial"
        )


def test_declarative_rejection_follows_only_explicit_project_raise(guest, tmp_path):
    project = tmp_path / "project" / "sample.py"
    with project.open("a") as f:
        f.write("""
class InvalidError(Exception):pass
class Name:pass
class Form:
    def __init__(self): pass
    def submit(self,data):return self._validate(data)
    def _validate(self,data):
        if "other" in data:raise InvalidError("unknown field")
        return data
""")
    quote = "Form.submit will raise :exc:`InvalidError <sample.InvalidError>` if it encounters an unknown field."
    page = dict(PAGE, sources=[dict(quote=quote)])
    code = """class Model(sample.Form):
    name=sample.Name()
form=Model()
form.submit({'name':'abc','other':'z'})
{'outcome':'returned'}"""
    plan = program(code, "InvalidError", "raises")
    spec = proof.bind(plan, page, version=6)
    obs = guest(spec["program"])
    assert obs["operation_error"]["propagation"][-1]["function"] == "Form._validate"
    assert (
        tools._journey_error(obs, spec["program"], obs)["operation_error"]
        == obs["operation_error"]
    )
    assert proof.assess(spec, obs, page)["verdict"] == "pass"
    obs["operation_error"]["propagation"][0]["file"] = "external.py"
    assert proof.assess(spec, obs, page)["verdict"] == "blocked"
    with pytest.raises(ValueError):
        proof.bind(
            plan,
            dict(page, sources=[dict(quote=quote.replace("will", "might"))]),
            version=6,
        )
    for change in (
        code.replace(",'other':'z'", ""),
        code.replace(
            "name=sample.Name()", "def submit(self,data):raise sample.InvalidError()"
        ),
    ):
        with pytest.raises(ValueError):
            proof.bind(program(change, "InvalidError", "raises"), page, version=6)


def test_field_exclusion_requires_the_same_nonempty_result():
    source = "Unknown fields are excluded from the result."
    src = """import sample
class Model(sample.Form):
    name=sample.Name()
form=Model()
data={'name':'abc','other':'z'}
result=form.submit(data)
{'outcome':result}"""
    negative = dict(left="outcome", op="lacks_key", expected="other")
    positive = dict(left="outcome", op="has_key", expected="name")
    assert not goals.unsupported_input(negative, source, src)
    assert not goals.unsupported_input(positive, source, src)
    assert goals.unsupported_input(dict(negative, expected="absent"), source, src)
    assert goals.unsupported_input(negative, source, src.replace(",'other':'z'", ""))
    assert goals.weaker(source, src, [negative])
    assert goals.weaker(source, src, [negative, dict(positive, left="elsewhere")])
    assert not goals.weaker(source, src, [negative, positive])


def test_lifecycle_change_requires_proven_instance_and_unmodified_work(guest, tmp_path):
    from yanzhen.acceptanything import harness_setup as setup

    with (tmp_path / "project" / "sample.py").open("a") as f:
        f.write("""
class Engine:
    def __init__(self): self.ready=False
    async def start_up(self): self.ready=True
    def run(self,value):
        if not self.ready: raise RuntimeError("not initialized")
        return value
""")
    src = "import sample\ne=sample.Engine()\nresult=e.run(42)\n{'outcome':result}"
    corrected = src.replace("result=e.run", "await e.start_up()\nresult=e.run")
    usage = "from sample import Engine\ninstance=Engine()\nawait instance.start_up()"
    observed = guest(src)

    def check(code=corrected, obs=observed, example=usage):
        return setup.lifecycle_repair(src, code, obs, [example], ["sample"])

    assert check(), observed
    assert guest(corrected)["value"] == {"outcome": 42}
    assert not check(example=usage.replace("Engine", "Other"))
    assert not check(example=usage.replace("await ", ""))
    assert not check(obs=dict(observed, value={"outcome": 0}))
    assert not check(obs=dict(observed, detail="missing record"))
    assert not check(obs=dict(observed, journal={}))
    assert not check(code=corrected.replace("42", "41"))
    assert not check(code=corrected.replace("start_up()", "start_up(42)"))
    assert not check(
        code=corrected.replace("start_up", "run"),
        example=usage.replace("start_up", "run"),
    )


def test_search_intent_retains_new_entry_and_ignores_reordered_words():
    from yanzhen.acceptanything.harness_journeys import retrieval_intent

    assert retrieval_intent("read, Context.client") == retrieval_intent(
        "Client context READ"
    )
    assert retrieval_intent("read context") != retrieval_intent("read context.factory")


def test_import_feedback_preserves_actual_package_and_excludes_error_payload():
    code = "from sample import Node as Root\ninstance=Root()"
    obs = dict(
        error="ImportError",
        detail="cannot import name 'Node' from 'sample' (/private/build/path)",
        calls=[],
    )
    pages = [
        dict(
            usage=[
                "from sample import Node",
                "from sample.graph import Node as Entry",
                "from sample._internals import Node",
                "from foreign import Node",
                "from sample.graph import Node",
                "from sample.alt import Link",
            ]
        )
    ]
    result = goals.import_feedback(code, obs, pages, ["sample"])
    assert result == dict(
        module="sample", name="Node", alternatives=["from sample.graph import Node"]
    )
    assert goals.import_feedback(code, dict(obs, calls=[{}]), pages, ["sample"]) is None
    assert goals.import_feedback(code, obs, pages, ["foreign"]) is None
    corrected = code.replace("from sample ", "from sample.graph ")
    assert not goals.import_feedback(corrected, obs, pages, ["sample"])
    assert goals.call_route(corrected) != goals.call_route(code)
    assert goals.call_route("class One:pass\nOne()") == goals.call_route(
        "class Two:pass\nTwo()"
    )


def test_unseen_control_after_diagnostic_requires_frozen_inputs_and_predicates():
    from copy import deepcopy
    from yanzhen.acceptanything import harness_planner

    aim = dict(when="提交两行数据", then="生成两条记录", risk="遗漏记录", wrong={"outcome":2})
    spec = dict(checks=[dict(left="outcome", op="eq", expected=2, line=1)],
                program="from sample import count\n{'outcome':count('a,b')}", sources=[])
    answer = json.dumps(dict(spec, aim=aim))
    first = dict(action="plan",status="returned",answer=answer,finished=1)
    probe = dict(source="program",program=spec["program"],turn=0, started=2,
                 finished=3,observed={"value":"DO-NOT-SEND-THIS"})
    revised = dict(action="plan", status="returned",purpose="counterexample",
                   parent=None,started=5,finished=6,receipt="correction",
                   answer=json.dumps(dict(wrong={"outcome":1},reason="遗失第二条")))
    task=dict(turns=[first,dict(first,finished=4),revised], probes=[probe],
              attempts=[dict(turn=1,spec=spec,frozen=7)])
    change=goals.control_change(task,{"aim":aim},proof.decode)
    assert change and change["wrong"]=={"outcome":1}
    body=goals.control_request(aim,spec)
    msgs, fingerprint=harness_planner.conversation("plan",body,task["turns"][:2])
    assert len(msgs)==2 and "DO-NOT-SEND-THIS" not in str(msgs)
    assert fingerprint==proof.digest([goals.CONTROL,goals.control_wire(body)])
    for edit in ({"program":"altered"},{"source":"explore"},{"finished":6},{"turn":99}):
        copy=deepcopy(task)
        copy["probes"][0].update(edit)
        assert not goals.control_change(copy,{"aim":aim},proof.decode)
    for field, value in (("checks",[dict(spec["checks"][0],expected=3)]),
                         ("program",spec["program"]+"\n")):
        copy=deepcopy(task)
        copy["attempts"][0]["spec"][field]=value
        assert not goals.control_change(copy,{"aim":aim},proof.decode)


def test_recovery_separates_required_startup_from_document_selector(guest, tmp_path):
    from yanzhen.acceptanything import harness_setup as setup

    with (tmp_path / "project" / "sample.py").open("a") as f:
        f.write("""
class Directory:
    def __init__(self): self.records=None
    def startup(self): self.records={}
    def put(self, user, key, value):
        if self.records is None: raise RuntimeError("not initialized")
        self.records[user]={key:value}
    def read(self, user):return self.records[user]
""")
    original = """import sample
d=sample.Directory()
d.put("user1","city","Paris")
result=d.read("user1","city")
{'outcome':result}"""
    example = ["from sample import Directory\nx=Directory()\nx.startup()"]
    first=guest(original)
    assert setup.initialization_choices(original,first,example,["sample"]) == [
        dict(after=2,statement="d.startup()")]
    assert not setup.initialization_choices(original,first,[],["sample"])
    prepared=original.replace("d.put","d.startup()\nd.put")
    assert setup.lifecycle_repair(original,prepared,first,example,["sample"])
    second=guest(prepared)
    fixed=prepared.replace('d.read("user1","city")','d.read("user1")["city"]')
    rules=[dict(left="outcome",op="eq",expected="Paris",line=1)]
    def allowed(new=fixed, obs=second, checks=rules):
        return setup.move_read_selector(prepared,new,obs,checks)
    assert allowed(), second
    assert guest(fixed)["value"]=={"outcome":"Paris"}
    for changed in (
        fixed.replace("Paris","Nice"),fixed.replace("user1","user2"),
        fixed.replace('["city"]','["name"]'),fixed.replace('["city"]',''),
        fixed.replace("d.read(","d.put("),
    ):
        assert not allowed(changed)
    assert not allowed(obs=dict(second,value={}))
    assert not allowed(obs=dict(second,journal={}))
    assert not allowed(obs=dict(second,error="RuntimeError"))
    assert not allowed(checks=[dict(rules[0],expected="Nice")])
    assert not allowed(obs=dict(second,detail="unrelated error"))
    page=dict(id="q",packages=["sample"],sources=[dict(quote="Read returns the stored value for the same user and key.")],
              basis_version=1,projection_version=1)
    plan=dict(program=prepared,checks=rules,title="写入与读回",why="一致性")
    spec=proof.bind(plan,page,version=6)
    assert proof.bind(dict(plan,program=fixed),page,spec,observation=second,version=6)["checks"]==rules


def test_shared_requirement_retains_every_module_entry_and_separate_inputs():
    from yanzhen.acceptanything import harness_journeys as jobs

    def entry(topic, line_numbers, *, params=()):
        refs = [dict(path="manual.rst", sha256="v1", line=n, quote=f"The result must be {n}.") for n in line_numbers]
        row = dict(topic=topic, sources=refs, packages=["pkg"], focus="read", inputs=list(params),
                   registered=[1], actions=[len(refs)], signatures=topic + ".run()",
                   public_entries=[topic+".open"], alternative_imports=[topic+".entry"],
                   usage=[topic+".run()"], usage_paths=[dict(case=topic, near=1, usage=topic+".run()")])
        return dict(row, id=proof.digest(row))

    a=entry("pkg.web", [7, 8])
    b=entry("pkg.cli", [7, 10])
    c=entry("pkg.worker", [7], params=[dict(name="X",code="X = 1")])
    d=entry("pkg.worker", [7], params=[dict(name="X",code="X = 2")])
    result=jobs.unique_material([a,b,c,d])
    assert [v["line"] for p in result for v in p["sources"]]==[7,8,10,7,7]
    shared=result[0]
    assert shared["related_topics"]=={"pkg.cli":[1]}
    assert set(shared["signatures"].splitlines())=={"pkg.cli.run()","pkg.web.run()"}
    assert shared["alternative_imports"]==["pkg.web.entry","pkg.cli.entry"]
    assert shared["public_entries"]==["pkg.web.open","pkg.cli.open"]
    assert {x["case"] for x in shared["usage_paths"]}=={"pkg.web","pkg.cli"}
    assert all(x["near"]==1 for x in shared["usage_paths"])
    assert shared["registered"]==[1] and shared["actions"]==[2]
    assert result[1]["actions"]==[1] and result[1]["registered"]==[]
    assert jobs.payload(shared, jobs.work(shared))["related_modules_for_usage_only"]==["pkg.cli"]
    assert jobs.unique_material(result)==result and all(proof.sealed(p,"id") for p in result)
    assert len(jobs.unique_material([a,dict(b,focus="write")]))==2
