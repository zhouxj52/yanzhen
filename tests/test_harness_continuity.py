"""Adversarial cases for generic browser and SDK recovery."""
import asyncio
import runpy
from pathlib import Path
import pytest
from yanzhen.acceptanything import pilot,rpc_observation as rpc
from yanzhen.verifyagent import sessions
from yanzhen.verifyagent.projects import MANAGED_ORIGINS
from yanzhen.verifyagent.schema import Target

def test_browser_session_is_not_a_general_write_permission():
    from aiohttp import web
    path="/demo.v1.Identity/RefreshToken"
    seen = []
    auth = dict(path=path,format="proto")
    evidence = dict(environment=dict(environment="isolated", onboarding=dict(
        actor="member",state="verified",api_session="temporary",synthetic_subject="b"*64,
        requests={"POST "+path+" 200":1},session_start=auth)))
    bootstrap=rpc.session_bootstrap(evidence)
    assert bootstrap == dict(auth,actor="member")
    setup=evidence["environment"]["onboarding"]
    for wrong in [dict(actor="other"),dict(session_start=None),dict(api_session="cookies"),
                  dict(requests={}),dict(synthetic_subject=None),dict(browser_binding="other")]:
        assert not rpc.session_bootstrap(dict(environment=dict(evidence["environment"],onboarding=dict(setup,**wrong))))
    verify=runpy.run_path(str(Path(__file__).resolve().parents[1]/"skills/yanzhen-acceptance-review/scripts/review_fusion.py"))["verify_browser_bootstrap"]
    plan=dict(automation=evidence,pilot=dict(actors=["member","anonymous"]),ui_session_start=bootstrap,ui_read_transport={"read":{}})
    async def check():
        async def app(req):
            if req.method=="POST":
                seen.append((req.path,await req.read()))
                return web.Response(text="ok")
            return web.Response(text="<main>dashboard</main>",content_type="text/html")
        server=web.Application()
        server.router.add_route("*","/{any:.*}",app)
        runner=web.AppRunner(server)
        await runner.setup()
        await web.TCPSite(runner,"127.0.0.1",0).start()
        origin="http://127.0.0.1:"+str(runner.addresses[0][1])
        MANAGED_ORIGINS.add(origin)
        target=Target(name="临时隔离部署",base_url=origin+"/",identities={"member":{},"anonymous":{}},environment="test",authorized=True)
        sessions.bind(target,{"member":{"id":"member-demo"},"anonymous":{}})
        d=dict(obligations=[],draft_version=2,blueprints=[{"id":"demo"}])
        ex=pilot.Explorer(target,d,pilot.mandate(d,target,detailed=True,pathways=True),None,lambda:None,lambda:None)
        ex.tool.ui_reads=({"read":{}},[])
        from yanzhen.verifyagent.executor import BrowserTraffic
        ex.tool.browser_traffic=BrowserTraffic()
        starts=[]; denials={}
        ex.tool.session_start=(bootstrap,starts)
        ex.tool.browser_diagnostics=denials
        async def send(actor, url=path, data=""):
            page=await ex.tool.page(actor)
            if page.url=="about:blank":
                await page.goto(origin)
            return await page.evaluate("""async ([url,body])=>{try{
              const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/proto','Connect-Protocol-Version':'1'},body});
              return r.status;}catch(e){return 0}}""",[url,data])
        try:
            assert await send("anonymous")==0
            assert await send("member",data="not-empty")==0
            assert await send("member",path+"?token=hidden")==0
            assert await send("member",path.replace("RefreshToken","AddEntry"))==0
            assert await send("member")==200
            assert await send("member")==0
            await ex.renew_client({"steps":[]},"batch_boundary",new_batch=True)
            assert await send("member")==0
            assert seen==[(path,b"")]
            record=dict(browser_denials=denials,session_starts=starts)
            assert denials==dict(session_start=3,unapproved_operation=3)
            assert not any(x in str(record) for x in ["hidden","not-empty",path])
            verify(plan,record)
            for change in [dict(browser_denials={"url":1}),dict(session_starts=starts*2),
                           dict(session_starts=[dict(actor="anonymous",kind="startup")])]:
                with pytest.raises(Exception):
                    verify(plan,dict(record,**change))
            # New approvals record one startup per verified new client.
            ex.tool.session_epoch=0
            starts.clear()
            assert await send("member")==200
            assert await send("member")==0
            trail={"steps":[]}
            await ex.renew_client(trail,"batch_boundary",new_batch=True)
            assert await send("member")==200
            assert await send("member")==0
            assert await send("anonymous")==0
            assert seen==[(path,b"")]*3
            new=dict(plan,ui_context_version=1)
            record=dict(trail,session_starts=starts)
            verify(new,record)
            for change in (starts*2,starts[::-1],[dict(starts[-1],context=2)]):
                with pytest.raises(Exception):
                    verify(new,dict(record,session_starts=change))
            with pytest.raises(Exception):
                verify(plan,record)
        finally:
            await ex.tool.close()
            sessions.expire(target.id)
            MANAGED_ORIGINS.discard(origin)
            await runner.cleanup()
    asyncio.run(check())


@pytest.mark.parametrize("injected,expression,op,value,allowed",[
    ("206","r.headers.get('Vary')","eq","Accept-Encoding",True),
    ("206","r.status_code","eq",413,True),
    ("206","r.status_code","eq",206,False),
    ("206","r.status_code","ne",404,False),
    ("206","r.text","eq","fixed",False),
    ("206","r.headers.get('Vary')","eq",None,False),
    ("500","r.headers.get('Vary')","eq","500",False),
    ("698","r.status_code","eq",413,False),
    ("True","r.status_code","eq",413,False),
    ("request.status","r.status_code","eq",413,False),
])
def test_response_fixture_cannot_serve_as_result(injected,expression,op,value,allowed):
    from yanzhen.acceptanything import harness_witness
    code=f"""from example import Response, Client
def endpoint(request):
    return Response('fixed',status_code={injected})
client=Client(endpoint)
r=client.get('/')
{{'result':{expression}}}"""
    checks=[dict(left="result",op=op,expected=value,line=1)]
    assert (not harness_witness.inspect_program(code, checks, ["example"],advanced=True)) is allowed
    assert harness_witness.inspect_program(code, checks, ["example"])


def test_isolated_builder_retries_transport_only(monkeypatch,tmp_path):
    from yanzhen.acceptanything import sandbox
    from subprocess import CompletedProcess, TimeoutExpired
    attempts=[]
    def test_run(*args,**kwargs):
        attempts.append(args)
        response=results.pop(0)
        if isinstance(response,Exception):
            raise response
        return CompletedProcess(args,int(bool(response)),stderr=response)
    monkeypatch.setattr(sandbox.subprocess,"run",test_run)
    monkeypatch.setattr(sandbox.time,"sleep",lambda _:None)
    monkeypatch.setattr(sandbox,"local",lambda _: "frozen")
    def run():
        sandbox.build_tool_layer("base","frozen","cache",tmp_path)
    results=[b"temporary error on server",b""]
    run()
    assert len(attempts)==2 and attempts[0]==attempts[1]
    for issue in [b'package not found: PRIVATE_DATA',TimeoutExpired(["build"],240)]:
        results=[issue]
        attempts.clear()
        with pytest.raises(ValueError) as e:
            run()
        assert len(attempts)==1 and "PRIVATE_DATA" not in str(e.value)
    results=[b"connection reset",b"connection reset"]
    with pytest.raises(ValueError,match="网络异常"):
        run()
    results=[b"unexpected EOF",b""]
    tags=iter(["frozen","changed"])
    monkeypatch.setattr(sandbox,"local",lambda _:next(tags))
    with pytest.raises(ValueError,match="身份已变化"):
        run()
    assert results==[b""]


def test_input_rename_requires_explicit_option_and_matching_data():
    from yanzhen.acceptanything import harness_goals as goals
    text="You can set the output key with the alias option."
    src="""import demo
class Record(demo.Schema):
    name=demo.Field(alias="label")
obj=Record()
data={'name':'item'}
row=obj.convert(data)
{'actual':row}"""
    rule=dict(left="actual",op="has_key",expected="label",line=1)
    assert not goals.unsupported_input(rule,text,src)
    for old,new in [("alias=","guess="),("'name'","'other'"),("'name'","'label'"),
                    ("actual","other"),("obj.convert(data)","obj.convert({'other':'item'})"),
                    ("Record()","Record(dummy=True)"),("name=demo.Field","label=demo.Field"),
                    ("row=obj", "data={'name':'new'}\nrow=obj")]:
        assert goals.unsupported_input(rule,text,src.replace(old,new))
    for bad in ["Set an alias for inputs.","See the output keys.","Output keys are listed in aliases."]:
        assert goals.unsupported_input(rule,bad,src)
    assert goals.unsupported_input(dict(rule,op="lacks_key"),text,src)


def test_callback_advice_names_the_obstacle_without_relaxing_validation():
    from yanzhen.acceptanything import harness_agent as agent
    got=agent.retry_advice(dict(program="def provide(x): return x.name.upper()\n{'result':f(x)}"),"数据类含计算逻辑",{})
    assert got["callback_computation"]==[dict(line=1,operation="upper")]
    assert "原文明确" in got["input_observer"]
