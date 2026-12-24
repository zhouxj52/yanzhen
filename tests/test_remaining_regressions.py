"""Remaining audit regressions and interactions with approvals, proofs and UI."""
import asyncio
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
import time

from fastapi.testclient import TestClient
from PIL import Image
from playwright.async_api import async_playwright
import pytest
from pydantic import ValidationError
import uvicorn

from yanzhen import store
from yanzhen.app import create_app
from yanzhen.settings import initialize
from yanzhen.verifyagent import repository as repo
from yanzhen.verifyagent.engine import execute
from yanzhen.verifyagent.executor import ToolExecutor, json_pointer
from yanzhen.verifyagent.schema import Action, Bundle, GenericContract, Run, RunInput, Target
from yanzhen.verifyagent.security import TargetPolicy
from yanzhen.verifyagent.service import VerifyService


@pytest.mark.parametrize('value,pointer,expected',[
    ({'a':[10,20]},'/a/0',10),({'a':[10,20]},'/a/1',20),({'':3},'/',3),
    ({'a/b':{'m~n':4}},'/a~1b/m~0n',4),({'~1':5},'/~01',5),
    ({'-1':6,'01':7},'/-1',6),({'-1':6,'01':7},'/01',7),
    ({'':{'':8}},'//',8),([False,None],'', [False,None]),
])
def test_pointer_valid_object_names_escapes_and_root(value,pointer,expected):
    assert json_pointer(value,pointer)==expected


@pytest.mark.parametrize('pointer',[
    '/items/-1','/items/01','/items/+1','/items/ 1','/items/1.0','/items/-',
    '/items/١','/items/2','/items/999999999999999999999999999999',
    '/bad~2','/bad~','/items/0/x','items/0','/missing',
])
def test_pointer_rejects_invalid_indices_escapes_and_nonexistent_values(pointer):
    with pytest.raises(ValueError):json_pointer({'items':[1,9]},pointer)


@pytest.fixture(scope='module')
def server():
    initialize();requests=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            requests.append(self.path)
            if self.path.startswith('/form/'):
                secret=self.headers.get('X-Audit-Secret','absent')
                body=f'''<!doctype html><html><meta charset=utf-8><body><h1>Public heading</h1>
<input id=token type=text value="{secret}"><textarea id=area>{secret}</textarea>
<div id=edit contenteditable=true>{secret}</div><span id=plain>{secret}</span>
<iframe id=frame src="child"></iframe><div id=proof>public-result</div></body></html>'''.encode()
                kind='text/html; charset=utf-8'
                if self.path.endswith('/child'):body=f'<html><body>{secret}</body></html>'.encode()
            else:
                if self.path.endswith('/slow'):time.sleep(1.3)
                value={'items':[1,9]} if self.path.endswith('/items') else {'value':0 if self.path.startswith('/bad/') else 1}
                body=json.dumps(value).encode();kind='application/json'
            self.send_response(200);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.end_headers()
            try:self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError):pass
    host=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=host.serve_forever,daemon=True);thread.start()
    yield f'http://127.0.0.1:{host.server_port}',requests
    host.shutdown();thread.join(timeout=5);host.server_close()


def make_target(origin,path='/',interface='api',**kwargs):
    target=Target(name='Remaining audit fixture',base_url=origin+path,environment='test',authorized=True,interface=interface,**kwargs)
    repo.save_target(target);return target


def prepare(origin,monkeypatch,*,bad=True,slow=False):
    monkeypatch.setenv('YZ_VERIFY_ALLOWED_ORIGINS',origin)
    target=make_target(origin,'/bad/' if bad else '/good/')
    contracts=[];plans={}
    for key in ['a','b']:
        quote=f'业务 {key.upper()} 应完成对应请求并得到正确结果。'
        url='slow' if slow and key=='a' else 'trigger-'+key
        contracts.append(GenericContract(id=key,title=quote,probes=[{'id':'value','source_type':'http_json','url':key,'pointer':'/value'}],
            constraints={'required_operations':[{'kind':'http_request','url':url}]},postconditions=[{'id':'same','left':'value','expected':1,'source':{'quote':quote}}]))
        # Same action ID in distinct contracts is deliberate and must remain scoped.
        plans[key]=[Action(id='read',kind='http_request',url=url,timeout_ms=100 if slow and key=='a' else 4000)]
    bundle=Bundle(requirements=''.join(c.title for c in contracts),target_id=target.id,provider='manual',contracts=contracts)
    bundle.digest=bundle.calculate_digest();repo.save_bundle(bundle);bundle=repo.freeze(bundle.id,bundle.digest,'fixture-reviewer')
    run=Run(bundle_id=bundle.id,target_id=target.id,contract_digest=bundle.digest,planner='manual')
    store.write_json(repo.path('runs',run.id)/'contract.json',bundle.model_dump(mode='json'));repo.save_run(run)
    async def approved(*args):return True  # Synthetic fixture only; all actions here are GET.
    result=asyncio.run(execute(run,RunInput(bundle_id=bundle.id,planner='manual',manual_actions_by_contract=plans,max_seconds=25),approved))
    assert result.status=='completed',result.error
    return bundle,target,result


def wait(client,identifier):
    for _ in range(500):
        result=client.get('/api/verify/runs/'+identifier).json()
        if result['status'] in {'completed','error','cancelled'}:return result
        time.sleep(.02)
    raise AssertionError('Repair did not finish')


def test_external_repair_runs_each_contracts_own_trusted_plan(monkeypatch,server):
    origin,requests=server
    bundle,target,original=prepare(origin,monkeypatch)
    assert [r['verdict'] for r in original.results]==['fail','fail']
    raw=(repo.path('bundles',bundle.id)/'bundle.json').read_bytes()
    good=make_target(origin,'/good/');before=len(requests)
    with TestClient(create_app()) as client:
        response=client.post(f'/api/verify/runs/{original.id}/repair/a',json={'kind':'external_target','candidate_target_id':good.id,'contract_digest':bundle.digest})
        assert response.status_code==200,response.text
        result=wait(client,response.json()['run']['id'])
        assert result['status']=='completed' and [r['verdict'] for r in result['results']]==['pass','pass']
        assert result['repair_validation']['verified'] and result['usage']['manual_plan_scope']=='per_contract'
        assert [(t['contract_id'],t['action']['id'],t['action']['url']) for t in result['trace']]==[('a','read','trigger-a'),('b','read','trigger-b')]
        assert [p for p in requests[before:] if 'trigger-' in p]==['/good/trigger-a','/good/trigger-b']
        assert (repo.path('bundles',bundle.id)/'bundle.json').read_bytes()==raw
        assert client.post(f'/api/verify/runs/{original.id}/repair/unknown',json={'kind':'external_target','candidate_target_id':good.id,'contract_digest':bundle.digest}).status_code==422
        # A flat plan cannot silently broadcast into a multi-contract repair.
        rejected=client.post('/api/verify/runs',json={'bundle_id':bundle.id,'planner':'manual','parent_run':original.id,'candidate_target_id':good.id,
                              'manual_actions':[{'id':'read','kind':'http_request','url':'trigger-a'}]})
        assert rejected.status_code==422


def test_executor_repair_changes_only_selected_contract_plan(monkeypatch,server):
    origin,requests=server
    bundle,target,original=prepare(origin,monkeypatch,bad=False,slow=True)
    assert [r['verdict'] for r in original.results]==['blocked','pass']
    candidate=[{**original.trace[0]['action'],'timeout_ms':4000}]
    before=len(requests)
    with TestClient(create_app()) as client:
        response=client.post(f'/api/verify/runs/{original.id}/repair/a',json={'kind':'executor','actions':candidate,'contract_digest':bundle.digest})
        assert response.status_code==200,response.text
        assert response.json()['review']['accepted']
        report=wait(client,response.json()['run']['id'])
        assert [r['verdict'] for r in report['results']]==['pass','pass']
        assert [t['action']['url'] for t in report['trace']]==['slow','trigger-b']
        assert [p for p in requests[before:] if p.endswith(('slow','trigger-b'))]==['/good/slow','/good/trigger-b']
        assert report['contract_digest']==bundle.digest


@pytest.mark.parametrize('badmap',[{'a':[]},{'a':[],'b':[],'unknown':[]}])
def test_wrong_contract_plan_set_is_rejected_before_any_job(monkeypatch,server,badmap):
    origin,_=server;bundle,_,_=prepare(origin,monkeypatch)
    before=set((store.ARTIFACTS/'verifyagent/runs').glob('*'))
    with TestClient(create_app()) as client:
        response=client.post('/api/verify/runs',json={'bundle_id':bundle.id,'planner':'manual','manual_actions_by_contract':badmap})
        assert response.status_code==422
    assert set((store.ARTIFACTS/'verifyagent/runs').glob('*'))==before


def test_plan_modes_and_repeated_action_ids_are_rejected():
    action=Action(id='read',kind='http_request',url='.')
    for kwargs in [dict(planner='openjiuwen',manual_actions_by_contract={'a':[action]}),
                   dict(planner='manual',manual_actions=[action],manual_actions_by_contract={'a':[action]}),
                   dict(planner='manual',manual_actions_by_contract={'a':[action,action]}),
                   dict(planner='manual',manual_actions_by_contract={'a':[action.model_copy(update={'id':f'read{i}'}) for i in range(61)]})]:
        with pytest.raises(ValidationError):RunInput(bundle_id='0'*32,**kwargs)


def test_identical_action_requires_a_new_approval_each_time():
    async def scenario():
        service=VerifyService();run=Run(bundle_id='0'*32,target_id='1'*32,contract_digest='digest',planner='manual')
        service.active[run.id]=run
        action=Action(id='same',kind='fill',locator={'by':'label','value':'备注'},value='fixture')
        first=asyncio.create_task(service.require_approval(run,action));await asyncio.sleep(0)
        old=run.pending_approval['digest'];service.approve(run.id,old,True,'fixture-user');await first
        second=asyncio.create_task(service.require_approval(run,action));await asyncio.sleep(0)
        assert run.pending_approval['digest']!=old
        with pytest.raises(ValueError,match='matching'):service.approve(run.id,old,True,'stale-request')
        service.approve(run.id,run.pending_approval['digest'],True,'fixture-user');await second
    asyncio.run(scenario())


def test_invalid_pointer_probe_blocks_instead_of_reading_last_item(monkeypatch,server):
    origin,_=server;monkeypatch.setenv('YZ_VERIFY_ALLOWED_ORIGINS',origin)
    target=make_target(origin)
    run=Run(bundle_id='0'*32,target_id=target.id,contract_digest='audit',planner='manual')
    executor=ToolExecutor(target,run,TargetPolicy(target))
    from yanzhen.verifyagent.schema import Probe
    async def scenario():
        try:
            invalid=await executor.probe(Probe(id='v',source_type='http_json',url='items',pointer='/items/-1'))
            valid=await executor.probe(Probe(id='v',source_type='http_json',url='items',pointer='/items/1'))
            assert not invalid.provenance['ok'] and invalid.observed_value is None
            assert valid.provenance['ok'] and valid.observed_value==9
        finally:await executor.close()
    asyncio.run(scenario())


def screenshot_executor(monkeypatch,origin):
    secret='AUDIT_ONLY_MASKED_VALUE_4a7d'
    monkeypatch.setenv('YZ_VERIFY_SECRET_MASK',secret);monkeypatch.setenv('YZ_VERIFY_ALLOWED_ORIGINS',origin)
    target=make_target(origin,'/form/','web',identities={'alice':{'header_env':{'X-Audit-Secret':'YZ_VERIFY_SECRET_MASK'}}})
    run=Run(bundle_id='0'*32,target_id=target.id,contract_digest='audit',planner='manual')
    executor=ToolExecutor(target,run,TargetPolicy(target));executor.current_contract='mask'
    return executor,secret


def test_screenshot_masks_text_values_editable_areas_and_frames_without_changing_them(monkeypatch,server):
    origin,_=server;executor,secret=screenshot_executor(monkeypatch,origin)
    async def scenario():
        try:
            row=await executor.act(Action(id='open',kind='navigate',actor='alice',url='.'),False)
            assert row['ok']
            page=executor.pages['alice'];await page.locator('#frame').wait_for()
            assert await page.locator('#token').input_value()==secret
            assert await page.locator('#area').input_value()==secret
            proof=next(e for e in executor.run.evidence if e.evidence_id==row['evidence_id'])
            assert proof.artifact_reference and proof.provenance['screenshot_redaction'].endswith('/2')
            picture=Image.open(repo.path('runs',executor.run.id)/proof.artifact_reference).convert('RGB')
            for name in ['#token','#area','#edit','#plain','#frame']:
                box=await page.locator(name).bounding_box();assert box
                x,y=int(box['x']+box['width']/2),int(box['y']+box['height']/2)
                assert picture.getpixel((x,y))==(255,0,255),name
            assert len(picture.getcolors(picture.width*picture.height))>2  # Not a whole-page placeholder.
            assert not list(repo.path('runs',executor.run.id).glob('*.tmp'))
        finally:await executor.close()
    asyncio.run(scenario())


def test_browser_multi_contract_repair_then_rerun_keeps_separate_plans(monkeypatch,server):
    origin,requests=server;bundle,_,original=prepare(origin,monkeypatch)
    monkeypatch.setenv('YZ_ENABLE_MODEL','0')
    errors=[];submitted=[]
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    backend=uvicorn.Server(uvicorn.Config(create_app(),host='127.0.0.1',port=port,log_level='error'))
    thread=threading.Thread(target=backend.run,kwargs={'sockets':[sock]},daemon=True);thread.start()
    for _ in range(400):
        if backend.started:break
        time.sleep(.025)
    assert backend.started

    async def scenario():
        async with async_playwright() as p:
            browser=await p.chromium.launch()
            try:
                page=await browser.new_page(viewport={'width':1480,'height':1080})
                page.set_default_timeout(20000)
                page.on('pageerror',lambda error:errors.append(str(error)))
                page.on('request',lambda req:submitted.append(req.post_data_json)
                        if req.method=='POST' and req.url.endswith('/api/verify/runs') else None)
                await page.goto(f'http://127.0.0.1:{port}/static/verifyagent.html?run={original.id}')
                await page.locator('#va-run-state[data-status=completed]').wait_for()
                assert await page.locator('#va-results > article > details > summary .va-verdict.fail').count()==2
                await page.locator('#va-repair-tools > summary').click()
                await page.locator('#va-repair-target').fill(origin+'/good/')
                before=len(requests)
                await page.locator('#va-repair').click()
                await page.wait_for_function("document.querySelectorAll('#va-results > article > details > summary .va-verdict.pass').length===2 && document.querySelector('#va-provider').value==='manual'")
                await page.locator('#va-start').wait_for(state='visible')
                await page.wait_for_function("!document.querySelector('#va-start').disabled")
                repaired_id=page.url.split('run=')[1].split('&')[0]
                assert repaired_id!=original.id
                assert [x for x in requests[before:] if 'trigger-' in x]==['/good/trigger-a','/good/trigger-b']
                assert not await page.locator('#va-error').is_visible(),await page.locator('#va-error').text_content()
                before=len(requests)
                await page.locator('#va-start').click()
                await page.wait_for_function('(id)=>new URL(location.href).searchParams.get("run")!==id',arg=repaired_id)
                await page.wait_for_function("document.querySelector('#va-run-state').dataset.status==='completed' && document.querySelector('#va-export').href.includes(new URL(location.href).searchParams.get('run'))")
                assert await page.locator('#va-results > article > details > summary .va-verdict.pass').count()==2
                assert [x for x in requests[before:] if 'trigger-' in x]==['/good/trigger-a','/good/trigger-b']
                assert len(submitted)==1 and submitted[0]['planner']=='manual'
                assert set(submitted[0]['manual_actions_by_contract'])=={'a','b'}
                assert submitted[0]['parent_run']==repaired_id
                assert not errors,errors
                assert not await page.locator('#va-error').is_visible(),await page.locator('#va-error').text_content()
            finally:await browser.close()
    try:asyncio.run(scenario())
    finally:backend.should_exit=True;thread.join(timeout=10);sock.close()


def test_failed_mask_capture_publishes_no_file_and_preserves_action_evidence(monkeypatch,server):
    origin,_=server;executor,_=screenshot_executor(monkeypatch,origin)
    async def scenario():
        try:
            page=await executor.page('alice')
            async def unavailable(**kwargs):raise RuntimeError('Explicit screenshot tool failure')
            monkeypatch.setattr(page,'screenshot',unavailable)
            row=await executor.act(Action(id='read',kind='assert_text',actor='alice',locator={'by':'css','value':'#proof'}),False)
            assert row['ok'] and row['observed_value']=={'text':'public-result'}
            proof=next(e for e in executor.run.evidence if e.evidence_id==row['evidence_id'])
            assert proof.artifact_reference is None and proof.provenance['screenshot_redaction']=='unavailable'
            assert not list(repo.path('runs',executor.run.id).glob('screen-*'))
        finally:await executor.close()
    asyncio.run(scenario())
