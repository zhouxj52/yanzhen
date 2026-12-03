"""Regression cases from the independent audit, with normal controls and no LLM."""
import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import zipfile

import pytest

from yanzhen import store
from yanzhen.verifyagent import repository as repo
from yanzhen.verifyagent.coverage import build_coverage
from yanzhen.verifyagent.engine import execute
from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.oracle import evaluate, same
from yanzhen.verifyagent.schema import Action, Bundle, Evidence, GenericContract, Predicate, Run, RunInput, Target, digest
from yanzhen.verifyagent.security import TargetPolicy


def sealed(value):
    return Evidence(run_id='r',contract_id='c',action_id='a',source_type='http_json',observed_value=value,
                    provenance={'ok':True,'value_fidelity':'exact'}).seal()


@pytest.mark.parametrize('a,b',[
    ({'payload':[True]},{'payload':[1]}),([{'active':False}],[{'active':0}]),
    ({'nested':{'a':[1,True]}},{'nested':{'a':[1,1]}}),(True,1),(1,1.0),
])
def test_strict_equality_checks_every_nested_json_type(a,b):
    assert not same(a,b)
    p=Predicate(id='p',left='v',expected=b,source={'quote':'数据和类型一致'})
    assert evaluate(p,{'v':sealed(a)})['verdict']=='fail'


@pytest.mark.parametrize('op,actual,expected,verdict',[
    ('contains',[1],True,'fail'),('contains',[{'v':1}],{'v':True},'fail'),
    ('in',True,[1],'fail'),('not_in',True,[1],'pass'),('not_contains',[1],True,'pass'),
    ('gte',True,1,'unclear'),('lte',False,0,'unclear'),('gte','9','2','unclear'),
    ('gte',1.5,1,'pass'),('lte',2,2.5,'pass'),('eq',{'a':[False,None,1]},{'a':[False,None,1]},'pass'),
    ('contains','abcdef','bcd','pass'),('contains',{'note':'x'},'note','pass'),
])
def test_membership_and_numeric_ordering_have_explicit_type_semantics(op,actual,expected,verdict):
    p=Predicate(id='p',left='v',op=op,expected=expected,source={'quote':'类型和关系必须满足要求'})
    assert evaluate(p,{'v':sealed(actual)})['verdict']==verdict


def executor():
    t=Target(name='Fixture',base_url='http://127.0.0.1:9876/',environment='test',authorized=True)
    r=Run(bundle_id='0'*32,target_id=t.id,contract_digest='audit',planner='manual')
    return ToolExecutor(t,r,TargetPolicy(t,allowed='http://127.0.0.1:9876'))


@pytest.mark.parametrize('left,right,verdict',[
    ({'token':'private-a'},{'token':'private-b'},'fail'),
    ({'token':'private-a'},{'token':'private-a'},'pass'),
    ('a'*16000+'X','a'*16000+'Y','fail'),
    ('a'*16000+'X','a'*16000+'X','pass'),
])
def test_private_values_decide_correctly_but_exports_cannot_compare_placeholders(left,right,verdict):
    ex=executor()
    a=ex.evidence('http_json',left,'a',probe_id='left',phase='after')
    b=ex.evidence('http_json',right,'b',probe_id='right',phase='after')
    p=Predicate(id='same',left='left',right_probe='right',source={'quote':'完整数据必须一致'})
    result=evaluate(p,{'left':a,'right':b})
    assert result['verdict']==verdict and result['value_protected']
    output=json.dumps({'evidence':[a.model_dump(),b.model_dump()],'result':result},ensure_ascii=False)
    assert 'private-a' not in output and 'private-b' not in output and 'a'*16000+'X' not in output
    restored={name:Evidence.model_validate_json(e.model_dump_json()) for name,e in [('left',a),('right',b)]}
    assert evaluate(p,restored)['verdict']=='blocked'
    asyncio.run(ex.close())
    assert a._private_hash is None and b._private_value is None
    assert evaluate(p,{'left':a,'right':b})['verdict']=='blocked'


def test_private_value_binding_cannot_survive_resealing_changed_display_evidence():
    ex=executor();a=ex.evidence('http_json',{'token':'only-in-memory'},'a')
    a.observed_value={'token':'modified'};a.seal()
    p=Predicate(id='p',left='v',expected={'token':'only-in-memory'},source={'quote':'必须一致'})
    assert evaluate(p,{'v':a})['verdict']=='blocked'
    asyncio.run(ex.close())


def test_legacy_redactions_are_blocked_and_new_literal_redaction_text_is_exact():
    p=Predicate(id='p',left='v',expected='[REDACTED]',source={'quote':'必须一致'})
    legacy=Evidence(run_id='r',contract_id='c',action_id='a',source_type='dom_text',observed_value='[REDACTED]',provenance={'ok':True}).seal()
    assert evaluate(p,{'v':legacy})['verdict']=='blocked'
    assert evaluate(p,{'v':sealed('[REDACTED]')})['verdict']=='pass'


@pytest.fixture(scope='module')
def origin():
    from yanzhen.settings import initialize
    initialize()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            if self.path.startswith(('/broken/','/healthy/')):
                write="localStorage.setItem('note',v);" if self.path.startswith('/healthy/') else ''
                body=('''<!doctype html><html><meta charset=utf-8><body><label>备注<input id=note></label>
<button onclick="const v=document.querySelector('#note').value;WRITE document.querySelector('#ack').textContent=v;document.querySelector('#stored').textContent=localStorage.getItem('note')||''">保存</button>
<button onclick="document.querySelector('#ack').textContent=''">关闭成功提示</button><div id=ack></div><div id=stored></div></body></html>'''.replace('WRITE',write)).encode()
                kind='text/html; charset=utf-8'
            else:
                value={'token':'private-b'} if self.path.endswith('/right') else {'token':'private-a'} if self.path.endswith('/left') else {'payload':[True]} if self.path.endswith('/typed') else {}
                body=json.dumps(value).encode();kind='application/json'
            self.send_response(200);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    yield f'http://127.0.0.1:{server.server_port}'
    server.shutdown();thread.join(timeout=5);server.server_close()


def execute_case(monkeypatch,origin,c,path='/',actions=None):
    monkeypatch.setenv('YZ_VERIFY_ALLOWED_ORIGINS',origin)
    t=Target(name='Audit regression',base_url=origin+path,environment='test',authorized=True,interface='web' if actions else 'api')
    repo.save_target(t)
    b=Bundle(requirements=c.title,target_id=t.id,provider='manual',contracts=[c]);b.digest=b.calculate_digest();repo.save_bundle(b)
    b=repo.freeze(b.id,b.digest,'audit-regression',True)
    before=(repo.path('bundles',b.id)/'bundle.json').read_bytes()
    r=Run(bundle_id=b.id,target_id=t.id,contract_digest=b.digest,planner='manual')
    store.write_json(repo.path('runs',r.id)/'contract.json',b.model_dump(mode='json'));repo.save_run(r)
    async def approved(run,action):return True  # Disposable local fixture only.
    result=asyncio.run(execute(r,RunInput(bundle_id=b.id,planner='manual',manual_actions=actions or [],max_seconds=25),approved))
    assert result.status=='completed',result.error
    assert (repo.path('bundles',b.id)/'bundle.json').read_bytes()==before
    with zipfile.ZipFile(repo.path('runs',r.id)/'evidence.zip') as archive:
        manifest=json.loads(archive.read('manifest.json'))
        for name,row in manifest['files'].items():assert hashlib.sha256(archive.read(name)).hexdigest()==row['sha256']
    return b,t,result


def test_real_http_redaction_regression_and_private_export_boundary(monkeypatch,origin):
    q='两个接口的完整 token 数据应一致。'
    c=GenericContract(id='tokens',title=q,probes=[{'id':'l','source_type':'http_json','url':'left'},{'id':'r','source_type':'http_json','url':'right'}],
                      postconditions=[{'id':'same','left':'l','right_probe':'r','source':{'quote':q}}])
    bundle,target,run=execute_case(monkeypatch,origin,c)
    assert run.results[0]['verdict']=='fail'
    folder=repo.path('runs',run.id)
    with zipfile.ZipFile(folder/'evidence.zip') as archive:
        for name in archive.namelist():
            assert b'private-a' not in archive.read(name) and b'private-b' not in archive.read(name)
    assert all(e._private_hash is None for e in run.evidence)
    coverage=build_coverage(bundle,repo.load_run(run.id),target)
    check=coverage['requirements'][0]['checks'][0]
    assert check['verdict']=='blocked' and check['verification_note']


def test_real_http_nested_boolean_no_longer_passes_numeric_expected(monkeypatch,origin):
    q='接口应返回数字列表且类型一致。'
    c=GenericContract(id='typed',title=q,probes=[{'id':'v','source_type':'http_json','url':'typed'}],
                      postconditions=[{'id':'same','left':'v','expected':{'payload':[1]},'source':{'quote':q}}])
    _,_,run=execute_case(monkeypatch,origin,c)
    assert run.results[0]['verdict']=='fail'


@pytest.mark.parametrize('bound,healthy,expected',[(False,False,'blocked'),(True,False,'fail'),(True,True,'pass')])
def test_browser_checkpoint_is_bound_or_explicitly_ambiguous(monkeypatch,origin,bound,healthy,expected):
    q='保存后重新读取的内容，应与保存成功时的页面回显一致。'
    checkpoint={'id':'ack','source_type':'dom_text','phase':'checkpoint','after_action':'click','locator':{'by':'css','value':'#ack'}}
    if bound:checkpoint['after_action_id']='save'
    c=GenericContract(id='saved',title=q,probes=[{'id':'stored','source_type':'dom_text','locator':{'by':'css','value':'#stored'}},checkpoint],
        constraints={'required_actions':['fill','click']},postconditions=[{'id':'same','left':'stored','right_probe':'ack','source':{'quote':q}}])
    actions=[Action(id='type',kind='fill',locator={'by':'label','value':'备注'},value='must persist'),
             Action(id='save',kind='click',locator={'by':'role','value':'保存'}),Action(id='dismiss',kind='click',locator={'by':'role','value':'关闭成功提示'})]
    _,_,run=execute_case(monkeypatch,origin,c,'/healthy/' if healthy else '/broken/',actions)
    assert run.results[0]['verdict']==expected
    ack=[e for e in run.evidence if e.provenance.get('probe_id')=='ack']
    assert ack[0].action_id=='save' and ack[0].observed_value=='must persist'
    assert len(ack)==(1 if bound else 2)
    assert all(e.content_hash==digest(e.model_dump(exclude={'content_hash'})) for e in ack)
    if not bound:assert ack[1].provenance['checkpoint_ambiguous']


def test_empty_checkpoint_binding_preserves_legacy_frozen_hash():
    q='保存后必须保留。'
    b=Bundle(requirements=q,target_id='0'*32,provider='manual',contracts=[GenericContract(id='saved',title=q,
        probes=[{'id':'v','source_type':'dom_text','locator':{'by':'css','value':'#v'}}],postconditions=[{'id':'same','left':'v','expected':'text','source':{'quote':q}}])])
    old=b.model_dump(exclude={'frozen','digest','created_at','reviewed_by','usage','discovery','original_requirements','clarification_history'})
    for c in old['contracts']:
        for p in c['probes']:p.pop('after_action_id',None)
    assert b.calculate_digest()==digest(old)


def test_failed_click_does_not_replace_or_make_successful_checkpoint_ambiguous(monkeypatch,origin):
    q='保存后重新读取应与成功时的回显一致。'
    c=GenericContract(id='retry',title=q,probes=[{'id':'stored','source_type':'dom_text','locator':{'by':'css','value':'#stored'}},
        {'id':'ack','source_type':'dom_text','phase':'checkpoint','after_action':'click','locator':{'by':'css','value':'#ack'}}],
        constraints={'required_actions':['fill','click']},postconditions=[{'id':'same','left':'stored','right_probe':'ack','source':{'quote':q}}])
    actions=[Action(id='missing',kind='click',locator={'by':'css','value':'#nonexistent'},timeout_ms=100),
             Action(id='type',kind='fill',locator={'by':'label','value':'备注'},value='must persist'),
             Action(id='save',kind='click',locator={'by':'role','value':'保存'})]
    _,_,run=execute_case(monkeypatch,origin,c,'/healthy/',actions)
    assert not run.trace[0]['ok'] and run.results[0]['verdict']=='pass'
    assert [e.action_id for e in run.evidence if e.provenance.get('probe_id')=='ack']==['save']
