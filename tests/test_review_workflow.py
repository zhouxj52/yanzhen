"""Real revision API and explicit provider transport fixtures; zero paid inference."""
import asyncio
import json

from fastapi.testclient import TestClient
import httpx
import pytest
from pydantic import ValidationError

from yanzhen.app import create_app
from yanzhen.verifyagent import repository as repo
from yanzhen.verifyagent import review
from yanzhen.verifyagent.schema import Bundle, ContractSet, Target, digest


def sample(*, question=False, frozen=False):
    target=Target(name='Review fixture',base_url='http://127.0.0.1:9876/',authorized=True,environment='local',interface='api')
    repo.save_target(target)
    contract={'id':'stock','title':'库存不能为负数','probes':[{'id':'stock','source_type':'http_json','url':'api/stock','pointer':'/stock'}],
              'postconditions':[{'id':'nonnegative','left':'stock','op':'gte','expected':0,'source':{'quote':'库存不能为负数。'}}],
              'constraints':{'required_actions':['http_request']}}
    bundle=Bundle(requirements='库存不能为负数。',target_id=target.id,provider='openjiuwen',
                  contracts=[] if question else [contract],clarification_questions=['最低库存具体是多少？'] if question else [],
                  discovery={'scope':'explicit metadata fixture'})
    bundle.digest=bundle.calculate_digest();repo.save_bundle(bundle)
    if frozen:bundle=repo.freeze(bundle.id,bundle.digest,'fixture-reviewer',True)
    return bundle,contract


def version_payload(bundle,contract):
    return {'requirements':bundle.requirements,'target_id':bundle.target_id,'provider':'manual','parent_digest':bundle.digest,
            'supplied':{'contracts':[contract],'clarification_questions':bundle.clarification_questions}}


def answer_payload(bundle,answer='最低库存为 2。'):
    return {'parent_digest':bundle.digest,'provider':'openjiuwen','answers':[{'question_index':0,'answer':answer}]}


def test_old_frozen_digest_remains_compatible():
    bundle,_=sample(frozen=True)
    old=bundle.model_dump(exclude={'frozen','digest','created_at','reviewed_by','usage','clarification_history','original_requirements'})
    for contract in old['contracts']:
        for probe in contract['probes']:probe.pop('after_action_id',None)
    assert bundle.digest==digest(old)
    old['frozen']=True;old['digest']=bundle.digest
    Bundle.model_validate(old).assert_frozen()


def test_visual_revision_forks_frozen_standard_and_preserves_parent_bytes():
    bundle,contract=sample(frozen=True)
    filename=repo.path('bundles',bundle.id)/'bundle.json';before=filename.read_bytes()
    contract['title']='审阅后的库存下限';contract['postconditions'][0]['expected']=2
    with TestClient(create_app()) as client:
        response=client.post(f'/api/verify/bundles/{bundle.id}/versions',json=version_payload(bundle,contract))
        assert response.status_code==200,response.text
        result=Bundle.model_validate(response.json())
        assert result.id!=bundle.id and result.parent_id==bundle.id and result.version==2 and not result.frozen
        assert result.discovery==bundle.discovery and result.contracts[0].postconditions[0].expected==2
        assert result.contracts[0].constraints.required_actions==['http_request']
        assert filename.read_bytes()==before
        assert client.post(f'/api/verify/bundles/{result.id}/freeze',json={'confirmed':True,'digest':result.digest}).status_code==200
        repo.load_bundle(bundle.id).assert_frozen()


@pytest.mark.parametrize('change',['stale','source','target','empty','undefined_probe'])
def test_invalid_or_stale_revision_never_creates_a_version(change):
    bundle,contract=sample(frozen=True)
    body=version_payload(bundle,contract)
    if change=='stale':body['parent_digest']='0'*64
    elif change=='source':contract['postconditions'][0]['source']['quote']='页面伪造的成功信息'
    elif change=='target':body['target_id']='a'*32
    elif change=='empty':body['supplied']['contracts']=[]
    else:contract['postconditions'][0]['left']='invented'
    before=set(repo.path('bundles',bundle.id).parent.glob('*/bundle.json'))
    with TestClient(create_app()) as client:
        assert client.post(f'/api/verify/bundles/{bundle.id}/versions',json=body).status_code==422
    assert set(repo.path('bundles',bundle.id).parent.glob('*/bundle.json'))==before


def test_two_clarification_rounds_keep_original_answers_and_unresolved_questions(monkeypatch):
    bundle,contract=sample(question=True)
    initial=(repo.path('bundles',bundle.id)/'bundle.json').read_bytes();inputs=[]
    async def fixture_draft(requirements,target,provider,*,clarification_context):
        inputs.append((requirements,clarification_context))
        result=Bundle(requirements=requirements,target_id=target.id,provider=provider,
                      contracts=[contract],clarification_questions=['是否包含零库存场景？'] if len(inputs)==1 else [],
                      usage={'source':'explicit draft fixture; no provider request'})
        result.digest=result.calculate_digest();return result
    monkeypatch.setattr(review,'draft',fixture_draft)
    with TestClient(create_app()) as client:
        first=client.post(f'/api/verify/bundles/{bundle.id}/clarify',json=answer_payload(bundle))
        assert first.status_code==200,first.text
        revised=Bundle.model_validate(first.json())
        assert revised.version==2 and revised.requirements==bundle.requirements+'\n\n最低库存为 2。'
        assert revised.original_requirements==bundle.requirements and len(revised.clarification_history)==1
        assert client.post(f'/api/verify/bundles/{revised.id}/freeze',json={'confirmed':True,'digest':revised.digest}).status_code==422
        second=client.post(f'/api/verify/bundles/{revised.id}/clarify',json=answer_payload(revised,'零库存也需要检查。'))
        assert second.status_code==200,second.text
        result=Bundle.model_validate(second.json())
        assert result.version==3 and result.parent_id==revised.id and not result.frozen
        assert result.requirements.endswith('最低库存为 2。\n\n零库存也需要检查。') and len(result.clarification_history)==2
        assert inputs[1][1]['confirmed_qa'][0]['questions']==bundle.clarification_questions
        assert (repo.path('bundles',bundle.id)/'bundle.json').read_bytes()==initial
        # Human card edits keep confirmed answers and discovery provenance.
        saved=client.post(f'/api/verify/bundles/{result.id}/versions',json=version_payload(result,contract)).json()
        assert saved['clarification_history']==result.model_dump(mode='json')['clarification_history']
        assert saved['original_requirements']==bundle.requirements
        saved['clarification_history'][0]['answers'][0]='篡改后的回答'
        with pytest.raises(ValidationError,match='exact recorded'):
            Bundle.model_validate(saved)


@pytest.mark.parametrize('bad',['missing','duplicate','blank','stale','frozen'])
def test_clarification_rejects_bad_answers_before_any_model_dispatch(monkeypatch,bad):
    bundle,_=sample(question=bad!='frozen',frozen=bad=='frozen')
    async def forbidden(*args,**kwargs):raise AssertionError('must not dispatch a model')
    monkeypatch.setattr(review,'draft',forbidden)
    body=answer_payload(bundle)
    if bad=='missing':body['answers'][0]['question_index']=1
    if bad=='duplicate':body['answers']*=2
    if bad=='blank':body['answers'][0]['answer']='   '
    if bad=='stale':body['parent_digest']='0'*64
    with TestClient(create_app()) as client:
        assert client.post(f'/api/verify/bundles/{bundle.id}/clarify',json=body).status_code==422


def test_provider_failure_preserves_parent_and_creates_no_successful_revision(monkeypatch):
    bundle,_=sample(question=True);before=(repo.path('bundles',bundle.id)/'bundle.json').read_bytes()
    async def unavailable(*args,**kwargs):raise ValueError('Explicit model transport unavailable')
    monkeypatch.setattr(review,'draft',unavailable)
    with TestClient(create_app()) as client:
        response=client.post(f'/api/verify/bundles/{bundle.id}/clarify',json=answer_payload(bundle))
        assert response.status_code==422 and 'unavailable' in response.json()['detail']
    assert (repo.path('bundles',bundle.id)/'bundle.json').read_bytes()==before
    assert len(list(repo.path('bundles',bundle.id).parent.glob('*/bundle.json')))==1


def test_clarification_uses_official_workflow_and_explicit_http_transport(monkeypatch):
    pytest.importorskip('openjiuwen')
    from yanzhen.verifyagent.planning import ModelClient
    from yanzhen.verifyagent.executor import ToolExecutor
    monkeypatch.setenv('YZ_ENABLE_MODEL','1');monkeypatch.setenv('YZ_OPENJIUWEN_MODEL_PROVIDER','deepseek')
    monkeypatch.setenv('YZ_DEEPSEEK_API_KEY','explicit-protocol-fixture');monkeypatch.setenv('YZ_VERIFY_ALLOWED_ORIGINS','http://127.0.0.1:9876')
    bundle,contract=sample(question=True);observed=[]
    async def discovery(self):return {'source':'explicit read-only discovery fixture','elements':[]}
    monkeypatch.setattr(ToolExecutor,'observe',discovery)
    def respond(request):
        payload=json.loads(json.loads(request.content)['messages'][1]['content']);observed.append(payload)
        contract['postconditions'][0].update(expected=2,source={'quote':'最低库存为 2。'})
        return httpx.Response(200,json={'choices':[{'message':{'content':json.dumps({'contracts':[contract]})},'finish_reason':'stop'}],
                                       'usage':{'prompt_tokens':20,'completion_tokens':10}})
    transport=httpx.AsyncClient(transport=httpx.MockTransport(respond))
    original=ModelClient.__init__
    def injected(self,provider,**kwargs):
        kwargs['client']=transport;original(self,provider,**kwargs)
    monkeypatch.setattr(ModelClient,'__init__',injected)
    try:
        with TestClient(create_app()) as client:
            response=client.post(f'/api/verify/bundles/{bundle.id}/clarify',json=answer_payload(bundle))
            assert response.status_code==200,response.text
            data=response.json()
            assert data['provider']=='openjiuwen' and data['usage']['actual_model_requests']==1
            assert data['usage']['calls'][0]['runtime']['framework']=='openjiuwen'
            assert data['contracts'][0]['postconditions'][0]['source']['quote']=='最低库存为 2。'
        assert len(observed)==1 and observed[0]['clarification_context']['confirmed_qa'][0]['answers']==['最低库存为 2。']
    finally:asyncio.run(transport.aclose())
