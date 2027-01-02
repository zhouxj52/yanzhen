"""Isolated review UI regression with real APIs/Chromium and explicit model mocks.

Run from the repository root. All application/provider fixtures are local; the
official openJiuwen SDK runs, but HTTP inference uses httpx.MockTransport.
No production configuration or paid-call ledger is modified. All target writes
are synthetic operations against the disposable fixture created by this script.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import threading
import time
import uuid

ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'.artifacts/review-ui'
OUT.mkdir(parents=True,exist_ok=True)
CASE=OUT/uuid.uuid4().hex
CASE.mkdir()
os.environ.update(YZ_ARTIFACTS_DIR=str(CASE),YZ_ENABLE_MODEL='1',YZ_OPENJIUWEN_MODEL_PROVIDER='deepseek',
                  YZ_DEEPSEEK_API_KEY='explicit-review-protocol-fixture',YZ_LLM_API_KEY='',YZ_SWARM_WS_URL='',
                  YZ_VERIFY_BUDGET_CNY='0',TEMP=str(ROOT/'.tmp'),TMP=str(ROOT/'.tmp'),
                  PLAYWRIGHT_BROWSERS_PATH=str(ROOT/'.cache/browsers'))

import httpx
import uvicorn
from playwright.async_api import async_playwright
from yanzhen.settings import initialize
initialize()
from yanzhen.verifyagent.planning import ModelClient
from yanzhen.verifyagent.examples import persistence, SAVE_REQUIREMENT
from yanzhen.app import create_app
from examples.verifyagent.app import app as target_app

PROTOCOL_CALLS=[]
CLIENTS=[]


@contextmanager
def server(app):
    sock=socket.socket();sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
    service=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=port,log_level='error'))
    thread=threading.Thread(target=service.run,kwargs={'sockets':[sock]},daemon=True);thread.start()
    for _ in range(400):
        if service.started:break
        time.sleep(.025)
    assert service.started
    try:yield f'http://127.0.0.1:{port}'
    finally:service.should_exit=True;thread.join(timeout=10);sock.close()


def respond(request):
    payload=json.loads(json.loads(request.content)['messages'][1]['content'])
    PROTOCOL_CALLS.append(payload)
    assert payload['task'].startswith('specification'),'This fixture never fabricates autonomous execution decisions'
    if '[transport_failure]' in payload['requirements']:
        return httpx.Response(503,json={'error':'explicit fixture transport failure'})
    rounds=len(payload.get('clarification_context',{}).get('confirmed_qa',[]))
    c,_=persistence()
    questions=['本次使用什么测试文字？'] if rounds==0 else ['是否也要通过接口独立重新读取？'] if rounds==1 else []
    output={'contracts':[] if rounds==0 else [c.model_dump(mode='json')],'clarification_questions':questions}
    return httpx.Response(200,json={'choices':[{'message':{'content':json.dumps(output,ensure_ascii=False)},'finish_reason':'stop'}],
                                   'usage':{'prompt_tokens':40,'completion_tokens':25}})


original_init=ModelClient.__init__
def explicit_transport(self,provider,**kwargs):
    if kwargs.get('client') is None:
        client=httpx.AsyncClient(transport=httpx.MockTransport(respond));CLIENTS.append(client);kwargs['client']=client
    original_init(self,provider,**kwargs)


async def check(base):
    errors=[];overflows=[];writes=[]
    shared=ROOT/'.artifacts/verifyagent-service/verifyagent/model-budget.json'
    ledger=hashlib.sha256(shared.read_bytes()).hexdigest() if shared.exists() else None
    async with async_playwright() as p:
        browser=await p.chromium.launch()
        page=await browser.new_page(viewport={'width':1480,'height':1080})
        page.set_default_timeout(25000)
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.on('request',lambda req:writes.append(req.url) if req.method=='POST' and '/api/verify/' in req.url else None)
        async def ready():
            await page.locator('#va-service').filter(has_text='服务连接正常').wait_for()
            await page.evaluate('document.fonts.ready')
        async def state(version):
            await page.locator('#va-contract-state').filter(has_text=f'版本 {version}').wait_for()
        async def layout(label):
            for width in [1480,900,390,320]:
                await page.set_viewport_size({'width':width,'height':1000})
                if await page.evaluate('document.documentElement.scrollWidth>innerWidth'):overflows.append({'page':label,'width':width})
            await page.set_viewport_size({'width':1480,'height':1080})
        try:
            # Real manual persistence example, edited and frozen without JSON.
            await page.goto(base+'/static/verifyagent.html?ui=review-13');await ready()
            await page.locator('#va-demo-picker').wait_for(state='visible');await page.locator('[data-example=persistence]').click()
            await page.locator('#va-url').fill(os.environ['YZ_VERIFY_ALLOWED_ORIGINS']+'/app/persistence_bug/')
            await page.locator('#va-authorized').check();await page.locator('#va-draft').click();await state(1)
            await page.locator('#va-confirm').check();await page.locator('#va-freeze').click()
            await page.locator('#va-show-review').click()
            old_json=json.loads(await page.locator('#va-contract-editor').input_value())
            old_hash=await page.locator('#va-digest').text_content()
            await page.locator('[data-edit-contract]').first.click()
            card=page.locator('.va-review-card').first
            await card.get_by_label('检查标题',exact=True).fill('可视化编辑后的保存与刷新检查')
            assert await page.locator('#va-start').is_disabled()
            assert await page.locator('#va-review-to-execution').is_disabled()
            row=card.locator('.va-check-edit').first
            await row.get_by_label('怎样比较',exact=True).select_option('literal')
            await row.get_by_label('预期值类型',exact=True).select_option('string')
            await row.get_by_label('预期值',exact=True).fill('验真独立验收')
            comparison=card.locator('.va-check-edit').nth(1)
            await comparison.locator(':scope > summary').click()
            await comparison.locator('.va-review-reference summary').click()
            await comparison.locator('.va-review-reference').get_by_label('对比观测 · 绑定到操作编号（可选）',exact=True).fill('save')
            # Add a typed precondition through the actual observation fields.
            await card.get_by_role('button',name='添加前置条件',exact=True).click()
            pre=card.locator('.va-review-group').first.locator('.va-check-edit')
            await pre.get_by_label('从哪里核对结果',exact=True).select_option('dom_visible')
            await pre.get_by_label('如何找到页面内容',exact=True).select_option('label')
            await pre.get_by_label('对应的名称或标识',exact=True).fill('备注')
            await pre.get_by_label('对应哪一句需求',exact=True).fill(SAVE_REQUIREMENT)
            await pre.get_by_label('预期值类型',exact=True).select_option('boolean')
            await pre.get_by_label('预期值',exact=True).select_option('true')
            await layout('editing')
            await page.locator('#va-review-editor').scroll_into_view_if_needed()
            await page.screenshot(path=str(OUT/'cards-desktop.png'),full_page=True,animations='disabled')
            await page.set_viewport_size({'width':390,'height':1000})
            await page.screenshot(path=str(OUT/'cards-mobile.png'),full_page=True,animations='disabled')
            await page.set_viewport_size({'width':1480,'height':1080})
            # A new card can be added/removed without dropping existing edits.
            await page.locator('#va-add-card-inline').click()
            await page.locator('.va-review-card').last.get_by_label('检查标题',exact=True).fill('准备删除的草稿')
            await page.locator('.va-review-card').last.get_by_role('button',name='删除整项验收',exact=True).click()
            assert await card.get_by_label('检查标题',exact=True).input_value()=='可视化编辑后的保存与刷新检查'
            await page.locator('#va-add-card-inline').click()
            added=page.locator('.va-review-card').last
            await added.get_by_label('检查标题',exact=True).fill('项目入口可以重新读取')
            check=added.locator('.va-check-edit').first
            await check.get_by_label('从哪里核对结果',exact=True).select_option('http_status')
            await check.get_by_label('读取哪个接口',exact=True).fill('.')
            await check.get_by_label('对应哪一句需求',exact=True).fill(SAVE_REQUIREMENT)
            await check.get_by_label('这条检查的依据',exact=True).select_option('assumption')
            await check.get_by_label('补充说明（可选）',exact=True).fill('为了完成保存后复验，入口需要能够正常响应。')
            await check.get_by_label('预期值类型',exact=True).select_option('number')
            await check.get_by_label('预期值',exact=True).fill('200')
            await page.locator('#va-review-save').click();await state(2)
            assert not await page.locator('#va-confirm').is_checked()
            assert await page.locator('#va-freeze').is_disabled()
            assert not await page.locator('#va-contract-editor').is_visible()
            assert await page.locator('#va-digest').text_content()!=old_hash
            saved=json.loads(await page.locator('#va-contract-editor').input_value())
            assert saved['contracts'][0]['preconditions'][0]['expected'] is True
            assert old_json['contracts'][0]['title']=='保存与刷新一致性'
            assert saved['contracts'][0]['postconditions'][0]['expected']=='验真独立验收'
            checkpoint_id=saved['contracts'][0]['postconditions'][1]['right_probe']
            assert next(p for p in saved['contracts'][0]['probes'] if p['id']==checkpoint_id)['after_action_id']=='save'
            assert len(saved['contracts'])==2 and saved['contracts'][1]['postconditions'][0]['expected']==200
            # Invalid source edits are blocked before a revision request.
            await page.locator('#va-edit-cards').click()
            invalid=page.locator('.va-review-card').first.locator('.va-review-group').nth(1).locator('.va-check-edit').first
            await invalid.locator('.va-review-observation > summary').click()
            await invalid.get_by_label('对应哪一句需求',exact=True).fill('<img src=x onerror=alert(1)>')
            before=len(writes)
            await page.locator('#va-review-save').click()
            await page.locator('#va-error').filter(has_text='连续原文').wait_for()
            assert len(writes)==before
            await page.locator('#va-review-discard').click()
            assert not await page.locator('#va-contract-editor').is_visible()
            await page.locator('#va-confirm').check();await page.locator('#va-freeze').click();await page.locator('#va-start').click()
            for _ in range(400):
                if await page.locator('#va-approval').is_visible():await page.locator('#va-approve').click()
                status=await page.locator('#va-run-state').get_attribute('data-status')
                if status=='completed':break
                assert status!='error',await page.locator('#va-run-state').inner_text()
                await page.wait_for_timeout(150)
            else:raise AssertionError('Real edited fixture did not complete')
            assert await page.locator('.va-verdict.fail').count()>0
            # Two real HTTP clarification rounds, official SDK, explicit mock model.
            await page.locator('#va-new').click();await page.locator('#va-url').wait_for(state='visible')
            origin=os.environ['YZ_VERIFY_ALLOWED_ORIGINS']
            await page.locator('#va-url').fill(origin+'/app/healthy/')
            await page.locator('#va-requirements').fill(SAVE_REQUIREMENT)
            await page.locator('#va-authorized').check()
            await page.locator('#va-settings > summary').click();await page.locator('#va-provider').select_option('openjiuwen')
            await page.locator('#va-settings .va-developer').filter(has_text='测试身份与数据隔离').locator('summary').click()
            await page.locator('#va-namespace').fill('X-Verify-Sandbox')
            await page.locator('#va-draft').click();await state(1)
            assert await page.locator('#va-clarification-panel').is_visible()
            assert await page.locator('#va-freeze').is_disabled()
            answer=page.locator('#va-clarify-answers textarea').first
            await answer.fill('[transport_failure] 显式模型传输失败测试。')
            await page.locator('#va-clarify-submit').click()
            await page.locator('#va-error').filter(has_text='503').wait_for()
            assert '[transport_failure]' in await answer.input_value()
            assert '版本 1' in await page.locator('#va-contract-state').inner_text()
            await answer.fill('使用“验真独立验收”作为测试文字。')
            await page.locator('#va-clarify-submit').click();await state(2)
            assert not await page.locator('#va-error').is_visible()
            assert '接口独立重新读取' in await page.locator('#va-clarify-answers').inner_text()
            assert await page.locator('#va-freeze').is_disabled()
            assert '1 轮' in await page.locator('#va-clarify-history').inner_text()
            await page.locator('#va-clarify-history > summary').click()
            await layout('clarification')
            await page.locator('#va-clarify-answers textarea').fill('必须通过接口独立读取，内容与保存后的页面保持一致。')
            await page.locator('#va-clarification-panel').scroll_into_view_if_needed()
            await page.screenshot(path=str(OUT/'clarification-desktop.png'),full_page=True,animations='disabled')
            await page.set_viewport_size({'width':390,'height':1000})
            await page.screenshot(path=str(OUT/'clarification-mobile.png'),full_page=True,animations='disabled')
            await page.set_viewport_size({'width':1480,'height':1080})
            await page.locator('#va-clarify-submit').click();await state(3)
            assert not await page.locator('#va-clarification-panel').is_visible()
            assert '2 轮' in await page.locator('#va-clarify-history').inner_text()
            assert await page.locator('#va-review-requirements').inner_text()==SAVE_REQUIREMENT
            assert not await page.locator('#va-confirm').is_checked()
            await page.locator('#va-confirm').check();await page.locator('#va-freeze').click()
            await page.locator('#va-start').wait_for(state='visible')
            # Structured values are composed with fields; no raw JSON is edited.
            await page.locator('#va-show-review').click();await page.locator('#va-edit-cards').click()
            nested=page.locator('.va-review-card').first.locator('.va-review-group').nth(1).locator('.va-check-edit').first
            await nested.get_by_label('怎样比较',exact=True).select_option('literal')
            await nested.get_by_label('预期值类型',exact=True).select_option('object')
            await nested.get_by_role('button',name='添加一个字段',exact=True).click()
            entry=nested.locator('.va-review-value-row').first
            await entry.get_by_label('字段名称',exact=True).fill('note')
            await entry.get_by_label('预期值',exact=True).fill('样例')
            await nested.get_by_role('button',name='添加一个字段',exact=True).click()
            entry=nested.locator('.va-review-value-row').nth(1)
            await entry.get_by_label('字段名称',exact=True).fill('flags')
            await entry.get_by_label('预期值类型',exact=True).select_option('array')
            await entry.get_by_role('button',name='添加一个值',exact=True).click()
            child=entry.locator('.va-review-value-row').first
            await child.get_by_label('预期值类型',exact=True).select_option('boolean')
            await child.get_by_label('预期值',exact=True).select_option('false')
            await entry.get_by_role('button',name='添加一个值',exact=True).click()
            await entry.locator('.va-review-value-row').nth(1).get_by_label('预期值类型',exact=True).select_option('null')
            await page.locator('#va-review-save').click();await state(4)
            structured=json.loads(await page.locator('#va-contract-editor').input_value())
            assert structured['contracts'][0]['postconditions'][0]['expected']=={'note':'样例','flags':[False,None]}
            assert '2 轮' in await page.locator('#va-clarify-history').inner_text()
            assert not await page.locator('#va-confirm').is_checked()
            assert not errors and not overflows,(errors,overflows)
        except Exception:
            print(json.dumps({'page_errors':errors,'visible_error':await page.locator('#va-error').inner_text()},ensure_ascii=False),flush=True)
            await page.screenshot(path=str(OUT/'error.png'),full_page=True,animations='disabled')
            raise
        finally:await browser.close()
    assert len(PROTOCOL_CALLS)==4
    assert not ledger or hashlib.sha256(shared.read_bytes()).hexdigest()==ledger
    result={'status':'passed','visual_card_editing':True,'typed_expected_values':True,'precondition_editing':True,
            'new_card_removal_preserves_edits':True,'frozen_revision_requires_reconfirmation':True,'invalid_source_blocked':True,
            'real_browser_and_api_execution_after_edit':True,'multi_round_clarification':True,'original_requirement_preserved':True,
            'ordinary_flow_without_json':True,'checkpoint_binding_without_json':True,'structured_value_editing_without_json':True,'provider_failure_keeps_answers':True,'mock_provider_requests':len(PROTOCOL_CALLS),'paid_model_requests':0,
            'inference_transport':'explicit httpx.MockTransport, actual official openJiuwen Workflow',
            'shared_budget_unchanged':True,'page_errors':errors,'horizontal_overflows':overflows,'widths':[1480,900,390,320],
            'isolated_artifacts':str(CASE)}
    (OUT/'result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(result,ensure_ascii=False))


def main():
    ModelClient.__init__=explicit_transport
    try:
        with server(target_app) as target:
            os.environ.update(YZ_VERIFY_ALLOWED_ORIGINS=target,YZ_VERIFY_SECRET_ALICE='fixture-alice-credential',YZ_VERIFY_SECRET_BOB='fixture-bob-credential')
            with server(create_app()) as base:
                os.environ['YZ_PORT']=base.rsplit(':',1)[1]
                asyncio.run(check(base))
    finally:
        async def close():
            for client in CLIENTS:await client.aclose()
        asyncio.run(close())
        ModelClient.__init__=original_init


if __name__=='__main__':main()
