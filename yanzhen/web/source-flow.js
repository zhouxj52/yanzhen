const $ = id => document.getElementById(id);
const base = '/api/verify/source-flow';
const params = new URLSearchParams(location.search);
const words = {
  pass:'通过', fail:'失败', blocked:'受阻', detected:'已检出', survived:'未检出',
  inconclusive:'响应与预期变异不一致，无法判定', no_applicable_mutation:'没有适用的变异位置',
  not_requested:'未选择', no_passing_control:'缺少通过的正常对照',
  completed:'已结束', interrupted:'已中断', running:'执行中', awaiting_confirmation:'待确认',
};
const stages = {identify_project:'识别项目入口',validate_contract:'核对契约与复验依据',bind_runner:'锁定执行镜像',
  confirm:'核对确认回执',prepare:'核对源码快照',pytest:'运行项目自测',business:'读取接口响应',
  verify:'核对契约',challenge:'反例挑战',report:'生成报告'};
const title = value => words[value] || value || '尚无结果';
async function api(path, body) {
  const res = await fetch(base + path, body === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const data = await res.json();
  if (!res.ok) throw Error(typeof data.detail === 'string' ? data.detail : '请求失败，请检查路径和契约字段');
  return data;
}
let project = params.get('project'), saved, parent = params.get('parent');
function notice(message) { $('notice').textContent = message; }
async function waitForReadiness() {
  $('retry-readiness').hidden = true;
  notice('正在检查源码验收环境…');
  const deadline = performance.now() + 120_000;
  try {
    while (performance.now() < deadline) {
      const readiness = await api('/readiness');
      notice(readiness.message);
      if (readiness.state === 'ready') return;
      if (readiness.state !== 'warming') throw Error(readiness.message);
      await new Promise(resolve => setTimeout(resolve, 1200));
    }
    throw Error('openJiuwen 初始化仍未完成，请检查工作台启动日志。');
  } catch (e) {
    $('retry-readiness').hidden = false;
    throw e;
  }
}

function showPlan(data) {
  saved = data;
  const p = data.plan, c = p.contract;
  $('edit').hidden = true;
  $('demo').hidden = true;
  $('review').hidden = false;
  WB.reveal($('review'));
  $('result').hidden = true;
  $('start').hidden = false;
  $('revise').hidden = false;
  const variant = p.demo_variant === 'broken' ? '内置示例 · 缺陷版' : '内置示例 · 修复版';
  $('summary').textContent = [...(p.demo_variant ? [variant] : []),c.requirement,'GET '+c.path, '预期 HTTP '+c.status+'，正文 '+JSON.stringify(c.body),
    '启动入口 '+p.entry, '源码 '+p.source_sha256, '镜像 '+p.image,
    ...(data.review?.state === 'INPUT_REQUIRED' ? ['openJiuwen · 已暂停，等待你确认此计划'] : []),
    '离线临时环境 → pytest → 独立 HTTP 请求 → 核验证据 → '+(p.challenge?'反例挑战 → ':'')+'报告',
    ...(p.parent?['复验原记录 '+p.parent]:[]),
    '确认后，项目的 Python 代码会在隔离容器内运行。'].join('\n');
  history.replaceState(null,'','?plan='+p.id);
}
function renderRun(r) {
  if (r.state === 'awaiting_confirmation') return;
  $('start').hidden = true;
  $('revise').hidden = r.state === 'running' || r.state === 'completed';
  const current = r.events?.at(-1);
  notice(r.state === 'running' ? '执行中 · '+(stages[current?.stage] || '准备验收') : title(r.state));
  $('result').hidden = false;
  const lines = ['交付结论　'+title(r.state === 'running' ? null : r.decision),'项目自测　'+title(r.native?.verdict),'接口验收　'+title(r.business),'反例挑战　'+title(r.challenge?.state)];
  if (r.native?.counts?.total !== undefined) lines.push('pytest 共 '+r.native.counts.total+' 项，失败 '+r.native.counts.failure+'，异常 '+r.native.counts.error+'，跳过 '+r.native.counts.skipped);
  if (r.observation) lines.push('实测状态码 '+r.observation.status, '响应正文 SHA-256 '+r.observation.body_sha256);
  if (r.challenge?.change) lines.push('变异位置 '+r.challenge.change.file+' 第 '+r.challenge.change.line+' 行');
  if (r.workflow_review?.resumed) lines.push('openJiuwen · 已凭确认回执继续执行');
  if (r.comparison) lines.push('接口复验　'+title(r.comparison.original_business)+' → '+title(r.comparison.current_business));
  for (const e of r.events || []) if (e.reason) lines.push(stages[e.stage]+'：'+e.reason);
  if(r.error) lines.push(r.error);
  $('findings').textContent=lines.join('\n');
  const planning = saved.plan.planning_workflow?.nodes || [];
  const nodes = [...planning.map(event=>({...event,state:'completed'})), ...(r.events || [])];
  $('workflow-trace').hidden = nodes.length === 0;
  $('workflow-nodes').replaceChildren(...nodes.map(event=>{
    const row = document.createElement('li');
    row.textContent = (stages[event.stage] || event.stage) + ' · ' + title(event.state || 'running');
    return row;
  }));
  $('download').href=base+'/runs/'+r.id+'/download';
  $('download').hidden=r.state === 'running';
  const variant = saved.plan.demo_variant;
  const demoRepair = variant === 'broken' && r.business === 'fail';
  $('repair').hidden = r.state !== 'completed' || (Boolean(variant) && !demoRepair);
  $('demo-retest').hidden = !demoRepair;
  $('upload-repair').hidden = Boolean(variant);
  if(r.state === 'running') setTimeout(()=>loadRun().catch(e=>notice(e.message)),1300);
}
async function loadRun() { renderRun(await api('/runs/'+saved.plan.id)); }
async function edit() {
  await waitForReadiness();
  notice('openJiuwen 正在识别源码入口…');
  const info = await api('/projects/'+project);
  if (!info.entries.length) { notice('未识别到 Flask 应用或 create_app 工厂。可在工作台关联已启动的服务地址。'); return; }
  for(const name of info.entries) $('entry').add(new Option(name,name));
  $('edit').hidden=false;
  WB.reveal($('edit'));
  notice('');
  if(parent) {
    const p=(await api('/plans/'+parent)).plan;
    for(const key of ['requirement','path','status','body']) { $(key).value=p.contract[key]; $(key).readOnly=true; }
    $('challenge').checked=p.challenge;
    if(info.entries.includes(p.entry)) $('entry').value=p.entry;
  }
}
$('form').onsubmit=async e=>{
  e.preventDefault(); const btn=e.submitter; btn.disabled=true;
  notice('正在核对入口、契约与执行镜像…');
  try {showPlan(await api('/plans',{project,parent,entry:$('entry').value,challenge:$('challenge').checked,contract:{
    requirement:$('requirement').value,path:$('path').value,status:Number($('status').value),body:$('body').value}}));notice('');}
  catch(err){notice(err.message);} finally {btn.disabled=false;}
};
$('start').onclick=async ()=>{
  $('start').disabled=true;$('revise').disabled=true;
  try {
    await waitForReadiness();
    notice('正在准备隔离环境并执行检查…');
    renderRun(await api('/plans/'+saved.plan.id+'/start',{confirmed:true,digest:saved.digest}));
  }
  catch(e){notice(e.message);} finally {$('start').disabled=false;$('revise').disabled=false;}
};
$('retry-readiness').onclick=()=>location.reload();
async function loadDemo(button, original = null) {
  button.disabled = true;
  notice('正在生成内置示例的运行计划…');
  try {
    showPlan(await api('/demo', {parent: original}));
    notice('');
  } catch(e) {
    notice(e.message);
  } finally {
    button.disabled = false;
  }
}
$('load-demo').onclick = event => loadDemo(event.currentTarget);
$('demo-retest').onclick = event => loadDemo(event.currentTarget, saved.plan.id);
$('revise').onclick=()=>{
  const query = new URLSearchParams({project:saved.plan.project});
  if(saved.plan.parent) query.set('parent',saved.plan.parent);
  query.set('draft',saved.plan.id);
  location.assign('?'+query);
};
$('retest').onclick=async ()=>{
  const file=$('zip').files[0]; if(!file || !$('repair-authorized').checked){notice('请选择修复版本 ZIP 并确认授权。');return;}
  $('retest').disabled=true;
  try{
    const res=await fetch('/api/verify/projects/upload',{method:'POST',headers:{'Content-Type':'application/zip','X-Project-Authorized':'1'},body:file});
    const data=await res.json();if(!res.ok)throw Error(data.detail);
    location.assign('?project='+data.id+'&parent='+saved.plan.id);
  }catch(e){notice(e.message);} finally {$('retest').disabled=false;}
};
async function init() {
  if(params.has('plan')){showPlan(await api('/plans/'+params.get('plan')));await loadRun();}
  else if(params.has('demo')) {
    $('demo').hidden = false;
    await waitForReadiness();
    $('load-demo').disabled = false;
  }
  else if(project) {
    await edit();
    if(params.has('draft')) {
      const p=(await api('/plans/'+params.get('draft'))).plan;
      if (p.project === project && p.parent === parent) {
        for (const key of ['requirement','path','status','body']) $(key).value=p.contract[key];
        $('challenge').checked=p.challenge;
        if ([...$('entry').options].some(option=>option.value===p.entry)) $('entry').value=p.entry;
      }
    }
  }
  else {
    $('history').hidden=false;
    const rows=await api('/history');
    for(const row of rows){const a=document.createElement('a');a.href='?plan='+row.id;a.textContent=row.requirement+' · '+title(row.state);const p=document.createElement('p');p.append(a);$('items').append(p);}
    if(!rows.length)$('items').textContent='还没有源码验收记录。';
    WB.reveal($('history'));
  }
}
init().catch(e=>notice(e.message));
