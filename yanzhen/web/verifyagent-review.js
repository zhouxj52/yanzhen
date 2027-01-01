// Editable candidates only. The API validates and creates a new immutable lineage.
import {esc, pretty, actionNames, probeText, predicateText, providerNames} from './verifyagent-view.js?v=repair-15';

const clone = value => structuredClone(value);
const uid = prefix => `${prefix}_${crypto.randomUUID().replaceAll('-', '').slice(0, 12)}`;
const element = (tag, className = '', html = '') => {
  const node = document.createElement(tag);
  node.className = className;
  node.innerHTML = html;
  return node;
};
const input = (value = '', tag = 'input') => {
  const node = document.createElement(tag);
  node.value = value ?? '';
  if (tag === 'textarea') node.rows = 2;
  return node;
};
const select = (options, value) => {
  const node = document.createElement('select');
  for (const [key, label] of options) node.add(new Option(label, key));
  node.value = value;
  return node;
};
const field = (label, control, hint = '') => {
  const complex = ['DIV','FIELDSET'].includes(control.tagName);
  const wrap = element('div', 'va-review-field');
  if (complex) {wrap.setAttribute('role','group');wrap.setAttribute('aria-label',label);}
  const caption=element(complex?'span':'label','',esc(label));
  if(!complex){control.id=control.id || uid('field');caption.htmlFor=control.id;}
  wrap.append(caption, control);
  if (hint) wrap.append(element('small', '', esc(hint)));
  return wrap;
};
const button = (label, fn, className = 'text-button') => {
  const node = element('button', className, esc(label));
  node.type = 'button';
  node.addEventListener('click', event => { event.preventDefault(); fn(); });
  return node;
};
const groupNames = {preconditions:'开始前需要满足', postconditions:'怎样才算满足要求', invariants:'整个过程都必须满足'};
const kinds = [['dom_text','页面中的文字'],['dom_visible','页面元素是否可见'],['http_status','接口响应状态'],['http_json','接口返回的数据']];
const ops = [['eq','等于'],['ne','不等于'],['contains','包含'],['not_contains','不包含'],['gte','不小于'],['lte','不大于'],['in','属于这组值'],['not_in','不属于这组值']];
const valueKind = v => v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v;

// Lists and objects are edited as fields, never as executable code or raw JSON.
class ValueEditor {
  constructor(value, changed, depth = 0) {
    this.changed = changed;
    this.depth = depth;
    this.node = element('div', 'va-review-value');
    if (depth > 7 || pretty(value).length > 16000) {
      this.fixed = clone(value);
      this.node.textContent = '这份预期数据较大，已原样保留；如需修改请使用高级编辑。';
      return;
    }
    this.kind = select([['string','文字'],['number','数字'],['boolean','是 / 否'],['null','空值'],['array','一组值'],['object','多个字段']], valueKind(value));
    this.kind.setAttribute('aria-label','预期值类型');
    this.body = element('div', 'va-review-value-body');
    this.node.append(this.kind, this.body);
    this.draw(value);
    this.kind.addEventListener('change', () => {
      this.draw({string:'',number:0,boolean:true,null:null,array:[],object:{}}[this.kind.value]);
      changed();
    });
  }
  draw(value) {
    this.body.replaceChildren();
    this.entries = [];
    const kind = this.kind.value;
    if (['array','object'].includes(kind)) {
      const add = (key, val) => {
        const row = element('div', 'va-review-value-row');
        const name = input(key);
        name.placeholder = '字段名称'; name.setAttribute('aria-label','字段名称'); name.required = kind === 'object';
        const child = new ValueEditor(val, this.changed, this.depth + 1);
        if (kind === 'object') row.append(name);
        row.append(child.node, button('移除', () => { this.entries = this.entries.filter(e=>e.row!==row); row.remove(); this.changed(); }));
        const record = {row, name, child};
        this.entries.push(record);
        this.body.insertBefore(row, this.addButton || null);
      };
      this.addButton = null;
      for (const [key, val] of Object.entries(value)) add(key, val);
      this.addButton = button(kind==='array'?'添加一个值':'添加一个字段', () => { add('', ''); this.changed(); });
      this.body.append(this.addButton);
    } else if (kind === 'null') {
      this.body.append(element('p', 'va-field-help', '预期结果为空值。'));
    } else {
      this.control = kind === 'boolean' ? select([['true','是 / 可见'],['false','否 / 不可见']], String(value)) : input(value, kind==='string'?'textarea':'input');
      this.control.setAttribute('aria-label','预期值');
      if (kind === 'number') { this.control.type='number'; this.control.step='any'; this.control.required=true; }
      this.body.append(this.control);
    }
  }
  read() {
    if (!this.kind) return clone(this.fixed);
    switch (this.kind.value) {
      case 'string': return this.control.value;
      case 'number': {
        const value = Number(this.control.value);
        if (!this.control.value.trim() || !Number.isFinite(value)) throw new Error('请填写有效的数字预期值。');
        return value;
      }
      case 'boolean': return this.control.value === 'true';
      case 'null': return null;
      case 'array': return this.entries.map(e=>e.child.read());
      case 'object': {
        const pairs = this.entries.map(e=>[e.name.value.trim(), e.child.read()]);
        if (pairs.some(([key])=>!key) || new Set(pairs.map(([key])=>key)).size!==pairs.length) throw new Error('预期数据的字段名称不能为空或重复。');
        return Object.fromEntries(pairs);
      }
    }
  }
}

class ProbeEditor {
  constructor(probe, group, actors, changed, labelPrefix = '') {
    const f = (label, ...rest) => field(labelPrefix + label, ...rest);
    this.original = clone(probe);
    this.group = group;
    this.node = element('div', 'va-review-probe');
    this.type = select(kinds, probe.source_type);
    this.actor = select([...new Set(['anonymous', ...actors, probe.actor])].map(a=>[a,a==='anonymous'?'未登录身份':`测试身份：${a}`]), probe.actor);
    this.node.append(f('从哪里核对结果', this.type), f('使用哪个测试身份', this.actor));
    this.dom = element('fieldset', 'va-review-subfields');
    this.by = select([['label','输入框标签'],['role','控件类型与名称'],['testid','测试标识'],['placeholder','输入提示'],['css','页面选择器']], probe.locator?.by || 'label');
    this.locator = input(probe.locator?.value || ''); this.locator.required = true; this.locator.maxLength=250;
    this.role = input(probe.locator?.role || 'button'); this.role.maxLength=40; this.role.required=true;
    this.roleField = f('控件类型',this.role,'例如 button、heading、textbox。');
    this.dom.append(f('如何找到页面内容',this.by), f('对应的名称或标识',this.locator),this.roleField);
    this.http = element('fieldset','va-review-subfields');
    this.url = input(probe.url || ''); this.url.required=true; this.url.placeholder='例如 api/note';
    this.pointer = input(probe.pointer || ''); this.pointer.placeholder='例如 /note 或 /items/0/name';
    this.pointerField = f('要读取的数据字段',this.pointer,'留空读取整个结果；字段路径使用 / 分隔。');
    this.http.append(f('读取哪个接口',this.url), this.pointerField);
    this.phase = select([['after','操作全部完成后重新读取'],['checkpoint','指定操作完成时读取'],['always','整个过程持续核对']], probe.phase);
    this.after = select(Object.entries(actionNames),probe.after_action || 'click');
    this.actionId=input(probe.after_action_id || '');this.actionId.maxLength=60;this.actionId.pattern='[A-Za-z0-9_-]{1,60}';
    this.actionIdField=f('绑定到操作编号（可选）',this.actionId,'例如 save。多次同类操作需要明确编号，否则无法确认哪一次是验收依据。');
    this.trigger = f('在哪种操作后读取',this.after);
    this.moment = f('什么时候核对',this.phase);
    if (group==='preconditions' || group==='invariants') {
      this.moment = element('p','va-field-help',group==='preconditions'?'这条条件会在操作开始前核对。':'这条条件会在操作前、执行边界与结束时核对。');
    }
    this.node.append(this.dom,this.http,this.moment,this.trigger,this.actionIdField);
    const sync = () => {
      const dom = this.type.value.startsWith('dom_');
      this.dom.hidden=this.dom.disabled=!dom;
      this.http.hidden=this.http.disabled=dom;
      this.roleField.hidden=this.role.disabled=this.by.value!=='role';
      this.pointerField.hidden=this.pointer.disabled=this.type.value!=='http_json';
      this.trigger.hidden=this.after.disabled=group!=='postconditions' || this.phase.value!=='checkpoint';
      this.actionIdField.hidden=this.actionId.disabled=this.trigger.hidden;
    };
    for (const c of [this.type,this.by,this.phase]) c.addEventListener('change',()=>{sync(); changed();});
    sync();
  }
  read() {
    const probe = clone(this.original), type=this.type.value;
    Object.assign(probe,{source_type:type,actor:this.actor.value,phase:this.group==='preconditions'?'before':this.group==='invariants'?'always':this.phase.value});
    probe.after_action=probe.phase==='checkpoint'?this.after.value:null;
    probe.after_action_id=probe.phase==='checkpoint'?(this.actionId.value.trim() || null):null;
    probe.locator=type.startsWith('dom_')?{by:this.by.value,value:this.locator.value.trim(),role:this.role.value.trim() || 'button'}:null;
    probe.url=type.startsWith('http_')?this.url.value.trim():null;
    probe.pointer=type==='http_json'?this.pointer.value.trim():'';
    if (probe.pointer && !probe.pointer.startsWith('/')) throw new Error('接口字段路径需要以 / 开头，例如 /note。');
    return probe;
  }
}

class PredicateEditor {
  constructor(predicate, group, contract, owner, remove) {
    this.original=clone(predicate); this.group=group; this.owner=owner;
    this.node=element('details','va-check-edit'); this.node.dataset.predicateId=predicate.id;
    this.node.open=!predicate.source.quote;
    const header=element('summary','va-check-edit-head');
    header.append(element('strong','',esc(predicate.source.quote?predicateText(predicate,contract):'填写这条检查的预期与位置')),button('删除这条',remove,'text-button va-review-delete'));
    this.node.append(header);
    this.probe=new ProbeEditor(contract.probes.find(p=>p.id===predicate.left),group,Object.keys(owner.target.identities || {}),()=>owner.changed());
    this.op=select(ops,predicate.op || 'eq');
    this.mode=select([['literal','与一个明确的预期值比较'],['probe','与另一处观测比较']],predicate.right_probe?'probe':'literal');
    this.value=new ValueEditor(predicate.expected,()=>owner.changed());
    this.right=select(contract.probes.map(p=>[p.id,probeText(p)]),predicate.right_probe || contract.probes[0].id);
    this.reference=element('fieldset','va-review-reference');
    const referenceDetails=element('details');
    const referenceBody=element('div');
    referenceDetails.append(element('summary','','调整用于对比的观测与检查点'),referenceBody);
    this.reference.append(referenceDetails);
    const renderReference=()=>{
      const source=contract.probes.find(p=>p.id===this.right.value);
      const sourceGroup=source.phase==='before'?'preconditions':source.phase==='always'?'invariants':'postconditions';
      this.rightEditor=new ProbeEditor(source,sourceGroup,Object.keys(owner.target.identities || {}),()=>owner.changed(),'对比观测 · ');
      referenceBody.replaceChildren(this.rightEditor.node);
    };
    this.right.addEventListener('change',()=>{renderReference();owner.changed();});renderReference();
    this.valueField=element('fieldset','va-review-field');
    this.valueField.append(element('legend','','预期结果'),this.value.node);
    this.rightField=field('与哪处观测比较',this.right);
    this.quote=input(predicate.source.quote,'textarea'); this.quote.required=true; this.quote.maxLength=4000;
    this.basis=select([['direct','直接来自需求'],['assumption','包含需要你确认的推导或测试假设']],predicate.source.basis);
    this.explanation=input(predicate.source.explanation,'textarea'); this.explanation.maxLength=1000;
    const advanced=element('details','va-review-observation');
    advanced.append(element('summary','','调整观测位置、时机与需求出处'),this.probe.node,field('对应哪一句需求',this.quote,'引用原始要求或已确认补充中的连续原文。'),field('这条检查的依据',this.basis),field('补充说明（可选）',this.explanation));
    this.node.append(field('判断关系',this.op),field('怎样比较',this.mode),this.valueField,this.rightField,this.reference,advanced);
    if (!predicate.source.quote || !this.probe.original.locator && !this.probe.original.url) advanced.open=true;
    const sync=()=>{ const compare=this.mode.value==='probe'; this.valueField.hidden=this.valueField.disabled=compare; this.rightField.hidden=!compare; this.right.disabled=!compare; this.reference.hidden=this.reference.disabled=!compare; };
    this.mode.addEventListener('change',()=>{sync();owner.changed();}); sync();
    this.newProbeId=uid('observed');
    this.newRightId=uid('comparison');
  }
  read() {
    const p=clone(this.original), probe=this.probe.read();
    if (pretty(probe)!==pretty(this.probe.original)) probe.id=this.newProbeId;
    p.left=probe.id; p.op=this.op.value;
    p.right_probe=this.mode.value==='probe'?this.right.value:null;
    let rightProbe=null;
    if(p.right_probe){
      rightProbe=this.rightEditor.read();
      if(pretty(rightProbe)!==pretty(this.rightEditor.original))rightProbe.id=this.newRightId;
      p.right_probe=rightProbe.id;
    }
    p.expected=p.right_probe?null:this.value.read();
    p.source={quote:this.quote.value.trim(),basis:this.basis.value,explanation:this.explanation.value.trim()};
    if (!p.source.quote || !this.owner.bundle.requirements.includes(p.source.quote)) throw new Error('需求出处必须是上方原始要求或已确认补充中的连续原文。');
    return {predicate:p,probe,rightProbe};
  }
}

class CardEditor {
  constructor(contract, owner, index) {
    this.original=clone(contract); this.owner=owner; this.groups={};
    this.newCard=!owner.bundle.contracts.some(c=>c.id===contract.id);
    this.node=element('details','va-review-card');
    this.node.dataset.contractId=contract.id;
    this.heading=element('summary','',`<span class="va-review-number">${index+1}</span><strong>${esc(contract.title || '新的验收项')}</strong><span class="va-review-card-toggle">展开编辑</span>`);
    this.body=element('div','va-review-card-body');
    this.title=input(contract.title);this.title.required=true;this.title.maxLength=160;
    this.title.addEventListener('input',()=>this.heading.querySelector('strong').textContent=this.title.value || '新的验收项');
    this.body.append(field('检查标题',this.title));
    const actions=[...new Set([...contract.constraints.required_actions,...contract.constraints.required_operations.map(o=>o.kind)])];
    if (actions.length) this.body.append(element('p','va-field-help',`保留必须实际完成的操作：${actions.map(a=>esc(actionNames[a])).join(' → ')}。`));
    for (const [group,label] of Object.entries(groupNames)) {
      const section=element('section','va-review-group');
      section.append(element('h4','',esc(label)));
      const list=element('div');
      this.groups[group]={list,rows:[]};
      for (const p of contract[group]) this.addPredicate(p,group,contract);
      section.append(list,button(`添加${group==='postconditions'?'结果检查':group==='preconditions'?'前置条件':'全程条件'}`,()=>this.addNew(group),'text-button va-review-add'));
      this.body.append(section);
    }
    if(this.groups.postconditions.rows[0])this.groups.postconditions.rows[0].node.open=true;
    if(contract.assumptions.length)this.body.append(element('div','va-assumptions',`<h4>保留原有测试条件</h4><ul>${contract.assumptions.map(a=>`<li>${esc(a)}</li>`).join('')}</ul>`));
    this.body.append(button('删除整项验收',()=>owner.removeCard(this),'text-button va-review-delete'));
    this.node.append(this.heading,this.body);
  }
  addPredicate(predicate, group, context) {
    const bucket=this.groups[group];
    const row=new PredicateEditor(predicate,group,context,this.owner,()=>{
      if (group==='postconditions' && bucket.rows.length===1) { this.owner.fail(new Error('每项验收至少保留一条结果检查；你也可以删除整项验收。')); return; }
      bucket.rows=bucket.rows.filter(r=>r!==row);row.node.remove();this.owner.changed();
    });
    bucket.rows.push(row);bucket.list.append(row.node);
  }
  addNew(group) {
    if (this.groups[group].rows.length>=30) return this.owner.fail(new Error('同一类条件最多 30 条。'));
    const id=uid('observation');
    const probe={id,source_type:'dom_text',phase:group==='preconditions'?'before':group==='invariants'?'always':'after',actor:'anonymous',after_action:null,locator:{by:'label',value:'',role:'button'},url:null,pointer:''};
    const context=clone(this.original);context.probes.push(probe);
    this.addPredicate({id:uid('check'),left:id,op:'eq',expected:'',right_probe:null,source:{quote:'',basis:'direct',explanation:''}},group,context);
    this.owner.changed();
  }
  read() {
    const c=clone(this.original),probes=new Map(c.probes.map(p=>[p.id,p]));
    c.title=this.title.value.trim();
    for (const group of Object.keys(this.groups)) c[group]=this.groups[group].rows.map(row=>{
      const {predicate,probe,rightProbe}=row.read();probes.set(probe.id,probe);if(rightProbe)probes.set(rightProbe.id,rightProbe);return predicate;
    });
    const used=new Set([...c.preconditions,...c.postconditions,...c.invariants].flatMap(p=>[p.left,p.right_probe].filter(Boolean)));
    c.probes=[...probes.values()].filter(p=>!this.newCard || used.has(p.id));
    if (c.probes.length>30) throw new Error('这项验收的观测位置超过 30 个，请拆分检查项。');
    if (!c.postconditions.some(p=>['after','always'].includes(probes.get(p.left).phase))) throw new Error('每项验收至少需要一条在操作全部完成后重新读取的结果检查。');
    return c;
  }
}

export class ReviewEditor {
  constructor({api,adopt,changed,fail,rawChanged}) {
    Object.assign(this,{api,adopt,onChange:changed,fail,rawChanged,cards:[],busy:false,dirty:false});
    this.root=document.querySelector('#va-review-cards');
    this.root.addEventListener('input',()=>this.changed());
    this.root.addEventListener('change',()=>this.changed());
    document.querySelector('#va-edit-cards').addEventListener('click',()=>this.open());
    document.querySelector('#va-add-card').addEventListener('click',()=>{this.open();this.addCard();});
    document.querySelector('#va-add-card-inline').addEventListener('click',()=>this.addCard());
    document.querySelector('#va-review-save').addEventListener('click',()=>this.save());
    document.querySelector('#va-review-discard').addEventListener('click',()=>{this.dirty=false;this.close();this.onChange();});
    document.querySelector('#va-clarify-form').addEventListener('submit',e=>{e.preventDefault();this.clarify();});
    document.querySelector('#va-clarify-answers').addEventListener('input',()=>this.onChange());
    document.querySelector('#va-clarify-provider').addEventListener('change',()=>this.onChange());
    document.querySelector('#va-contract-summary').addEventListener('click',e=>{
      const target=e.target.closest('[data-edit-contract]');if(target)this.open(Number(target.dataset.editContract));
    });
  }
  reset() { this.bundle=null;this.dirty=false;this.cards=[];this.root.replaceChildren();document.querySelector('#va-review-editor').hidden=true;document.querySelector('#va-clarify-answers').replaceChildren(); }
  changed() { this.dirty=true;this.onChange(); }
  hasChanges() { return this.dirty; }
  hasPending() { return !!this.bundle && (this.dirty || this.rawChanged() || this.answers().some(a=>a.trim())); }
  answers() { return [...document.querySelectorAll('#va-clarify-answers textarea')].map(n=>n.value); }
  render(bundle,target,config,keepAnswers=[]) {
    this.bundle=bundle;this.target=target;this.dirty=false;
    this.close();
    document.querySelector('#va-clarification-panel').hidden=!bundle.clarification_questions.length;
    const answers=document.querySelector('#va-clarify-answers');answers.replaceChildren();
    bundle.clarification_questions.forEach((q,index)=>{
      const row=element('article','va-clarify-question',`<p><span>${index+1}</span><strong>${esc(q)}</strong></p>`);
      const text=input(keepAnswers[index] || '','textarea');text.required=true;text.maxLength=2000;
      text.placeholder='写下明确的规则或预期结果，例如：验证码 10 分钟内有效。';
      row.append(field(`你的回答 · 第 ${index+1} 个问题`,text));answers.append(row);
    });
    const choices=['openjiuwen','deepseek','qwen','jiuwenswarm'].filter(name=>name==='openjiuwen'?config?.openjiuwen?.ready:name==='jiuwenswarm'?config?.swarm_configured&&config?.swarm_sdk_installed:config?.providers?.[name]?.configured&&config?.providers?.[name]?.enabled);
    const provider=document.querySelector('#va-clarify-provider');provider.replaceChildren();
    for(const name of choices)provider.add(new Option(providerNames[name],name));
    if(choices.includes(bundle.provider))provider.value=bundle.provider;
    if(!choices.length)provider.add(new Option('尚未配置可用模型',''));
    document.querySelector('#va-clarify-model-note').textContent=choices.length?'提交后调用所选模型，结合回答整理新版本；你仍需审阅并确认，才会执行验收。':'需要先在本地配置并启用模型，才能根据回答重新整理。当前回答可继续填写；不会使用预设内容代替模型。';
    const history=bundle.clarification_history || [];
    const transcript=document.querySelector('#va-clarify-history');
    transcript.hidden=!history.length;
    transcript.innerHTML=`<summary>已确认的需求补充 · ${history.length} 轮</summary>${history.map((turn,i)=>`<section><h4>第 ${i+1} 轮</h4>${turn.questions.map((q,j)=>`<p><strong>${esc(q)}</strong></p><blockquote>${esc(turn.answers[j])}</blockquote>`).join('')}</section>`).join('')}`;
  }
  open(index=0) {
    if(this.locked)return this.fail(new Error('请先等待当前操作完成，再编辑清单。'));
    if(this.rawChanged())return this.fail(new Error('请先保存或恢复高级编辑中的修改，再使用卡片编辑。'));
    if(document.querySelector('#va-review-editor').hidden) {
      this.root.replaceChildren();
      this.cards=this.bundle.contracts.map((c,i)=>new CardEditor(c,this,i));
      this.cards.forEach(c=>this.root.append(c.node));
    }
    document.querySelector('#va-review-editor').hidden=false;
    document.querySelector('#va-contract-summary').hidden=true;
    if(this.cards[index]) {this.cards[index].node.open=true;this.cards[index].node.scrollIntoView({block:'start',behavior:'smooth'});}
    this.onChange();
  }
  close() {
    document.querySelector('#va-review-editor').hidden=true;
    document.querySelector('#va-contract-summary').hidden=false;
  }
  addCard() {
    if(this.cards.length>=15)return this.fail(new Error('一版清单最多 15 项验收，请拆分本次需求。'));
    const probe={id:uid('observation'),source_type:'dom_text',phase:'after',actor:'anonymous',after_action:null,locator:{by:'label',value:'',role:'button'},url:null,pointer:''};
    const c={id:uid('requirement'),title:'',probes:[probe],preconditions:[],invariants:[],postconditions:[{id:uid('check'),left:probe.id,op:'eq',expected:'',right_probe:null,source:{quote:'',basis:'direct',explanation:''}}],constraints:{required_actions:[],forbidden_actions:[],required_operations:[],max_steps:24},assumptions:[]};
    const card=new CardEditor(c,this,this.cards.length);card.node.open=true;
    this.cards.push(card);this.root.append(card.node);card.title.focus();this.changed();
  }
  removeCard(card) { this.cards=this.cards.filter(c=>c!==card);card.node.remove();this.changed(); }
  sync(busy) {
    this.locked=busy;
    const editing=!document.querySelector('#va-review-editor').hidden;
    const raw=this.rawChanged();
    document.querySelector('#va-review-fieldset').disabled=busy;
    for(const id of ['va-edit-cards','va-add-card','va-add-card-inline'])document.getElementById(id).disabled=busy||raw;
    document.querySelectorAll('[data-edit-contract]').forEach(b=>b.disabled=busy||raw);
    document.querySelector('#va-review-save').disabled=busy||!this.dirty||raw;
    document.querySelector('#va-review-discard').disabled=busy;
    document.querySelector('#va-review-edit-note').textContent=this.dirty?'有未保存修改。请先保存新版本，再重新确认；原版本不会被覆盖。':this.bundle?.frozen?'当前标准已锁定。编辑后保存为新版本，再重新确认。':'修改标题、预期或条件后保存新版本；这里不会开始操作项目。';
    document.querySelector('#va-review-tools').hidden=editing;
    document.querySelector('#va-clarify-fieldset').disabled=busy;
    document.querySelector('#va-clarify-submit').disabled=busy||this.dirty||raw||!this.bundle?.clarification_questions.length||!document.querySelector('#va-clarify-provider').value||this.answers().some(a=>!a.trim());
    document.querySelector('#va-clarify-submit').textContent=this.busy?'正在整理本轮回答…':'提交回答，重新整理清单 →';
    document.querySelector('#va-review-save').textContent=this.busy?'正在保存…':'保存为新版本';
  }
  async save() {
    if(this.busy||!this.dirty)return;
    document.querySelector('#va-error').hidden=true;
    try {
      if(this.rawChanged())throw new Error('高级内容也有修改，请先恢复高级编辑，再保存卡片。');
      for(const node of this.root.querySelectorAll('input,textarea,select'))if(!node.disabled && !node.closest('fieldset:disabled') && !node.checkValidity()) {let p=node.parentElement;while(p){if(p.tagName==='DETAILS')p.open=true;p=p.parentElement;}node.reportValidity();throw new Error('请补全检查标题、观测位置或需求出处。');}
      if(!this.cards.length)throw new Error('请至少保留一项验收检查。');
      const supplied={contracts:this.cards.map(c=>c.read()),clarification_questions:[...this.bundle.clarification_questions]};
      this.busy=true;this.onChange();
      const keep=this.answers();
      const result=await this.api(`/bundles/${this.bundle.id}/versions`,{requirements:this.bundle.requirements,target_id:this.bundle.target_id,provider:'manual',parent_digest:this.bundle.digest,supplied});
      await this.adopt(result,keep);
    }catch(e){this.fail(e);}finally{this.busy=false;this.onChange();}
  }
  async clarify() {
    if(this.busy)return;
    document.querySelector('#va-error').hidden=true;
    try {
      if(this.dirty||this.rawChanged())throw new Error('请先保存或撤销清单修改，再提交回答。');
      const answers=this.answers();
      if(answers.some(a=>!a.trim()))throw new Error('请先逐条回答本轮问题。');
      const provider=document.querySelector('#va-clarify-provider').value;
      if(!provider)throw new Error('请先配置可用模型，再提交本轮回答。');
      this.busy=true;this.onChange();
      const result=await this.api(`/bundles/${this.bundle.id}/clarify`,{parent_digest:this.bundle.digest,provider,answers:answers.map((answer,question_index)=>({question_index,answer}))});
      await this.adopt(result);
    }catch(e){this.fail(new Error(`本轮回答尚未提交成功，内容已保留。${e.message}`));}finally{this.busy=false;this.onChange();}
  }
}
