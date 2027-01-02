import {
  esc,
  pretty,
  statusNames,
  verdictNames,
  providerNames,
  describeAction,
  contractSummary,
  resultView,
  metricsView,
  coverageView,
  traceView,
  logView,
} from "./verifyagent-view.js?v=concise-1";
import {ChallengePanel, renderRoles} from './verifyagent-challenges.js?v=concise-1';
import {ReviewEditor} from './verifyagent-review.js?v=concise-1';

const $ = (selector) => document.querySelector(selector);
document.addEventListener('click', event => {
  const button = event.target.closest('[data-coverage-filter]');
  if (!button) return;
  const panel = button.closest('.va-coverage');
  const filter = button.dataset.coverageFilter;
  panel.querySelectorAll('[data-coverage-filter]').forEach(b => b.setAttribute('aria-pressed', String(b === button)));
  let visible = 0;
  panel.querySelectorAll('[data-coverage-state]').forEach(row => {
    const state = row.dataset.coverageState;
    row.hidden = filter === 'gaps' ? !['uncovered','partial'].includes(state) : filter === 'problems' ? !['failed','blocked','unclear'].includes(state) : false;
    if (!row.hidden) visible++;
  });
  panel.querySelector('.va-coverage-empty').hidden = visible !== 0;
});
const state = {
  target: null,
  bundle: null,
  run: null,
  config: null,
  mode: "own",
  connection: null,
  connectionKey: null,
  targetSnapshot: null,
  polling: false,
  minimizing: false,
  checking: false,
  drafting: false,
  approvalSending: false,
  project: null,
  importing: false,
  preview: null,
};
const terminal = (run) =>
  run && ["completed", "error", "cancelled"].includes(run.status);
const active = () => state.run && !terminal(state.run);
const challenges = new ChallengePanel({state, api, error, controls});
const review = new ReviewEditor({api, adopt:adoptReview, changed:()=>{
  if(review.hasChanges()) $('#va-confirm').checked=false;
  controls();
}, fail:error, rawChanged});

function rawChanged() {
  if(!state.bundle)return false;
  try {
    return pretty(JSON.parse($('#va-contract-editor').value))!==pretty({contracts:state.bundle.contracts,clarification_questions:state.bundle.clarification_questions});
  }catch{return true;}
}

function requireSavedReview() {
  if(review.busy)throw new Error('请先等待本轮清单保存或澄清完成。');
  if(review.hasPending())throw new Error('清单或回答还有未保存内容。请先保存、提交或撤销修改，再离开本次审阅。');
}
window.addEventListener('beforeunload',event=>{if(review.hasPending() || review.busy){event.preventDefault();event.returnValue='';}});

async function adoptReview(bundle, keepAnswers = []) {
  // A changed standard starts a new acceptance; it cannot inherit an old verdict.
  const target=state.target?.id===bundle.target_id?state.target:await api('/targets/'+bundle.target_id);
  state.bundle=bundle;state.run=null;state.target=target;
  challenges.reset();
  $('#va-url').value=target.base_url;$('#va-interface').value=target.interface;
  $('#va-identities').value=pretty(target.identities);$('#va-namespace').value=target.namespace_header || '';
  $('#va-api-descriptions').value=(target.api_description_urls || []).join('\n');
  $('#va-requirements').value=bundle.requirements;$('#va-confirm').checked=false;
  state.targetSnapshot=JSON.stringify(targetInput());
  $('#va-result-panel').hidden=true;$('#va-execution-panel').hidden=true;
  const url=new URL(location.href);url.searchParams.delete('run');url.searchParams.delete('challenge');
  history.replaceState(null,'',url);
  bundleView(keepAnswers);showStage(1);
}

async function api(path, body) {
  let response;
  try {
    response = await fetch("/api/verify" + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw new Error("连接不上验真后台，请确认服务已经启动，然后重新尝试。");
  }
  const data = await response.json();
  if (!response.ok) {
    if (response.status === 404 && path === "/targets/check")
      throw new Error(
        "当前后台仍是旧版本，请重启更新后的验真服务，再检查连接。",
      );
    throw new Error(
      data.validation_errors && /\/bundles\/.+\/(versions|clarify)$/.test(path)
        ? '清单尚未保存：请核对每项的观测位置、预期结果与需求出处，再重新提交。'
        : typeof data.detail === "string"
        ? data.detail
        : "提交的内容不完整，请核对项目地址与高级设置。",
    );
  }
  return data;
}

function error(err) {
  $("#va-error").hidden = false;
  $("#va-error").textContent = err.message;
  $("#va-error").scrollIntoView({ block: "center", behavior: "smooth" });
}

function bind(selector, fn) {
  $(selector).addEventListener("click", async (event) => {
    event.preventDefault();
    const button = $(selector);
    if (button.dataset.busy === "1") return;
    button.dataset.busy = "1";
    button.disabled = true;
    $("#va-error").hidden = true;
    try {
      await fn();
    } catch (err) {
      error(err);
    } finally {
      delete button.dataset.busy;
      button.disabled = false;
      controls();
    }
  });
}

function stages(index) {
  const old=$(".va-stages .current");
  document.querySelectorAll(".va-stages li").forEach((element, n) => {
    element.classList.toggle("current", n === index);
    element.classList.toggle("done", n < index);
    if (n === index) element.setAttribute("aria-current", "step");
    else element.removeAttribute("aria-current");
  });
  WB.followStep(old,$(".va-stages .current"));
}

function selectNavigation(view) {
  document.querySelectorAll("[data-va-nav]").forEach((link) => {
    const current = link.dataset.vaNav === view;
    link.classList.toggle("active", current);
    if (current) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

function showHistory() {
  requireSavedReview();
  $("#va-demo-picker").hidden = true;
  $("#va-workspace").hidden = true;
  $("#va-history-panel").hidden = false;
  $("#va-history-panel").open = true;
  selectNavigation("history");
  WB.select("records","网站与接口记录");
  history.replaceState(null, "", location.pathname + "?view=history");
  window.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches?"instant":"smooth" });
  WB.reveal($("#va-history-panel"));
}

function showStage(index, { scroll = true } = {}) {
  $("#va-demo-picker").hidden = index !== 0;
  $("#va-try-demo").hidden = true;
  $("#va-workspace").hidden = false;
  $("#va-history-panel").hidden = true;
  selectNavigation(state.mode === "history" ? "history" : "start");
  $("#va-setup-panel").hidden = index !== 0;
  $("#va-review-panel").hidden = index !== 1;
  $("#va-execution-panel").hidden = index < 2;
  $("#va-result-panel").hidden = index !== 3;
  $("#va-flow-title").textContent = ["网站与接口验收", "确认检查清单", "执行与审批", "验收结果"][index];
  $("#va-purpose").hidden = index !== 0;
  if(index===0) updateSourceFields();
  WB.select(index===0 ? "overview":"records", $("#va-flow-title").textContent);
  if(index>0) $(".va-stages").hidden=false;
  stages(index);
  if (scroll) {
    WB.reveal($(["#va-setup-panel","#va-review-panel","#va-execution-panel","#va-result-panel"][index]));
    $("#va-workspace").scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches?"instant":"smooth" });
  }
}

function defaultProvider() {
  const providers = state.config?.providers || {};
  const preferred = state.config?.default_planner || "openjiuwen";
  if (preferred === "manual") return "manual";
  if (["openjiuwen","openjiuwen_team"].includes(preferred) && state.config?.openjiuwen?.ready) return preferred;
  if (providers[preferred]?.enabled && providers[preferred]?.configured) return preferred;
  if (state.config?.openjiuwen?.ready) return "openjiuwen";
  return (
    ["deepseek", "qwen"].find(
      (name) => providers[name]?.enabled && providers[name]?.configured,
    ) || "manual"
  );
}

function clearConnection() {
  state.connection = null;
  state.connectionKey = null;
  $("#va-connection").hidden = true;
  controls();
}

function prepareNew(mode = "own") {
  requireSavedReview();
  if (active() || challenges.running)
    throw new Error("当前验收仍在执行，请先取消或等待结束，再新建项目。");
  if (state.preview) api(`/projects/${state.preview.project_id}/preview/stop`, {}).catch(error);
  challenges.reset();
  review.reset();
  renderRoles($('#va-collaboration'),null);
  Object.assign(state, {
    target: null,
    bundle: null,
    run: null,
    mode,
    connection: null,
    connectionKey: null,
    targetSnapshot: null,
    project: null,
    preview: null,
  });
  $("#va-intake-form").reset();
  updateZip();
  updateSourceFields();
  $("#va-source-report").hidden = true;
  $("#va-identities").value = "{}";
  $("#va-supplied").value = "";
  $("#va-actions").value = "";
  $("#va-namespace").value = "";
  $("#va-api-descriptions").value = "";
  $("#va-provider").value = defaultProvider();
  $("#va-settings").open = false;
  $("#va-contract-advanced").open = false;
  $("#va-confirm").checked = false;
  $("#va-example-note").hidden = true;
  $("#va-error").hidden = true;
  $("#va-connection").hidden = true;
  $("#va-contract-summary").innerHTML = "";
  $("#va-contract-editor").value = "";
  $("#va-repair-target").value = "";
  $("#va-replay-consent").checked = false;
  $("#va-results").innerHTML = "";
  $('#va-result-metrics').innerHTML = '';
  $('#va-execution-details').open = true;
  $('#va-coverage').innerHTML = '';
  $('#va-coverage-preview').innerHTML = '';
  $("#va-screenshots").innerHTML = "";
  $("#va-plan").textContent = "还没有执行动作。";
  $("#va-log").innerHTML = "";
  $("#va-trace").innerHTML = "";
  $("#va-history-panel").hidden = true;
  selectNavigation("start");
  history.replaceState(null, "", location.pathname);
  controls();
}

const zipInput = $("#va-zip");
const zipTarget = $(".zip-target");
const fileLabel=$("#file-name"),fileInfo=$("#file-info");
const zipInstructions=[fileLabel.textContent,fileInfo.textContent];
function updateZip(problem=""){
  const file=zipInput.files[0];
  if(file && !file.name.toLowerCase().endsWith(".zip"))problem="请选择 ZIP 格式的源码包。";
  if(file && file.size>20*1024*1024)problem="文件超过 20 MB，请重新选择。";
  zipInput.setCustomValidity(problem);
  fileLabel.textContent=file?.name || zipInstructions[0];
  const size=file && (file.size<1024*1024 ? Math.ceil(file.size/1024)+" KB" : (file.size/1024/1024).toFixed(2)+" MB");
  fileInfo.textContent=problem || (file ? size+" · 尚未上传，点击可重新选择" : zipInstructions[1]);
  fileInfo.classList.toggle("bad",!!problem);
}
zipInput.onchange=()=>{updateZip();controls()};
zipTarget.addEventListener("dragover",e=>{
  e.preventDefault();
  if(!state.importing)zipTarget.classList.add("dragging");
});
zipTarget.addEventListener("dragleave",()=>zipTarget.classList.remove("dragging"));
zipTarget.addEventListener("drop",e=>{
  e.preventDefault();
  zipTarget.classList.remove("dragging");
  if(zipInput.disabled)return;
  if(e.dataTransfer.files.length!==1){
    zipInput.value="";
    updateZip("请一次选择一个 ZIP 文件。");
  }else{
    zipInput.files=e.dataTransfer.files;
    updateZip();
  }
  controls();
});
function sourceKind() {
  return document.querySelector('[name="project-source"]:checked')?.value || "url";
}

function updateSourceFields() {
  const kind = sourceKind();
  const importing = kind !== "url";
  $("#va-source-fields").hidden = !importing;
  $("#va-source-tip").hidden = !importing;
  $("#va-connected-title").hidden = !importing;
  $("#va-runtime").hidden = importing && !state.project;
  $(".va-stages").hidden = importing && !state.project;
  $("#va-import-project").classList.toggle("primary",importing);
  $("#va-repo-link").hidden = kind !== "github";
  if(!$("#va-setup-panel").hidden){
    $("#va-flow-title").textContent=importing ? "导入并预检源码" : "网站与接口验收";
    $("#va-purpose").textContent=importing ? "预检会分析文件和启动入口，业务验收需要另行执行。" : "填写测试环境和需求，确认检查清单后执行。";
    WB.select("overview", $("#va-flow-title").textContent);
  }
  for (const name of ["github", "zip", "directory"])
    $(`#va-${name}-fields`).hidden = kind !== name;
}

function renderProject() {
  const p = state.project;
  const box = $("#va-source-report");
  box.hidden = !p;
  updateSourceFields();
  if (!p) return;
  box.innerHTML = `<div class="va-source-report-heading"><strong>源码已接入 · ${esc(p.stacks.join(" / "))}</strong><a href="/api/verify/projects/${p.id}/report" download>下载预检报告</a></div>
    <p>${p.files} 个文件 · ${(p.bytes / 1024).toFixed(0)} KB · ${esc(p.provenance.commit ? "提交 " + p.provenance.commit.slice(0, 12) : "已锁定源码快照")}</p>
    <p>${esc(p.next_step)}</p>
    <ul>${p.inspection.findings.map(f => `<li><strong>${f.level === "error" ? "发现预检问题" : "待完善"}</strong> ${esc(f.file)} ${esc(f.message)}</li>`).join("") || "<li>当前结构与语法预检未发现问题；功能是否满足要求，仍需实际验收。</li>"}</ul>
    ${p.commands.length ? `<details><summary>项目声明的命令 · 尚未执行</summary>${p.commands.map(c => `<p>${esc(c.label)}：<code>${esc(c.command)}</code></p>`).join("")}</details>` : ""}
    <p class="va-field-help">预检不是功能验收。源码哈希：<code>${esc(p.source_sha256.slice(0, 16))}…</code></p>
    ${p.inspection.python_files_parsed ? `<p><a class="button secondary" href="/static/source-flow.html?project=${p.id}">进入 Python 隔离验收</a></p>` : ""}
    ${p.static_entry ? `<button id="va-preview-project" type="button" class="button secondary">${state.preview ? "停止静态预览" : "启动静态预览并填入地址"}</button>` : ""}`;
  $("#va-preview-project")?.addEventListener("click", async (event) => {
    event.target.disabled = true;
    try {
      if (state.preview) {
        await api(`/projects/${p.id}/preview/stop`, {});
        state.preview = null;
        $("#va-url").value = "";
      } else {
        state.preview = await api(`/projects/${p.id}/preview`, {});
        $("#va-url").value = state.preview.base_url;
      }
      clearConnection();
      renderProject();
      controls();
    } catch (err) { error(err); event.target.disabled = false; }
  });
}

bind("#va-import-project", async () => {
  if (!$("#va-source-authorized").checked) throw new Error("请先确认源码检查授权。");
  state.importing = true;
  state.project = null;
  $("#va-source-report").hidden = true;
  updateSourceFields();
  controls();
  try {
    if (state.preview) {
      await api(`/projects/${state.preview.project_id}/preview/stop`, {});
      state.preview = null;
      $("#va-url").value = "";
    }
    const kind = sourceKind();
    if (kind === "zip") {
      const file = $("#va-zip").files[0];
      if (!file || !file.name.toLowerCase().endsWith(".zip")) throw new Error("请选择 ZIP 源码文件。");
      if (file.size > 20 * 1024 * 1024) throw new Error("ZIP 不得超过 20 MB。");
      const response = await fetch("/api/verify/projects/upload", {method: "POST", headers: {"Content-Type": "application/zip", "X-Project-Authorized": "1"}, body: file});
      const result = await response.json();
      if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "ZIP 导入失败，请核对文件。");
      state.project = result;
      fileInfo.textContent="已导入，预检报告见下方。";
    } else {
      state.project = await api("/projects", {kind, location: $(`#va-${kind}`).value.trim(), ref: kind === "github" ? $("#va-github-ref").value.trim() : "", authorized: true});
    }
    clearConnection();
    renderProject();
  } finally { state.importing = false; controls(); }
});
document.querySelectorAll('[name="project-source"]').forEach(input => input.addEventListener("change", () => {
  updateSourceFields();
  controls();
  WB.reveal(sourceKind()==="url"?$("#va-runtime"):$("#va-"+sourceKind()+"-fields"));

}));
$("#va-source-authorized").addEventListener("change", controls);

function targetInput(url) {
  if (!$("#va-authorized").checked)
    throw new Error("请先勾选确认：你有权在这个测试项目中进行验收。");
  const address = url || $("#va-url").value.trim();
  let parsed;
  try {
    parsed = new URL(address);
  } catch {
    throw new Error("请填写完整的项目运行地址，例如 http://127.0.0.1:3000。");
  }
  if (!["http:", "https:"].includes(parsed.protocol))
    throw new Error(
      "请填写 HTTP 或 HTTPS 运行地址；源码请使用上方 GitHub、ZIP 或目录入口导入。",
    );
  if (parsed.origin === location.origin)
    throw new Error("请填写待验收项目的地址，不是验真工作台自己的地址。");
  let identities;
  try {
    identities = JSON.parse($("#va-identities").value || "{}");
  } catch {
    $("#va-settings").open = true;
    throw new Error("高级设置中的测试身份不是有效 JSON，请让项目开发者核对。");
  }
  return {
    name: state.mode === "example" ? "本地验收体验项目" : `项目 ${parsed.host}`,
    base_url: address,
    project_id: url ? null : state.project?.id || null,
    interface: $("#va-interface").value,
    api_description_urls: $("#va-api-descriptions")
      .value.split(/\r?\n/)
      .map((v) => v.trim())
      .filter(Boolean),
    environment: "test",
    authorized: true,
    identities,
    namespace_header: $("#va-namespace").value.trim() || null,
    isolation_note: $("#va-namespace").value.trim()
      ? "用户声明目标支持按请求头隔离后端状态；由目标部署方保证此协议。"
      : "仅隔离浏览器/API 会话，不保证后端数据重置。",
  };
}

async function checkConnection(payload = targetInput()) {
  state.checking = true;
  controls();
  $("#va-connection").hidden = false;
  $("#va-connection").dataset.state = "checking";
  $("#va-connection").textContent = "正在检查连接…";
  try {
    const result = await api("/targets/check", payload);
    state.connection = result;
    state.connectionKey = JSON.stringify(payload);
    $("#va-connection").dataset.state = result.ready ? "ready" : "error";
    $("#va-connection").textContent = result.message;
    if (!result.ready) $("#va-url").setAttribute("aria-invalid", "true");
    else $("#va-url").removeAttribute("aria-invalid");
    return result.ready;
  } catch (err) {
    state.connection = null;
    $("#va-connection").dataset.state = "error";
    $("#va-connection").textContent = err.message;
    throw err;
  } finally {
    state.checking = false;
    controls();
  }
}

function controls() {
  const busy = active() || state.drafting || state.checking || state.importing || challenges.busy || review.busy;
  challenges.syncControls();
  zipInput.disabled=busy;
  $("#va-import-project").disabled = busy || !$("#va-source-authorized").checked ||
    (sourceKind()==="zip" && (!zipInput.files.length || !zipInput.validity.valid));
  $("#va-import-project").textContent = state.importing ? "正在建立源码快照…" : "导入并预检源码";
  const address = $("#va-url").value.trim(),
    requirements = $("#va-requirements").value.trim();
  const provider = $("#va-provider").value;
  const manualReady = provider !== "manual" || !!$("#va-supplied").value.trim();
  $("#va-draft").disabled =
    busy ||
    !state.config ||
    $("#va-runtime").hidden ||
    !address ||
    requirements.length < 5 ||
    !$("#va-authorized").checked ||
    !manualReady;
  $("#va-check-target").disabled =
    busy || !address || !$("#va-authorized").checked;
  $("#va-draft").textContent = state.drafting
    ? "正在生成清单…"
    : "生成检查清单 →";
  $("#va-check-target").textContent = state.checking ? "检查中…" : "检查连接";
  let help = !address
    ? state.project ? "" : "请导入源码或填写运行地址。"
    : requirements.length < 5
      ? "请填写验收需求。"
      : !$("#va-authorized").checked
        ? "请确认测试授权。"
        : !manualReady
          ? "请配置模型、填写手动清单或体验示例。"
          : "";
  if (state.connection && !state.connection.ready)
    help = "请先解决连接问题。";
  $("#va-next-help").textContent = help;
  $("#va-next-help").hidden = !help;
  const modelNote = $("#va-model-note");
  modelNote.textContent =
    provider === "manual"
      ? state.mode === "example"
        ? ""
        : "手动方式需要提供清单与操作。"
      : provider === 'openjiuwen_team'
        ? 'openJiuwen 多角色协作，共用模型调用预算。'
      : provider === "openjiuwen"
        ? `openJiuwen 将调用 ${state.config?.openjiuwen?.model_provider || "所配置的模型"}。`
        : `将调用 ${providerNames[provider]}。`;
  modelNote.hidden = !modelNote.textContent;
  const frozen = state.bundle?.frozen;
  $("#va-freeze").disabled =
    busy ||
    !state.bundle ||
    frozen ||
    !$("#va-confirm").checked ||
    !!state.bundle?.clarification_questions.length ||
    review.hasChanges() || rawChanged() ||
    !state.bundle?.contracts.length;
  $("#va-freeze").hidden = !!frozen;
  $("#va-review-to-execution").hidden = !frozen;
  $("#va-review-to-execution").disabled = busy || review.hasChanges() || rawChanged();
  $("#va-revise").disabled = busy || !state.bundle;
  $('#va-raw-reset').disabled=busy||!state.bundle;
  $('#va-contract-editor').disabled=busy;
  $("#va-start").disabled = busy || !frozen || review.hasChanges() || rawChanged();
  $("#va-start").textContent = terminal(state.run)
    ? "按原清单再次验收"
    : "开始执行验收";
  $("#va-new").disabled = !!active() || challenges.running || review.busy;
  $("#va-show-review").disabled = !!active() || challenges.running;
  $("#va-back-setup").disabled = !!active() || challenges.running || review.busy;
  $("#va-cancel").disabled = !active();
  $("#va-approve").disabled =
    !state.run?.pending_approval || state.approvalSending;
  $("#va-deny").disabled =
    !state.run?.pending_approval || state.approvalSending;
  review.sync(!!busy);
}

function bundleView(keepAnswers = []) {
  const b = state.bundle;
  $("#va-contract-editor").value = pretty({
    contracts: b.contracts,
    clarification_questions: b.clarification_questions,
  });
  $("#va-contract-summary").innerHTML = contractSummary(b, true);
  review.render(b,state.target,state.config,keepAnswers);
  $('#va-coverage-preview').innerHTML = coverageView(null, true);
  api(`/bundles/${b.id}/coverage`).then(data => {
    if (state.bundle?.id === b.id) $('#va-coverage-preview').innerHTML = coverageView(data, true);
  }).catch(() => { if (state.bundle?.id === b.id) $('#va-coverage-preview').textContent = '关联预览暂不可用，请核对完整需求和检查清单。'; });
  $("#va-review-requirements").textContent = b.original_requirements || b.requirements;
  $("#va-contract-state").textContent =
    `版本 ${b.version} · ${b.frozen ? "已确认并锁定标准" : "等待你审阅"} · ${b.provider === "manual" ? "人工提供或编辑的检查清单" : "AI 生成的候选清单"}`;
  $("#va-digest").innerHTML = "内容校验 SHA-256 " + WB.copy(b.digest);
  $("#va-run-state").textContent = "清单已确认，点击开始执行。";
  $("#va-run-state").dataset.status = "ready";
  $("#va-ready-summary").textContent =
    `即将检查：${state.target.base_url}。使用已确认的第 ${b.version} 版清单（${b.contracts.length} 组要求）。执行前仍会逐步确认涉及写入的操作。`;
  controls();
}

async function createDraft(event) {
  event?.preventDefault();
  if (state.drafting || active() || $("#va-runtime").hidden) return;
  $("#va-error").hidden = true;
  try {
    requireSavedReview();
    const payload = targetInput();
    const requirements = $("#va-requirements").value;
    if (requirements.trim().length < 5)
      throw new Error("请写下具体的功能和预期结果，至少 5 个字。");
    const provider = $("#va-provider").value === 'openjiuwen_team' ? 'openjiuwen' : $("#va-provider").value;
    let supplied;
    if (provider === "manual") {
      try {
        supplied = JSON.parse($("#va-supplied").value);
      } catch {
        throw new Error(
          "手动方式需要完整的检查清单。你可以先载入示例，或选择已经配置的 AI 方式。",
        );
      }
    }
    if (
      !state.connection?.ready ||
      state.connectionKey !== JSON.stringify(payload)
    )
      if (!(await checkConnection(payload))) return;
    state.drafting = true;
    controls();
    const registered = await api("/targets", payload);
    const bundle = await api("/analyze", {
      requirements,
      target_id: registered.id,
      provider,
      ...(provider === "manual" ? { supplied } : {}),
    });
    state.target = registered;
    state.bundle = bundle;
    state.run = null;
    state.targetSnapshot = JSON.stringify(payload);
    $("#va-confirm").checked = false;
    bundleView();
    showStage(1);
  } catch (err) {
    error(err);
  } finally {
    state.drafting = false;
    controls();
  }
}

function renderGraph(run) {
  const edges = run.graph.edges || [],
    nodes = new Map(run.graph.nodes.map((n) => [n.evidence_id || n.id, n]));
  const relations = {
    supports: "支持",
    contradicts: "冲突",
    depends_on: "依赖",
    reproduces: "独立重现",
  };
  const sources = {
    dom_text: "页面文本",
    dom_visible: "页面可见性",
    http_status: "HTTP 状态",
    http_json: "重新读取的数据",
    http_response: "网络响应",
    tool_result: "实际操作",
    page_snapshot: "页面观察",
    api_snapshot: "接口观察",
  };
  const label = (id) => {
    const n = nodes.get(id);
    return n
      ? n.node_type === "evidence"
        ? `${sources[n.source_type] || n.source_type} / ${n.provenance.probe_id || n.action_id}`
        : n.assertion_id
          ? `检查 / ${n.assertion_id}`
          : `清单 / ${n.id}`
      : id;
  };
  $("#va-graph-summary").textContent =
    `${run.graph.nodes.length} 个实际证据节点 · ${edges.length} 条关联 · ${edges.filter((e) => e.relation === "contradicts").length} 条矛盾关系`;
  $("#va-graph").innerHTML = edges
    .map(
      (e) =>
        `<article class="${esc(e.relation)}"><b>${esc(relations[e.relation] || e.relation)}</b><span>${esc(label(e.source))} → ${esc(label(e.target))}</span></article>`,
    )
    .join("");
}

function renderReproductions(run) {
  $("#va-reproductions").innerHTML =
    run.results
      .filter((r) => r.verdict === "fail")
      .map(
        (r) =>
          `<div class="va-reproduction"><strong>${esc(r.title)}</strong><details><summary>查看将重复执行的原始操作</summary><ol>${run.trace
            .filter((t) => t.contract_id === r.contract_id)
            .map((t) => `<li>${esc(describeAction(t.action))}</li>`)
            .join(
              "",
            )}</ol></details><button class="button secondary" data-minimize="${esc(r.contract_id)}" ${state.minimizing ? "disabled" : ""}>精简步骤并独立复现</button></div>`,
      )
      .join("") +
    run.reproductions
      .map(
        (r) =>
          `<details class="va-reproduction"><summary>${r.status === "verified" ? "独立重放已确认" : esc(r.status)} · 步骤 ${r.original_planned_steps} → ${r.reduced_planned_steps} · 重放 ${r.replays} 次</summary><pre>${esc(pretty(r))}</pre></details>`,
      )
      .join("") +
    (run.repair_validation
      ? `<div class="va-notice">${run.repair_validation.verified ? "修复版本已按原清单全部通过。" : "修复复验尚未满足全部条件。"}<details><summary>查看复验依据</summary><pre>${esc(pretty(run.repair_validation))}</pre></details></div>`
      : "");
}

function renderRun(run) {
  const viewingHistory = !$("#va-history-panel").hidden;
  const previousRun = state.run;
  state.run = run;
  const isActive = !terminal(run);
  $('#va-execution-panel').dataset.terminal = String(!isActive);
  if (previousRun?.id !== run.id || terminal(previousRun) !== terminal(run)) $('#va-execution-details').open = isActive;
  $("#va-ready-summary").textContent =
    `本次目标：${state.target.base_url} · 固定清单版本 ${state.bundle.version} · ${providerNames[run.planner] || run.planner}。`;
  $("#va-run-state").textContent =
    `${statusNames[run.status]} · 已记录 ${run.trace.length} 个实际动作${run.status === "error" ? "。已保留完成的证据，请查看受阻原因。" : ""}`;
  $("#va-run-state").dataset.status = run.status;
  $("#va-approval").hidden = !run.pending_approval;
  if (run.pending_approval) {
    $("#va-approval-description").textContent = describeAction(
      run.pending_approval.action,
    );
    $("#va-approval-action").textContent = pretty(run.pending_approval.action);
  }
  const plan = [...run.events].reverse().find((e) => e.decision);
  $("#va-plan").textContent =
    run.status === "completed"
      ? "实际操作已结束，验收结果和截图见下方。"
      : run.status === "error"
        ? "这次执行已受阻，请在记录中查看已保存的状态和原因。"
        : run.status === "cancelled"
          ? "验收已取消，可以回看已经完成的操作。"
          : plan?.decision.action
            ? describeAction(plan.decision.action)
            : plan
              ? "本轮操作规划已结束，正在按清单核对实际观测。"
              : "尚未产生操作计划，等待读取项目的实际状态。";
  $("#va-log").innerHTML = logView(run);
  renderRoles($('#va-collaboration'),run);
  $("#va-trace").innerHTML = traceView(run, isActive);
  $("#va-results").innerHTML = resultView(run);
  $('#va-result-metrics').innerHTML = metricsView(run);
  $('#va-coverage').innerHTML = coverageView(run.coverage);
  const counts = Object.fromEntries(
    ["pass", "fail", "blocked", "unclear"].map((key) => [
      key,
      run.results.filter((r) => r.verdict === key).length,
    ]),
  );
  const shots = [
    ...new Map(
      run.evidence
        .filter((e) => e.artifact_reference)
        .map((e) => [e.artifact_reference, e]),
    ).values(),
  ].slice(-3);
  $("#va-screenshots").innerHTML = isActive
    ? ""
    : shots
        .map(
          (e) =>
            `<a target="_blank" rel="noopener" href="/api/verify/runs/${run.id}/artifacts/${encodeURIComponent(e.artifact_reference)}"><img loading="lazy" src="/api/verify/runs/${run.id}/artifacts/${encodeURIComponent(e.artifact_reference)}" alt="实际操作 ${esc(e.action_id)} 的截图" />实际截图 · ${esc(e.action_id)} ↗</a>`,
        )
        .join("");
  renderGraph(run);
  renderReproductions(run);
  $("#va-export").hidden = isActive;
  $("#va-export").href = `/api/verify/runs/${run.id}/artifacts/evidence.zip`;
  $("#va-repair").disabled = isActive || !counts.fail;
    if (!viewingHistory) showStage(isActive ? 2 : 3, { scroll: false });
  controls();
}

async function follow(identifier) {
  if (state.polling)
    throw new Error("当前已经有一次验收正在显示，请先等待结束或取消。");
  const currentURL = new URL(location.href);
  if (!currentURL.searchParams.has('challenge')) {
    currentURL.searchParams.set('run', identifier);
    currentURL.searchParams.delete('view');
    history.replaceState(null, '', currentURL.pathname + currentURL.search);
  }
  state.polling = true;
  try {
    for (;;) {
      const run = await api("/runs/" + encodeURIComponent(identifier));
      renderRun(run);
      if (terminal(run)) break;
      await new Promise((resolve) => setTimeout(resolve, 600));
    }
  } finally {
    state.polling = false;
    await refreshHistory();
  }
}

async function refreshHistory() {
  const rows = await api("/runs");
  $("#va-history").innerHTML =
    rows
      .map(
        (r) =>
          `<button data-run="${esc(r.id)}"><span class="va-history-icon"><svg class="va-icon" aria-hidden="true"><use href="/static/verifyagent-icons.svg#file-check"/></svg></span><span class="va-history-copy"><strong>${esc(providerNames[r.planner] || r.planner)}</strong><small>${esc(new Date(r.created_at).toLocaleString("zh-CN"))} · 记录 ${esc(r.id.slice(0, 8))}</small></span><span class="va-history-status" data-status="${esc(r.status)}">${esc(statusNames[r.status] || r.status)}</span><svg class="va-icon" aria-hidden="true"><use href="/static/verifyagent-icons.svg#chevron"/></svg></button>`,
      )
      .join("") ||
    '<p class="va-hint">还没有验收记录。可以先体验一个示例。</p>';
  filterHistory();
}

function filterHistory() {
  const query = $('#va-history-search').value.trim().toLocaleLowerCase();
  const rows = [...document.querySelectorAll('#va-history [data-run]')];
  let count = 0;
  rows.forEach(row => { row.hidden = !(`${row.textContent} ${row.dataset.run}`.toLocaleLowerCase().includes(query)); if (!row.hidden) count++; });
  $('#va-history-count').textContent = query ? `找到 ${count} 条记录` : `最近 ${rows.length} 条记录`;
}
$('#va-history-search').addEventListener('input', filterHistory);
async function loadHistoryRun(id) {
  requireSavedReview();
  if (challenges.running) throw new Error('请先等待或取消当前反例挑战，再切换验收记录。');
  if (state.polling) throw new Error("请先等待当前验收完成，再查看其他记录。");
  const run = await api("/runs/" + id);
  state.bundle = await api("/bundles/" + run.bundle_id);
  state.target = await api("/targets/" + run.target_id);
  state.project = state.target.project_id ? await api("/projects/" + state.target.project_id) : null;
  renderProject();
  state.mode = "history";
  $("#va-url").value = state.target.base_url;
  $("#va-interface").value = state.target.interface;
  $("#va-identities").value = pretty(state.target.identities);
  $("#va-namespace").value = state.target.namespace_header || "";
  $("#va-api-descriptions").value = (
    state.target.api_description_urls || []
  ).join("\n");
  $("#va-provider").value = run.planner;
  $("#va-authorized").checked = state.target.authorized;
  $("#va-confirm").checked = state.bundle.frozen;
  $("#va-actions").value = pretty(run.trace.map((t) => t.action));
  $("#va-requirements").value = state.bundle.requirements;
  state.targetSnapshot = JSON.stringify(targetInput());
  bundleView();
  $("#va-history-panel").hidden = true;
  await follow(id);
  $("#va-history-panel").open = false;
  $("#va-workspace").scrollIntoView({ block: "start", behavior: "smooth" });
}

bind("#va-try-demo", () => {
  $("#va-try-demo").hidden = true;
  $("#va-demo-picker").hidden = false;
  $("#va-demo-picker").scrollIntoView({ block: "center", behavior: "smooth" });
});
bind("#va-source-example", () => {
  location.assign("/static/source-flow.html?demo=1");
});
bind("#va-demo-close", () => {
  $("#va-try-demo").hidden = false;
  $("#va-demo-picker").hidden = true;
});
bind("#va-new", () => {
  prepareNew();
  showStage(0,{scroll:false});
  window.scrollTo({ top: 0, behavior: "smooth" });
});
bind("#va-show-history", showHistory);
bind("#va-mobile-history", showHistory);
bind("#va-check-target", () => checkConnection());
$("#va-intake-form").addEventListener("submit", createDraft);
for (const id of [
  "#va-url",
  "#va-interface",
  "#va-identities",
  "#va-namespace",
  "#va-api-descriptions",
])
  $(id).addEventListener("input", clearConnection);
for (const id of [
  "#va-requirements",
  "#va-authorized",
  "#va-provider",
  "#va-supplied",
  "#va-confirm",
])
  $(id).addEventListener("input", controls);
$("#va-authorized").addEventListener("change", clearConnection);

bind("#va-back-setup", () => {requireSavedReview();showStage(0);});
bind("#va-show-review", () => showStage(1));
bind("#va-review-to-execution", () => {
  if (state.run) renderRun(state.run);
  else showStage(2);
});
bind("#va-revise", async () => {
  if(review.hasChanges())throw new Error('卡片中也有未保存修改，请先保存或撤销卡片编辑。');
  let supplied;
  try {
    supplied = JSON.parse($("#va-contract-editor").value);
  } catch {
    throw new Error("结构化标准不是有效 JSON，请修正后再保存新版本。");
  }
  const revised = await api(`/bundles/${state.bundle.id}/versions`, {
    requirements: $("#va-requirements").value,
    target_id: state.bundle.target_id,
    provider: "manual",
    parent_digest: state.bundle.digest,
    supplied,
  });
  await adoptReview(revised,review.answers());
});
bind('#va-raw-reset',()=>{$('#va-contract-editor').value=pretty({contracts:state.bundle.contracts,clarification_questions:state.bundle.clarification_questions});controls();});
$('#va-contract-editor').addEventListener('input',()=>{$('#va-confirm').checked=false;controls();});
bind("#va-freeze", async () => {
  if(review.hasChanges())throw new Error('请先保存卡片修改为新版本，再确认清单。');
  if (!$("#va-confirm").checked)
    throw new Error("请先阅读检查项和测试条件，再勾选确认。");
  let edited;
  try {
    edited = JSON.parse($("#va-contract-editor").value);
  } catch {
    throw new Error("结构化标准有未保存的错误，请先修正或恢复原内容。");
  }
  if (
    pretty(edited) !==
    pretty({
      contracts: state.bundle.contracts,
      clarification_questions: state.bundle.clarification_questions,
    })
  )
    throw new Error(
      "高级设置里的标准已修改，请先“保存为新版本”再确认，避免确认了未显示的旧标准。",
    );
  state.bundle = await api(`/bundles/${state.bundle.id}/freeze`, {
    digest: state.bundle.digest,
    confirmed: true,
    accept_assumptions: true,
    reviewer: "local-user",
  });
  bundleView();
  showStage(2);
});
bind("#va-start", async () => {
  if (
    $("#va-requirements").value !== state.bundle.requirements ||
    JSON.stringify(targetInput()) !== state.targetSnapshot
  )
    throw new Error(
      "项目配置或要求已经改变。请返回接入步骤，重新生成并确认清单。",
    );
  const planner = $("#va-provider").value;
  let actions = [];
  if (planner === "manual")
    try {
      actions = JSON.parse($("#va-actions").value || "[]");
    } catch {
      throw new Error("手动操作计划不是有效 JSON，请在高级设置中核对。");
    }
  const run = await api("/runs", {
    bundle_id: state.bundle.id,
    planner,
    ...(planner === 'manual' && state.bundle.contracts.length > 1 && state.run &&
        pretty(actions) === pretty(state.run.trace.map(t=>t.action))
      ? {manual_actions_by_contract:Object.fromEntries(state.bundle.contracts.map(c=>[c.id,state.run.trace.filter(t=>t.contract_id===c.id).map(t=>t.action)]))}
      : {manual_actions:actions}),
    ...(state.target.id !== state.bundle.target_id
      ? { candidate_target_id: state.target.id, parent_run: state.run.id }
      : {}),
  });
  showStage(2);
  await follow(run.id);
});
bind("#va-cancel", () => api(`/runs/${state.run.id}/cancel`, {}));
bind('#va-challenge-example',async ()=>{
  if(active() || challenges.running) throw new Error('请先完成当前验收。');
  const sample=await api('/challenges/example',{});
  prepareNew('example');
  state.project=sample.project;state.preview=sample.preview;
  $('#va-url').value=sample.preview.base_url;
  $('#va-requirements').value=sample.requirements;
  $('#va-supplied').value=pretty(sample.supplied);
  $('#va-actions').value=pretty(sample.actions);
  $('#va-provider').value='manual';$('#va-interface').value='web';
  $('#va-example-note').hidden=false;
  $('#va-example-note').textContent='示例无需模型。项目通过验收后，可在结果页开启反例挑战。';
  renderProject();showStage(0);controls();
});
for (const [id, approved] of [
  ["#va-approve", true],
  ["#va-deny", false],
])
  bind(id, async () => {
    state.approvalSending = true;
    controls();
    try {
      await api(`/runs/${state.run.id}/approve`, {
        digest: state.run.pending_approval.digest,
        approved,
        reviewer: "local-user",
      });
      $("#va-approval").hidden = true;
    } finally {
      state.approvalSending = false;
    }
  });
bind("#va-refresh", refreshHistory);
bind("#va-repair", async () => {
  const payload = targetInput($("#va-repair-target").value.trim());
  if (!(await checkConnection(payload)))
    throw new Error(
      state.connection?.message || "修复版本未通过连接检查，请核对测试地址。",
    );
  const candidate = await api("/targets", payload);
  const failed = state.run.results.find((r) => r.verdict === "fail");
  const response = await api(
    `/runs/${state.run.id}/repair/${encodeURIComponent(failed.contract_id)}`,
    {
      kind: "external_target",
      candidate_target_id: candidate.id,
      contract_digest: state.run.contract_digest,
    },
  );
  state.target = candidate;
  state.project = null;
  renderProject();
  $("#va-url").value = candidate.base_url;
  state.targetSnapshot = JSON.stringify(targetInput());
  await follow(response.run.id);
  // Repairs are explicit trace replays, including every contract's own plan.
  // Keep subsequent reruns in that mode instead of inheriting a prior AI mode.
  $('#va-provider').value='manual';
  $('#va-actions').value=pretty(state.run.trace.map(t=>t.action));
  controls();
});
$("#va-history").addEventListener("click", async (event) => {
  const id = event.target.closest("[data-run]")?.dataset.run;
  if (id)
    try {
      await loadHistoryRun(id);
    } catch (err) {
      error(err);
    }
});
$("#va-reproductions").addEventListener("click", async (event) => {
  const id = event.target.closest("[data-minimize]")?.dataset.minimize;
  if (!id || state.minimizing) return;
  try {
    if (!$("#va-replay-consent").checked)
      throw new Error("请先确认允许在隔离测试环境中重复这些原始操作。");
    state.minimizing = true;
    renderReproductions(state.run);
    await api(`/runs/${state.run.id}/minimize/${encodeURIComponent(id)}`, {
      confirmed: true,
      budget: 12,
    });
    state.minimizing = false;
    renderRun(await api("/runs/" + state.run.id));
  } catch (err) {
    state.minimizing = false;
    error(err);
    renderReproductions(state.run);
  }
});
document.querySelectorAll("[data-example]").forEach((button) =>
  button.addEventListener("click", async () => {
    try {
      const sample = await api("/examples/" + button.dataset.example);
      prepareNew("example");
      $("#va-requirements").value = sample.requirements;
      $("#va-supplied").value = pretty(sample.supplied);
      $("#va-actions").value = pretty(sample.actions);
      $("#va-identities").value = pretty(sample.identities);
      $("#va-namespace").value = "X-Verify-Sandbox";
      $("#va-api-descriptions").value = "api/schema";
      $("#va-url").value =
        "http://127.0.0.1:8771/app/" +
        (button.dataset.example === "authorization"
          ? "auth_bug"
          : "persistence_bug") +
        "/";
      $("#va-provider").value = "manual";
      $("#va-interface").value =
        button.dataset.example === "authorization" ? "api" : "web";
      $("#va-example-note").hidden = false;
      $("#va-example-note").textContent =
        "示例已填好，授权后可生成清单。示例不会调用大模型。";
      showStage(0);
      controls();
    } catch (err) {
      error(err);
    }
  }),
);

try {
  state.config = await api("/capabilities");
  showStage(0, {scroll:false});
  $("#va-service").textContent = "服务连接正常";
  $('#va-service').parentElement.dataset.connection = 'online';
  for (const name of ["deepseek", "qwen"])
    $(`#va-provider option[value=${name}]`).disabled =
      !state.config.providers[name].enabled ||
      !state.config.providers[name].configured;
  $("#va-provider option[value=jiuwenswarm]").disabled =
    !state.config.swarm_sdk_installed || !state.config.swarm_configured;
  $("#va-provider option[value=openjiuwen]").disabled = !state.config.openjiuwen?.ready;
  $("#va-provider option[value=openjiuwen_team]").disabled = !state.config.openjiuwen?.ready;
  if (state.mode !== "example") $("#va-provider").value = defaultProvider();
  $("#va-allowlist").textContent =
    "服务器当前允许：" +
    (state.config.allowed_origins.join("、") ||
      "尚未登记项目地址，请联系管理员配置。");
  controls();
  await refreshHistory();
  const parameters = new URLSearchParams(location.search);
  const requestedRun = parameters.get("run");
  const supplied=WB.handoff("site");
  if(supplied && !requestedRun){
    $("#va-url").value=supplied;
    clearConnection();
    if(matchMedia("(pointer:fine)").matches)$("#va-requirements").focus({preventScroll:true});
  }
  const source = parameters.get("source");
  if (!requestedRun && ["zip","directory","github"].includes(source)) {
    document.querySelector(`[name="project-source"][value="${source}"]`).checked=true;
    updateSourceFields();
    controls();
  }
  if (/^[a-f0-9]{32}$/.test(requestedRun || ""))
    await loadHistoryRun(requestedRun);
  else if (parameters.get("view") === "history") showHistory();

  const challengeId=parameters.get('challenge');
  if (/^[a-f0-9]{32}$/.test(challengeId || '')) {
    const report=await api('/challenges/'+challengeId);
    if(state.run?.id!==report.source_run_id) await loadHistoryRun(report.source_run_id);
    await challenges.restore(report);
  }
} catch (err) {
  $("#va-service").textContent = "后台暂不可用";
  $('#va-service').parentElement.dataset.connection = 'offline';
  error(err);
}
