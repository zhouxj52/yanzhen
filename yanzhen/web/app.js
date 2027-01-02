"use strict";
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)];
const state = {
  config: null,
  bundle: null,
  run: null,
  poll: null,
  selected: null,
  busy: false,
  runs: [],
  view: "overview",
  chartFilter: "all",
  evidenceLimit: 12,
  libraryGeneration: 0,
  opening: 0,
};
const verdicts = {
  pass: "通过",
  fail: "发现缺陷",
  blocked: "执行受阻",
  unclear: "需要澄清",
};
const escapeText = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error("服务未返回有效响应");
  }
  if (!response.ok)
    throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
  return data;
}
const post = (path, data) => api(path, { method: "POST", body: JSON.stringify(data) });
let toastTimer;
function toast(message, error = false) {
  $("#toast").textContent = message;
  $("#toast").classList.toggle("error", error);
  $("#toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("#toast").hidden = true), error ? 9000 : 4500);
}
// Keep address handoff local to this tab. No request is made to the target.
function bindIntake() {
  const tabs = $$(".source-switch [role=tab]");
  let active = tabs[0];
  const steps = {
    "pick-repo": [
      ["选择仓库与版本", "指定分支或完整提交"],
      ["配置验收", "补充必验要求，确认执行权限"],
      ["跟踪结果", "查看执行过程、差异与证据"],
    ],
    "pick-site": [
      ["连接测试环境", "输入网站或 API 地址"],
      ["审阅检查清单", "填写需求，核对预期与操作"],
      ["执行与复核", "查看操作结果与原始证据"],
    ],
    "pick-files": [
      ["选择源码", "提供 ZIP 文件或服务器路径"],
      ["预检项目", "查看技术栈与启动入口"],
      ["选择验证方式", "根据预检结果继续验收"],
    ],
  };
  function route(tab) {
    $("#source-steps").innerHTML = steps[tab.id]
      .map(
        ([title, description], i) =>
          `<li><span>${i + 1}</span><div><b>${title}</b><small>${description}</small></div></li>`,
      )
      .join("");
  }
  route(active);
  const ref = $("#quick-ref"),
    kind = $("#quick-kind");
  const versions = { branch: "", commit: "" };
  let lastKind = history.state?.versionKind === "commit" ? "commit" : "branch";
  kind.value = lastKind;
  versions[lastKind] = history.state?.version || "";
  ref.value = versions[lastKind];
  function saveVersion() {
    const version = ref.value.trim();
    history.replaceState(
      { ...history.state, versionKind: kind.value, version: /^[\w.\/-]+$/.test(version) ? version : "" },
      "",
    );
    ref.removeAttribute("aria-invalid");
    $("#hint-ref").hidden = true;
  }
  function changeVersion() {
    versions[lastKind] = ref.value;
    lastKind = kind.value;
    const commit = lastKind === "commit";
    ref.value = versions[lastKind];
    $("#ref-label").textContent = commit ? "提交 SHA" : "分支名称";
    ref.placeholder = commit ? "填写完整提交 SHA" : "留空使用默认分支";
    ref.required = commit;
    saveVersion();
  }
  changeVersion();
  kind.onchange = () => {
    changeVersion();
    WB.reveal(ref.closest("label"));
    ref.focus();
  };
  ref.oninput = saveVersion;
  function pick(tab, focus = false) {
    const previous = active;
    active = tab;
    if (previous !== tab) {
      route(tab);
      WB.reveal($("#source-steps"), tabs.indexOf(tab) > tabs.indexOf(previous) ? 1 : -1);
    }
    for (const item of tabs) {
      const selected = tab === item;
      item.setAttribute("aria-selected", String(selected));
      item.tabIndex = selected ? 0 : -1;
      document.getElementById(item.getAttribute("aria-controls")).hidden = !selected;
    }
    if (focus) tab.focus();
    if (previous !== tab)
      WB.reveal(
        document.getElementById(tab.getAttribute("aria-controls")),
        tabs.indexOf(tab) > tabs.indexOf(previous) ? 1 : -1,
      );
    history.replaceState({ ...history.state, source: tab.id }, "");
    WB.moveIndicator(previous, tab);
  }
  tabs.forEach((tab, i) => {
    tab.onclick = () => pick(tab);
    tab.onkeydown = (e) => {
      const n = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (n === undefined) return;
      e.preventDefault();
      pick(tabs[(n + tabs.length) % tabs.length], true);
    };
  });
  const saved = tabs.find((t) => t.id === history.state?.source);
  if (saved) pick(saved);
  for (const type of ["repo", "site"]) {
    const input = $("#quick-" + type);
    const hint = $("#hint-" + type);
    const initial = hint.textContent;
    const clear = input.parentElement.querySelector(".clear-input");
    clear.onclick = () => {
      input.value = "";
      input.oninput();
      input.focus();
    };
    function report(message) {
      input.setAttribute("aria-invalid", String(!!message));
      hint.classList.toggle("bad", !!message);
      clear.hidden = !input.value;
      const value = input.value.trim();
      const valid = value && !message && !WB.addressError(type, value);
      hint.classList.toggle("valid", !!valid);
      hint.textContent =
        message ||
        (valid
          ? type === "repo"
            ? new URL(value).hostname +
              "　/　" +
              new URL(value).pathname
                .slice(1)
                .replace(/\/?$/, "")
                .replace(/\.git$/, "")
            : "目标站点　" + new URL(value).host
          : initial);
    }
    const previous = history.state?.[type];
    if (previous && !WB.addressError(type, previous)) input.value = previous;
    report("");
    input.oninput = () => {
      report("");
      // Only save a valid, credential-free draft in the current navigation entry.
      const value = input.value.trim();
      const safe = !WB.addressError(type, value) && !/[?#]/.test(value);
      history.replaceState({ ...history.state, [type]: safe ? value : "" }, "");
    };
    input.form.onsubmit = (e) => {
      e.preventDefault();
      const value = input.value.trim();
      const message = WB.addressError(type, value);
      report(message);
      if (message) {
        input.focus();
        return;
      }
      try {
        if (type === "repo" && kind.value === "commit" && !ref.value.trim()) {
          ref.setAttribute("aria-invalid", "true");
          $("#hint-ref").textContent = "请填写完整提交 SHA，或切换到分支。";
          $("#hint-ref").hidden = false;
          ref.focus();
          return;
        }
        const version = type === "repo" ? { kind: kind.value, ref: ref.value.trim() } : {};
        sessionStorage.setItem("yz.handoff", JSON.stringify({ type, value, ...version, time: Date.now() }));
      } catch {
        report("浏览器禁止临时存储，请在下一页手动填写地址。");
        const a = document.createElement("a");
        a.href = type === "repo" ? "/fusion?new=1" : "/static/verifyagent.html";
        a.textContent = "继续填写";
        hint.append(a);
        return;
      }
      location.assign(type === "repo" ? "/fusion?new=1&from=start" : "/static/verifyagent.html?from=start");
    };
  }
}
function activeView(name) {
  if (!["overview", "records", "showcase", "workbench", "history", "evidence", "guide"].includes(name))
    name = "overview";
  if (name !== "showcase") {
    document.body.classList.remove("focus-demo");
    $("#demo-fullscreen").innerHTML = icon("external") + "专注演示";
  }
  const changed = state.view !== name;
  WB.close();
  state.view = name;
  $$(".view").forEach((v) => (v.hidden = v.id !== "view-" + name));
  WB.select(name);
  if (changed) WB.reveal($("#view-" + name));
  const path = location.pathname + "#" + name;
  if (location.hash !== "#" + name || location.search) {
    if (location.hash && !location.search) window.history.pushState(null, "", path);
    else window.history.replaceState(history.state, "", path);
  }
  if (name === "records") restoreFilters();
  if (name === "records" || name === "overview") {
    if (projectIndex.loaded || $("#record-kind").value === "沙箱") renderProjects();
    if (!projectIndex.loaded || Date.now() - projectIndex.loaded > 15000) loadProjects();
  }
  closeSidebar();
  if (name === "history") renderHistory();
  if (name === "evidence") renderLibrary();
  window.scrollTo(0, 0);
}
function setStep(number) {
  const old = $(".step.current");
  $$(".step").forEach((s) => {
    const active = Number(s.dataset.step) === number;
    s.classList.toggle("current", active);
    s.classList.toggle("done", Number(s.dataset.step) < number);
    if (active) s.setAttribute("aria-current", "step");
    else s.removeAttribute("aria-current");
  });
  WB.followStep(old, $(".step.current"));
}
function updateButtons() {
  const executing = state.run && ["queued", "running", "finalizing"].includes(state.run.status);
  const locked = state.busy || executing;
  $("#analyze").disabled = locked;
  $("#requirements").disabled = locked;
  $("#provider").disabled = locked;
  $("#load-example").disabled = locked;
  $("#target").disabled = locked;
  $("#new-draft").disabled = locked;
  $("#freeze").disabled = locked || !state.bundle || state.bundle.frozen;
  $("#run").disabled = state.busy || executing || !state.bundle?.frozen;
  $("#replay").disabled = state.busy || state.run?.status !== "completed";
  $("#cancel").disabled = state.busy || !["queued", "running"].includes(state.run?.status);
  $("#integrity").disabled = !state.run?.artifacts?.includes("manifest.json");
}
function dirty() {
  if (state.bundle) {
    state.bundle = null;
    renderBundle();
    setStep(1);
  }
  $("#char-count").textContent = $("#requirements").value.length + " 字";
  updateButtons();
}
function renderBundle() {
  const bundle = state.bundle;
  $("#contract-count").textContent = bundle?.contracts.length || 0;
  $("#bundle-status").textContent = bundle ? (bundle.frozen ? "已冻结" : "待审阅") : "等待分析";
  $("#bundle-status").className = "status-pill " + (bundle?.frozen ? "frozen" : "neutral");
  $("#digest").textContent = bundle ? "SHA-256 " + bundle.digest.slice(0, 18) + "…" : "尚未生成内容摘要";
  if (!bundle) {
    $("#contracts").innerHTML =
      '<div class="empty-contract"><div class="empty-icon">≋</div><h3>尚未生成验收标准</h3><p>输入需求后，生成角色、预期行为和来源引用。<br>审阅并冻结，执行过程中保持标准不变。</p></div>';
    return;
  }
  $("#contracts").innerHTML = bundle.contracts
    .map(
      (c) =>
        `<article class="contract-item"><div class="contract-title"><span class="contract-id">${escapeText(c.id)}</span>${escapeText(c.title)}</div><div class="contract-meta">角色 ${escapeText(c.role)} · 预期 ${escapeText(c.expected)}${c.kind === "unclear" ? " · 需要澄清" : ""}</div><div class="contract-quote">${escapeText(c.source_quote)}</div></article>`,
    )
    .join("");
}
async function analyze() {
  ++state.opening;
  state.busy = true;
  updateButtons();
  $("#analyze").textContent = "正在分析需求…";
  try {
    state.bundle = await post("/api/analyze", {
      requirements: $("#requirements").value,
      provider: $("#provider").value,
      target: $("#target").value,
    });
    renderBundle();
    setStep(2);
    toast("契约已生成，请核对原文、角色与预期结果。");
  } catch (e) {
    toast(e.message, true);
  } finally {
    state.busy = false;
    $("#analyze").innerHTML = icon("sparkles") + "生成验收契约" + icon("arrow-right");
    updateButtons();
  }
}
async function freeze() {
  if (!state.bundle) return;
  state.busy = true;
  updateButtons();
  try {
    state.bundle = await post(`/api/bundles/${state.bundle.id}/freeze`, {
      digest: state.bundle.digest,
    });
    renderBundle();
    setStep(3);
    $("#run-id").textContent = "标准已锁定，可以开始验收";
    toast("契约已冻结；执行过程不能放宽验收标准。");
  } catch (e) {
    toast(e.message, true);
  } finally {
    state.busy = false;
    updateButtons();
  }
}
async function startRun(replay = false) {
  ++state.opening;
  state.busy = true;
  state.selected = null;
  $("#run-status").textContent = "正在创建任务";
  updateButtons();
  try {
    const run = replay
      ? await post(`/api/runs/${state.run.id}/replay`, {})
      : await post("/api/runs", {
          bundle_id: state.bundle.id,
          scenario: $("#scenario").value,
          browser: $("#browser").checked,
          target: $("#target").value,
        });
    state.run = run;
    renderRun();
    clearTimeout(state.poll);
    await pollRun(run.id);
    toast(replay ? "已创建全新环境，按原冻结契约重放。" : "验收已开始，证据将随执行过程更新。");
  } catch (e) {
    toast(e.message, true);
    if (state.run) renderRun();
    else $("#run-status").textContent = "创建任务失败";
  } finally {
    state.busy = false;
    updateButtons();
  }
}
async function pollRun(id) {
  try {
    if (state.run?.id !== id) return;
    const updated = await api("/api/runs/" + id);
    if (state.run?.id !== id) return;
    state.run = updated;
    renderRun();
    if (["queued", "running", "finalizing"].includes(state.run.status))
      state.poll = setTimeout(() => pollRun(id), 900);
    else {
      refreshHistory();
      updateButtons();
      if (state.run.status === "error") toast(state.run.error || "执行未完成", true);
    }
  } catch (e) {
    if (state.run?.id !== id) return;
    toast("查询运行失败：" + e.message, true);
    state.poll = setTimeout(() => pollRun(id), 3000);
  }
}
function renderRun() {
  const run = state.run;
  if (!run) return;
  const finished = ["completed", "error", "cancelled"].includes(run.status);
  $("#run-status").textContent = {
    queued: "等待执行",
    running: "正在验收",
    finalizing: "正在整理证据",
    completed: "验收完成",
    error: "运行中断",
    cancelled: "任务已取消（保留已完成结果）",
  }[run.status];
  $("#run-dot").className = "run-dot " + run.status;
  $("#run-id").textContent =
    run.id.slice(0, 12) +
    " · " +
    scenarioName(run) +
    (run.target === "todomvc" ? " · 浏览器" : run.browser_requested ? " · 浏览器＋接口" : " · 仅接口");
  $("#export").classList.toggle("disabled", !finished || !run.artifacts?.includes("evidence.zip"));
  const downloadable = finished && run.artifacts?.includes("evidence.zip");
  $("#export").setAttribute("aria-disabled", String(!downloadable));
  if (downloadable) $("#export").href = `/api/runs/${run.id}/artifacts/evidence.zip`;
  else $("#export").removeAttribute("href");
  for (const key of Object.keys(verdicts)) $(`[data-metric="${key}"]`).textContent = run.summary?.[key] ?? 0;
  const results = run.results || [];
  if (state.selected === null && finished && results.length)
    state.selected = Math.max(
      0,
      results.findIndex((r) => r.verdict === "fail"),
    );
  $("#results").innerHTML = results.length
    ? results
        .map(
          (r, i) =>
            `<tr data-result="${i}" tabindex="0" role="button" aria-label="查看${escapeText(r.title)}证据" class="${state.selected === i ? "selected" : ""}"><td><small>${escapeText(r.contract_id)}</small>${escapeText(r.title)}</td><td><span class="verdict ${r.verdict}">${verdicts[r.verdict]}</span></td><td>${r.evidence.length} 项</td><td>${(r.duration_ms / 1000).toFixed(1)}s</td></tr>`,
        )
        .join("")
    : '<tr><td colspan="4" class="empty-row">' +
      (run.status === "cancelled"
        ? "任务已取消；未执行的检查不作判定。"
        : "正在准备独立测试环境，等待第一条结果…") +
      "</td></tr>";
  $$("[data-result]").forEach((row) => {
    const select = () => {
      state.selected = Number(row.dataset.result);
      renderRun();
    };
    row.onclick = select;
    row.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select();
      }
    };
  });
  $("#events").innerHTML = (run.events || [])
    .map(
      (e) => `<li><time>${new Date(e.time).toLocaleTimeString("zh-CN")}</time>${escapeText(e.message)}</li>`,
    )
    .join("");
  $("#event-count").textContent = (run.events || []).length + " 个事件";
  renderEvidence();
  renderInnovations();
  $("#comparison").hidden = !run.replay_comparison;
  if (run.replay_comparison)
    $("#comparison").textContent = run.replay_comparison.matches
      ? "✓ 已在新环境重放，冻结契约和各项判定与原运行一致。"
      : "重放结果存在差异或未完成验证，请检查原始证据。";
  updateButtons();
}
function renderEvidence() {
  const result = state.run?.results?.[state.selected];
  if (!result) {
    $("#evidence").innerHTML =
      '<div class="evidence-title">证据详情</div><div class="evidence-empty">选择一条验收结果<br>查看执行步骤与原始证据。</div>';
    return;
  }
  const base = `/api/runs/${state.run.id}/artifacts/`;
  $("#evidence").innerHTML =
    `<div class="evidence-title">${escapeText(result.contract_id)}</div><span class="verdict ${result.verdict}">${verdicts[result.verdict]}</span><h3>${escapeText(result.title)}</h3><p>${escapeText(result.summary)}</p><ol>${result.replay_steps.map((s) => "<li>" + escapeText(s) + "</li>").join("")}</ol>${result.evidence.map((e) => (e.kind === "screenshot" ? `<details open><summary>${escapeText(e.description)}</summary><a href="${base + encodeURIComponent(e.file)}" target="_blank" rel="noopener"><img class="evidence-image" src="${base + encodeURIComponent(e.file)}" alt="${escapeText(e.description)}"></a></details>` : `<details${e.kind === "repair" ? " open" : ""}><summary>${escapeText(e.description)}</summary><pre>${escapeText(JSON.stringify(e.data, null, 2))}</pre></details>`)).join("")}`;
  renderConflicts(result);
}
async function refreshHistory() {
  try {
    const runs = await api("/api/runs");
    state.runs = runs;
    $("#history-count").textContent = runs.length;
    renderOverview();
    if (state.view === "records" && $("#record-kind").value === "沙箱") renderProjects();
    renderHistory();
    if (state.view === "evidence") await renderLibrary();
    WB.cacheRuns(runs.map((r) => ({ ...r, scenario: scenarioName(r) })));
    return true;
  } catch (e) {
    toast(e.message, true);
    return false;
  }
}
async function openRun(id) {
  if (state.busy) return;
  const opening = ++state.opening;
  try {
    const run = await api("/api/runs/" + id);
    const bundle = await api("/api/bundles/" + run.bundle_id);
    if (opening !== state.opening) return;
    clearTimeout(state.poll);
    state.run = run;
    state.bundle = bundle;
    configureTarget(run.target || "reimbursement", false);
    $("#requirements").value = state.bundle.requirements;
    $("#provider").value = state.bundle.provider;
    $("#scenario").value = state.run.scenario;
    $("#browser").checked = state.run.browser_requested;
    $("#char-count").textContent = $("#requirements").value.length + " 字";
    state.selected = null;
    renderBundle();
    renderRun();
    setStep(3);
    activeView("workbench");
    $(".execution-card").scrollIntoView({ block: "start" });
    if (["queued", "running", "finalizing"].includes(state.run.status)) await pollRun(id);
  } catch (e) {
    toast(e.message, true);
  }
}
function providerChanged() {
  dirty();
  const provider = $("#provider").value;
  const model = provider !== "offline";
  const config = state.config.providers?.[provider] || {};
  $("#provider-help").textContent = model
    ? config.configured
      ? "将通过服务端调用 " + config.label + " · " + config.model + "，只用于解析需求。"
      : "请在项目本地 .env 配置 " +
        (provider === "deepseek" ? "YZ_DEEPSEEK_API_KEY" : "YZ_LLM_API_KEY") +
        "，启用模型并重启服务。"
    : "无需模型密钥。仅识别内置场景，不代表模型推理能力。";
  $("#model-mode").textContent = model ? (config.label || provider) + " API" : "离线演示 · 固定规则";
}
function renderModelAvailability() {
  for (const provider of ["qwen", "deepseek"]) {
    const config = state.config.providers?.[provider] || {
      enabled: provider === "qwen" && state.config.model_enabled,
    };
    for (const selector of ["#provider", "#demo-provider"]) {
      const option = $(selector + ' option[value="' + provider + '"]');
      option.disabled = !config.enabled;
      option.textContent =
        (provider === "deepseek" ? "DeepSeek" : "Qwen") + (config.enabled ? " API" : " · 暂未启用");
    }
  }
  $("#sidebar-model-note").textContent = state.config.model_enabled
    ? "模型接口已启用，可选择离线规则或已配置的模型。"
    : "模型调用已关闭，浏览器执行和证据校验正常可用。";
  $("#guide-model-status").textContent = state.config.model_enabled ? "接口已启用，按需选择" : "默认关闭";
}
async function init() {
  bindIntake();
  try {
    state.config = await api("/api/config");
    $("#requirements").value = state.config.default_requirements;
    $("#char-count").textContent = $("#requirements").value.length + " 字";
    $("#scenario").innerHTML = Object.entries(state.config.scenarios)
      .map(([key, value]) => `<option value="${key}">${escapeText(value)}</option>`)
      .join("");
    $("#scenario").value = "broken";
    renderModelAvailability();
    $("#requirements").addEventListener("input", dirty);
    $("#provider").onchange = providerChanged;
    $("#load-example").onclick = () => {
      $("#requirements").value = state.config.targets[$("#target").value].requirements;
      dirty();
    };
    $("#analyze").onclick = analyze;
    $("#freeze").onclick = freeze;
    $("#run").onclick = () => startRun();
    $("#replay").onclick = () => startRun(true);
    $("#cancel").onclick = async () => {
      try {
        await post(`/api/runs/${state.run.id}/cancel`, {});
        toast("取消请求已提交，已完成结果会保留。");
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("#integrity").onclick = async () => {
      try {
        const result = await api(`/api/runs/${state.run.id}/integrity`);
        toast(
          result.valid ? `证据校验通过，${result.files_checked} 个文件完整。` : result.errors.join("\n"),
          !result.valid,
        );
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("#refresh-overview").onclick = () => refreshFeedback("沙箱记录已更新");
    $("#refresh-evidence").onclick = () => refreshFeedback("证据列表已更新");
    $$("[data-view]").forEach((b) => (b.onclick = () => activeView(b.dataset.view)));
    bindWorkspace();
    void refreshHistory();
    initShowcase();
    configureTarget("reimbursement", false);
    $("#target").onchange = () => {
      configureTarget($("#target").value, true);
    };
    $("#review-repair").onclick = reviewRepairCandidate;
    renderBundle();
    resetRun();
    hydrateIcons();
    $("#service-status").textContent = "服务连接正常";
    $("#service-status").dataset.ready = "true";
    const requested = new URLSearchParams(location.search).get("run");
    activeView(location.hash.slice(1) || "overview");
    if (/^[a-f0-9]{32}$/.test(requested || "")) await openRun(requested);
    updateButtons();
  } catch (e) {
    toast("工作台初始化失败：" + e.message, true);
  }
}

// Original inline icons; no external font, CDN or component runtime is needed.
const strokes = {
  git: '<path d="M6 3v12m3 3a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM21 6a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM18 9c0 6-4 9-9 9"/>',
  globe: '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',

  layout:
    '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  flask: '<path d="M9 3h6m-5 0v6l-6 10a1.3 1.3 0 0 0 1 2h14a1.3 1.3 0 0 0 1-2L14 9V3M7 15h10"/>',
  history: '<path d="M3 5v5h5m-5 0a9 9 0 1 1 1 7m8-11v6l4 2"/>',
  archive: '<rect x="3" y="3" width="18" height="5" rx="1"/><path d="M5 8v13h14V8m-10 4h6"/>',
  book: '<path d="M12 5C8 2 5 3 3 4v15c3-1 6-1 9 1 3-2 6-2 9-1V4c-3-1-6-1-9 1v15"/>',
  code: '<path d="m8 6-6 6 6 6m8-12 6 6-6 6m-3-15-2 18"/>',
  external: '<path d="M14 3h7v7m0-7L10 14M10 4H4v16h16v-6"/>',
  shield: '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/>',
  "shield-check": '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 11 3 3 5-5"/>',
  "arrow-right": '<path d="M4 12h16m-6-6 6 6-6 6"/>',
  "chevron-right": '<path d="m9 5 7 7-7 7"/>',
  "panel-left": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3 2.5c-.5.2-.5 1-.5 2M12 17h.01"/>',
  refresh: '<path d="M20 8V3l-4 4M4 16v5l4-4M20 8a8 8 0 0 0-14-2M4 16a8 8 0 0 0 14 2"/>',
  rotate: '<path d="M3 3v6h6m-6 0a9 9 0 1 1 0 7"/>',
  plus: '<path d="M12 4v16M4 12h16"/>',
  layers: '<path d="m12 3 10 5-10 5L2 8Zm-10 10 10 5 10-5M2 18l10 5 10-5"/>',
  users:
    '<circle cx="9" cy="8" r="3"/><path d="M3 21v-3a6 6 0 0 1 12 0v3m2-15a3 3 0 0 1 0 6m2 3a5 5 0 0 1 3 5"/>',
  workflow:
    '<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="15" y="15" width="6" height="6" rx="1"/><path d="M9 6h6a3 3 0 0 1 3 3v6M6 9v9h9"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 5v2"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  "file-text": '<path d="M14 3H5v18h14V8Zm0 0v5h5M8 12h8m-8 4h6"/>',
  "file-json": '<path d="M14 3H5v18h14V8Zm0 0v5h5M10 11H9v2l-1 1 1 1v2h1m4-6h1v2l1 1-1 1v2h-1"/>',
  sparkles: '<path d="m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5ZM20 2v4m-2-2h4"/>',
  "list-check": '<path d="m3 6 2 2 3-4m3 2h10M3 13h4m4 0h10M3 20h4m4 0h10"/>',
  fingerprint:
    '<path d="M4 13v-2a8 8 0 0 1 16 0v4M7 17v-6a5 5 0 0 1 10 0v5l-1 5M10 20l1-5v-4a1 1 0 0 1 2 0v5l-1 6M4 17l-1 3"/>',
  play: '<path d="m8 4 13 8-13 8Z"/>',
  square: '<rect x="5" y="5" width="14" height="14" rx="1"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',
  image:
    '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8" cy="8" r="1.5"/><path d="m3 17 5-5 4 4 4-6 5 7"/>',
  x: '<path d="m5 5 14 14M19 5 5 19"/>',
};
function icon(name) {
  return (
    '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' +
    (strokes[name] || strokes["file-text"]) +
    "</svg>"
  );
}
function hydrateIcons(root = document) {
  root.querySelectorAll("[data-icon]").forEach((el) => {
    el.innerHTML = icon(el.dataset.icon);
  });
}
const statusNames = {
  completed: "已完成",
  queued: "排队中",
  running: "执行中",
  finalizing: "整理证据",
  cancelled: "已取消",
  error: "已中断",
};
const working = () => ["queued", "running", "finalizing"].includes(state.run?.status);
const scenarioName = (r) =>
  state.config?.targets?.[r.target || "reimbursement"]?.scenarios[r.scenario] ||
  state.config?.scenarios[r.scenario] ||
  r.scenario;
const statusPill = (r) =>
  '<span class="status-pill status-' +
  escapeText(r.status) +
  '">' +
  escapeText(statusNames[r.status] || r.status) +
  "</span>";
function dateText(value, timeOnly = false) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "时间未知";
  return new Intl.DateTimeFormat("zh-CN", {
    timeZone: "Asia/Shanghai",
    ...(timeOnly ? {} : { month: "2-digit", day: "2-digit" }),
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}
function emptyState(title, message, glyph = "archive") {
  return (
    '<div class="empty-state">' +
    icon(glyph) +
    "<h3>" +
    escapeText(title) +
    "</h3><p>" +
    escapeText(message) +
    "</p></div>"
  );
}
function summaryHTML(run) {
  return (
    '<span class="result-inline"><span class="pass-text">通过 ' +
    (run.summary?.pass || 0) +
    '</span><span class="fail-text">不符 ' +
    (run.summary?.fail || 0) +
    "</span></span>"
  );
}
function runRow(run, full = false) {
  const id = escapeText(run.id);
  return (
    '<tr class="' +
    (full ? "history-item" : "") +
    '"><td><div class="task-cell"><span class="task-icon">' +
    icon(run.parent_run ? "rotate" : "file-text") +
    "</span><div><strong>" +
    escapeText(scenarioName(run)) +
    (run.parent_run ? '<span class="replay-tag">重放</span>' : "") +
    '</strong><small title="' +
    id +
    '">' +
    id.slice(0, 16) +
    "</small></div></div></td><td>" +
    statusPill(run) +
    "</td><td>" +
    summaryHTML(run) +
    (full
      ? '<small class="muted">受阻 ' +
        (run.summary?.blocked || 0) +
        " · 待澄清 " +
        (run.summary?.unclear || 0) +
        "</small>"
      : "") +
    '</td><td class="date-cell">' +
    dateText(run.created_at) +
    '</td><td class="align-right"><button class="row-open" data-open-run="' +
    id +
    '">查看详情 →</button></td></tr>'
  );
}
function bindRunLinks(root) {
  root.querySelectorAll("[data-open-run]").forEach((button) => {
    const row = button.closest("tr,.evidence-card");
    if (row)
      row.onclick = (e) => {
        if (!e.target.closest("a,button,input,select,summary") && !window.getSelection()?.toString())
          button.click();
      };
    button.onclick = () => {
      $("#search-dialog").close();
      openRun(button.dataset.openRun);
    };
  });
}
// Fetch summaries only for the current page. Never infer a verdict from an execution status.
async function describeDelivery(record, rows, signal) {
  try {
    const response = await fetch("/api/fusion/jobs/" + encodeURIComponent(record.id), {
      signal: WB.readSignal(signal),
    });
    if (!response.ok) {
      if (response.status === 409) record.status = "待核验证据";
      return;
    }
    const job = await response.json();
    if (job.id !== record.id) return;
    const repo = job.input?.repository;
    if (job.experience && job.input?.value) {
      record.subject = job.input.value;
      record.context = "双角色交接";
      const original = rows.find((r) => r.group === record.group && r.id === record.parent);
      if (original) record.detail = original.url === job.input.url ? "同版复现" : "修复版复验";
    } else if (repo && repo !== "@sample") {
      record.subject = repo.replace(/^https:\/\/(github|gitlab)\.com\//, "").replace(/\.git$/, "");
      record.context = "代码仓库";
      record.ref = job.automation?.provenance?.commit?.slice(0, 10) || job.input.ref;
      if (job.journeys?.version === 7 && Array.isArray(job.journeys.tasks)) {
        record.goals = job.journeys.tasks.length;
        record.executions = job.journeys.tasks.reduce((sum, t) => sum + (t.attempts?.length || 0), 0);
      }
    }
    if (
      job.status !== record.phase &&
      ["completed", "blocked", "cancelled", "interrupted", "failed", "review", "running"].includes(job.status)
    ) {
      record.phase = job.status;
      record.phaseChanged = true;
      record.status = {
        completed: "执行结束",
        blocked: "受阻",
        cancelled: "已取消",
        interrupted: "已中断",
        failed: "执行失败",
        review: "待审批",
        running: "执行中",
      }[job.status];
    }
    record.stage = job.stages?.find((t) => t.status === "running")?.name;
    record.source = repo && repo !== "@sample" ? repo : job.input?.url;
    record.proofs = job.proof_count;
    record.duration = job.finished ? Date.parse(job.finished) - Date.parse(job.created) : null;
    const observations = new Map();
    for (const group of job.coverage || [])
      for (const check of group.checks || []) observations.set(check.id, check);
    const checks = [...observations.values()];
    if (checks.length) {
      record.total = checks.length;
      record.pass = checks.filter((c) => c.verdict === "pass").length;
      record.fail = checks.filter((c) => c.verdict === "fail").length;
      const first = checks.find((c) => c.verdict === "fail");
      if (first) {
        const probe = first.evidence?.find((p) => p.probe_id !== first.right_probe);
        const step = job.input.catalog?.operations?.find((o) => o.action.id === probe?.action_id);
        record.difference = step?.label || first.title;
        if (probe && ["eq", "number_eq"].includes(first.operator) && !first.right_probe) {
          const value = (v) => (typeof v === "string" ? v : JSON.stringify(v));
          const expected = value(first.expected),
            actual = value(probe.value);
          if (expected != null && actual != null && expected.length < 80 && actual.length < 80)
            record.comparison = "预期 " + expected + "，实测 " + actual;
        }
      }
    }
    record.review = job.findings?.filter((f) => f.status === "review").length;
    record.confirmed = job.findings?.filter((f) => f.status === "confirmed").length;
    if (job.status === "completed" || job.status === "blocked") {
      const verdict = job.project_decision || job.decision;
      if (job.integrity === true && job.sha256 && !job.interruption) {
        record.status =
          { allow: "允许放行", reject: "拒绝放行", inconclusive: "暂不放行" }[verdict] || "判定待核对";
        record.tone = { allow: "pass", reject: "fail", inconclusive: "warn" }[verdict] || "";
      } else record.status = "待核验证据";
    }
  } catch {
    // Retain the execution state on unavailable or incomplete reports.
  }
}
let detailController;
let projectVersion = 0,
  projectIndex = { rows: [], failed: [] };
let recordPhase = "all",
  recordPage = 1,
  selectedRows = [],
  summaries = new WeakMap();
const pageSize = 15;
const phaseFor = (r) => {
  if (["review", "waiting_approval", "awaiting_confirmation"].includes(r.phase)) return "review";
  if (["queued", "running", "finalizing"].includes(r.phase)) return "active";
  if (["completed", "failed", "blocked", "cancelled", "interrupted", "error"].includes(r.phase))
    return "closed";
  return "unknown";
};
function storeFilters() {
  history.replaceState(
    {
      ...history.state,
      filter: $("#record-query").value,
      kind: $("#record-kind").value,
      order: $("#record-order").value,
      phase: recordPhase,
      page: recordPage,
    },
    "",
  );
}
function restoreFilters() {
  const saved = history.state || {};
  $("#record-query").value = saved.filter || "";
  $("#record-kind").value = saved.kind || "";
  $("#record-order").value = saved.order === "asc" ? "asc" : "desc";
  recordPhase = ["active", "review", "closed"].includes(saved.phase) ? saved.phase : "all";
  recordPage = Number.isInteger(saved.page) ? Math.max(1, saved.page) : 1;
}
function busyProjects(busy) {
  const refresh = $("#reload-projects");
  refresh.disabled = busy;
  refresh.querySelector("span").textContent = busy ? "刷新中" : "刷新";
  for (const el of [$("#recent-projects"), $("#projects")]) el.setAttribute("aria-busy", String(busy));
}
async function loadProjects() {
  const version = ++projectVersion;
  detailController?.abort();
  detailController = new AbortController();
  busyProjects(true);
  const result = await WB.projectRecords(detailController.signal);
  if (version !== projectVersion) return;
  // Keep the existing list onscreen until visible rows have their report summaries.
  const selected = new Set(selectedRows.map((r) => r.id));
  const preload = result.rows.filter((r, i) => r.group === "交付验收" && (i < 5 || selected.has(r.id)));
  const prepared = new WeakMap();
  async function readNext() {
    while (preload.length && version === projectVersion) {
      const item = preload.shift();
      if (prepared.has(item)) continue;
      const pending = describeDelivery(item, result.rows, detailController.signal);
      prepared.set(item, pending);
      await pending;
      if (version === projectVersion && summaries === prepared) updateSummary(item);
    }
  }
  // Slow summaries should not hold up navigation or the whole list.
  await Promise.race([
    Promise.all([readNext(), readNext()]),
    new Promise((resolve) => setTimeout(resolve, 450)),
  ]);
  if (version !== projectVersion) return;
  projectIndex = { ...result, loaded: Date.now() };
  summaries = prepared;
  WB.cacheProjects(result.rows);
  busyProjects(false);
  renderProjects();
}
function hydrateRows(rows) {
  const version = projectVersion;
  const queue = rows.filter((r) => r.group === "交付验收" && !summaries.has(r));
  async function read() {
    while (queue.length && version === projectVersion) {
      const record = queue.shift();
      if (summaries.has(record) || !selectedRows.includes(record)) continue;
      const pending = describeDelivery(record, projectIndex.rows, detailController.signal);
      summaries.set(record, pending);
      await pending;
      if (version !== projectVersion) return;
      updateSummary(record);
    }
  }
  void read();
  void read();
}
function updateSummary(record) {
  WB.cacheProjects(projectIndex.rows);
  if (record.phaseChanged && state.view === "records") {
    record.phaseChanged = false;
    renderProjects();
    return;
  }
  // Preserve focused links and scroll position while additional data arrives.
  for (const node of $$(".run-row")) {
    if (node.dataset.record !== record.id || node.dataset.group !== record.group) continue;
    node.querySelector(".project-row").innerHTML = rowContents(record);
    if (node.querySelector(".peek")?.getAttribute("aria-expanded") === "true")
      previewRecord(selectedRows.indexOf(record));
  }
}
const phaseLabels = {
  intake: "接入项目",
  design: "设计用例",
  confirm: "审批计划",
  native: "项目自测",
  business: "业务执行",
  verify: "核验证据",
  gate: "发布门禁",
};
function resultLabel(r) {
  const tone =
    r.tone ||
    (phaseFor(r) === "active"
      ? "ongoing"
      : phaseFor(r) === "review" ||
          ["待核验证据", "受阻", "已中断", "执行异常", "执行失败"].includes(r.status)
        ? "warn"
        : "");
  return `<span class="progress-text ${tone}">${escapeText(r.status)}</span>`;
}
function rowContents(r) {
  const glyph =
    r.context === "双角色交接"
      ? "users"
      : r.context === "代码仓库"
        ? "git"
        : r.group === "网站与接口"
          ? "globe"
          : r.group === "Python 接口"
            ? "code"
            : r.group === "测试沙箱"
              ? "flask"
              : "workflow";
  const caption = [r.context || r.group, r.ref, phaseLabels[r.stage]].filter(Boolean).join(" · ");
  const counts = r.total
    ? `<span class="counts"><span>${r.pass} / ${r.total} 通过</span>
    ${r.fail ? `<small>${r.fail} 项不符</small>` : ""}</span>`
    : r.goals != null
      ? `<span class="counts"><span>${r.goals} 个目标</span><small class="muted">${r.executions} 次执行</small></span>`
      : `<span class="counts muted">${phaseFor(r) === "active" ? "执行中" : "—"}</span>`;
  return `<div class="run-subject"><i>${icon(glyph)}</i><div><strong title="${escapeText(r.subject)}">${escapeText(r.subject)}</strong>
    <small>${escapeText(caption)}</small></div></div>
    <span class="round-name">${escapeText(r.detail || "—")}</span>
    ${resultLabel(r)}${counts}
    <time>${r.created ? dateText(r.created) : "时间未记录"}</time>
    <span class="run-open">${phaseFor(r) === "review" ? "继续确认" : phaseFor(r) === "active" ? "查看进度" : "查看报告"} ${icon("arrow-right")}</span>`;
}
function projectRow(r, i) {
  return `<div class="run-row" data-record="${escapeText(r.id)}" data-group="${escapeText(r.group)}">
    <a class="project-row" href="${escapeText(r.href)}" data-record="${escapeText(r.id)}">${rowContents(r)}</a>
    <button class="peek" aria-controls="inspector" title="快速预览" data-peek="${i}" aria-label="预览第 ${i + 1} 条记录">${icon("panel-left")}</button></div>`;
}
function previewRecord(i) {
  const r = selectedRows[i];
  const source = $('.view:not([hidden]) [data-peek="' + i + '"]');
  if (!source || !r) return;
  const move = (delta) => (selectedRows[i + delta] ? () => previewRecord(i + delta) : null);
  $$(".peek[aria-expanded]").forEach((el) => el.removeAttribute("aria-expanded"));
  source.setAttribute("aria-expanded", "true");
  const field = (key, value) => `<div><dt>${key}</dt><dd>${escapeText(value)}</dd></div>`;
  const root = (row) => row.family || row.parent || row.id;
  const related = projectIndex.rows.filter(
    (item) => item.group === r.group && item !== r && root(item) === root(r),
  );
  const extra =
    r.group === "交付验收"
      ? `<div class="peek-links">${r.goals != null ? `<a href="${escapeText(r.href)}&tab=journeys">业务验收 ${icon("arrow-right")}</a>` : ""}<a href="${escapeText(r.href)}&tab=findings">缺陷详情 ${icon("arrow-right")}</a><a href="${escapeText(r.href)}&tab=evidence">证据溯源 ${icon("arrow-right")}</a></div>`
      : "";
  const body = `<div class="run-peek"><h2>${escapeText(r.subject)}</h2>${resultLabel(r)}
    <dl>${field("验收类型", [r.context || r.group, r.detail].filter(Boolean).join(" · "))}
    ${r.source ? field("验收对象", r.source) : ""}${r.ref ? field("版本", r.ref) : ""}
    ${field("创建时间", r.created ? dateText(r.created) : "未记录")}
    ${r.duration != null && r.duration >= 0 ? field("总耗时", (r.duration / 1000).toFixed(1) + " 秒") : ""}
    ${r.goals != null ? field("业务验收", r.goals + " 个目标 · " + r.executions + " 次执行") : ""}
    ${r.total ? field("检查结果", r.pass + " 项通过 · " + r.fail + " 项不符" + (r.total > r.pass + r.fail ? " · " + (r.total - r.pass - r.fail) + " 项待核对" : "")) : ""}
    ${r.confirmed != null ? field("发现", r.confirmed + " 条已确认 · " + r.review + " 条待复核") : ""}
    ${r.proofs != null ? field("执行证据", r.proofs + " 份") : ""}
    <div><dt>任务编号</dt><dd>${WB.copy(r.id)}</dd></div></dl>
    ${r.difference ? `<div class="peek-error"><b>首项不符</b><p>${escapeText(r.difference)}</p>${r.comparison ? escapeText(r.comparison) : ""}</div>` : ""}
    <a class="btn primary" href="${escapeText(r.href)}">打开完整报告 ${icon("arrow-right")}</a>
    ${extra}
    ${related.length ? `<h3>关联记录</h3>${related.map((item) => `<a class="peek-round" href="${escapeText(item.href)}">${escapeText(item.detail)} · ${dateText(item.created)} ${resultLabel(item)}</a>`).join("")}` : ""}</div>`;
  WB.inspect("记录预览", body, move(-1), move(1), source);
  if (matchMedia("(min-width:1151px)").matches) source.scrollIntoView({ block: "nearest" });
}
function renderProjects() {
  const overview = state.view === "overview";
  if (!overview && state.view !== "records") return;
  const query = $("#record-query").value.toLowerCase().trim();
  const kind = $("#record-kind").value;
  const asc = $("#record-order").value === "asc";
  const { rows, failed } = projectIndex;
  const sandbox = kind === "沙箱";
  let selection = overview
    ? rows.slice(0, 5)
    : sandbox
      ? state.runs
          .filter((r) => matchesQuery(r, query))
          .map((r) => ({
            subject: scenarioName(r),
            id: r.id,
            group: "测试沙箱",
            phase: r.status,
            detail: r.parent_run ? "重放" : "初验",
            status: statusNames[r.status] || r.status,
            created: r.created_at,
            href: "/?run=" + encodeURIComponent(r.id),
          }))
      : rows.filter(
          (r) =>
            (!kind || r.group === kind) &&
            [r.id, r.title, r.subject, r.source, r.group, r.context, r.detail, r.ref, r.status]
              .join(" ")
              .toLowerCase()
              .includes(query),
        );
  if (!overview) {
    for (const btn of $$("#record-states button")) {
      const phase = btn.dataset.phase;
      btn.setAttribute("aria-pressed", String(phase === recordPhase));
      btn.querySelector("span").textContent =
        phase === "all" ? selection.length : selection.filter((r) => phaseFor(r) === phase).length;
    }
    if (recordPhase !== "all") selection = selection.filter((r) => phaseFor(r) === recordPhase);
    if (asc) selection.reverse();
    const pages = Math.max(1, Math.ceil(selection.length / pageSize));
    recordPage = Math.min(recordPage, pages);
    $("#reset-records").hidden = !query && !kind && !asc && recordPhase === "all";
    $("#record-count").textContent =
      "共 " + selection.length + " 条" + (!kind ? "项目记录 · 不含沙箱" : "记录");
    $(".page-controls").hidden = pages === 1;
    $("#page-number").textContent = recordPage + " / " + pages;
    $("#record-prev").disabled = recordPage === 1;
    $("#record-next").disabled = recordPage === pages;
    selection = selection.slice((recordPage - 1) * pageSize, recordPage * pageSize);
  }
  const warning =
    failed.length && (overview || !kind || failed.includes(kind))
      ? `<p class="warn">${escapeText(failed.join("、"))}记录暂时无法读取。</p>`
      : "";
  const container = overview ? $("#recent-projects") : $("#projects");
  const heading = `<div class="run-columns"><span>验收项目</span><span>轮次</span><span>状态 / 结论</span><span>业务检查</span><span>创建时间</span><span></span><span></span></div>`;
  const empty = overview
    ? "暂无验收记录"
    : query
      ? "没有符合搜索条件的记录"
      : recordPhase !== "all"
        ? "当前状态下没有记录"
        : "暂无此类记录";
  const focused = document.activeElement?.closest(".run-row");
  const peeking = container.querySelector(".peek[aria-expanded=true]");
  const previewId = peeking?.closest(".run-row")?.dataset.record;
  selectedRows = selection;
  container.innerHTML =
    warning +
    (selection.length
      ? heading + selection.map(projectRow).join("")
      : warning
        ? ""
        : `<div class="record-empty"><b>${empty}</b>
    ${!overview && !$("#reset-records").hidden ? '<button class="text-button" data-reset>清除筛选</button>' : ""}</div>`);
  if (focused)
    [...container.querySelectorAll(".run-row")]
      .find((node) => node.dataset.record === focused.dataset.record)
      ?.querySelector("a")
      ?.focus({ preventScroll: true });
  if (peeking) {
    const next = selection.findIndex((item) => item.id === previewId);
    if (next < 0) WB.close();
    else previewRecord(next);
  }
  hydrateRows(selection);
}

function renderOverview() {
  const runs = state.runs.slice(0, 50);
  const completed = runs.filter((r) => r.status === "completed").length;
  const metrics = [
    ["运行任务", runs.length, "history", "最近 50 次记录"],
    ["完成执行", completed, "shield-check", "按执行状态统计"],
    ["不符检查", runs.reduce((n, r) => n + (r.summary?.fail || 0), 0), "flask", "按检查项累计"],
    ["独立重放", runs.filter((r) => r.parent_run).length, "rotate", "按原冻结契约新建环境"],
  ];
  $("#overview-metrics").innerHTML = metrics
    .map(
      ([name, value, glyph, foot]) =>
        '<article class="card metric-card"><div class="metric-top"><span>' +
        name +
        "</span><i>" +
        icon(glyph) +
        '</i></div><div class="metric-value" data-overview-metric="' +
        glyph +
        '">' +
        value +
        '</div><div class="metric-foot">' +
        icon("info") +
        foot +
        "</div></article>",
    )
    .join("");
  $("#recent-runs").innerHTML = runs.length
    ? runs
        .slice(0, 5)
        .map((r) => runRow(r))
        .join("")
    : '<tr><td colspan="5">' +
      emptyState("还没有运行记录", "新建一次验收，开始积累可复核的证据。") +
      "</td></tr>";
  bindRunLinks($("#recent-runs"));
  renderChart();
}
function renderChart() {
  const recent = state.runs.slice(0, 14).reverse();
  const runs = state.chartFilter === "fail" ? recent.filter((r) => r.summary?.fail > 0) : recent;
  $("#chart-count").textContent = runs.length + " 次运行";
  $$("[data-chart-filter]").forEach((el) => {
    el.classList.toggle("selected", el.dataset.chartFilter === state.chartFilter);
    el.setAttribute("aria-pressed", String(el.dataset.chartFilter === state.chartFilter));
  });
  if (!runs.length) {
    $("#activity-chart").innerHTML = emptyState(
      "暂无匹配的运行",
      "完成验收后，这里会显示实际检查结果。",
      "layout",
    );
    return;
  }
  const width = 600,
    height = 185,
    top = 16,
    bottom = 153,
    left = 28;
  const max = Math.max(5, ...runs.map((r) => Object.values(r.summary || {}).reduce((a, b) => a + b, 0)));
  let svg =
    '<svg role="img" aria-label="最近运行检查结果柱状图" viewBox="0 0 ' +
    width +
    " " +
    height +
    '" preserveAspectRatio="none">';
  for (let n = 0; n <= max; n += Math.max(1, Math.ceil(max / 5))) {
    const y = bottom - (n / max) * (bottom - top);
    svg +=
      '<line x1="' +
      left +
      '" x2="594" y1="' +
      y +
      '" y2="' +
      y +
      '" stroke="#e3e9f4" stroke-dasharray="3 4"/><text x="16" y="' +
      (y + 3) +
      '" text-anchor="end" fill="#8795af" font-size="9">' +
      n +
      "</text>";
  }
  const step = (width - left - 10) / runs.length,
    bw = Math.min(24, step * 0.5);
  runs.forEach((r, i) => {
    const x = left + step * (i + 0.5) - bw / 2;
    let y = bottom;
    svg +=
      "<g><title>" +
      escapeText(
        scenarioName(r) +
          " · " +
          dateText(r.created_at) +
          " · 通过 " +
          (r.summary?.pass || 0) +
          " / 不符 " +
          (r.summary?.fail || 0) +
          " / 受阻 " +
          (r.summary?.blocked || 0) +
          " / 待澄清 " +
          (r.summary?.unclear || 0),
      ) +
      "</title>";
    [
      ["pass", "#57a692"],
      ["fail", "#d17c80"],
      ["blocked", "#cfb274"],
      ["unclear", "#a4afc5"],
    ].forEach(([key, color]) => {
      const h = ((r.summary?.[key] || 0) / max) * (bottom - top);
      y -= h;
      if (h)
        svg +=
          '<rect x="' +
          x +
          '" y="' +
          y +
          '" width="' +
          bw +
          '" height="' +
          h +
          '" rx="2" fill="' +
          color +
          '"/>';
    });
    if (y === bottom)
      svg += '<circle cx="' + (x + bw / 2) + '" cy="' + (bottom - 2) + '" r="2" fill="#c7ccda"/>';
    if (i % Math.ceil(runs.length / 6) === 0)
      svg +=
        '<text x="' +
        (x + bw / 2) +
        '" y="177" text-anchor="middle" fill="#8d9db9" font-size="9">' +
        dateText(r.created_at, true) +
        "</text>";
    svg += "</g>";
  });
  $("#activity-chart").innerHTML = svg + "</svg>";
}
function matchesQuery(r, query) {
  return (
    r.id +
    " " +
    scenarioName(r) +
    " " +
    (statusNames[r.status] || "") +
    " " +
    (r.parent_run ? "重放" : "")
  )
    .toLowerCase()
    .includes(query.toLowerCase());
}
function renderHistory() {
  const query = $("#history-search").value.trim(),
    status = $("#history-status").value;
  const runs = state.runs.filter(
    (r) =>
      matchesQuery(r, query) &&
      (status === "all" ||
        (status === "running"
          ? ["queued", "running", "finalizing"].includes(r.status)
          : r.status === status)),
  );
  $("#history-visible-count").textContent = runs.length + " / " + state.runs.length + " 条记录";
  $("#history-list").innerHTML = runs.length
    ? '<div class="table-scroll"><table class="data-table history-table"><thead><tr><th>运行任务</th><th>状态</th><th>检查结果</th><th>运行时间</th><th class="align-right">操作</th></tr></thead><tbody>' +
      runs.map((r) => runRow(r, true)).join("") +
      "</tbody></table></div>"
    : emptyState(
        "没有匹配的运行记录",
        state.runs.length ? "试试其他关键词，或调整状态筛选。" : "完成第一次验收后，运行记录会出现在这里。",
        "search",
      );
  bindRunLinks($("#history-list"));
}
async function verifyRun(id, button) {
  if (button) button.disabled = true;
  try {
    const result = await api("/api/runs/" + id + "/integrity");
    toast(
      result.valid ? "证据校验通过，" + result.files_checked + " 个文件完整。" : result.errors.join("\n"),
      !result.valid,
    );
  } catch (e) {
    toast(e.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}
async function renderLibrary() {
  const generation = ++state.libraryGeneration;
  const eligible = state.runs.filter((r) => !["queued", "running", "finalizing"].includes(r.status));
  const root = $("#evidence-library");
  if (!eligible.length) {
    root.innerHTML = emptyState("还没有归档证据", "完成一次验收后，可在这里下载证据包。");
    return;
  }
  root.innerHTML = emptyState("正在读取归档", "检查可用报告与文件清单…");
  const reports = await Promise.allSettled(
    eligible.slice(0, state.evidenceLimit).map((r) => api("/api/runs/" + r.id)),
  );
  if (generation !== state.libraryGeneration) return;
  root.innerHTML = reports
    .map((outcome, index) => {
      const run = outcome.status === "fulfilled" ? outcome.value : eligible[index];
      const files = run.artifacts || [],
        zip = files.includes("evidence.zip"),
        manifest = files.includes("manifest.json");
      const id = escapeText(run.id);
      return (
        '<article class="card evidence-card"><div class="evidence-card-top"><i>' +
        icon("archive") +
        "</i>" +
        statusPill(run) +
        "</div><h3>" +
        escapeText(scenarioName(run)) +
        '</h3><p><code title="' +
        id +
        '">' +
        id.slice(0, 8) +
        "</code> · " +
        dateText(run.created_at) +
        " · " +
        (zip ? files.length + " 个归档文件" : "暂不可下载证据包") +
        "</p>" +
        summaryHTML(run) +
        '<div class="evidence-card-actions"><button class="text-button" data-open-run="' +
        id +
        '">查看报告 →</button>' +
        (zip
          ? '<a class="button secondary" href="/api/runs/' +
            id +
            '/artifacts/evidence.zip">' +
            icon("download") +
            "证据包</a>"
          : "") +
        (manifest
          ? '<button class="text-button" data-verify-run="' +
            id +
            '">' +
            icon("shield-check") +
            "校验</button>"
          : "") +
        "</div></article>"
      );
    })
    .join("");
  bindRunLinks(root);
  root
    .querySelectorAll("[data-verify-run]")
    .forEach((button) => (button.onclick = () => verifyRun(button.dataset.verifyRun, button)));
  if (eligible.length > state.evidenceLimit) {
    const more = document.createElement("button");
    more.className = "button secondary evidence-load-more";
    more.textContent = "再加载 12 条归档";
    more.onclick = () => {
      state.evidenceLimit += 12;
      renderLibrary();
    };
    root.append(more);
  }
}
function closeSidebar() {
  WB.closeSidebar();
}
function resetRun() {
  $("#run-status").textContent = "准备就绪";
  $("#run-id").textContent = "等待冻结契约";
  $("#run-dot").className = "run-dot";
  $("#export").removeAttribute("href");
  $("#export").classList.add("disabled");
  $("#export").setAttribute("aria-disabled", "true");
  $$("[data-metric]").forEach((el) => (el.textContent = "—"));
  $("#results").innerHTML =
    '<tr><td colspan="4" class="empty-row">冻结验收契约后，开始第一次检查。</td></tr>';
  $("#events").innerHTML = "";
  $("#event-count").textContent = "0 个事件";
  $("#comparison").hidden = true;
  $("#reproductions").hidden = true;
  $("#repair-panel").hidden = true;
  $("#repair-verdict").textContent = "";
  renderEvidence();
}
function newDraft() {
  activeView("workbench");
  if (state.busy || working()) {
    toast("当前任务正在执行，可在完成后新建验收。");
    return;
  }
  ++state.opening;
  clearTimeout(state.poll);
  state.bundle = null;
  state.run = null;
  state.selected = null;
  configureTarget($("#target").value, true);
  $("#provider").value = "offline";
  $("#scenario").value = $("#target").value === "todomvc" ? "upstream" : "broken";
  $("#browser").checked = true;
  providerChanged();
  renderBundle();
  resetRun();
  setStep(1);
  updateButtons();
}
async function refreshFeedback(message) {
  const buttons = [$("#refresh-overview"), $("#refresh-evidence")];
  buttons.forEach((b) => (b.disabled = true));
  try {
    if (await refreshHistory()) toast(message);
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}
function bindWorkspace() {
  $$("[data-project-target]").forEach(
    (button) =>
      (button.onclick = () => {
        if (state.busy || working()) {
          activeView("workbench");
          toast("当前任务仍在执行，完成后可切换项目。");
          return;
        }
        $("#target").value = button.dataset.projectTarget;
        newDraft();
      }),
  );
  $("#reload-projects").onclick = async () => {
    WB.close();
    if ($("#record-kind").value === "沙箱") {
      busyProjects(true);
      try {
        await refreshHistory();
      } finally {
        busyProjects(false);
      }
    } else await loadProjects();
    WB.reveal($("#projects"));
  };
  const filter = (animate = false) => {
    WB.close();
    recordPage = 1;
    storeFilters();
    renderProjects();
    if (animate) WB.reveal($("#projects"));
  };
  $("#record-query").oninput = () => filter();
  for (const el of [$("#record-kind"), $("#record-order")]) el.onchange = () => filter(true);
  for (const el of $$("#record-states button")) {
    el.onclick = () => {
      if (recordPhase === el.dataset.phase) return;
      const previous = $("#record-states [aria-pressed=true]");
      recordPhase = el.dataset.phase;
      filter(true);
      WB.moveIndicator(previous, el);
    };
  }
  for (const [id, delta] of [
    ["record-prev", -1],
    ["record-next", 1],
  ]) {
    $("#" + id).onclick = () => {
      WB.close();
      recordPage += delta;
      storeFilters();
      renderProjects();
      WB.reveal($("#projects"), delta);
      $("#projects .project-row")?.focus();
    };
  }
  $("#reset-records").onclick = () => {
    $("#record-query").value = $("#record-kind").value = "";
    $("#record-order").value = "desc";
    recordPhase = "all";
    filter(true);
    $("#record-query").focus();
  };
  for (const container of [$("#projects"), $("#recent-projects")]) {
    container.addEventListener("click", (e) => {
      if (e.target.closest("[data-reset]")) return $("#reset-records").click();
      const peek = e.target.closest("[data-peek]");
      if (peek) previewRecord(Number(peek.dataset.peek));
    });
    container.addEventListener("keydown", (e) => {
      const row = e.target.closest(".run-row");
      if (!row || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (e.key === " " && e.target.closest(".project-row")) {
        e.preventDefault();
        row.querySelector(".peek").click();
      }
      if (["ArrowUp", "ArrowDown"].includes(e.key)) {
        e.preventDefault();
        const next = e.key === "ArrowDown" ? row.nextElementSibling : row.previousElementSibling;
        next?.querySelector(e.target.matches("a") ? "a" : "button")?.focus();
      }
    });
  }
  $$("[data-new-run]").forEach((b) => (b.onclick = newDraft));
  $("#new-draft").onclick = newDraft;
  $$("[data-chart-filter]").forEach(
    (b) =>
      (b.onclick = () => {
        state.chartFilter = b.dataset.chartFilter;
        renderChart();
      }),
  );
  $("#history-search").oninput = renderHistory;
  $("#history-status").onchange = renderHistory;
  document.addEventListener("keydown", (e) => {
    if (
      e.key.toLowerCase() === "n" &&
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      !$("#search-dialog").open &&
      !e.target.closest("input,textarea,select,[contenteditable]")
    ) {
      if (["history", "workbench", "evidence"].includes(state.view)) newDraft();
      else {
        activeView("overview");
        $("#view-overview [role=tabpanel]:not([hidden]) :is(input,a)")?.focus();
      }
    }
  });
  window.addEventListener("resize", closeSidebar);
  window.addEventListener("hashchange", () => activeView(location.hash.slice(1)));
  closeSidebar();
}
init();
