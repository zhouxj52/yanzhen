"use strict";
const $ = (q) => document.querySelector(q),
  esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const base = (id) => "/api/fusion/jobs/" + id;
async function api(path, body) {
  const r = await fetch(
    path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : {},
  );
  const data = await r.json();
  if (!r.ok) throw Error(Array.isArray(data.detail) ? "请输入有效的验收内容" : data.detail || "任务读取失败");
  return data;
}
let cfg,
  group = [],
  s,
  proof,
  tab = "plan",
  busy = false,
  serial = 0,
  all = false;
const done = (j) => ["completed", "blocked", "interrupted", "cancelled"].includes(j.status);
const labels = {
  intake: "需求接入",
  design: "用例设计",
  confirm: "标准确认",
  native: "原生检查",
  business: "业务执行",
  verify: "证据复核",
  gate: "交付判定",
};
const states = {
  completed: "完成",
  running: "执行中",
  failed: "未通过",
  skipped: "不适用",
  review: "待确认",
  blocked: "受阻",
  cancelled: "已取消",
  interrupted: "已中断",
};
const decision = (j) =>
  ({ allow: "通过", reject: "未通过", hold: "暂缓" })[j.decision] || states[j.status] || "准备中";
const checks = (j) => (j.results || []).flatMap((r) => r.assertions);
const label = (id) => esc(s.input.catalog.operations.find((x) => x.action.id === id)?.label || id);
const role = (id) => esc(cfg.roles[id] || id);
function stepName(a) {
  const text = label(a.id);
  const actor = role(a.actor);
  return actor && text.startsWith(actor) && text.length > actor.length
    ? text.slice(actor.length).trim() || text
    : text;
}
const fmt = (x) =>
  esc(x === "" ? "空值" : x === undefined ? "未取得" : typeof x === "string" ? x : JSON.stringify(x));
const locationOf = (id) => {
  const p = s.plan.contracts.flatMap((c) => c.probes).find((p) => p.id === id);
  return label(p?.after_action_id) + "　<small>" + esc(p?.locator?.value || p?.pointer || id) + "</small>";
};
const rows = (heads, body) =>
  '<div class="clip"><table><thead><tr>' +
  heads
    .split("|")
    .map((h) => "<th>" + h + "</th>")
    .join("") +
  "</tr></thead><tbody>" +
  body.join("") +
  "</tbody></table></div>";
const act = (id, text, primary = false) =>
  `<button id="${id}" class="${primary ? "primary" : ""}">${text}</button>`;
const issue = (e) => {
  $("#notice").className = "bad";
  $("#notice").textContent = e.message;
};
function home() {
  $("#app").innerHTML = `<section class="start-form">
    <a class="new-back" href="/#overview">← 新建验收</a>
    <h1>${esc(cfg.name)}</h1><p>用两个身份操作同一条记录，核对双方看到的状态。</p>
    <div class="example-layout"><div class="example-entry">
    <div class="byline"><span>参与角色</span> ${esc(Object.values(cfg.roles).join("、"))}<span>目标版本</span> ${esc(cfg.versions[0])}</div>
    <label>${esc(cfg.label)}<input id="value" maxlength="64" value="${esc(cfg.default)}"></label>
    <h2>验收依据</h2><p id="requirements"></p>
    ${act("start", "授权并生成用例", true)}</div>
    <aside class="intake-route"><h2>验收步骤</h2><ol id="source-steps">
    <li><span>1</span><div><b>初次验收</b><small>生成用例，确认后执行</small></div></li>
    <li><span>2</span><div><b>同版复现</b><small>在原版本核对差异</small></div></li>
    <li><span>3</span><div><b>修复版复验</b><small>沿用同一标准对比结果</small></div></li>
    </ol></aside></div></section>`;
  const update = () =>
    ($("#requirements").textContent = cfg.requirement.replace("$input", () => $("#value").value));
  $("#value").oninput = update;
  WB.reveal($(".example-layout"));
  update();
}
async function launch(index) {
  const value = group.length ? group[0].input.value : $("#value").value;
  $("#notice").className = "k";
  $("#notice").textContent = "准备中…";
  const response = await api("/api/experience", {
    authorized: true,
    value,
    version: cfg.versions[index],
    parent: group[0]?.id || null,
  });
  proof = null;
  tab = "plan";
  all = false;
  $("#notice").textContent = "";
  group.push({ id: response.id });
  await watch(response.id);
}
async function watch(id) {
  const n = ++serial;
  try {
    const current = await api(base(id));
    if (n !== serial) return;
    const idx = group.findIndex((x) => x.id === id);
    s = group[idx] = current;
    history.replaceState(null, "", "#" + group.map((x) => x.id).join(",") + "/" + idx);
    proof = null;
    if (done(s) && s.integrity && s.sha256) {
      const report = await api("/api/experience/" + id);
      if (n !== serial) return;
      proof = report;
      tab = checks(s).length ? "observed" : "plan";
    }
    render();
    if (!done(s) && !s.pending && s.status !== "review")
      setTimeout(() => {
        if (n === serial) watch(id);
      }, 720);
  } catch (e) {
    issue(e);
    $("#app").innerHTML = act("retry", "重新读取任务");
  }
}
function details() {
  if (tab === "rounds")
    return rows(
      "任务|通过|失败|结论|标准 SHA-256|记录",
      group.map((j, i) => {
        const a = checks(j);
        return `<tr class="${j.id === s.id ? "selected" : ""}"><td>${i === 0 ? "初验" : j.input.url === group[0].input.url ? "同版复现" : "修复复验"}</td><td>${a.filter((v) => v.verdict === "pass").length} / ${a.length}</td><td>${a.filter((v) => v.verdict === "fail").length}</td><td class="${j.decision === "allow" ? "ok" : "bad"}">${esc(decision(j))}</td><td>${j.plan?.contract_digest ? WB.copy(j.plan.contract_digest) : "—"}</td><td><button data-id="${j.id}">查看</button></td></tr>`;
      }),
    );
  if (tab === "observed") {
    const a = checks(s),
      failed = a.filter((x) => x.verdict !== "pass");
    const subset = all || !failed.length ? a : failed;
    return (
      `<div class="row compact"><h2>${failed.length && !all ? "未通过的检查" : "全部检查"}　${subset.length}</h2>${failed.length ? act("toggle", all ? "只看未通过" : "查看全部 " + a.length + " 项") : ""}</div>` +
      rows(
        "检查项|预期值|实测值|判定|证据",
        subset.map((x) => {
          const e = proof?.evidence.find((v) => x.evidence_ids.includes(v.evidence_id));
          const img =
            e &&
            e.source_type !== "response" &&
            proof.evidence.find((v) => v.action_id === e.action_id && v.artifact_reference);
          return `<tr><td>${locationOf(x.assertion_id)}</td><td>${fmt(x.expected)}</td><td>${fmt(x.actual)}</td><td class="${x.verdict === "pass" ? "ok" : "bad"}">${{ pass: "通过", fail: "失败", error: "异常" }[x.verdict] || "待核"}</td><td>${e ? `<button data-e="${e.evidence_id}">${img ? "截图" : "记录"}</button>` : "无记录"}</td></tr>`;
        }),
      )
    );
  }
  if (tab === "counter") {
    const items =
      proof?.challenges ||
      Object.entries(s.plan.challenges).flatMap(([cid, data]) =>
        data.map((v) => ({ ...v, case: cid, status: "待验证" })),
      );
    return (
      `<div class="compact"><h2>反例</h2><p>${s.plan.contracts.map((c) => esc(s.plan.scenarios[c.id].counterexample)).join(" ")}</p></div>` +
      rows(
        "检查项|预期值|反例值|实测值|结果",
        items.map((v) => {
          const x = s.results
              ?.find((r) => r.contract_id === v.case)
              ?.assertions.find((a) => a.assertion_id === v.check),
            exp = s.plan.contracts.find((c) => c.id === v.case).postconditions.find((a) => a.id === v.check);
          return `<tr><td>${locationOf(v.check)}</td><td>${fmt(exp?.expected)}</td><td>${fmt(v.observed)}</td><td>${fmt(x?.actual)}</td><td class="${v.status === "已复现" ? "bad" : "dim"}">${esc(v.status)}</td></tr>`;
        }),
      )
    );
  }
  if (tab === "basis")
    return `<div class="pad"><h2>验收依据</h2><p>${esc(s.input.requirements)}</p><div class="line"></div><small>任务编号</small><br>${WB.copy(s.id)}<br><small>目标</small><br>${WB.copy(s.input.url)}<br><small>标准 SHA-256</small><br>${WB.copy(s.plan.contract_digest)}<br><small>证据包 SHA-256</small><br>${WB.copy(s.sha256 || "等待归档")}</div>`;
  const actions = s.plan.contracts.flatMap((c) => s.plan.scenarios[c.id].actions);
  return (
    `<div class="compact"><div class="row"><h2>${esc(s.plan.contracts.map((c) => c.title).join(" · "))}</h2><small>${actions.length} 个操作　${s.plan.contracts.reduce((n, c) => n + c.postconditions.length, 0)} 项检查</small></div></div>` +
    rows(
      "顺序|角色|操作|状态",
      actions.map((a, i) => {
        const executed = s.actions?.find((j) => j.action.id === a.id);
        return `<tr><td>${String(i + 1).padStart(2, "0")}</td><td>${role(a.actor)}</td><td>${stepName(a)}</td><td>${executed ? (executed.ok ? "已执行" : "执行异常") : s.pending?.action.id === a.id ? "待授权" : "待执行"}</td></tr>`;
      }),
    )
  );
}
function roundBar() {
  const digest = s.plan?.contract_digest;
  const same = group.length > 1 && digest && group.every((j) => j.plan?.contract_digest === digest);
  const mismatch = digest && group.some((j) => j.plan?.contract_digest && j.plan.contract_digest !== digest);
  const buttons = group.map((j, i) => {
    const type = i === 0 ? "初验" : j.input.url === group[0].input.url ? "同版复现" : "修复版复验";
    return `<button data-id="${esc(j.id)}" aria-current="${j === s ? "step" : "false"}" ${j !== s && !done(s) ? "disabled" : ""}>${i + 1}　${type} <small>${esc(decision(j))}</small></button>`;
  });
  if (group.length === 1) buttons.push("<button disabled>2　同版复现</button>");
  if (!group.some((j) => j.input.url !== group[0].input.url))
    buttons.push(`<button disabled>${buttons.length + 1}　修复版复验</button>`);
  return `<div class="rounds">${buttons.join("")}</div>
    <div class="fingerprint">${same ? '<b class="ok">✓ 各轮标准一致</b>' : mismatch ? '<b class="bad">标准不一致</b>' : ""} 标准 SHA-256 ${digest ? WB.copy(digest) : "等待生成"}</div>`;
}
function render() {
  const plan = s.plan?.contracts?.length > 0,
    review = s.status === "review",
    pending = s.pending?.action;
  const finished = done(s),
    current = group.indexOf(s) === group.length - 1;
  const a = checks(s),
    pass = a.filter((x) => x.verdict === "pass").length;
  const info = finished
    ? proof && s.integrity
      ? `${pass} / ${a.length} 项通过　${proof.evidence.length} 条证据`
      : "证据不完整"
    : "";
  const active = s.stages.find((v) => v.status === "running");
  const heading = pending
    ? role(pending.actor) + " · " + stepName(pending)
    : review
      ? "用例待确认"
      : finished
        ? "验收" + esc(decision(s))
        : active
          ? esc(labels[active.name] || active.name) + "中"
          : "执行中";
  const controls =
    pending || review
      ? act("approve", pending ? "批准执行" : "确认并执行", true)
      : finished && proof && current
        ? act("again", "同版复现") + act("fix", "修复版复验", true)
        : "";
  const left = $(".steps")?.scrollLeft || 0;
  const roundScroll = $(".rounds")?.scrollLeft || 0;
  const auth = pending || review;
  const digest = s.pending?.digest || s.digest;
  const input = pending ? (pending.value ?? pending.json_body ?? "无输入参数") : s.input.value;
  $("#app").innerHTML =
    `<div class="row"><h1>${esc(s.input.value)}</h1><div class="row">${s.sha256 ? `<a class="btn" href="${base(s.id)}/archive">下载证据包</a>` : ""}${finished ? `<a class="btn" href="/fusion?job=${esc(s.id)}&tab=flow">查看验收报告 →</a><a href="/experience">重新体验</a>` : ""}</div></div>
 ${roundBar()}<div class="steps">${s.stages.map((v) => `<div><b>${esc(labels[v.name] || v.name)}</b><small class="${{ completed: "ok", failed: "bad", running: "k" }[v.status] || ""}">${states[v.status] || "等待"}　${typeof v.duration_ms === "number" ? (v.duration_ms < 1000 ? v.duration_ms + " ms" : (v.duration_ms / 1000).toFixed(2) + " s") : ""}</small></div>`).join("")}</div>
 <div class="banner row ${auth ? "authorize" : ""}"><div><h2 class="${s.decision === "allow" ? "ok" : s.decision === "reject" ? "bad" : ""}">${heading}</h2>
 ${auth ? `<div>${pending ? "本次输入" : "验收对象"}　${fmt(input)}</div><div class="fingerprint">授权摘要 ${digest ? WB.copy(digest) : "未取得"}</div>` : ""}${info && !pending ? `<p>${info}</p>` : ""}</div><div class="row">${controls}</div></div>
 ${(s.gaps || []).map((g) => '<p class="bad">' + esc(g.reason) + "</p>").join("")}
 ${
   plan
     ? `<article><div class="tabs">${Object.entries({
         plan: "测试用例",
         counter: "反例验证",
         ...(a.length ? { observed: "检查与证据" } : {}),
         basis: "验收依据",
         ...(group.length > 1 && finished ? { rounds: "版本对比" } : {}),
       })
         .map(([k, v]) => `<button class="${tab === k ? "active" : ""}" data-tab="${k}">${v}</button>`)
         .join("")}</div>${details()}</article>`
     : ""
 }`;
  $(".steps").scrollLeft = left;
  $(".rounds").scrollLeft = roundScroll;
  for (const node of [$(".rounds [aria-current=step]"), $(".steps .k")?.parentElement]) {
    if (!node) continue;
    const track = node.parentElement;
    const delta = node.getBoundingClientRect().right - track.getBoundingClientRect().right;
    if (delta > 0) track.scrollLeft += delta;
  }
}
function inspectEvidence(b) {
  const buttons = [...document.querySelectorAll("#app [data-e]")];
  const i = buttons.indexOf(b);
  buttons.forEach((item) => item.setAttribute("aria-current", String(item === b)));
  const e = proof.evidence.find((x) => x.evidence_id === b.dataset.e);
  const v = s.actions.find((x) => x.action.id === e.action_id);
  const image =
    e.source_type !== "response" &&
    proof.evidence.find((x) => x.action_id === e.action_id && x.artifact_reference);
  const src = image ? base(s.id) + "/screens/" + encodeURIComponent(image.artifact_reference) : null;
  const step = s.input.catalog.operations.find((x) => x.action.id === e.action_id);
  const move = (d) => (buttons[i + d] ? () => inspectEvidence(buttons[i + d]) : null);
  WB.inspect(
    step?.label || e.action_id,
    `<small>${esc(e.timestamp)} · ${i + 1} / ${buttons.length}</small>
    ${WB.copy(e.evidence_id)}
    ${src ? `<a href="${src}" target="_blank" rel="noopener"><img src="${src}" alt="浏览器执行原图">打开原图 ↗</a>` : ""}
    <h3>执行回执</h3><pre>${esc(JSON.stringify(v?.observed_value ?? e, null, 2))}</pre>
    <details><summary>证据索引</summary><pre>${esc(JSON.stringify(e, null, 2))}</pre></details>`,
    move(-1),
    move(1),
    b,
  );
  b.closest("tr").scrollIntoView({ block: "nearest", inline: "nearest" });
}
$("#app").onclick = async (event) => {
  const b = event.target.closest("button");
  if (!b || busy || b.hasAttribute("data-copy-value")) return;
  if (!b.dataset.e) WB.close();
  busy = true;
  b.disabled = true;
  $("#notice").textContent = "";
  try {
    if (b.dataset.id) {
      all = false;
      tab = "plan";
      await watch(b.dataset.id);
    }
    if (b.dataset.tab) {
      const tabs = [...b.parentElement.querySelectorAll("[data-tab]")];
      const direction = tabs.indexOf(b) - tabs.findIndex((el) => el.dataset.tab === tab);
      if (!direction) return;
      tab = b.dataset.tab;
      render();
      const next = $("#app .tabs .active");
      next?.focus({ preventScroll: true });
      next?.scrollIntoView({ inline: "nearest", block: "nearest" });
      WB.reveal(next?.parentElement.nextElementSibling, Math.sign(direction));
    }
    if (b.id === "toggle") {
      all = !all;
      render();
    }
    if (b.id === "retry") await watch(group[group.length - 1].id);
    if (["start", "again", "fix"].includes(b.id)) await launch(b.id === "fix" ? 1 : 0);
    if (b.id === "approve") {
      await api(base(s.id) + "/approve", {
        digest: s.pending?.digest || s.digest,
        reviewer: "本机操作员",
        approved: true,
      });
      tab = "plan";
      await watch(s.id);
    }
    if (b.dataset.e) inspectEvidence(b);
  } catch (e) {
    issue(e);
  } finally {
    busy = false;
    b.disabled = false;
  }
};
(async () => {
  cfg = await api("/api/experience");
  const [ids, index] = location.hash.slice(1).split("/");
  if (!ids) return home();
  for (const id of ids.split(",")) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw Error("记录编号无效");
    const j = await api(base(id));
    if (!j.experience || (j.input.parent || null) !== (group[0]?.id || null)) throw Error("复验来源不匹配");
    group.push(j);
  }
  const initial = group[Number(index || 0)];
  if (!initial) throw Error("未找到对应的验收轮次");
  await watch(initial.id);
})().catch(issue);
