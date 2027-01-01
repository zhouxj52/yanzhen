"use strict";
const $ = (q) => document.querySelector(q),
  esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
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
  if (!r.ok)
    throw Error(
      Array.isArray(data.detail)
        ? "请输入有效的验收内容"
        : data.detail || "任务读取失败",
    );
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
const done = (j) =>
  ["completed", "blocked", "interrupted", "cancelled"].includes(j.status);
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
  ({ allow: "通过", reject: "未通过", hold: "暂缓" })[j.decision] ||
  states[j.status] ||
  "准备中";
const checks = (j) => (j.results || []).flatMap((r) => r.assertions);
const label = (id) =>
  esc(s.input.catalog.operations.find((x) => x.action.id === id)?.label || id);
const role = (id) => esc(cfg.roles[id] || id);
const fmt = (x) =>
  esc(
    x === ""
      ? "空值"
      : x === undefined
        ? "未取得"
        : typeof x === "string"
          ? x
          : JSON.stringify(x),
  );
const locationOf = (id) => {
  const p = s.plan.contracts.flatMap((c) => c.probes).find((p) => p.id === id);
  return (
    label(p?.after_action_id) +
    "　<small>" +
    esc(p?.locator?.value || p?.pointer || id) +
    "</small>"
  );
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
  $("#app").innerHTML =
    `<div class="intro"><h1>${esc(cfg.name)}</h1><p>双角色业务验收</p></div><div class="layout"><article class="pad"><h2>验收依据</h2><p id="requirements"></p><div class="line"></div><div class="row"><span>参与角色　${esc(Object.values(cfg.roles).join("、"))}</span><span class="dim">独立浏览器会话</span></div></article><article class="pad"><h2>新建验收</h2><div class="line"></div><label>${esc(cfg.label)}<input id="value" maxlength="64" value="${esc(cfg.default)}"></label><div class="row"><span>目标版本</span>${esc(cfg.versions[0])}</div><div class="line"></div>${act("start", "授权本地测试并生成用例", true)}<p>本次操作限本机隔离环境。写入前逐项确认。</p></article></div>`;
  const update = () =>
    ($("#requirements").textContent = cfg.requirement.replace(
      "$input",
      $("#value").value,
    ));
  $("#value").oninput = update;
  update();
}
async function launch(index) {
  const value = group.length ? group[0].input.value : $("#value").value;
  $("#notice").className = "k";
  $("#notice").textContent = "正在建立隔离工作区";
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
    history.replaceState(
      null,
      "",
      "#" + group.map((x) => x.id).join(",") + "/" + idx,
    );
    proof = null;
    if (done(s) && s.integrity && s.sha256) {
      const report = await api("/api/experience/" + id);
      if (n !== serial) return;
      proof = report;
      tab = "observed";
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
      "任务|目标|通过检查|失败检查|结论|标准摘要|记录",
      group.map((j, i) => {
        const a = checks(j);
        return `<tr class="${j.id === s.id ? "selected" : ""}"><td>${i === 0 ? "初验" : j.input.url === group[0].input.url ? "同版复现" : "修复复验"}</td><td>${esc(j.input.url)}</td><td>${a.filter((v) => v.verdict === "pass").length} / ${a.length}</td><td>${a.filter((v) => v.verdict === "fail").length}</td><td class="${j.decision === "allow" ? "ok" : "bad"}">${esc(decision(j))}</td><td><code>${esc(j.plan?.contract_digest?.slice(0, 14))}</code></td><td><button data-id="${j.id}">查看</button></td></tr>`;
      }),
    );
  if (tab === "observed") {
    const a = checks(s),
      failed = a.filter((x) => x.verdict !== "pass");
    const subset = all || !failed.length ? a : failed;
    return (
      `<div class="row compact"><h2>${failed.length && !all ? "未通过的检查" : "全部检查"}　${subset.length}</h2>${failed.length ? act("toggle", all ? "只看未通过" : "查看全部 " + a.length + " 项") : ""}</div>` +
      rows(
        "操作与取值位置|预期值|实测值|判定|原始记录",
        subset.map((x) => {
          const e = proof?.evidence.find((v) =>
            x.evidence_ids.includes(v.evidence_id),
          );
          const img =
            e &&
            e.source_type !== "response" &&
            proof.evidence.find(
              (v) => v.action_id === e.action_id && v.artifact_reference,
            );
          return `<tr><td>${locationOf(x.assertion_id)}</td><td>${fmt(x.expected)}</td><td>${fmt(x.actual)}</td><td class="${x.verdict === "pass" ? "ok" : "bad"}">${{ pass: "通过", fail: "失败", error: "异常" }[x.verdict] || "待核"}</td><td>${e ? `<button data-e="${e.evidence_id}">${img ? "截图" : "记录"} · ${e.evidence_id.slice(0, 8)}</button>` : "无记录"}</td></tr>`;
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
      `<div class="compact"><h2>模型提出的反例</h2><p>${s.plan.contracts.map((c) => esc(s.plan.scenarios[c.id].counterexample)).join(" ")}</p></div>` +
      rows(
        "检查位置|标准值|模型假设|实测值|验证结果",
        items.map((v) => {
          const x = s.results
              ?.find((r) => r.contract_id === v.case)
              ?.assertions.find((a) => a.assertion_id === v.check),
            exp = s.plan.contracts
              .find((c) => c.id === v.case)
              .postconditions.find((a) => a.id === v.check);
          return `<tr><td>${locationOf(v.check)}</td><td>${fmt(exp?.expected)}</td><td>${fmt(v.observed)}</td><td>${fmt(x?.actual)}</td><td class="${v.status === "已复现" ? "bad" : "dim"}">${esc(v.status)}</td></tr>`;
        }),
      )
    );
  }
  if (tab === "basis")
    return `<div class="pad"><h2>验收依据</h2><p>${esc(s.input.requirements)}</p><div class="line"></div><small>标准 SHA-256</small><br><code>${esc(s.plan.contract_digest)}</code><br><small>证据包 SHA-256</small><br><code>${esc(s.sha256 || "等待归档")}</code></div>`;
  const actions = s.plan.contracts.flatMap(
    (c) => s.plan.scenarios[c.id].actions,
  );
  return (
    `<div class="compact"><div class="row"><h2>${esc(s.plan.contracts.map((c) => c.title).join(" · "))}</h2><small>${actions.length} 个操作　${s.plan.contracts.reduce((n, c) => n + c.postconditions.length, 0)} 项检查</small></div></div>` +
    rows(
      "顺序|角色|业务操作|执行方式|记录",
      actions.map((a, i) => {
        const executed = s.actions?.find((j) => j.action.id === a.id);
        return `<tr><td>${String(i + 1).padStart(2, "0")}</td><td>${role(a.actor)}</td><td>${label(a.id)}</td><td>${esc(a.kind)}</td><td>${executed ? (executed.ok ? "已执行" : "执行异常") : s.pending?.action.id === a.id ? "待授权" : "待执行"}</td></tr>`;
      }),
    )
  );
}
function render() {
  const plan = s.plan?.contracts?.length > 0,
    review = s.status === "review",
    pending = s.pending?.action;
  const finished = done(s),
    current = group.indexOf(s) === group.length - 1;
  const a = checks(s),
    pass = a.filter((x) => x.verdict === "pass").length;
  const info = pending
    ? label(pending.id) +
      (pending.value
        ? "　" + esc(pending.value.form?.label || pending.value)
        : "")
    : review
      ? "确认后按当前标准执行，复验将沿用同一份用例。"
      : finished
        ? s.integrity
          ? "证据校验通过　" +
            (proof?.evidence.length || 0) +
            " 条记录　" +
            pass +
            " / " +
            a.length +
            " 项检查通过"
          : "证据不完整"
        : s.plan
          ? "正在按已确认的用例执行"
          : "本机模型正在读取验收依据和可用操作。";
  const heading = pending
    ? "待授权写入"
    : review
      ? "用例待确认"
      : finished
        ? "验收" + esc(decision(s))
        : "正在执行";
  const controls =
    pending || review
      ? act("approve", pending ? "授权本次操作" : "确认用例并执行", true)
      : finished && proof && current
        ? act("again", "同版复现") + act("fix", "修复版复验", true)
        : "";
  $("#app").innerHTML =
    `<div class="row"><h1>${esc(s.input.value)}</h1><div class="row"><code>${s.id.slice(0, 12)}</code>${s.sha256 ? `<a class="btn" href="${base(s.id)}/archive">下载证据包</a>` : ""}${finished ? '<a href="/experience">新建验收</a>' : ""}</div></div>
 <div class="steps">${s.stages.map((v) => `<div><b>${esc(labels[v.name] || v.name)}</b><small class="${{ completed: "ok", failed: "bad", running: "k" }[v.status] || ""}">${states[v.status] || "等待"}　${typeof v.duration_ms === "number" ? (v.duration_ms / 1000).toFixed(2) + " s" : ""}</small></div>`).join("")}</div>
 <div class="banner row"><div><h2>${heading}</h2><p>${info}</p></div><div class="row">${controls}</div></div>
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
         .map(
           ([k, v]) =>
             `<button class="${tab === k ? "active" : ""}" data-tab="${k}">${v}</button>`,
         )
         .join(
           "",
         )}<small>${s.input.parent ? "沿用初验标准" : "openJiuwen · " + (s.model?.actual_model_requests || 0) + " 次模型调用"}</small></div>${details()}</article>`
     : ""
 }`;
}
$("#app").onclick = async (event) => {
  const b = event.target.closest("button");
  if (!b || busy) return;
  busy = true;
  b.disabled = true;
  $("#notice").textContent = "";
  try {
    if (b.dataset.id) await watch(b.dataset.id);
    if (b.dataset.tab) {
      tab = b.dataset.tab;
      render();
    }
    if (b.id === "toggle") {
      all = !all;
      render();
    }
    if (b.id === "retry") await watch(group[group.length - 1].id);
    if (["start", "again", "fix"].includes(b.id))
      await launch(b.id === "fix" ? 1 : 0);
    if (b.id === "approve") {
      await api(base(s.id) + "/approve", {
        digest: s.pending?.digest || s.digest,
        reviewer: "本机操作员",
        approved: true,
      });
      tab = "plan";
      await watch(s.id);
    }
    if (b.dataset.e) {
      const e = proof.evidence.find((x) => x.evidence_id === b.dataset.e);
      const image =
        e.source_type !== "response" &&
        proof.evidence.find(
          (x) => x.action_id === e.action_id && x.artifact_reference,
        );
      const d = $("dialog"),
        v = s.actions.find((a) => a.action.id === e.action_id);
      d.innerHTML =
        act("close", "关闭") +
        `<p>${label(e.action_id)}　${esc(e.timestamp)}</p><code>${esc(e.evidence_id)}</code>` +
        (image
          ? `<img src="${base(s.id)}/screens/${encodeURIComponent(image.artifact_reference)}" alt="浏览器执行原图">`
          : `<pre class="wrap">${esc(JSON.stringify(v?.observed_value, null, 2))}</pre>`);
      $("#close").onclick = () => d.close();
      d.showModal();
    }
  } catch (e) {
    issue(e);
  } finally {
    busy = false;
    b.disabled = false;
  }
};
(async () => {
  cfg = await api("/api/experience");
  $("#model").textContent = "本地模型　" + cfg.model;
  const [ids, index] = location.hash.slice(1).split("/");
  if (!ids) return home();
  for (const id of ids.split(",")) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw Error("记录编号无效");
    const j = await api(base(id));
    if (!j.experience || (j.input.parent || null) !== (group[0]?.id || null))
      throw Error("复验来源不匹配");
    group.push(j);
  }
  await watch(group[Number(index)].id);
})().catch(issue);
