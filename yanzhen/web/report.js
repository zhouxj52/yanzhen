// The interactive report reads the same frozen records as the standalone viewer.
globalThis.ReportUI = (() => {
  const params = () => new URLSearchParams(location.search);
  const root = () => document.getElementById("root");
  const one = (selector) => root().querySelector(selector);
  const time = (t) => (t ? new Date(t).toLocaleTimeString("zh-CN", { hour12: false }) : "");
  const shortValue = (v) => {
    const text = show(v);
    return text.length > 64 ? text.slice(0, 61) + "…" : text;
  };
  const outcome = (v) => statusNames[v] || v || "未记录";
  const icon = (key) =>
    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${
      {
        done: "M5 12l4 4L19 6",
        cross: "M6 6l12 12M18 6L6 18",
        dash: "M6 12h12",
        alert: "M12 6v7m0 4v.2",
        clock: "M12 6v6l4 2",
        right: "M9 6l6 6-6 6",
        left: "M15 6l-6 6 6 6",
        screen: "M3 4h18v13H3zM12 17v3m-4 0h8",
        api: "M7 6l-5 6 5 6m10-12 5 6-5 6m-3-15-4 18",
        arrow: "M4 12h16m-6-6 6 6-6 6",
        zoom: "M4 10V4h6m4 0h6v6m0 4v6h-6m-4 0H4v-6",
        copy: "M8 8h12v13H8zM4 16V3h11",
        close: "M5 5l14 14M19 5 5 19",
      }[key]
    }"/></svg>`;
  const badge = (text, tone) => `<span class="rp-badge ${tone}">${esc(text)}</span>`;
  const tone = (value) =>
    ({
      completed: "good",
      pass: "good",
      allow: "good",
      reject: "bad",
      failed: "bad",
      fail: "bad",
      running: "active",
      review: "warn",
      blocked: "warn",
      interrupted: "warn",
      inconclusive: "warn",
    })[value] || "idle";
  const jump = (dest, text, index = "") =>
    `<button class="rp-link" data-dest="${dest}" data-index="${index}">${esc(text)} ${icon("arrow")}</button>`;
  const detailLink = (key, text) =>
    `<button class="rp-link" data-detail="${esc(key)}">${esc(text)} ${icon("right")}</button>`;
  const fold = (name, html) => `<details class="rp-fold"><summary>${esc(name)}</summary>${html}</details>`;

  function header(s, title, info) {
    const root = (e) => e.family || e.parent || e.id;
    const family = root(entries.find((e) => e.id === s.id) || { id: s.id, parent: s.input.parent });
    const related = entries
      .filter((e) => root(e) === family)
      .sort((a, b) => a.created.localeCompare(b.created));
    const initial = related.find((e) => e.id === family);
    const versionName = (e, i) =>
      WB.continuationLabel(e.continuation) ||
      (!e.parent
        ? "初验"
        : s.experience && initial?.url && e.url
          ? e.url === initial.url
            ? "同版复现"
            : "修复版复验"
          : "复验 " + i);
    const versions =
      related.length > 1 && related.some((e) => e.id === s.id)
        ? `<select aria-label="切换验收记录" id="rp-version">${related
            .map(
              (e, i) =>
                `<option value="${esc(e.id)}" ${s.id === e.id ? "selected" : ""}>${versionName(e, i)} · ${esc(time(e.created))}</option>`,
            )
            .join("")}</select>`
        : "";
    const gated = ["blocked", "completed"].includes(s.status);
    const decision = gated ? s.project_decision || s.decision : s.status;
    const unverified = gated && evidencePending(s);
    const elapsed = s.finished && Date.parse(s.finished) - Date.parse(s.created);
    const origin = s.plan?.project?.provenance;
    const meta = [
      s.experience ? "双角色交接" : s.automation ? "仓库验收" : "交付验收",
      origin?.commit?.slice(0, 10),
      dates(s.created),
      elapsed >= 0 && elapsed != null && "总耗时 " + seconds(elapsed),
    ].filter(Boolean);
    return `<header class="rp-head">
      <div class="split"><div class="rp-line"><a href="/#records">验收记录</a>${icon("right")}${esc(meta.join("　·　"))}</div>
        <div class="rp-tools">${versions}${info.buttons}</div></div>
      <div class="rp-title"><h1>${esc((s.experience && s.input.value) || title)}</h1>
        ${unverified ? badge("待核验证据", "warn") : badge((gated && s.project_decision ? "项目" : "") + (gateNames[decision] || outcome(decision)), tone(decision))}
        ${gated && !unverified && s.project_decision ? badge("已执行范围 · " + (gateNames[s.decision] || "待定"), tone(s.decision)) : ""}
        <button class="rp-more" aria-expanded="false" aria-controls="rp-meta">任务与门禁 ${icon("right")}</button>
      </div>
      <div id="rp-meta" hidden>${info.gates}<div>${info.meta}${row("任务编号", s.id)}${row("openJiuwen", s.sdk_version)}</div></div>
    </header>`;
  }

  // IDs are scoped to a contract. An HTTP observation must never inherit a neighbouring screenshot.
  function indexReport(s, checks) {
    const labels = new Map(s.input.catalog?.operations?.map((o) => [o.action.id, o.label]));
    const key = (contract, id) => JSON.stringify([contract, id]);
    const names = (a) => {
      if (!a) return "";
      const title = labels.get(a.id) || action(a);
      const role = s.experience?.roles?.[a.actor];
      return role && !title.includes(role) ? role + " · " + title : title;
    };
    const operations = (s.actions || []).map((t, i) => ({ t, i, name: names(t.action), matches: [] }));
    const byAction = new Map(operations.map((op) => [key(op.t.contract_id, op.t.action.id), op]));
    const rows = checks.map((c, i) => {
      const x = observed(c),
        id = x.a?.action_id;
      const step = id && c.steps?.find((t) => t.action.id === id);
      const candidate = id && byAction.get(key(c.contract_id, id));
      const op =
        step?.evidence_id && step.evidence_id !== candidate?.t.evidence_id
          ? operations.find(
              (item) => item.t.contract_id === c.contract_id && item.t.evidence_id === step.evidence_id,
            )
          : candidate;
      const a = step?.action || op?.t.action;
      const source = x.probe?.source_type || x.a?.source_type || "";
      const api = a?.kind === "http_request" || /^(http_|response)/.test(source);
      const field =
        x.probe?.pointer ||
        x.probe?.locator?.value ||
        (source === "http_status" ? "HTTP 状态" : c.predicate_id);
      const r = { c, i, x, step, op, api, field, name: op?.name || names(a) || c.title || x.title };
      op?.matches.push(r);
      return r;
    });
    return { s, operations, rows, failed: rows.filter((r) => r.c.verdict === "fail") };
  }

  function planView(s) {
    if (!s.plan) return "";
    const cases = (s.plan.contracts || [])
      .map((c) => {
        const scenario = s.plan.scenarios?.[c.id];
        const steps = scenario?.actions || s.plan.actions || [];
        return `<article class="rp-case"><h3>${esc(c.title)}</h3>
        ${scenario?.counterexample ? `<p><b>反例</b>　${esc(scenario.counterexample)}</p>` : ""}
        ${steps.length ? fold("计划步骤　" + steps.length, "<ol>" + steps.map((a) => `<li>${esc(s.input.catalog?.operations?.find((o) => o.action.id === a.id)?.label || action(a))}</li>`).join("") + "</ol>") : ""}
        ${(c.assumptions || []).map((a) => `<small>推断　${esc(a)}</small>`).join("")}</article>`;
      })
      .join("");
    const probes = s.plan.automation?.harness?.cases || [];
    const planned = probes.map(c => fold(c.title,
        `<p>${esc(c.source.path)} · 第 ${esc(c.source.line)} 行</p><p>${esc(c.source.quote)}</p>` +
        `<p>预期　${esc(c.expected ?? "仅观察实际行为")}</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(c.program)}</pre>`)).join("");
    return cases + planned + detailLink("plan", "查看完整方案");
  }

  function pipeline(ctx, info) {
    const { s, operations, failed, rows } = ctx;
    const order = s.execution_order || s.plan?.execution_order || Object.keys(stages);
    const sdk = s.plan?.automation?.harness;
    // On automatic SDK jobs, design happens during intake. The design node
    // checks and freezes the existing cases. Use the actual stage timings.
    const names = sdk ? {...stages, intake:"接入与探索", design:"核对方案", business:"用例执行"} : stages;
    const list = order.map((name) => {
      let step = s.stages.find((t) => t.name === name);
      if (name === "native" && s.native_start) {
        const started = s.native_start.started, finished = s.native_finished;
        const delta = Date.parse(finished) - Date.parse(started);
        const failed = s.native.some(n => n.report?.metrics?.["tests.failed"] > 0);
        const incomplete = s.native.some(n => n.state !== "completed" || !n.report?.complete);
        const status = finished ? (failed ? "failed" : incomplete ? "blocked" : "completed") :
          (s.status === "running" || s.status === "review" ? "running" : "interrupted");
        step = {...step, status, started, finished, duration_ms: Number.isFinite(delta) && delta >= 0 ? delta : null};
      }
      const status = name === "confirm" && s.status === "review" ? "review" : step?.status || "waiting";
      const text =
        sdk && status === "blocked" && name === "intake" && s.harness?.attempts?.some(a=>a.state==="ready") ? "探索有缺口" :
        sdk && status === "blocked" && name === "design" && sdk.cases?.length ? "范围待确认" :
        sdk && status === "blocked" && name === "business" && s.harness?.trials?.length ? "需复核" :
        sdk && status === "blocked" && name === "gate" ? "未放行" :
        name === "gate" && status === "failed" && s.decision === "reject" ? "已拦截" : outcome(status);
      return { name, step, status, text };
    });
    const selected =
      list.find((t) => t.name === params().get("stage")) ||
      list.find((t) => ["review", "running"].includes(t.status)) ||
      list.find((t) => ["failed", "blocked", "interrupted"].includes(t.status)) ||
      list.find((t) => t.name === "business" && (operations.length || rows.length)) ||
      list
        .slice()
        .reverse()
        .find((t) => t.status !== "waiting") ||
      list[0];
    if (!selected) return operationsList(ctx);
    const nodes = list
      .map(({ name, status, text, step }) => {
        const mark =
          { completed: "done", skipped: "dash", failed: "cross", running: "clock", waiting: "clock" }[
            status
          ] || "alert";
        return `<button class="rp-stage ${tone(status)}" data-stage="${esc(name)}" aria-pressed="${name === selected.name}">
        <span class="rp-node">${icon(mark)}</span><b>${esc(names[name] || name)}</b>
        <small>${esc(text)}${step?.duration_ms != null ? " · " + seconds(step.duration_ms) : ""}</small></button>`;
      })
      .join("");
    const { name, step, status, text } = selected;
    const count = rows.filter((r) => r.c.verdict === "pass").length;
    const hint = {
      business: sdk ? `文档计划 ${sdk.cases?.length || 0} 项　实际探测 ${(s.harness?.trials||[]).filter(t=>t.finished).length} 次` : [
        operations.length + " 步操作",
        count + " 项通过",
        failed.length + " 项不符",
        rows.length - count - failed.length ? rows.length - count - failed.length + " 项待核对" : "",
      ]
        .filter(Boolean)
        .join("　"),
      intake: s.input.repository || s.input.url,
      design: sdk ? (sdk.cases?.length || 0)+" 条文档用例" : s.plan ? (s.plan.contracts?.length || 0) + " 条业务用例" : "等待用例方案",
      confirm: s.approval ? "审批记录已保存" : "",
      native: s.native.length ? s.native.length + " 项构建与自测" : "",
      verify: s.journeys ? journeyReviewText(s) : s.integrity ? "执行原件已核验" : "原件完整性待核对",
      gate: info.breakdown.summary,
    }[name];
    ctx.activeStage = name;
    const activity = status === "skipped" ? "本次未选用此阶段" : status === "waiting" ? "尚未开始" : hint;
    const extra =
      status === "waiting" || status === "skipped"
        ? ""
        : name === "intake"
          ? fold("项目与环境信息", info.meta)
          : name === "business"
            ? sdk ? jump("evidence", "查看文档原文、用例和观测值") : operationsList(ctx)
            : name === "native"
              ? nativeReport(s)
              : name === "gate"
                ? info.gates
                : name === "verify"
                  ? `<p>执行证据　${s.proof_count ?? "未统计"}　·　已核验需求　${esc(confirmedRequirementCount(s))}</p>` +
                    jump("evidence", "查看证据原件")
                  : name === "design"
                    ? planView(s)
                    : name === "confirm" && s.approval
                      ? `<p>${s.approval.approved ? "已批准" : "未批准"}　${esc(s.approval.reviewer)}　${esc(time(s.approval.confirmed_at))}</p>` +
                        detailLink("plan", "查看审批内容")
                      : "";
    return `<div class="pipe rp-pipe" aria-label="验收阶段">${nodes}</div>
      <section class="rp-section" data-pane="${esc(name)}">
        <div class="split rp-section-title"><div class="rp-line"><h2>${esc(names[name] || name)}</h2>${badge(text, tone(status))}<span>${esc(activity || "")}</span></div>
        <div class="rp-line">${esc([time(step?.started), time(step?.finished)].filter(Boolean).join(" – "))} ${detailLink("step:" + name, "阶段记录")}</div></div>
        ${extra}
      </section>`;
  }

  function operationsList({ operations }) {
    if (!operations.length) return "";
    const focusId = params().get("check");
    return `<div class="rp-ops">${operations
      .map(({ t, i, name, matches }) => {
        const bad = matches.filter((r) => r.c.verdict === "fail");
        const targeted = matches.some((r) => r.c.id === focusId);
        const http = t.action.kind === "http_request";
        const status = http && t.observed_value?.status;
        return `<div class="rp-op ${bad.length ? "rp-flag" : ""}" ${targeted ? `data-target` : ""}>
        <button data-detail="action:${i}">
          <span class="rp-num">${String(i + 1).padStart(2, "0")}</span>${icon(http ? "api" : "screen")}
          <span class="rp-operation">${esc(name)}${t.error ? `<small>${esc(t.error)}</small>` : ""}</span>
          <span class="rp-executed ${t.ok ? "" : "bad"}">${icon(t.ok ? "done" : "cross")}${t.ok ? (status ? "HTTP " + esc(status) : "执行成功") : "执行异常"}</span>
          <time>${seconds(t.duration_ms)}</time>${icon("right")}
        </button>
        ${bad.length ? jump("findings", bad.length + " 项不符", bad[0].i) : matches.length ? jump("evidence", matches.length + " 项检查", matches[0].i) : ""}
      </div>`;
      })
      .join("")}</div>`;
  }

  const operatorText = (c) =>
    ({ eq: "", number_eq: "", ne: "不等于", gte: "至少", lte: "至多", contains: "包含" })[c.operator] ??
    c.operator;
  const valueText = (r, v) =>
    r.x.a?.source_type === "dom_visible" && typeof v === "boolean" ? (v ? "可见" : "不可见") : show(v);
  function comparison({ c, x }) {
    const op = operatorText(c);
    return `<div class="rp-diff">
      <div><small>${x.b ? "对照观测" : esc(criterionSource(c)) + " · 预期"} ${esc(op)}</small><strong>${esc(valueText({ x }, x.left))}</strong></div>
      <div class="${tone(c.verdict)}"><small>${esc(x.title)} · 实际</small><strong>${esc(valueText({ x }, x.right))}</strong></div>
    </div>`;
  }
  function artifact(s, r) {
    const { x, step, op, api, name } = r;
    const file = step?.artifact;
    const t = op?.t;
    const preview =
      !api && file
        ? `<button class="rp-shot" data-zoom aria-label="放大操作截图"><img alt="${esc(name)} · 操作后截图" src="/api/fusion/jobs/${esc(s.id)}/screens/${encodeURIComponent(file)}"><span>${icon("zoom")} 放大</span></button>`
        : api && t?.observed_value != null
          ? `<div class="rp-json">${raw(t.observed_value)}</div>`
          : `<p>${x.a ? "本项保留了观测数据，未关联独立画面或响应。" : "未取得本项观测原件。"}</p>`;
    return `<div class="rp-source"><div class="split"><b>${api ? "接口响应" : "页面观测"}</b>
      <span>${esc([time(t?.timestamp), t && seconds(t.duration_ms)].filter(Boolean).join("　"))}</span>
      ${op ? detailLink("action:" + op.i, "操作记录") : ""}</div>
      ${preview}
      ${x.a?.id ? `<div class="rp-id">观测编号 <code>${esc(x.a.id)}</code><button aria-label="复制观测编号" data-copy-value="${esc(x.a.id)}">${icon("copy")}</button></div>` : ""}
      ${x.a ? fold("观测原文", raw(x.a) + (x.b ? raw(x.b) : "")) : ""}</div>`;
  }
  function workbench(ctx, proof) {
    const { s, rows, failed } = ctx;
    if (!rows.length || (!proof && !failed.length)) return "";
    const onlyFailed = !proof || (failed.length && params().get("filter") === "fail");
    const list = onlyFailed ? failed : rows;
    const id = params().get("check");
    const chosen = list.find((r) => r.c.id === id) || failed[0] || list[0];
    const pos = list.indexOf(chosen);
    const { c, x, op, i, name, field } = chosen;
    const finding = s.findings?.find((f) => f.id === c.contract_id);
    const cases = new Set(list.map((r) => r.c.contract_id));
    const title = s.results?.find((result) => result.contract_id === c.contract_id)?.title || c.title;
    const state =
      finding?.status === "confirmed"
        ? badge("已确认", "bad")
        : finding?.status === "review"
          ? badge("待复核", "warn")
          : badge("检查不符", "bad");
    const listHead = proof
      ? `<div class="rp-filter">
      <button data-filter="all" aria-pressed="${!onlyFailed}">全部 ${rows.length}</button>
      <button data-filter="fail" aria-pressed="${!!onlyFailed}" ${failed.length ? "" : "disabled"}>不符 ${failed.length}</button></div>`
      : `<b>${cases.size} 条用例　·　${list.length} 项不符</b>`;
    const button = (
      r,
    ) => `<button class="rp-choice" data-choice="${r.i}" aria-current="${chosen === r}" aria-label="${esc([r.name, r.field, outcome(r.c.verdict)].join(" · "))}">
      <span class="rp-symbol ${tone(r.c.verdict)}">${icon(r.api ? "api" : "screen")}</span>
      <span><b>${esc(r.name)}</b><small>${esc(r.field)}　<span class="${tone(r.c.verdict)}">${esc(shortValue(valueText(r, r.x.right)))}</span></small></span>
      ${icon("right")}</button>`;
    const pager = (delta, label) =>
      `<button aria-label="${label}" ${list[pos + delta] ? `data-choice="${list[pos + delta].i}"` : "disabled"}>${icon(delta === 1 ? "right" : "left")}</button>`;
    const before = op && ctx.operations[op.i - 1];
    const context =
      before && before.t.contract_id === c.contract_id
        ? `<div class="rp-before">上一步 ${detailLink("action:" + before.i, before.name)}</div>`
        : "";
    // Show independently recorded observations in order. Matching a field alone
    // does not establish the root cause or the identity of two records.
    const prior =
      before &&
      before.t.contract_id === c.contract_id &&
      before.matches.find(
        (r) =>
          r.field === field && r.x.a?.ok && r.x.a?.source_type === x.a?.source_type && r.c.verdict === "pass",
      );
    const priorLine = prior
      ? `<div class="rp-prior">第 ${before.i + 1} 步的同名字段 <code>${esc(field)}</code>　<strong>${esc(shortValue(valueText(prior, prior.x.right)))}</strong>${jump("evidence", "查看该步证据", prior.i)}</div>`
      : "";
    const quote = `<div class="rp-quote"><h3>${esc(criterionSource(c))}</h3><p>${esc(c.quote || "未记录原文")}</p></div>`;
    const def = `<div class="rp-line">${proof ? badge(outcome(c.verdict), tone(c.verdict)) : state}
      ${op ? `第 ${op.i + 1} 步　·　` : ""}${esc(x.title)} <code>${esc(field)}</code></div>`;
    return `<section class="rp-board">
      <div class="rp-master">
        <div class="rp-bar">${listHead}</div>
        <div class="rp-choices" aria-label="${proof ? "检查观测" : "不符检查"}">
        ${list.map((r, j) => (cases.size > 1 && list[j - 1]?.c.contract_id !== r.c.contract_id ? `<small class="rp-group">${esc(r.c.title || r.c.contract_id)}</small>` : "") + button(r)).join("")}</div>
      </div>
      <article class="rp-reading">
        <div class="rp-bar"><div class="rp-pager">${pager(-1, "上一项")}<span>${pos + 1} / ${list.length}</span>${pager(1, "下一项")}</div>
          ${!proof ? jump("evidence", "查看对应证据", i) : c.verdict === "fail" ? jump("findings", "查看差异详情", i) : detailLink("check:" + i, "查看检查记录")}
        </div>
        <div class="rp-focus">${def}<h2>${esc(name)}</h2>
          ${comparison(chosen)}
          ${op ? `<div class="rp-related">${context}${jump("flow", "定位到第 " + (op.i + 1) + " 步", i)}</div>` : ""}
          ${proof ? artifact(s, chosen) : priorLine}
          ${c.verification_note ? `<p>${esc(c.verification_note)}</p>` : ""}
          ${proof ? fold(criterionSource(c), `<p>${esc(c.quote || "未记录原文")}</p>`) : quote}
          <div class="rp-footer">${detailLink("check:" + i, "完整检查记录")}${detailLink("plan", "验收方案")}</div>
          ${title && title !== name ? `<small>所属用例　${esc(title)}</small>` : ""}
        </div>
      </article>
    </section>`;
  }


  // A rule can match its input while the model is still reviewing the evidence.
  // Only the task verdict is an acceptance result. Counterfactuals live separately.
  const taskLabels = {
    pending: "待执行", running: "执行中", review: "待复核", blocked: "未验证",
    pass: "分项相符", fail: "差异待核", interrupted: "已中断，结果未知", skipped: "未执行",
  };
  const ruleLabels = { pass: "相符", fail: "不符", blocked: "证据不足", review: "待复核" };
  const actionLabels = { plan: "设计用例", review: "复核结果", repair: "修正用例" };
  const operatorNames = {
    eq: "等于", ne: "不等于", gt: "大于", lt: "小于", gte: "至少", lte: "至多",
    contains: "包含", not_contains: "不含", has_key: "含有键", lacks_key: "不含键", length: "长度等于", prefix: "前缀为", raises: "应抛出", once: "仅出现一次",
  };
  const controlNames = {
    duplicate: "重复条目", expected_exception: "符合约定的异常", wrong_exception: "异常类型不符", returned: "操作未拒绝", missing_evidence: "移除操作记录",
    negative: "错误值", positive: "正确值", equivalent: "等价表示", co_error: "同时出错", body_only: "仅正文出现",
  };
  function journeysReviewed(s) {
    const recorded = s.journeys?.summary;
    const replay = s.acceptance?.journeys?.summary;
    return Boolean(recorded && replay && recorded.total === s.journeys.tasks?.length &&
      Object.keys(recorded).length === Object.keys(replay).length &&
      Object.entries(recorded).every(([k, value]) => replay[k] === value));
  }
  function journeyReviewText(s) {
    return journeysReviewed(s) ? "平台已复算业务结果" : "业务结果待复算";
  }
  function evidencePending(s) {
    return !s.sha256 || s.interruption || (s.journeys ? !journeysReviewed(s) : !s.integrity);
  }
  function taskStatus(t, reviewed) {
    if (t.contract && t.attempts?.length) {
      const latest = t.attempts.at(-1);
      if (t.verdict === "blocked") return "blocked";
      return reviewed && !t.duplicate && ["pass", "fail"].includes(t.verdict) &&
        latest.verdict === t.verdict && latest.evaluation?.evaluation?.controls_ok === true &&
        latest.review?.answer?.supported === true ? t.verdict : "review";
    }
    if (!t.verdict && Object.hasOwn(actionLabels, t.status)) return "running";
    if (["pending", "running", "review", "blocked"].includes(t.status)) return t.status;
    if (t.verdict === "pass" && !reviewed) return "review";
    if (["pass", "fail"].includes(t.verdict)) {
      const last = t.attempts?.at(-1);
      return t.status === "finished" && t.review?.action === "accept" && typeof t.review.reason === "string" && t.review.reason.trim() &&
        last?.verdict === t.verdict && last.evaluation?.verdict === t.verdict && last.evaluation.controls_ok === true
        ? t.verdict : "review";
    }
    return t.verdict === "blocked" || t.gap ? "blocked" : "review";
  }
  function taskIndex(s) {
    const records = s.journeys?.tasks || [];
    const groups = { all: [], gaps: [], pending: [], fail: [], pass: [] };
    const reviewed = journeysReviewed(s);
    const stopped = s.interruption || ["interrupted", "cancelled", "failed"].includes(s.status);
    records.forEach((task, i) => {
      let status = taskStatus(task, reviewed);
      if (stopped && status === "running") status = "interrupted";
      if ((stopped || s.journeys?.pause) && status === "pending") status = "skipped";
      const group = ["review", "blocked", "interrupted", "skipped"].includes(status) ? "gaps" : status === "running" ? "pending" : status;
      const rec = { task, i, status };
      groups.all.push(rec);
      groups[group].push(rec);
    });
    return groups;
  }
  function taskShortcut(s, filter = "all") {
    if (!s.journeys) return "";
    const g = taskIndex(s);
    if (filter === "fail" && !g.fail.length) return "";
    const text = filter === "fail" ? `${g.fail.length} 项业务差异待核` :
      [`业务目标 ${g.all.length} 项`, g.pass.length && `${g.pass.length} 项相符`,
        g.fail.length && `${g.fail.length} 项差异待核`, g.gaps.length && `${g.gaps.length} 项未核实`,
        g.pending.length && `${g.pending.length} 项进行中或待执行`].filter(Boolean).join("　·　");
    return `<div class="rp-caption"><strong>${esc(text)}</strong><button class="rp-link" data-open-tasks="${filter}">查看业务验收 ${icon("arrow")}</button></div>`;
  }

  const taskValue = (v) => v === undefined ? "未采集" : JSON.stringify(v);
  function taskRule(r, refs, basis) {
    const rule = r.rule || {};
    const field = [rule.left, rule.field].filter(Boolean).join(".");
    const expected = Object.hasOwn(r, "expected") ? r.expected : rule.expected;
    const op = operatorNames[rule.op] || rule.op || "";
    const controls = r.controls || [];
    const source = refs.get(rule.line);
    const criterion = [field, op, rule.right || shortValue(taskValue(expected))].join(" ");
    const actual = r.verdict === "blocked" && r.actual == null ? "未核实" : taskValue(r.actual);
    return `<details class="rp-checkline">
      <summary><span>${esc(criterion)}<small>实测　${esc(shortValue(actual))}</small></span><span class="${tone(r.verdict)}">${esc(ruleLabels[r.verdict] || "未判断")}</span></summary>
      <div class="rp-diff">
        <div><small>${rule.right ? "对照读数 · " + esc(rule.right) : "预期"}</small><strong>${esc(taskValue(expected))}</strong></div>
        <div class="${tone(r.verdict)}"><small>实际 · ${esc(field)}</small><strong>${esc(actual)}</strong></div>
      </div>
      ${r.reason ? `<p>${esc(r.reason)}</p>` : ""}
      ${source ? `<div class="rp-ref"><small>${esc(source.path)}　·　第 ${esc(source.line)} 行</small>${esc(source.quote)}</div>` : ""}
      ${basis?.why && basis.left === rule.left && basis.line === rule.line && typeof basis.quote === "string" && source?.quote?.includes(basis.quote) ? `<p>判定依据　${esc(basis.why)}</p>` : ""}
      ${controls.length ? `<h4>反例与对照 · 证据副本</h4>
        ${controls.map(c => `<div class="rp-control"><span>${esc(controlNames[c.kind] || c.kind)}</span>
        <span>${esc(taskValue(c.actual))}</span><span class="${c.ok ? "good" : "warn"}">${c.ok ? "已正确判为" + esc(ruleLabels[c.verdict]) : "需复查"}</span></div>`).join("")}` : ""}
      ${fold("判断记录", raw(r))}
    </details>`;
  }

  function taskAttempt(a, support) {
    const spec = a.spec || {}, observed = a.observed || {};
    const sources = spec.sources || [], checks = a.evaluation?.rows || [];
    // A rule references the packet's source index, not a physical document line.
    // bind() keeps only the first occurrence of each reference, in check order.
    const indexes = [...new Set((spec.checks || []).map(rule => rule.line))];
    const refs = new Map(indexes.map((n, i) => [n, sources[i]]));
    const journal = observed.journal;
    const controls = checks.flatMap(r => r.controls || []);
    const rejection = observed.operation_error && checks.some(c => c.rule?.op === "raises");
    const clues = a.reasons?.length ? a.reasons : rejection ? [] : [observed.error, observed.detail].filter(Boolean);
    return `${clues.length ? `<p class="rp-issue">${esc([...new Set(clues)].join("　·　"))}</p>` : ""}
      ${checks.length ? `<section class="rp-criteria"><div class="rp-caption"><h3>判断与实测</h3><span>${checks.length} 条检查${controls.length ? `　·　${controls.filter(c => c.ok).length} / ${controls.length} 个对照判定正确` : ""}</span></div>
        ${checks.map((r, i) => taskRule(r, refs, support?.[i])).join("")}</section>` :
        spec.checks?.length ? fold("计划检查　" + spec.checks.length, raw(spec.checks)) : ""}
      ${sources.length ? fold("验收依据　" + sources.length, sources.map(ref =>
        `<div class="rp-ref"><small>${esc(ref.path)}　·　第 ${esc(ref.line)} 行</small>${esc(ref.quote)}</div>`).join("")) : ""}
      ${rejection ? `<div class="rp-ref"><small>项目抛出异常　${esc(observed.operation_error.type)}</small>${esc(observed.operation_error.file)} · 第 ${esc(observed.operation_error.raised)} 行　${esc(observed.operation_error.function)}</div>` : ""}
      ${observed.usage_shape ? fold("返回对象的字段结构", raw(observed.usage_shape)) : ""}
      ${spec.program ? fold("用例程序", `<pre>${esc(spec.program)}</pre>`) : ""}
      ${journal?.events?.length ? fold("操作轨迹　" + journal.events.length + (journal.complete === false ? "（部分）" : ""),
        `<ol class="rp-events">${journal.events.map(e => `<li><small>第 ${esc(e.line)} 行　${esc(e.kind)}</small><code>${esc(e.function || e.text || "")}</code></li>`).join("")}</ol>`) : ""}
      ${fold("执行原件", (a.receipt ? `<div class="rp-id">回执 ${technical(a.receipt)}</div>` : "") + raw(a))}
    `;
  }

  function taskTitle(t, i) {
    return t.dispatch?.spec?.title || t.attempts?.at(-1)?.spec?.title || t.proposed?.title || t.title || t.focus || t.topic || "业务目标 " + (i + 1);
  }
  function nativeTask(t, status, state) {
    const contract = t.contract;
    const ref = state.journeys.packets.flatMap(p => p.sources)[contract.ref - 1];
    const attempts = t.attempts.map((a, n) => {
      const step = state.harness?.steps?.[t.turns[n]];
      const view = { ...a, spec: {program: a.program, sources: ref ? [ref] : [],
        checks: [{line: 1}]}, evaluation: a.evaluation?.evaluation };
      const meta = { session: step?.session, request: step?.call, tool: step?.tool,
        image: a.image, snapshot: a.snapshot, commitment: a.commitment,
        previous: a.previous, receipt: a.receipt };
      return '<section class="rp-criteria"><div class="rp-caption"><h3>' +
        (n ? (step?.tool === 'repair' ? '修正' : '执行') + ' · 第 ' + (n + 1) + ' 次' : '首次执行') + '</h3><span>' + esc(time(a.started)) + '</span></div>' +
        (step?.arguments?.reason ? '<p>' + esc(step.arguments.reason) + '</p>' : '') +
        '<p>实际读数</p>' + raw(a.observed?.value ?? a.observed?.error ?? "未取得读数") +
        taskAttempt(view) + (a.review ? fold("独立方法复核", raw(a.review)) : "") +
        fold("模型请求和执行回执", raw(meta)) + '</section>';
    });
    return '<div class="rp-focus"><div class="rp-line">' + badge(taskLabels[status], tone(status)) +
      esc(t.topic) + '</div><h2>' + esc(contract.goal) + '</h2><p>' + esc(contract.condition) +
      '</p><p>冻结预期</p>' + raw(contract.expected) + (ref ? '<div class="rp-ref"><small>' +
      esc(ref.path) + '　·　第 ' + esc(ref.line) + ' 行</small>' + esc(ref.quote) + '</div>' : '') +
      (t.duplicate ? '<p>与其他目标使用了相同的证据，需要复核。</p>' : '') + attempts.join("") + '</div>';
  }
  function taskDetail({ task: t, i, status }, packet, state) {
    if (t.contract) return nativeTask(t, status, state);
    const attempts = t.attempts || [], turns = t.turns || [];
    const last = attempts.at(-1);
    const heading = taskTitle(t, i);
    const spec = t.dispatch?.spec || last?.spec || t.proposed;
    const progress = status === "running" ? actionLabels[t.status] || "执行用例" : "";
    const note = [...new Set([t.gap, t.review?.reason].filter(Boolean))];
    const responses = { returned: "已返回", invalid: "回复未采信", unknown: "结果未知" };
    return `<div class="rp-focus">
      <div class="rp-line">${badge(taskLabels[status], tone(status))}${esc([progress, t.topic !== heading && t.topic,
        attempts.length && `执行 ${attempts.length} 次`, last?.started && time(last.started),
        last?.finished && "至 " + time(last.finished)].filter(Boolean).join("　"))}</div>
      <h2>${esc(heading)}</h2>
      ${t.focus && t.focus !== heading ? `<p class="rp-note"><b>补测目标</b>　${esc(t.focus)}</p>` : ""}
      ${spec?.why ? `<p class="rp-note">${esc(spec.why)}</p>` : ""}
      ${note.length ? `<p class="rp-note"><b>${t.gap ? "未验证原因" : "模型复核"}</b>　${esc(note.join("　"))}</p>` : ""}
      ${t.deferred ? `<p class="rp-issue">未安排补测　${esc(t.deferred)}</p>` : ""}
      ${t.proposed ? fold("已设计，尚未执行", raw(t.proposed)) : ""}
      ${t.dispatch?.spec ? fold(status === "interrupted" ? "中断时的用例" : "正在执行的用例", raw(t.dispatch.spec)) : ""}
      ${last ? (t.dispatch ? fold("最近一次执行结果", taskAttempt(last)) : taskAttempt(last, t.review?.support)) : ""}
      ${attempts.length > 1 ? fold("历次执行与修正　" + (attempts.length - 1), attempts.slice(0, -1).map((a, j) =>
        fold("第 " + (j + 1) + " 次　" + time(a.started) + "　" + (ruleLabels[a.verdict] || "未判定"), taskAttempt(a))).join("")) : ""}
      ${t.diagnostics?.length ? fold("补查与纠错　" + t.diagnostics.length, t.diagnostics.map(d =>
        `<p>第 ${Number(d.turn) + 1} 轮　${esc(d.reason || "")}</p>` +
        (d.related_usage?.length ? fold("补读关联示例　" + d.related_usage.length + " 条", d.related_usage.map(h => `<small>${esc(h.topic)}</small><pre>${esc(h.usage)}</pre>`).join("")) : "") +
        (d.query ? fold("检索「" + d.query + "」　" + (d.matches?.length || 0) + " 处", raw(d.matches)) : "")).join("")) : ""}
      ${turns.length || t.review ? fold("模型规划与复核", turns.map((r, j) =>
        fold([j + 1, time(r.started), actionLabels[r.action] || r.action, r.finished ? responses[r.status] || outcome(r.status) : status === "interrupted" ? "结果未知" : "进行中"].join("　"), raw(r))).join("") +
        (t.review ? raw(t.review) : "")) : ""}
      ${packet ? fold("规划时可用的文档与示例", raw(packet)) : ""}
    </div>`;
  }

  function clauseSummary(c) {
    if (!c?.total || ![c.total, c.outside, c.unplanned, c.planned, c.blocked, c.review, c.pass, c.fail]
      .every(n => Number.isSafeInteger(n) && n >= 0)) return "";
    const executed = c.blocked + c.review + c.pass + c.fail;
    const waiting = c.outside + c.unplanned + c.planned;
    if (executed + waiting !== c.total) return "";
    return fold(
      `已登记候选条款 ${c.total} 条，其中 ${executed} 条已执行关联检查，${waiting} 条尚未执行`,
      `<p>已执行　关联检查相符 ${c.pass} 条，存在差异 ${c.fail} 条，待复核 ${c.review} 条，未能判定 ${c.blocked} 条。</p>
       <p>未执行　已安排 ${c.planned} 条，已纳入规划材料但未安排 ${c.unplanned} 条，未纳入规划材料 ${c.outside} 条。</p>
       <small>同一文档的同一行只计一次。关联检查可能只验证部分条件，不能据此判定整条需求通过。</small>`,
    );
  }

  function taskCoverage(s, tasks) {
    if (s.journeys?.version === 7) {
      const {coverage: c, summary, packets} = s.journeys;
      const refs = packets.flatMap(p => p.sources);
      const remaining = c.unexecuted.map(i => {
        const r = refs[i - 1];
        return r ? [i, r.path, r.line, r.quote].join("　") : i;
      });
      const ledger = (s.harness?.steps || []).filter(x => x.phase === "business");
      return '<p class="rp-review">原文材料 ' + refs.length + ' 条，关联尝试 ' +
        c.attempted.length + ' 条。材料数量不等于业务目标数量。累计执行 ' +
        summary.executions + ' 次，其中修正 ' + summary.repairs + ' 次。</p>' +
        fold('尚未关联执行的材料　' + remaining.length, raw(remaining)) +
        fold('原生工具记录　' + ledger.length, raw(ledger));
    }
    const { links = [], reading = {} } = s.journeys || {};
    const notRead = {
      missing_documents: "未找到项目文档", no_grounded_public_examples: "未找到有说明文字的可用示例",
      missing_behavior: "未识别可验证的行为", needs_context: "缺少上下文", missing_document: "缺少文档",
      missing_source: "无法定位原文", duplicate_material: "材料重复", withheld: "未纳入材料",
      unusable_example: "示例无法用于规划", external: "依赖外部资源", no_local_import: "未定位本项目接口",
      invalid: "示例不可执行", placeholder: "含占位内容", no_checkpoint: "缺少可观测操作",
      incomplete: "示例不完整", duplicate: "示例重复",
    };
    const clauses = new Map((s.plan?.automation?.discovery?.obligations || s.automation?.discovery?.obligations || []).map(c => [c.id, c]));
    const linked = new Set(links.map(r => r.id));
    const unmapped = (s.acceptance?.rows || []).filter(r => r.status === "unmapped" && !linked.has(r.id));
    const byCase = new Map(tasks.flatMap(({task, i}) => (task.attempts || []).map(a => [a.id, i])));
    const list = (title, items) => items?.length ? fold(title + "　" + items.length,
      `<pre>${esc(items.join("\n\n"))}</pre>`) : "";
    const text = (r) => {
      const ref = r.source || clauses.get(r.id) || r;
      return [ref.path && ref.path + (ref.line ? ":" + ref.line : ""), ref.quote || ref.text || r.id].filter(Boolean).join("　");
    };
    const inventory = reading.documents != null ?
      `<p>读取 ${esc(reading.documents)} 份文档，整理出 ${esc(reading.packets)} 组规划材料。${reading.reason ? esc(notRead[reading.reason] || reading.reason) + "。" : ""}</p>` : "";
    const known = links.length ? fold("已关联的原文　" + links.length, `<div class="rp-refs">${links.map(row =>
      `<p>${esc(text(row))}　${(row.cases || []).map(id => {
        const i = byCase.get(id);
        return i == null ? "用例未找到" : `<button class="rp-link" data-cited="${i + 1}">目标 ${i + 1} · ${esc(taskLabels[tasks[i].status])} ${icon("arrow")}</button>`;
      }).join("　")}</p>`).join("")}</div>`) : "";
    const entries = s.journeys?.source_register?.entries || [];
    const unresolved = entries.filter(r => !["pass", "fail", "context"].includes(r.status));
    const reasons = {excluded:"提出排除", unassigned:"尚未分配", blocked:"执行受阻", review:"待复核", pending:"待执行"};
    const sources = new Map((s.journeys?.packets || []).map(p => [p.id, p.sources]));
    const detail = list("原文与未决事项", unresolved.map(r => {
      const ref=sources.get(r.packet)?.[r.line-1];
      return [reasons[r.status], r.path + " " + r.start + (r.end > r.start ? "–"+r.end : ""), ref?.quote,
        r.reason, ...r.tasks.flatMap(t=>[t.goal, t.stop, ...(t.gaps||[])])].filter(Boolean).join("　");
    }));
    return inventory + clauseSummary(s.acceptance?.journeys?.coverage) + detail + known +
      list("未关联用例的候选条款", unmapped.map(text)) +
      list("未纳入业务规划的示例", reading.gaps?.map(g => `${g.path}:${g.line}　${notRead[g.reason] || g.reason}`));
  }

  function journeyReport(s) {
    const groups = taskIndex(s);
    const labels = { all: "全部目标", fail: "差异待核", gaps: "未验证与待复核", pending: "进行中与待执行", pass: "分项相符" };
    const filter = params().get("scope");
    const key = Object.hasOwn(labels, filter) && groups[filter].length ? filter : "all";
    const list = groups[key];
    const requested = params().get("task");
    const chosen = list.find(r => String(r.i + 1) === requested) || list[0];
    const scope = taskCoverage(s, groups.all);
    if (!chosen) return `<p>${s.status === "running" ? "正在整理业务目标" : "本次暂无业务验收记录"}</p>` + scope;
    const pos = list.indexOf(chosen);
    const pager = (delta, label) =>
      `<button aria-label="${label}" ${list[pos + delta] ? `data-task="${list[pos + delta].i + 1}"` : "disabled"}>${icon(delta === 1 ? "right" : "left")}</button>`;
    const choice = ({ task, i, status }) => {
      const label = taskTitle(task, i);
      const mark = {pass:"done", fail:"cross", pending:"clock", running:"clock"}[status] || "alert";
      return `<button class="rp-choice" data-task="${i + 1}" aria-current="${i === chosen.i}">
        <span class="${tone(status)}">${icon(mark)}</span><span><b>${esc(label)}</b>
        <small>${esc(taskLabels[status])}　${esc(task.topic !== label && task.topic || "目标 " + (i + 1))}</small></span>
        ${icon("right")}</button>`;
    };
    const pause = s.journeys?.pause;
    const paused = pause?.reason === "planning_stalled"
      ? `<p class="rp-review">业务规划已暂停。最近 ${esc(pause.requests)} 次请求中，检索 ${esc(pause.reads)} 次，方案退回 ${esc(pause.rejected)} 次，未形成可复核的业务结论。另有 ${groups.all.filter(x => x.status === "skipped").length} 个目标未执行。</p>`
      : "";
    return paused + `<section class="rp-board rp-journeys">
      <div class="rp-master">
        <div class="rp-bar"><select aria-label="筛选业务目标" id="rp-scope">${Object.entries(labels).map(([k, name]) =>
          `<option value="${k}" ${key === k ? "selected" : ""} ${groups[k].length ? "" : "disabled"}>${name}　${groups[k].length}</option>`).join("")}</select></div>
        <div class="rp-choices" aria-label="业务目标">${list.map(choice).join("")}</div>
      </div>
      <article class="rp-reading">
        <div class="rp-bar"><div class="rp-pager">${pager(-1, "上一项目标")}<span>${pos + 1} / ${list.length}</span>${pager(1, "下一项目标")}</div>
        <span class="rp-review">${journeyReviewText(s)}</span></div>
        ${taskDetail(chosen, s.journeys?.packets?.find(p => p.id === chosen.task.packet), s)}
      </article>
    </section>` + scope;
  }


  // Describe the recorded text only. The original comparison and verdict remain authoritative.
  function outputDifference(trial) {
    const { expected, goal } = trial.case;
    const { value, channel, journal } = trial.observed || {};
    if (channel === "transcript_stream" || channel === "printed_stream") {
      return { label: "输出摘要有差异", partial: true };
    }
    if (goal?.basis !== "transcript" || channel !== "transcript" ||
        typeof expected !== "string" || typeof value !== "string" || !expected || value === expected) {
      return { label: "读数与预期不同" };
    }
    if (value.replace(/[ \t\r\n]/g, "") === expected.replace(/[ \t\r\n]/g, "")) {
      return { label: "仅空白字符不同" };
    }
    if (value.replaceAll("'", '"') === expected.replaceAll("'", '"')) {
      return { label: "仅单双引号不同" };
    }
    if (value.startsWith(expected + "\n")) {
      const prints = journal?.events?.filter(e => e.kind === "print" && e.final === true);
      const matchesPrints = journal?.complete === true && prints?.length &&
        prints.every(e => e.exact === true && typeof e.text === "string") &&
        prints.map(e => e.text).join("") === expected + "\n";
      return {
        label: "前段一致，另有输出",
        extra: value.slice(expected.length + 1),
        note: matchesPrints ? "执行记录中，末步打印的内容与文档一致。" : "",
      };
    }
    const lines = expected.split("\n"), observed = value.split("\n");
    const line = lines.findIndex((text, i) => text !== observed[i]);
    return { label: "第 " + (line + 1) + " 行输出不同", group: "输出内容不同" };
  }

  function outputComparison(trial, diff) {
    const obs = trial.observed || {};
    const actual = obs.value === undefined ? "未记录" : obs.channel === "transcript" ? obs.value : JSON.stringify(obs.value, null, 2);
    const owner = trial.case.goal?.topic;
    // A <pre> drops its first newline. Preserve leading line breaks and CRLF in both readings.
    const pre = text => `<pre style="max-height:280px"><span>${esc(text).replaceAll("\r", "&#13;")}</span></pre>`;
    return `<section data-doc-diff>
      <div class="rp-caption"><strong class="warn">${esc(diff.label)}</strong>${owner ? `<span>所属模块　${esc(owner)}</span>` : ""}</div>
      <div class="rp-diff" style="grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr))">
        <div><small>文档预期</small>${pre(trial.case.expected)}</div>
        <div><small>${diff.partial ? "实测输出摘要" : "实际输出"}</small>${pre(actual)}</div>
      </div>
      ${diff.extra ? `<div class="rp-ref"><small>追加输出　${esc(diff.note)}</small>${esc(diff.extra)}</div>` : ""}
    </section>`;
  }

  function agentReport(s, full = false) {
    const h = s.harness;
    if (!h) return "";
    const label = {prioritize:"安排探索顺序",lookup:"查阅资料", prepare:"准备环境", design:"设计用例", probe:"追加探测", vary:"调整输入", refine:"原目标纠错", status:"核对环境"};
    const result = {running:"执行中", constructed:"仅验证构造", observed:"已观测，缺少明确预期", consistent:"与引文一致", difference:"存在差异，待复核", unresolved:"未取得结果"};
    const steps = h.steps || [], trials = h.trials || [], calls = h.calls || [];
    const status = {queued:"排队中", preparing:"准备中", built:"已构建", ready:"就绪", interrupted:"已中断", blocked:"未就绪"};
    const pre = v => `<pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(typeof v === "string" ? v : JSON.stringify(v,null,2))}</pre>`;
    const current = steps.at(-1), phase = current ? label[current.tool] || current.tool : "分析仓库";
    const compiled = new Set(h.compiled || []);
    const replay = trials.filter(t => compiled.has(t.case.id));
    const assigned = (h.rounds || []).filter(r => r.kind==="explore" && r.finished);
    const coverage = h.inventory ? `<p>文档示例 ${h.inventory.length}　回放 ${replay.length}　模型追加 ${trials.length-replay.length}　已探索模块 ${assigned.length} / ${h.agenda.length}</p>` : "";
    const reasons = {planned:"已安排",duplicate:"合并重复项",external:"涉及外部资源",no_local_import:"未定位本项目接口",invalid:"不符合执行条件",placeholder:"占位内容",no_checkpoint:"缺少可观测操作",incomplete:"缺少上下文"};
    const list = full && h.inventory ? fold("文档示例处理明细",pre(h.inventory.map(r => `${r.path}:${r.start}　${reasons[r.reason]} ${(r.missing||[]).join(", ")}`).join("\n"))) : "";
    const positions = new Map(trials.map((t,i)=>[t.case.id,i+1]));
    const basis = {assertion:"文档断言",comment:"行内预期",transcript:"交互示例输出",output_block:"输出示例",observation:"未声明预期"};
    const differences = new Map(trials.filter(t => t.state === "difference").map(t => [t, outputDifference(t)]));
    const onlyDiffs = differences.size && params().get("probes") === "differences";
    const visible = onlyDiffs ? [...differences.keys()] : full || !h.inventory ? trials :
      trials.filter(t => t.origin === "adaptive" || t.case.expected != null || differences.has(t));
    const kinds = new Map();
    for (const { label, group } of differences.values()) {
      const name = group || label;
      kinds.set(name, (kinds.get(name) || 0) + 1);
    }
    const diffFilter = differences.size ? `<div class="rp-caption">
      <span>${esc([...kinds].map(([k,n]) => k + " " + n + " 项").join("　·　"))}</span>
      <button class="rp-link" data-probe-filter="${onlyDiffs ? "all" : "differences"}">${onlyDiffs ? "取消差异筛选" : "只看文档差异"}</button>
    </div>` : "";
    const order = new Map(trials.map((t, i) => [t, i + 1]));
    const items = visible.map(t => {
      const c=t.case, ref=c.source;
      const diff = differences.get(t);
      const goal=c.goal, link=c.lineage, follow=h.continuations?.[c.id] || [];
      const more=goal ? `<p>${esc(basis[goal.basis] || goal.basis)}　读取 ${esc(goal.readout)}${goal.prerequisites.length?"　前置步骤位于第 "+esc(goal.prerequisites.join("、"))+" 行":""}</p>` : "";
      const change=link ? `<p>${link.kind==="variant"?"从原流程改变输入":"保留输入纠错"} · 原记录 #${positions.get(link.parent)||"…"}　${esc(link.kind==="variant"?link.label+"　"+JSON.stringify(link.old)+" → "+JSON.stringify(link.new):link.selection==="event_loop"?"启用异步运行环境":"读取 "+link.selection)}</p>` : "";
      const downstream=follow.length?`<p>后续引用该步骤的用例　${follow.map(k=>"#"+(positions.get(k)||"…")).join("、")}</p>`:"";
      const description = diff ? diff.label + "，待复核" : result[t.state] || "未知";
      const lines = ref.end > ref.line ? ref.line + "–" + ref.end : ref.line;
      return fold("#"+order.get(t)+"　"+c.title+" · "+description,
        `<p>${compiled.has(c.id)?"文档回放":t.origin==="adaptive"?"模型追加":"原计划"} · ${esc(ref.path)} · 第 ${esc(lines)} 行</p>`+
        (diff ? outputComparison(t, diff) : "") +
        change+more+pre(ref.quote)+downstream+(diff ? "" : `<p>预期　${esc(c.expected??"仅观察实际行为")}</p>`)+pre(c.program)+
        pre(t.observed || {})+`<p>${time(t.started)} — ${time(t.finished)}</p>`);
    }).join("");
    const totals = Object.entries(trials.reduce((acc,t) => {
      acc[t.state]=(acc[t.state]||0)+1;
      return acc;
    },{})).map(([key,n])=>esc(result[key] || key)+" "+n).join("　");
    const recent = (full || s.status==="running" ? steps : []).slice(full ? 0 : -1).map(t => {
      const a=t.arguments || {};
      const desc = a.title || a.query || a.profile || "";
      const title = [time(t.started),label[t.tool]||t.tool,desc,t.result?.error?"未完成":""].filter(Boolean).join("　");
      return full ? fold(title,pre(a)+pre(t.result??"等待工具返回")) : `<p>${esc(title)}</p>`;
    }).join("");
    return `<section class="rp-case"><div class="rp-caption"><strong>智能体探索</strong>
      <span>openJiuwen DeepAgent · ${esc(h.model)}</span></div>
      <p>${esc((h.attempts||[]).map(a => "环境"+(status[a.state]||"未知")).join(" · "))}
      ${s.status==="running" && !h.summary ? "　"+esc(phase) : ""}　计划 ${h.plans.length} 项　探测 ${trials.length} 次　模型已返回 ${calls.filter(c=>c.status==="returned").length} 次</p>
      ${coverage}${list}
      ${totals ? `<p>${totals}</p>` : ""}
      ${diffFilter}
      ${full ? items+fold("工具记录　"+steps.length,recent)+fold("运行环境",pre(h.attempts)) : recent+items}
      </section>`;
  }


  function renderPage(s, checks, title, gaps) {
    const ctx = indexReport(s, checks);
    const { failed, rows } = ctx,
      info = aside(s, checks, true);
    const first = failed[0];
    const unverified =
      ["completed", "blocked"].includes(s.status) && evidencePending(s);
    const failedCases = (s.results || []).filter((r) => r.verdict === "fail");
    const reviewCount = s.findings?.filter((f) => f.status === "review").length || 0;
    const confirmed = s.findings?.filter((f) => f.status === "confirmed").length || 0;
    const countLine = [
      confirmed && confirmed + " 条已确认",
      reviewCount && reviewCount + " 条待复核",
      failedCases.length && failedCases.length + " 条业务用例失败",
      info.breakdown.failures && "构建或自测失败 " + info.breakdown.failures + " 项",
    ]
      .filter(Boolean)
      .join("　·　");
    const tabs = [
      ["flow", "验收过程"],
      ...(s.journeys || tab === "journeys" ? [["journeys", "业务验收"]] : []),
      ["findings", "缺陷详情"],
      ["evidence", "证据溯源"],
      ["explore", "环境与探索"],
    ];
    const nav = `<nav class="tabs" aria-label="验收报告">${tabs.map(([key, name]) => `<button data-tab="${key}" aria-current="${tab === key ? "page" : "false"}">${name}</button>`).join("")}</nav>`;
    let page;
    if (tab === "flow") {
      const sdkTrials = s.plan?.automation?.harness && s.harness?.trials;
      const actual = sdkTrials?.filter(t=>t.finished).length;
      const diff = sdkTrials?.filter(t=>t.state==="difference").length;
      const caveat = actual && ["completed","blocked"].includes(s.status) ?
        `执行了 ${actual} 次文档探测，${diff} 次与原文不符。整体验收范围尚未确认。` :
        coverageCaveat(s, checks);
      const explanation = first
        ? `${esc(first.name)} · ${esc(first.field)}　${first.x.b ? "对照" : first.c.basis === "assumption" ? "推断预期" : "预期"}${esc(operatorText(first.c))} ${esc(shortValue(valueText(first, first.x.left)))}，实测 ${esc(shortValue(valueText(first, first.x.right)))}`
        : esc(
            s.status === "running"
              ? s.host_slot?.state === "waiting"
                ? "等待隔离环境"
                : "执行中 · " + (stages[s.stages.find((t) => t.status === "running")?.name] || "验收")
              : s.status === "cancelled"
                ? "验收已取消"
                : caveat ||
                  info.breakdown.blockers[0]?.message ||
                  (unverified ? "执行证据尚未核验完整。" : info.description),
          );
      const summary = `<div class="rp-summary ${unverified ? "warn" : tone(["completed", "blocked"].includes(s.status) ? s.project_decision || s.decision : s.status)}"><div>${countLine ? `<strong>${esc(countLine)}</strong>` : ""}<p>${explanation}</p></div>
      ${first ? jump("findings", "查看 " + failed.length + " 项不符", first.i) : countLine ? jump("findings", "查看失败详情") : rows.length ? jump("evidence", "核对检查结果") : ""}</div>`;
      const flowHtml = pipeline(ctx, info);
      page =
        review(s) +
        summary +
        flowHtml +
        taskShortcut(s) +
        agentReport(s) +
        modelActivity(s) +
        nativeActivity(s) +
        (gaps ? fold("待处理项　" + s.gaps.length, gaps) : "") +
        (checks.length ? fold("全部检查　" + checks.length, assertions(checks)) : "") +
        (ctx.activeStage === "native" ? "" : nativeReport(s)) +
        fold("验收要求与覆盖情况", requirements(s));
    } else if (tab === "journeys") {
      page = journeyReport(s);
    } else if (tab === "findings") {
      const remainder = failedCases.filter((r) => !failed.some((f) => f.c.contract_id === r.contract_id));
      page =
        `<div class="rp-caption">${esc(countLine || "业务检查结果")}</div>` +
        taskShortcut(s, "fail") +
        workbench(ctx, false) +
        findings(s, checks, first ? remainder : null);
    } else if (tab === "evidence") {
      const archive = evidence(s, checks, true);
      page =
        `<div class="rp-caption">${esc([s.proof_count != null ? s.proof_count + " 份执行证据" : "", s.plan?.automation?.harness ? (s.harness?.trials?.length || 0) + " 次文档探测" : rows.length + " 项检查", s.plan?.automation?.harness ? (s.sha256 ? "验收记录已归档" : "等待归档") : s.integrity ? "业务原件已核验" : "业务原件未核验"].filter(Boolean).join("　·　"))}
        ${rows.length ? '<button class="rp-link" data-originals>执行原件与工作流 ↓</button>' : ""}</div>` +
        taskShortcut(s) +
        agentReport(s, true) +
        workbench(ctx, true) +
        (rows.length
          ? `<details class="rp-fold" id="rp-originals"><summary>执行原件与工作流</summary>${archive}</details>`
          : archive);
    } else page = ledger(s);
    return `<div class="rp">${header(s, title, info)}${nav}<div class="rp-body">${page}</div></div>`;
  }

  let destination, taskScope;
  function query(id, view) {
    const q = params();
    if (q.get("job") !== id) return "";
    const p = new URLSearchParams();
    if ((view === "flow" || view === "evidence") && q.get("probes") === "differences") p.set("probes", "differences");
    if (view === "journeys") {
      if (taskScope && taskScope !== "all") p.set("scope", taskScope);
      if (q.get("tab") === "journeys") {
        for (const k of ["scope", "task"]) if (q.get(k)) p.set(k, q.get(k));
      }
    }
    if (view === "flow" && q.get("stage")) p.set("stage", q.get("stage"));
    if (view === "flow" && destination) p.set("stage", "business");
    if (view === "findings" || view === "evidence" || view === "flow") {
      const check = destination || (view !== "flow" || q.get("tab") === "flow" ? q.get("check") : null);
      if (check) p.set("check", check);
      if (
        view === "evidence" &&
        (q.get("filter") === "fail" ||
          (q.get("tab") === "findings" &&
            destination &&
            tests(current).some((c) => c.id === destination && c.verdict === "fail")))
      )
        p.set("filter", "fail");
    }
    return p.size ? "&" + p : "";
  }
  function capture() {
    const focus = document.activeElement;
    return {
      offset: one(".rp-choices")?.scrollTop || 0,
      meta: one("#rp-meta")?.hidden === false,
      focus:
        root().contains(focus) && focus.matches("button,select,summary")
          ? [...root().querySelectorAll("button,select,summary")].indexOf(focus)
          : -1,
      text: focus?.textContent,
    };
  }
  function showMeta(open) {
    one("#rp-meta").hidden = !open;
    one(".rp-more").setAttribute("aria-expanded", String(open));
  }
  function restore(state) {
    if (state.meta) showMeta(true);
    const list = one(".rp-choices");
    if (list) {
      list.scrollTop = state.offset;
      const chosen = one(".rp-choice[aria-current=true]");
      const r = chosen?.getBoundingClientRect(),
        bounds = list.getBoundingClientRect();
      if (r && list.scrollWidth > list.clientWidth && (r.left < bounds.left || r.right > bounds.right))
        list.scrollLeft += r.left - bounds.left - 7;
      if (r && (r.top < bounds.top || r.bottom > bounds.bottom))
        list.scrollTop += r.top - bounds.top - (bounds.height - r.height) / 2;
    }
    const stage = one(".rp-stage[aria-pressed=true]");
    if (stage) {
      const pipe = stage.parentElement;
      const r = stage.getBoundingClientRect(),
        bounds = pipe.getBoundingClientRect();
      if (r.left < bounds.left || r.right > bounds.right)
        pipe.scrollLeft += r.left - bounds.left - (bounds.width - r.width) / 2;
    }
    const focus = root().querySelectorAll("button,select,summary")[state.focus];
    if (focus && focus.textContent === state.text) focus.focus({ preventScroll: true });
  }
  function update(values, focus, area, direction = 0) {
    const url = new URL(location.href);
    for (const [key, value] of Object.entries(values)) {
      if (value) url.searchParams.set(key, value);
      else url.searchParams.delete(key);
    }
    history.replaceState({}, "", url);
    render(current);
    one(focus)?.focus({ preventScroll: true });
    WB.reveal(one(area), direction);
  }
  function zoom(btn) {
    const dialog = document.createElement("dialog");
    dialog.className = "rp-lightbox";
    const image = btn.querySelector("img").cloneNode();
    dialog.innerHTML = `<div class="split"><b>${esc(image.alt)}</b><button aria-label="关闭截图">${icon("close")}</button></div>`;
    dialog.append(image);
    document.body.append(dialog);
    dialog.onclick = (e) => {
      if (e.target === dialog || e.target.closest("button")) dialog.close();
    };
    dialog.onclose = () => dialog.remove();
    dialog.showModal();
    WB.reveal(image);
  }
  function handle(el) {
    if (!el.closest(".rp")) return false;
    const { stage, dest, index, choice, filter } = el.dataset;
    if (el.matches(".rp-more")) {
      showMeta(one("#rp-meta").hidden);
      if (!one("#rp-meta").hidden) WB.reveal(one("#rp-meta"));
    } else if (stage) {
      if (el.getAttribute("aria-pressed") !== "true")
        update({ stage, check: null }, ".rp-stage[aria-pressed=true]", ".rp-section");
    } else if (el.dataset.probeFilter) {
      update({ probes: el.dataset.probeFilter === "differences" ? "differences" : null }, "[data-probe-filter]", "[data-probe-filter]");
      one("[data-probe-filter]")?.scrollIntoView({ block: "center" });
    } else if (el.dataset.openTasks) {
      taskScope = el.dataset.openTasks;
      try {
        linkTo(selected, "journeys");
      } finally {
        taskScope = null;
      }
    } else if (el.dataset.task || el.dataset.cited) {
      const n = el.dataset.task || el.dataset.cited;
      const active = one(".rp-choice[aria-current=true]");
      if (el.dataset.cited || n !== active.dataset.task) {
        const dir = Number(n) > Number(active.dataset.task) ? 1 : -1;
        const focus = el.closest(".rp-pager")
          ? `.rp-pager button:${dir === 1 ? "last" : "first"}-child:enabled` : ".rp-choice[aria-current=true]";
        update(el.dataset.cited ? { task: n, scope: null } : { task: n }, focus, ".rp-focus", dir);
        if (!one(focus)) one(".rp-choice[aria-current=true]")?.focus({ preventScroll: true });
        const header = one(".rp-reading .rp-bar");
        if (header.getBoundingClientRect().top < 95) header.scrollIntoView({ block: "start" });
      }
    } else if (dest) {
      destination = tests(current)[index]?.id;
      try {
        linkTo(selected, dest);
      } finally {
        destination = null;
      }
    } else if (choice != null) {
      const c = tests(current)[choice];
      const pager = el.closest(".rp-pager");
      const previous = Number(one(".rp-choice[aria-current=true]").dataset.choice);
      if (previous === Number(choice)) return true;
      const direction = previous < Number(choice) ? 1 : -1;
      const focus = pager
        ? `.rp-pager button:${direction === 1 ? "last" : "first"}-child:enabled`
        : ".rp-choice[aria-current=true]";
      update({ check: c.id }, focus, ".rp-focus", direction);
      if (!one(focus)) one(".rp-pager button:enabled")?.focus({ preventScroll: true });
      if (one(".rp-bar").getBoundingClientRect().top < 95) one(".rp-bar").scrollIntoView({ block: "start" });
    } else if (filter) {
      const selectedRow = one(".rp-choice[aria-current=true]");
      const checks = tests(current);
      const check = checks[selectedRow.dataset.choice];
      const next =
        filter === "fail" && check.verdict !== "fail" ? checks.find((c) => c.verdict === "fail") : check;
      update(
        { filter: filter === "fail" ? filter : null, check: next?.id },
        ".rp-filter [aria-pressed=true]",
        ".rp-board",
      );
    } else if (el.hasAttribute("data-originals")) {
      const archive = one("#rp-originals");
      archive.open = true;
      archive.firstElementChild.focus({ preventScroll: true });
      archive.scrollIntoView({ block: "start" });
    } else if (el.hasAttribute("data-zoom")) zoom(el);
    else return false;
    return true;
  }
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.altKey || e.metaKey || e.ctrlKey) return;
    const group = e.target.closest(".rp-choice")
      ? ".rp-choice"
      : e.target.closest(".rp-stage")
        ? ".rp-stage"
        : null;
    if (!group) return;
    const nodes = [...root().querySelectorAll(group)];
    const i = nodes.indexOf(e.target.closest(group));
    const keys = group === ".rp-stage" ? ["ArrowLeft", "ArrowRight"] : ["ArrowUp", "ArrowDown"];
    const next = { [keys[0]]: i - 1, [keys[1]]: i + 1, Home: 0, End: nodes.length - 1 }[e.key];
    if (next != null) {
      e.preventDefault();
      nodes[next]?.click();
    }
  });
  document.addEventListener("change", (e) => {
    if (e.target.id === "rp-version") linkTo(e.target.value);
    if (e.target.id === "rp-scope") update({ scope: e.target.value === "all" ? null : e.target.value, task: null }, "#rp-scope", ".rp-board");
  });
  document.addEventListener(
    "error",
    (e) => {
      const shot = e.target.closest?.(".rp-shot");
      if (!shot) return;
      const message = document.createElement("p");
      message.textContent = "截图加载失败，可查看操作记录和观测原文。";
      shot.replaceWith(message);
    },
    true,
  );
  function transition(last, tab) {
    const previous = one(`.tabs [data-tab="${last}"]`);
    const active = one(".tabs [aria-current=page]");
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (
      !reduce &&
      previous &&
      active?.animate &&
      previous !== active &&
      globalThis.KeyframeEffect &&
      "pseudoElement" in KeyframeEffect.prototype
    ) {
      const dx = previous.offsetLeft - active.offsetLeft;
      active.animate([{ transform: `translateX(${dx}px)` }, { transform: "translateX(0)" }], {
        duration: 220,
        easing: "cubic-bezier(.2,.8,.2,1)",
        pseudoElement: "::after",
      });
    }
    const target = destination && tab === "flow" && one(".rp-op[data-target]");
    if (target) {
      target.querySelector("button").focus({ preventScroll: true });
      target.scrollIntoView({ block: "center", behavior: reduce ? "instant" : "smooth" });
    } else if (window.scrollY > 80) window.scrollTo(0, 0);
  }
  return { render: renderPage, query, capture, restore, handle, transition, journeyReviewText };
})();
