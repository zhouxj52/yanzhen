"use strict";
const $ = (id) => document.getElementById(id);
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (x) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        x
      ],
  );
const raw = (obj) =>
  '<pre class="raw">' + esc(JSON.stringify(obj, null, 2)) + "</pre>";
const short = (v) => esc(v?.slice(0, 12) || "—");
const show = (v) =>
  Number.isInteger(v?.HTTP) && Object.keys(v).length === 1
    ? "HTTP " + v.HTTP
    : v === ""
      ? "空字符串"
      : v === undefined
        ? "未采集"
        : typeof v === "string"
          ? v
          : JSON.stringify(v);
const dates = (t) => new Date(t).toLocaleString("zh-CN", { hour12: false });
const stages = {
  intake: "接入项目",
  design: "设计用例",
  confirm: "审批计划",
  native: "项目自测",
  business: "业务执行",
  verify: "核验证据",
  gate: "发布门禁",
};
const statusNames = {
  running: "执行中",
  review: "待审批",
  completed: "已完成",
  blocked: "未完成",
  interrupted: "已中断",
  cancelled: "已取消",
  failed: "失败",
  skipped: "未选用",
  waiting: "等待中",
  pass: "通过",
  fail: "不符",
  unclear: "待澄清",
  not_run: "未执行",
};
const verbs = {
  fill: "填写",
  click: "点击",
  reload: "刷新页面",
  navigate: "访问",
  select: "选择",
  wait_for: "等待",
  http_request: "请求",
  assert_text: "获取文字",
  assert_visible: "检查可见性",
};
const action = (a) =>
  (a.kind === "http_request"
    ? a.method
    : a.locator?.by === "row_button"
      ? "点击「" + a.locator.role + "」"
      : verbs[a.kind] || a.kind) +
  " " +
  (a.locator?.value || a.url || "") +
  (a.value != null ? " · " + show(a.value) : "");
const gateNames = {
  allow: "允许放行",
  reject: "拒绝放行",
  inconclusive: "暂不放行",
};
const colors = {
  allow: "green",
  pass: "green",
  completed: "green",
  reject: "red",
  fail: "red",
  failed: "red",
  inconclusive: "amber",
  blocked: "amber",
  review: "amber",
};
const label = (title, color) =>
  '<span class="pill ' +
  (colors[color] || "neutral") +
  '">' +
  esc(title) +
  "</span>";
const technical = value => globalThis.WB && typeof value==="string" && /^(?:https?:|\/|[\da-f]{12,}$)/i.test(value) ? WB.copy(value) : esc(value);
const row = (k, v) =>
  '<div class="line"><span>' + esc(k) + "</span><b>" + technical(v) + "</b></div>";
const card = (title, body, aside = "") =>
  '<section class="card"><div class="cardhead"><h2>' +
  esc(title) +
  "</h2>" +
  aside +
  "</div>" +
  body +
  "</section>";
const details = (title, obj) =>
  "<details><summary>" + esc(title) + "</summary>" + raw(obj) + "</details>";
const item = (key, title, sub, end = "") =>
  '<button class="item" data-detail="' +
  esc(key) +
  '"><span class="text"><b>' +
  esc(title) +
  "</b><small>" +
  esc(sub) +
  "</small></span>" +
  end +
  '<span class="muted">›</span></button>';
const seconds = (ms) =>
  ms === undefined
    ? ""
    : ms < 1000
      ? ms + " ms"
      : (ms / 1000).toFixed(1) + " s";
let config,
  current,
  entries = [],
  selected = "",
  tab = "flow",
  parent,
  timer,
  epoch = 0,
  alertTimer;
const api = async (path, body) => {
  const result = await fetch(
    "/api/fusion/" + path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : { cache: "no-store" },
  );
  const obj = await result.json();
  if (!result.ok)
    throw new Error(
      Array.isArray(obj.detail)
        ? obj.detail
            .map((d) => d.loc.slice(1).join(".") + " " + d.msg)
            .join(" · ")
        : obj.detail || obj.message || "请求失败",
    );
  return obj;
};
function warn(e) {
  $("error").hidden = false;
  $("error").textContent = e.message;
  clearTimeout(alertTimer);
  alertTimer = setTimeout(() => ($("error").hidden = true), 6200);
}
function panel(title, html, ...controls) {
  if(globalThis.WB) return WB.inspect(title, html, ...controls);
  // Standalone archived reports can embed fusion.js without the navigation shell.
  const drawer=$("panel");
  drawer.hidden=false;
  $("panelTitle").textContent=title;
  $("content").innerHTML=html;
  if($("closePanel")) $("closePanel").onclick=()=>{drawer.hidden=true};
  drawer.scrollTop=0;
}
function linkTo(id, which = tab, push = true) {
  if (!/^[a-f0-9]{32}$/.test(id)) {
    warn(new Error("验收编号无效"));
    return;
  }
  globalThis.WB?.select("records","验收报告");
  if (globalThis.WB) {
    if ($("launch").open) $("launch").close();
    $("launch").classList.remove("inline-form");
    $("new").hidden = false;
  }
  const switching=globalThis.WB && current?.id===id && selected===id && $("root").querySelector(".tabs");
  const lastTab=tab;
  if(switching && which===lastTab && push) {
    globalThis.WB.close();
    return;
  }
  selected = id;
  tab = ["flow", "journeys", "findings", "explore", "evidence"].includes(which) ? which : "flow";
  history[push ? "pushState" : "replaceState"](
    {},
    "",
    "/fusion?job=" + encodeURIComponent(id) + "&tab=" + tab + (globalThis.ReportUI?.query(id,tab) || ""),
  );
  globalThis.WB?.close();
  // The live subscription belongs to the run, not the tab.
  if(switching){
    if(tab===lastTab && !globalThis.ReportUI)return;
    const order=["flow","journeys","findings","evidence","explore"];
    render(current);
    const active=$("root").querySelector(".tabs [aria-current=page]");
    active?.focus({preventScroll:true});
    active?.scrollIntoView({block:"nearest",inline:"nearest"});
    globalThis.ReportUI?.transition(lastTab,tab);
    WB.reveal(active?.parentElement.nextElementSibling,order.indexOf(tab)>order.indexOf(lastTab)?1:-1);
    return;
  }
  current = null;
  $("root").innerHTML = '<p class="pad muted">正在核对记录…</p>';
  poll();
  window.scrollTo(0, 0);
}
function review(s) {
  if (s.status !== "review" && !s.pending) return "";
  const a = s.pending?.action;
  const b = s.plan;
  const steps = a
    ? "<h3>" +
      esc(action(a)) +
      '</h3><p class="desc">' +
      esc(s.input.url) +
      " · 单次操作授权</p>" +
      details("操作参数", a)
    : '<p class="desc">' +
      esc(s.input.requirements) +
      "</p>" +
      b.contracts
        .map((c) => {
          const chain = b.scenarios?.[c.id];
          return (
            '<article class="case"><h3>' +
            esc(c.title) +
            '</h3><p class="desc">' +
            esc(
              chain?.counterexample ||
                "核对保存后显示的值、刷新结果与独立查询结果。",
            ) +
            '</p><p class="accent">' +
            esc((chain?.actions || b.actions).map(action).join(" → ")) +
            "</p>" +
            c.assumptions.map((t) => "<small>" + esc(t) + "</small>").join("") +
            details("检查条件与原文引用", c) +
            "</article>"
          );
        })
        .join("") +
      details("冻结计划 · " + short(s.digest), b);
  const buttonText = a
    ? "允许本次操作"
    : b.contracts.length
      ? "批准并执行"
      : "仅执行独立检查";
  const replay =
    !a &&
    s.input.repository === "@sample" &&
    b.contracts.length === 1 &&
    s.input.isolated;
  return (
    '<section class="review card pad"><h2>' +
    (a ? "确认写入操作" : "审阅验收方案") +
    "</h2>" +
    steps +
    (replay
      ? '<label class="flex check"><input type="checkbox" id="replay">若失败，授权在新的隔离环境重复上述操作，最多 8 次</label>'
      : "") +
    '<div class="approval"><button class="btn primary" data-approve="yes">' +
    buttonText +
    '</button><button class="btn" data-approve="no">拒绝</button><span class="runid">' +
    technical(a ? s.pending.digest : s.digest) +
    "</span></div></section>"
  );
}
function pipeline(s) {
  return (
    '<section class="card strip"><div class="cardhead"><h2>验收流水线</h2><span class="muted">openJiuwen · ' +
    esc(s.sdk_version) +
    (s.host_slot?.state === "waiting" ? " · 等待隔离环境" : "") +
    '</span></div><div class="pipe">' +
    (s.execution_order || s.plan?.execution_order || Object.keys(stages)).map(k=>[k,stages[k]])
      .map(([k, title]) => {
        const stage = s.stages.find((t) => t.name === k),
          status =
            k === "confirm" && s.status === "review"
              ? "review"
              : stage?.status || "waiting";
        const [icon, color] = {
          completed: ["✓", ""],
          blocked: ["!", "amber"],
          skipped: ["–", "idle"],
          review: ["…", "amber"],
          failed: ["×", "red"],
          interrupted: ["!", "amber"],
          running: ["◉", "live"],
        }[status] || ["·", "idle"];
        return (
          '<button class="action" data-detail="step:' +
          k +
          '"><span class="icon ' +
          color +
          '">' +
          icon +
          "</span><span><b>" +
          title +
          "</b><small>" +
          statusNames[status] +
          " " +
          seconds(stage?.duration_ms) +
          "</small></span></button>"
        );
      })
      .join('<i class="trail"></i>') +
    "</div></section>"
  );
}
function tests(s) {
  const matrix = new Map();
  for (const r of s.coverage || [])
    for (const c of r.checks) matrix.set(c.id, c);
  return [...matrix.values()];
}
function observed(c) {
  const a = c.evidence.find((p) => p.probe_id !== c.right_probe);
  const b = c.evidence.find((p) => p.probe_id === c.right_probe);
  const probe = c.probes.find((p) => p.id === a?.probe_id);
  const title =
    probe?.source_type === "response"
      ? "接口响应"
      : probe?.source_type === "http_json"
        ? "接口回读"
        : probe?.source_type === "http_status"
          ? "响应状态"
          : probe?.phase === "checkpoint"
            ? "操作后页面"
            : probe?.phase === "before"
              ? "初始页面"
              : "最终页面";
  return {
    title,
    left: b ? b.value : c.expected,
    right: a?.value,
    probe,
    a,
    b,
  };
}
function criterionSource(check) {
  if (check.basis === "direct") return "需求原文";
  if (check.basis === "assumption") return "推断预期";
  return "依据未标注";
}
function criterionSummary(checks) {
  if (!checks.length) return "";
  const direct = checks.filter(c => c.basis === "direct").length;
  const inferred = checks.filter(c => c.basis === "assumption").length;
  const unknown = checks.length - direct - inferred;
  const text = [
    direct && (direct + " 条来自原文"),
    inferred && (inferred + " 条推断"),
    unknown && (unknown + " 条未标注"),
  ].filter(Boolean).join(" · ");
  return label(text, inferred || unknown ? "review" : "neutral");
}
function confirmedRequirementCount(s) {
  const c = s.result?.coverage?.requirement_counts || s.counts;
  if (!Number.isInteger(c?.total) || !Number.isInteger(c?.verified) ||
      c.total < 0 || c.verified < 0 || c.verified > c.total) return "—";
  if (!c.total) return "尚无可核对需求";
  if (s.interruption || s.status === "interrupted") return "未完成复核";
  return c.verified + " / " + c.total;
}
function coverageCaveat(s, checks) {
  if (s.interruption || s.status === "interrupted" ||
      !["completed", "blocked"].includes(s.status)) return "";
  const verified = (s.result?.coverage?.requirement_counts || s.counts)?.verified;
  if (checks.length && checks.every(c => c.basis === "assumption")) {
    return "这些断言的预期均由推断得出，结果只作观察。";
  }
  if (verified === 0 && !checks.length && s.automation) {
    if (s.journeys?.tasks?.length) return "业务分项见业务验收。整体验收范围尚未确认。";
    return "没有可核对的业务断言，无法确认需求是否满足。";
  }
  return "";
}
function partialSuiteText(report) {
  if (report?.format !== "phpunit-partial") return "";
  const rows = report.phpunit_partial?.suites || [];
  const present = rows.filter(r => r.state === "observed").length;
  const blocked = rows.filter(r => r.state !== "observed" && r.state !== "not_declared").length;
  return "原命令未执行用例 · 缺少覆盖率驱动 · 分套件补测 " + present + " 组" +
    (blocked ? "，另有 " + blocked + " 组受阻" : "") + " · ";
}
function compare(c, i) {
  const x = observed(c),
    pass = c.verdict === "pass",
    fail = c.verdict === "fail";
  const value = (title, v, source, style = "") =>
    '<button class="value ' +
    style +
    '" data-detail="check:' +
    i +
    '"><span class="label">' +
    esc(title) +
    "</span><strong>" +
    esc(show(v)) +
    '</strong><span class="mono">' +
    esc(source) +
    "</span></button>";
  return (
    '<div class="compare">' +
    value(x.b ? "对照观测" : "预期", x.left, x.b?.probe_id || criterionSource(c)) +
    '<span class="versus ' +
    (fail ? "red" : "") +
    '">' +
    esc(
      {
        eq: fail ? "≠" : "=",
        number_eq: fail ? "≠" : "=",
        ne: "≠",
        gte: "≥",
        lte: "≤",
        contains: "⊇",
      }[c.operator] || c.operator,
    ) +
    "</span>" +
    value(
      x.title,
      x.right,
      x.probe?.url ||
        x.probe?.locator?.value ||
        x.probe?.pointer ||
        c.predicate_id,
      pass ? "ok" : fail ? "bad" : "",
    ) +
    "</div>"
  );
}
function checkList(checks) {
  const rows = checks.map((c, i) => {
    const x = observed(c);
    return item(
      "check:" + i,
      x.title +
        " · " +
        (x.probe?.pointer ||
          x.probe?.url ||
          x.probe?.locator?.value ||
          c.predicate_id),
      criterionSource(c) + " · " + c.title + " · " + show(x.right),
      label(statusNames[c.verdict] || c.verdict, c.verdict),
    );
  });
  if (checks.length <= 10 || checks.some((c) => !c.contract_id))
    return rows.join("");
  const groups = new Map();
  checks.forEach((c, i) => {
    if (!groups.has(c.contract_id)) groups.set(c.contract_id, []);
    groups.get(c.contract_id).push(i);
  });
  const focus = (checks.find((c) => c.verdict === "fail") || checks[0])
    .contract_id;
  return [...groups]
    .map(([key, indices]) => {
      const passed = indices.filter((i) => checks[i].verdict === "pass").length;
      const failed = indices.filter((i) => checks[i].verdict === "fail").length;
      const state = failed
        ? "fail"
        : passed === indices.length
          ? "pass"
          : "blocked";
      return (
        '<details class="check-group"' +
        (key === focus ? " open" : "") +
        "><summary><span>" +
        esc(checks[indices[0]].title || key) +
        "</span>" +
        label(passed + " / " + indices.length + " 通过", state) +
        "</summary>" +
        indices.map((i) => rows[i]).join("") +
        "</details>"
      );
    })
    .join("");
}
function nativeSymptom(t) {
  const frame = t.diagnostic?.location;
  return [t.detail,frame && (frame.path + ":" + frame.line)].filter(Boolean).join(" · ");
}
function goIssues(r) {
  if (r?.format !== "go-test-json") return [];
  const errors = r.package_errors || [], counts = r.accounting || {}, tags = [];
  if (errors.length) tags.push(errors.length + " 个包异常");
  if (counts.missing_test_terminals) tags.push(counts.missing_test_terminals + " 条测试未结束");
  if (counts.missing_package_terminals) tags.push(counts.missing_package_terminals + " 个包未结束");
  if (r.event_index?.timed_out) tags.push("执行超时");
  if (r.resources?.oom_kill_delta > 0) tags.push("容器内存耗尽终止 " + r.resources.oom_kill_delta + " 次");
  if (r.event_index?.stream_valid === false || (!r.event_index && r.events_consistent === false))
    tags.push("终态记录不完整或有冲突");
  if (r.exit_code != null && r.exit_code !== Number(
    errors.length > 0 || r.tests?.some(t => (t.raw_status || t.status) === "failed")
  )) tags.push("退出码与结果不符");
  return tags;
}
function goEvidence(r) {
  if (r?.format !== "go-test-json") return "";
  const resources = r.resources, index = r.event_index, tags = goIssues(r);
  const missing = Object.create(null);
  for (const pkg of index?.observed_packages || []) {
    if (!Object.hasOwn(r.packages, pkg)) missing[pkg] = true;
  }
  const pending = (index?.started || []).filter(([,ref]) => ref && typeof ref === "object");
  const anomalies = (r.package_errors || []).map(e =>
    '<div class="rows">' + row("异常包", e.suite) + row("原因", e.detail) +
    (e.output_sha256 ? row("包输出摘要", e.output_sha256) : "") + "</div>"
  ).join("");
  const pendingRows = pending.map(([n, e]) =>
    '<div class="rows">' + row("未取得测试终态", e.name) + row("所属包", e.suite) +
    row("启动事件", "第 " + n + " 行") +
    (e.output_sha256 ? row("输出摘要", e.output_sha256) : "") + "</div>"
  ).join("");
  const measurement = resources?.state === "observed"
    ? row("容器内存耗尽终止", resources.oom_kill_delta + " 次") +
      row("oom_kill 计数", resources.before.oom_kill + " → " + resources.after.oom_kill) +
      (resources.oom_kill_delta ? row("归因范围", "仅观察到容器内的终止事件，具体进程待核实") : "")
    : row("内存终止记录", "未取得可比的容器计数");
  return '<div class="rows">' +
    (tags.length ? row("未完成原因",tags.join(" · ")) : "") +
    row("包终态", Object.keys(r.packages || {}).length) +
    (r.accounting ? row("测试终态", r.accounting.test_terminals + " 条，含父测试汇总") :
      r.events_consistent === false ? row("缺失终态数","旧版未单独记录") : "") +
    row("用例跳过", (r.tests || []).filter(t=>t.status==="skipped").length) + measurement +
    (r.output_sha256 ? row("Go 输出摘要",r.output_sha256) : "") +
    "</div>" + anomalies +
    Object.keys(missing).map(pkg=>'<div class="rows">'+row("未取得包终态",pkg)+"</div>").join("") +
    (pendingRows ? "<details><summary>未取得终态的测试 · " + pending.length + "</summary>" +
      pendingRows + "</details>" : "");
}

function nativeReport(s) {
  if (!s.native.length) return "";
  return card(
    "项目自测",
    s.native
      .map((n, i) => {
        const r = n.report,
          tests = r?.tests || [],
          issues = goIssues(r),
          local = r?.preparation?.find(t=>t.command?.join(" ")==="local service")?.record,
          failed = tests.filter((t) => t.status === "failed").length,
          passed = tests.filter((t) => t.status === "passed").length,
          skipped = tests.filter((t) => t.status === "skipped").length,
          errors = tests.filter((t) => t.status === "error").length,
          first = tests.find((t) => t.status === "failed");
        return item(
          "native:" + i,
          n.id.slice(7).startsWith("npm-build-")
            ? "npm build · " +
                (r?.workdir || s.plan.project.workdirs[n.id.slice(7)])
            : n.id.slice(7),
          r
            ? partialSuiteText(r) + (issues.length ? issues.join(" · ") + " · " : "") +
                tests.length + " 项" +
                (local?.state==="ready" ? (local.after?.online===true?" · 合成测试流已上线":" · 独立服务已就绪"):"") +
                (r.complete ? "" : " · " + passed + " 通过") +
                (skipped ? " · " + skipped + " 跳过" : "") +
                (errors ? " · " + errors + " 异常" : "") +
                (!r.complete && failed ? " · " + failed + " 失败" : "") +
                (r.subtests?.passed
                  ? " · " + r.subtests.passed + " 项子测试"
                  : "") +
                (r.excluded?.length
                  ? " · " + r.excluded.length + " 项外部依赖未运行"
                  : "") +
                (r.exit_code == null ? " · 退出码未知" : " · 退出码 " + r.exit_code) +
                (r.format === "build"
                  ? " · 隔离构建"
                  : r.format === "go-test-json"
                    ? " · Go test"
                    : " · JUnit") +
                (first
                  ? " · " +
                    [
                      r.format !== "build" && first.name,
                      nativeSymptom(first) || (r.format === "build" && first.name),
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : "")
            : n.tool_diagnostic ? missingTool(n.tool_diagnostic) : n.service_trial ? "独立测试环境未就绪" : "未取得完整报告",
          !r?.complete
            ? issues.length ? label("未完成","blocked")
              : label(failed ? "失败且有缺口" : skipped ? "有跳过" : "未完成", failed ? "fail" : "blocked")
            : failed
              ? label(failed + " 失败", "fail")
              : label(passed + " 通过", "pass"),
        );
      })
      .join(""),
  );
}
function missingTool(proof) {
  const names = proof.unresolved?.length ? proof.unresolved.join("、") : proof.tool;
  const observed = proof.diagnostic?.assertions;
  return "未启动 · 缺少 " + names +
    (observed ? " · 辅助诊断记录 " + observed.length + " 条断言" : "");
}
function diagnosticPanel(proof) {
  const extra = proof.diagnostic;
  const warnings = {component: "组件注册", console_error: "控制台错误", deprecated: "已弃用的接口"};
  const results = extra?.assertions || [];
  return '<div class="rows">' +
    row("原生检查", "未启动") +
    row("缺少的模块", proof.unresolved?.join("、") || proof.tool) +
    (extra ? row("辅助诊断", (extra.state === "recorded" ?
      results.filter(x=>x.status==="passed").length + " 通过，" +
      results.filter(x=>x.status==="failed").length + " 失败，" +
      results.filter(x=>x.status==="skipped").length + " 跳过" : "未取得报告") + " · 不计入验收") +
      (extra.warnings.length ? row("警告",extra.warnings.map(k=>warnings[k] || k).join("、")) : "") : "") +
    "</div>" + details("工具版本与执行证据",proof);
}
function batchSummary(s, d, env) {
  const batches = s.plan?.batches || s.batch_progress?.batches || [];
  if (!batches.length) return "";
  const roles = {admin:"管理员",staff:"员工",owner:"所有者",user:"用户",anonymous:"访客",...env.state?.space?.roles};
  const executed =
    s.executed ||
    Object.fromEntries(
      (s.results || []).map((row) => [row.contract_id, row.verdict]),
    );
  const planned = batches.flatMap((b) => b.planned);
  const names = new Map((d?.cases || []).map((row) => [row.id, row]));
  const states = {
    pass: "通过",
    fail: "未通过",
    blocked: "受阻",
    unclear: "待复核",
  };
  const rolesLine = env.state?.roles?.map((k) => roles[k] || k).join(" · ");
  return (
    '<div class="batch-list"><p>' +
    esc(
      "共 " +
        (s.batch_progress?.total || batches.length) +
        " 批 · 已设计 " +
        planned.length +
        " / " +
        names.size +
        " · 已判定 " +
        Object.keys(executed).length,
    ) +
    (rolesLine
      ? '</p><p class="muted">' + esc("隔离身份 · " + rolesLine)
      : "") +
    "</p>" +
    batches
      .map((b) => {
        const ids = b.requirements;
        const done = ids.filter((id) => executed[id]);
        const running = ids.includes(s.active_case);
        return (
          "<details " +
          (running ? "open" : "") +
          "><summary>" +
          esc(
            "第 " +
              b.number +
              " 批 · " +
              ids.length +
              " 项 · 已判定 " +
              done.length +
              (running ? " · 执行中" : "") +
              (b.unplanned.length
                ? " · " + b.unplanned.length + " 项缺少方案"
                : ""),
          ) +
          "</summary>" +
          ids
            .map((id) => {
              const item = names.get(id);
              const actors = (item?.actors || [])
                .map((k) => roles[k] || k)
                .filter((role) => !item.goal.includes(role))
                .join("、");
              return (
                '<p class="muted">' +
                esc(
                  (states[executed[id]] ||
                    (b.unplanned.includes(id)
                      ? "无方案"
                      : s.active_case === id
                        ? "执行中"
                        : b.planned.includes(id)
                          ? "待执行"
                          : "待设计")) +
                    " · " +
                    (item?.goal || id) +
                    (actors ? " · " + actors : ""),
                ) +
                "</p>"
              );
            })
            .join("") +
          "</details>"
        );
      })
      .join("") +
    "</div>"
  );
}
function strategyView(s, c) {
  if (c.kind==="linked-views") {
    const ledger=(s.plan?.automation || s.automation)?.discovery?.linked_views;
    const round=ledger?.rounds?.find(x=>x.case===c.id);
    const pair=round?.options?.[(round?.selection?.choice || 0)-1];
    if (!pair) return "";
    const controls=new Set(c.counterexample?.contrast_assertions||[]);
    const checks=(s.coverage||[]).flatMap(row=>row.checks||[]).filter(x=>x.contract_id===c.id);
    const witnessed=new Set(checks.filter(x=>controls.has(x.predicate_id) && x.evidence?.length && !x.ambiguous &&
      !x.operation_gaps?.length && ["pass","fail"].includes(x.verdict)).map(x=>x.predicate_id));
    const order=round.selection.first===1 ? pair.items : [...pair.items].reverse();
    return '<p>'+esc("访客 · 列表中抽取 2 / "+pair.population+" 条记录 · 异组对照取证 "+witnessed.size+" / "+controls.size)+
      '</p><p>'+esc(round.selection.reason)+'</p><ol>'+order.map(item=>'<li>'+esc(item.detail+" → "+item.group+" → 刷新核对")+'</li>').join("")+
      '</ol>'+details("列表、分组和对照判据",{入口:pair.listing,原文:pair.quote,反向检查:c.counterexample?.contrast_assertions||[]});
  }
  const plan = c.strategy;
  if (!plan) return "";
  const variants = Object.keys(plan.choices).length;
  const result = (s.results || []).find(x => x.contract_id === c.id);
  const roles = {anonymous:"访客", user:"普通用户", owner:"所有者", editor:"编辑", admin:"管理员", author:"作者", contributor:"投稿人"};
  const states = {public:"设为公开",initial_private:"创建私有对象",private:"改为私有",
    hidden:"核对收回后的可见性",unseen:"核对公开前的可见性",seen:"读取公开内容",
    two_readers:"独立读回",persisted:"再次读取",in_cart:"加购并刷新购物车",draft:"创建草稿",
    pending:"提交待审",unlisted:"核对发布前不可见",published:"发布",observed:"核对发布内容",
    revised:"修改标题",corrected:"核对新标题",offline:"撤回",withdrawn:"核对撤回后不可见"};
  const path = plan.steps.map(key => {
    const edge = plan.transitions?.[key];
    if (!edge) return key;
    const verb = edge.after.endsWith("_seen") ? "读取分享商品" : states[edge.after];
    return (roles[edge.actor] || edge.actor) + " " + (verb || key);
  });
  return "<p>模型选择 · " + esc((variants ? plan.route + " / " + variants + " 条路径" : "自主编排") +
    " · 第 " + plan.call + " 次调用") + "</p><p>" + esc(path.join(" → ")) +
    "</p><p class=\"muted\">模型反例（未执行） · " + esc(plan.counterexample) + "</p>" +
    (result ? details("核对结果与证据 · " + result.assertions.length + " 项", result.assertions) : "");
}
function routeSummary(ledgers) {
  return Object.entries(ledgers || {}).map(([kind, ledger]) => {
    const title = (kind === "rest" ? "REST" : "框架") + "路由核对 · " + ledger.rows.length + " 条";
    return '<details class="route-ledger"><summary>' + esc(title) +
      '</summary><p class="muted">按归档请求核对。动态匹配仅作线索，未覆盖原因按路由特征归类，不能据此认定缺陷。</p>' +
      Object.entries(ledger.summary).map(([name, count]) =>
        '<details><summary>' + esc(name) + " · " + count + '</summary><pre>' +
        esc(ledger.rows.filter(r => r.reason === name).map(r =>
          [r.path, ...(r.bound_path ? ["→ "+r.bound_path+" · 样本 #"+r.seed_call,
            ...r.visits.map(v => "#"+v.call+" "+v.actor+" "+(v.http || "无响应")+" "+(v.reached ? "到达" : "未确认"))] : []),
           ...Object.entries(r.cases).map(([id,v]) => id+" "+v), ...r.candidates, ...r.evidence].join("  ")
        ).join("\n")) + '</pre></details>').join("") + '</details>';
  }).join("");
}
function identitySurvey(attempt) {
  const survey = attempt.observed?.surfaces;
  if (!survey) return "";
  if (survey.unavailable) return '<p class="muted">未能检查业务入口 · '+esc(survey.unavailable)+'</p>';
  const options = survey.options || [];
  const ready = options.filter(o => o.probes?.some(t => t.state === "observed")).length;
  return '<details><summary>身份准备前的只读检查 · '+ready+' / '+options.length+' 项有空白表单</summary>'+
    options.map(o => {
      const probes = (o.probes || []).map(t => {
        const outcome = t.state === "observed"
          ? t.entry+" · 可填写 "+t.field : [t.path,t.reason || "未确认入口"].join(" · ");
        return [outcome,t.denied>0 && (t.denied+" 个请求被拦截")].filter(Boolean).join(" · ");
      });
      return '<p><b>'+esc([o.choice===attempt.selection?.choice && "已选",o.permission].filter(Boolean).join(" · "))+
        '</b>　'+esc(probes.join(" / ") || "首页没有匹配链接")+'</p>';
    }).join("")+'</details>';
}

function recoveryPanel(s, cardRow = card) {
  const env=s.automation?.environment, attempts=env?.recovery || [];
  const cmd=s.automation?.command, result=s.command_result;
  const methods={pair_frontend:"补齐前后端服务",web_state:"准备数据服务与应用",web_entry:"按启动脚本恢复站点",fixture_member:"准备普通用户样本",release_assets:"发布前端资源",declared_sample:"加载声明的示例数据",first_run:"首次站点初始化",installer_sequence:"按页面引导安装站点",initial_account:"创建临时初始账号",reference_group:"准备业务基础数据",local_suite:"独立服务与测试输入",local_member:"准备独立测试身份",initial_preferences:"完成首次设置",isolated_build_tools:"补齐锁定构建工具",declared_listener:"验证服务入口和监听",declared_seed:"初始化业务字典",doctrine_migrate:"迁移临时数据库",inspect:"检查部署依据",go_deployment:"Go 服务与数据库",django_settings:"Django 启动配置",artisan_migrate:"临时库迁移",go_module:"独立 Go 模块",composer_runtime:"PHP 运行时选版",declared_config:"部署模板",ci_sqlite:"CI 测试配置",source_wheel:"离线构建依赖",staged_node:"发布清单",workspace_node:"工作区服务",wizard:"首次安装",listen:"监听端口",entry:"服务入口"};
  const states={fixture_ready:"临时身份已复核，未发送邮件",scheduled:"已列入执行计划",provisioned:"已独立登录核验",initializing:"正在初始化",seeded:"已核实数据变化",present:"已有数据，未重复初始化",unconfirmed:"已执行，数据待核对",observed:"已观察",planning:"模型研判中",unavailable:"选择无效或无响应",selected:"执行中",declined:"未采用",ready:"入口有响应",verified:"身份已核对",blocked:"未就绪"};
  const labels={baseline:"初始集合",create:"创建记录",find:"按标记查询",miss:"无匹配对照",list:"重新读取集合"};
  const trialStatus={pass:"两轮一致",review:"结果有差异",blocked:"证据不足"};
  let html="";
  const lanes=s.automation?.preparation;
  if(lanes){
    const d=s.automation.discovery||{}, read=d.reading||[];
    const phase={queued:"排队中",inventory:"提取依据",reading:"分析中",completed:"分析完成",preparing:"准备中",blocked:"受阻",interrupted:"已中断",ready:"入口有响应"};
    const completed=read.filter(b=>b.state==="read").length;
    const pending=read.filter(b=>b.state==="deferred"||b.state==="unavailable").length;
    const coverage=d.draft_coverage;
    html+=cardRow("环境与用例设计",'<div class="basis"><p>环境　'+esc(lanes.environment?.state==="ready" && env?.ready?.partial ? "部分入口可用" : phase[lanes.environment?.state]||"未开始")+
      (lanes.environment?.state==="ready" && env?.ready?.status?" · "+esc(env.ready.probe||"/")+" · HTTP "+esc(env.ready.status):"")+
      '</p><p>需求　'+esc(phase[lanes.requirements?.state]||"未开始")+
      ' · 已读 '+completed+' 批'+(pending?' · 未核实 '+pending+' 批':'')+
      ' · 草案 '+(d.blueprints||[]).length+' 条</p>'+
      (coverage?'<p class="muted">草案引用 '+esc(coverage.referenced)+' / '+esc(coverage.eligible)+' 条候选依据 · '+esc(coverage.reason)+'</p>':"")+
      (coverage?.unplanned?.length?details("未关联的依据与原因",coverage.unplanned.map(r=>({依据:d.obligations?.find(t=>t.id===r.item)?.text,原因:r.reason}))):"")+
      (d.blueprints?.length && lanes.environment?.state!=="ready"?'<p>草案待绑定运行环境，尚未执行。</p>':"")+
      details("分项时间与状态",lanes)+'</div>');
  }
  const actors=s.automation?.discovery?.test_identities;
  if(actors){
    html+=cardRow("隔离测试身份",'<div class="basis"><p>'+
      (actors.mode==="paired_read"?"已分别登录读取成员与对照成员":"已单独登录只读成员")+
      (actors.read?" · 读取组勾选 "+esc(actors.read)+" · 对照组未勾选权限":"")+'</p>'+
      '<p class="muted">身份准备完成，实际访问结果见业务操作记录。</p></div>');
  }else if(env?.member_setup?.reason){
    html+=cardRow("隔离测试身份",'<div class="basis"><p>未新增身份 · '+esc(env.member_setup.reason)+'</p></div>');
  }
  const handoff=s.automation?.discovery?.handoff;
  if(handoff?.selection){
    const h=handoff.selection;
    html+=cardRow("环境受阻 · 模型研判",'<div class="basis"><p>'+esc(h.diagnosis)+'</p><p>待核对 · '+esc(h.next_evidence)+'</p><p>选读 '+h.batches.length+' 批材料 · 尚未执行</p></div>');
  }
  const discovery = s.automation?.discovery || {};
  const resume = discovery.resume;
  const historyRows = (discovery.reading || []).concat(discovery.draft_batches || []);
  const saved = (discovery.reading || []).filter(b => b.checkpoint);
  const accepted = (discovery.draft_batches || []).filter(b => b.checkpoint);
  const pending = historyRows.filter(b => b.pending_origin);
  if (resume || saved.length || accepted.length) {
    const reasons = {
      archive: "历史归档不可用或完整性校验未通过", approval: "历史任务尚未封存或未经确认",
      parent: "历史任务编号不符", repository: "仓库地址变化", requirements: "独立要求变化",
      version: "原文记录版本不同", revision: "提交变化", snapshot: "源码快照变化",
      design: "历史设计的来源校验未通过", scope: "确认范围变化"
    };
    const msg = resume?.fallback || resume?.design_fallback;
    const title = resume?.fallback ? "原文与用例不沿用" :
      resume?.design_fallback ? "设计需重新生成" : "历史回执核对";
    const pendingRows = pending.map(b => b.pending_origin.origin);
    html += cardRow(title, '<div class="basis">' +
      (msg ? '<p>' + esc(reasons[msg] || "旧记录不适用") + '</p>' : "") +
      '<p>沿用原文 ' + saved.length + ' 批 · 沿用设计 ' + accepted.length + ' 批' +
      (pending.length ? ' · 待核对 ' + pending.length + ' 批' : "") + '</p>' +
      (pending.length ? '<p>旧请求尚无终态，相关批次暂缓，未再次提交。</p>' +
        details("未决请求", pendingRows) : "") +
      (saved.length || accepted.length ? '<p class="muted">沿用内容不计入本次调用和执行结果。</p>' +
        details("历史任务与证据摘要", saved.concat(accepted).map(b => ({
          job:b.checkpoint.parent, archive:b.checkpoint.archive, original:b.checkpoint.origin,
          call:b.checkpoint.number ?? b.checkpoint.call, accepted:b.accepted
        }))) : "") + '</div>');
  }
  const visibility=s.automation?.visibility;
  if(visibility?.cases?.length){
    const phases={baseline:"初始集合",create:"创建",owner_read:"创建者读回",anonymous:"匿名查看",repeat:"新会话复查"};
    const labels={verified:"匿名可见范围已核实",review:"可见范围待复核",blocked:"证据不足"};
    html+=cardRow("公开范围验证",visibility.cases.map((item,index)=>{
      const batch=visibility.rounds.find(x=>x.call===item.call);
      const decision=batch.selection;
      const result=s.visibility_results?.[index];
      const names=item.contract.variants.map(v=>v.change?"仅改变 "+v.change:"基准");
      return '<div class="basis"><b>'+esc(decision.title)+'</b><p>'+esc(decision.expected)+'</p><p>'+
        esc([labels[result?.state]||"等待执行",item.contract.view].join(" · "))+'</p>'+
        (result?.events||[]).map(ev=>'<p>'+esc([phases[ev.phase],ev.actor,ev.index!=null&&names[ev.index],
          ev.status?"HTTP "+ev.status:ev.state==="unknown"?"结果未知":"执行中",ev.id&&"对象 #"+ev.id,
          ev.hits?.map((n,i)=>names[i]+" "+n+" 次").join("，"),ev.ms!=null&&ev.ms+" ms"].filter(Boolean).join(" · "))+'</p>').join("")+
        '<details><summary>依据与反例</summary><p>'+esc(decision.counterexample)+'</p>'+
        batch.option.refs.map(r=>'<p>'+esc(r.path+" · "+r.line+"　"+r.quote)+'</p>').join("")+
        '</details>'+details("冻结用例与执行记录",{contract:item.contract,result})+'</div>';
    }).join(""));
  }
  const journal=s.automation?.transfers;
  if(journal?.cases?.length) {
    const names={baseline:"初始集合",create:"创建",owner_read:"创建者读回",initial_relation:"原成员清单",prior_access:"加入前",add_member:"添加成员",relation:"核对成员",peer_read:"另一身份读回",control_read:"对照身份",repeat_read:"新会话复读",repeat_control:"对照身份复读"};
    const states={verified:"本条已核实",observed:"已观测，权限边界待确认",review:"待复核",blocked:"证据不足"};
    html+=cardRow("跨角色业务验证",journal.cases.map((item,index)=>{
      const batch=journal.rounds.find(x=>x.call===item.call);
      const decision=batch.selection.cases[item.number-1];
      const resource=(batch.options||batch.request.resources)[decision.resource-1];
      const result=s.transfer_results?.[index];
      const refs=new Set([decision.create_ref,decision.writer_ref,decision.read_ref,decision.boundary_ref]);
      return '<div class="basis"><b>'+esc(decision.title)+'</b><p>'+esc(decision.expectation)+
        '</p><p>'+esc([states[result?.state]||"等待执行",result?.object_id&&"对象 #"+result.object_id,resource.path].filter(Boolean).join(" · "))+'</p>'+
        (result?.read_claim?.status==="verified"?'<p>'+esc("已核实新成员可以读取同一对象。非成员的访问结果仅作对照，未推定权限规则。")+'</p>':"")+
        (result?.events||[]).map(r=>'<p>'+esc([names[r.phase],r.actor,r.status?"HTTP "+r.status:r.error||"执行中",r.object_id&&"对象 #"+r.object_id,typeof r.hits==="number"?"匹配 "+r.hits:null,r.duration_ms!=null?r.duration_ms+" ms":null].filter(Boolean).join(" · "))+'</p>').join("")+
        '<details><summary>依据与反例</summary><p>'+esc(decision.counterexample)+'</p>'+
        [...refs].map(n=>resource.refs[n-1]).map(r=>'<p>'+esc(r.path+" · "+r.line+"　"+(r.quote??r.text))+'</p>').join("")+
        '</details>'+details("冻结用例与逐步回执",{decision,contract:item.contract,result})+'</div>';
    }).join(""));
  }
  const follow=s.scenario_execution;
  if(follow?.flows?.length){
    const actors={creator:"创建者",participant:"参与者",stop:"停止探索"};
    const phases={before:"写入前",create:"写入",writer_read:"写入者读回",writer_repeat:"写入者复读",
      peer_read:"另一身份读回",peer_repeat:"另一身份复读",control_read:"对照读取",control_repeat:"对照复读",
      previous_before:"首条记录基线",previous_after:"写入后回查首条",previous_repeat:"复读首条记录",
      control_session:"对照会话",control_session_repeat:"对照会话复查",sibling_before:"对照样本初始",sibling_after:"对照样本复查",sibling_repeat:"对照样本复读"};
    const paired={difference:"对照出现差异",unchanged_ids:"对照集合编号未变化",incomplete:"对照未完成"};
    const drafts=new Map((s.automation?.discovery?.blueprints||[]).map(v=>[v.id,v]));
    html+=cardRow("关联业务操作",follow.flows.map(f=>{
      const title=f.parent_id!=null?"父对象 #"+f.parent_id:"父对象尚未核实";
      return '<div class="basis"><b>'+esc(title)+'</b>'+
        (f.rounds||[]).map(row=>{
          const action=row.selection, draft=drafts.get(row.goal), op=row.operation;
          const summary=[actors[action?.actor],action?.purpose||row.error||"等待决策",
            op?.sample==="control"&&"对照样本",op?.sample==="second"&&"第二组样本",
            previousLabel[row.initial],row.object_id!=null&&"对象 #"+row.object_id,
            row.cross_role?"两种身份均已复读":row.readback?"写入者已复读":op?"尚未核实":null,
            row.contrast&&"对照访问被拒",paired[row.paired]].filter(Boolean);
          return '<details><summary>'+esc(summary.join(" · "))+'</summary>'+
            [draft?.flow?.title,draft?.flow?.expected,action?.sample_text && "测试文本　"+action.sample_text,action?.evidence,action?.next_requirement].filter(Boolean)
              .map(v=>'<p>'+esc(v)+'</p>').join("")+
            (row.events||[]).map(ev=>'<p>'+esc([phases[ev.phase]||ev.phase,ev.actor,ev.method,ev.path,
              ev.status?"HTTP "+ev.status:ev.state==="unknown"?"结果未知":"待核实"].filter(Boolean).join(" · "))+'</p>').join("")+
            details("操作依据与回执",{draft,row})+'</details>';
        }).join("")+(!f.rounds?.length?'<p>'+esc(f.error||"未取得可执行动作")+'</p>':"")+'</div>';
    }).join("")+'<p class="muted">操作记录仅说明观测到的状态，不计入通过用例。</p>');
  }
  const peer=s.automation?.peer_comparison;
  if(peer){
    const report=s.peer_result;
    const labels={
      planned:"等待执行", preparing:"正在准备第二个账号", prepared:"核对列表中",
      unavailable:"第二账号未能独立验证", no_plan:"未选定对照样本", unbound:"原用例未绑定",
      pending:"进行中", parent_unavailable:"原用例缺少创建回执", incomplete:"响应不完整",
      not_in_peer_responses:"仅创建者的两次响应含新记录",
      also_in_peer_responses:"两人均两次读到新记录", control_mismatch:"初始状态或反例不符",
      owner_mismatch:"创建者未稳定读回同一记录", peer_mismatch:"第二账号的结果不一致"
    };
    const samples=(peer.rounds||[]).flatMap(batch=>(batch.decision?.comparisons||[]).filter(x=>
      batch.selected?.includes(x.case)).map(x=>{
        const source=batch.request?.resources?.find(y=>y.case===x.case);
        const observed=report?.samples?.find(y=>y.case===x.case);
        const status=s.interruption || ["interrupted","cancelled"].includes(s.status)?"已中断":
          labels[observed?.state] || labels[report?.state] || labels[peer.state] || "尚未核实";
        const steps=(observed?.events||[]).map(e=>'<p>'+esc([
          {before:"写入前",after:"写入后",again:"再次读取"}[e.phase],
          e.actor==="peer"?"第二账号":"创建者",e.status&&"HTTP "+e.status,
          e.sample?"匹配 "+e.sample.hits+" / "+e.sample.length+" 条":e.reason||e.error,
          e.sample?.controls?"未提交标记异常出现":null
        ].filter(Boolean).join(" · "))+'</p>').join("");
        return '<details><summary>'+esc([x.case,source?.path,status].filter(Boolean).join(" · "))+
          '</summary><p>假设　'+esc(x.hypothesis)+'</p><p>反例　'+esc(x.counterexample)+'</p>'+
          (observed?.consistent_with_hypothesis===false?'<p>实际结果与假设不符，需核实业务规则。</p>':'')+
          (source?'<p class="muted">'+esc(source.source+" · 第 "+source.line+" 行 · "+source.read)+'</p>':'')+
          steps+details("用例与读回记录",{source,choice:x,observed})+'</details>';
      })).join("");
    html+=cardRow("同级账号对照",'<div class="basis">'+(samples||'<p>'+esc(labels[peer.state]||"正在设计")+'</p>')+
      '<p class="muted">只比较本次返回的列表。两个普通账号的差异不能单独证明权限规则。</p>'+
      details("身份准备与模型记录",{plan:peer,registration:report?.onboarding})+'</div>');
  }
  const replies=s.plan?.responses;
  if(replies?.checks?.length){
    const states={matched:"已核对项一致",partial:"部分字段可核对",difference:"有差异，待复核",
      incomplete:"证据不足",unsupported:"声明暂不支持"};
    const labels={status:"状态码",type:"类型",required:"缺少必填字段",minLength:"最短长度",maxLength:"最长长度"};
    const samples=replies.checks.map(rule=>{
      const sample=s.response_review?.samples?.find(row=>row.case===rule.case);
      const events=(sample?.events||[]).map(ev=>{
        const target=rule.rules?.[ev.method],diffs=(ev.differences||[]).map(diff=>{
          const actual=diff.keyword==="required"?"":("，实际 "+diff.actual);
          return "<p>"+esc(diff.path+" · "+labels[diff.keyword]+" "+diff.expected+actual)+"</p>";
        }).join("");
        return '<p>'+esc([ev.step,ev.method,ev.status&&"HTTP "+ev.status,
          ev.checked+" 项核对",states[ev.state],ev.withheld&&ev.withheld+" 项无法复核"].filter(Boolean).join(" · "))+
          '</p>'+diffs+'<p class="muted">'+esc(target?.pointer)+'</p>';
      }).join("");
      const status=states[sample?.state]||(s.finished||s.interruption?"未完成":"待核对");
      return '<details><summary>'+esc([rule.case,rule.path,status].join(" · "))+'</summary><p>'+esc(rule.source)+'</p>'+
        events+details("冻结的响应规范与证据编号",{rule,sample})+'</details>';
    }).join("");
    html+=cardRow("接口响应核对",'<div class="basis">'+samples+
      '<p class="muted">仅核对本次响应的状态码、字段类型、必填项和字符串长度。未解析的规则和已脱敏值单独保留。</p></div>');
  }
  const queries=s.automation?.query_trials;
  if(queries) {
    const labels={matched:"样本与对照一致",filtered_samples:"限定检索一致 · 未核实全量", difference:"检索结果有差异，待复核", unstable:"前后响应不一致",
      incomplete:"响应不完整", unbound:"缺少同一对象的读回证据", executing:"核对中"};
    const observed={same:"同一条记录",empty:"返回空列表",filter_ignored:"对照条件下仍有该记录",
      other_matches:"对照条件下返回其他记录",control_hit:"出现未提交标记",identity_difference:"对象编号变化",
      record_missing:"未返回该记录",incomplete:"未取得完整结果"};
    const phases={baseline:"初始列表",saved:"检索已保存值",absent:"检索未提交值",cleared:"清除筛选"};
    const selected=(queries.rounds||[]).flatMap(batch=>(batch.decision?.scenarios||[]).filter(
      x=>batch.selected?.includes(x.case)).map(x=>{
      const doc=batch.request.resources.find(o=>o.case===x.case), param=doc?.options[x.option-1],
        row=s.query_result?.samples?.find(o=>o.case===x.case);
      const state=s.interruption||["interrupted","cancelled"].includes(s.status)?"已中断":
        labels[row?.state] || (s.finished?"未核实":"等待核对");
      const events=(row?.events||[]).map(e=>'<p>'+esc([e.order,phases[e.phase],
        e.status&&"HTTP "+e.status,observed[e.observation]||"未核实",
        e.sample&&"共 "+e.sample.count+" 条",e.error].filter(Boolean).join(" · "))+'</p>').join("");
      return '<details><summary>'+esc([x.case,doc?.path,param?.name,state].filter(Boolean).join(" · "))+
        '</summary><p>预期　'+esc(x.hypothesis)+'</p><p>反例　'+esc(x.counterexample)+'</p>'+
        (param?'<p class="muted">'+esc(doc.source+" · "+param.pointer+" · "+param.quote)+'</p>':"")+
        events+details("检索依据与回执",{doc,choice:x,row})+'</details>';
    })).join("");
    html+=cardRow("接口检索对照",'<div class="basis">'+(selected||'<p>'+
      esc(queries.rounds?.some(r=>r.error)?"部分设计未完成":"未选择检索样本")+'</p>')+
      '<p class="muted">对已保存值和未提交值分别检索两次。仅在列表范围可核实时清除筛选并复查。结果只适用于本次样本。</p></div>');
  }
  const editor=s.editor_report;
  if(editor){
    const labels={observed:"两次读回一致",stopped:"模型停止",incomplete:"未能核实",planning:"模型选择中",
      preparing:"核对表单",executing:"提交与读回中"};
    const note=s.gaps?.find(g=>g.source==="private_editor")?.reason;
    const records=(editor.reads||[]).map(r=>
      '<p>'+esc(["第 "+r.number+" 次读取","HTTP "+r.status,r.subject?"本人":"身份未核实",
        r.private?"私有标识可见":"未核实私有标识",r.title?"标题相符":"标题未核实",
        r.body?"正文相符":"正文未核实",r.counts[2]?"出现未提交值":"未出现对照值"].join(" · "))+'</p>').join("");
    const failed=editor.read_error;
    const unreadable=failed?'<p>'+esc(["第 "+failed.number+" 次读取","HTTP "+failed.status,
      failed.html?"响应异常，未读取页面":"响应并非 HTML"].join(" · "))+'</p>':"";
    const status=editor.write ? (editor.write.status?"提交 HTTP "+editor.write.status:"提交结果未知"):"未提交";
    html+=cardRow("私有文本保存观察",'<div class="basis"><p>'+esc([labels[editor.state]||"未核实",status].join(" · "))+
      '</p>'+(note?'<p>'+esc(note)+'</p>':"")+records+unreadable+
      '<p class="muted">仅核对临时账号看到的结果，未验证他人访问权限。</p>'+
      details("样本与复读记录",{shape:editor.shape,choice:editor.decision,write:editor.write,reads:editor.reads,read_error:failed})+'</div>');
  }
  const shared=s.share_report;
  if(shared){
    const states={observed:"双方复读一致",stopped:"模型停止",unavailable:"未完成",precondition_missing:"前置条件不足",
      write_unconfirmed:"加入结果待确认",readback_incomplete:"复读未完成",planning:"正在设计",executing:"正在核对",
      incomplete:"证据不足",owner_only:"仅创建者列表可见",difference:"观察结果不同"};
    const names={self:"本人信息",detail:"记录详情",members:"成员列表",parent:"记录列表",linked:"关联列表"};
    const outcomes={identity:"身份已核实",unbound:"账号不匹配",same_user:"身份重合",available:"可加入",occupied:"已有成员",
      relation_unconfirmed:"未核实成员",relation_mismatch:"角色不符",added:"已收到回执",reader:"只读成员",
      control_hit:"命中反例",absent:"未见",prior_hit:"加入前可见",not_observed:"未见",different_object:"记录不同",
      owner_mismatch:"所有者不同",same:"匹配",unconfirmed:"结果待确认"};
    const segment=(row,label)=>{
      const title=label+" · "+(states[row.state]||"待核实")+" · "+(row.events||[]).length+" 次请求";
      return '<details><summary>'+esc(title)+'</summary>'+
        [row.decision?.purpose,row.decision?.expected,row.decision?.counterexample].filter(Boolean).map(v=>'<p>'+esc(v)+'</p>').join("")+
        (row.events||[]).map((x,i)=>'<p>'+esc([(i+1)+". "+(x.actor==="member"?"创建者":"读者"),
          x.phase==="add_reader"?"加入只读成员":names[x.view],x.status?"HTTP "+x.status:"",outcomes[x.observation]||"等待响应"].filter(Boolean).join(" · "))+'</p>').join("")+
        details("请求与核对依据",row)+'</details>';
    };
    const rows=(shared.turns||[]).map(t=>segment(t,t.origin?t.origin.case+" / #"+t.origin.parent:"协作选择")+
        (t.followup?segment(t.followup,"关联记录"):"")).join("");
    html+=cardRow("跨角色协作",'<div class="basis">'+rows+((shared.unbound||[]).length?
      '<p>缺少身份或记录依据，未执行 '+shared.unbound.length+' 项</p>':"")+
      '<p class="muted">仅记录两位临时用户实际看到的内容，未验证写入限制。</p>'+details("模型与协作记录",shared)+'</div>');
  }
  const ct=s.child_report;
  if(ct){
    const labels={owner_only:"创建者两次核对一致",not_in_peer_responses:"创建者核对一致，对照列表未见",
      also_in_peer_responses:"创建者核对一致，对照列表也可见",difference:"关联关系或读回复查不一致",
      peer_difference:"对照记录不一致",incomplete:"复核不完整",insert_unconfirmed:"新增结果未确认",
      stopped:"模型已停止",unavailable:"无法完成复核",precondition_missing:"前置条件不足",
      planning:"正在设计",executing:"正在核对",model_unavailable:"模型请求未完成"};
    const phases={before:"创建前",baseline:"对照账号基线",insert:"新增",detail:"详情",list:"列表",
      peer:"对照账号列表",peer_repeat:"对照账号复读",list_repeat:"列表复读",detail_repeat:"详情复读"};
    const results={absent:"未见",same:"匹配",same_id_only:"仅编号相同",control_hit:"命中反例",prior_hit:"基线已存在",
      wrong_parent:"所属记录不同",wrong_record:"记录不同",id_preexisted:"编号已存在",ambiguous:"多条匹配",unconfirmed:"待核实"};
    const rows=(ct.turns||[]).map(t=>{
      const events=(t.events||[]).map(x=>'<p>'+esc([phases[x.phase]||x.phase,x.method+" "+x.path,
        x.status?"HTTP "+x.status:"",results[x.observation]||x.error||"等待结果"].filter(Boolean).join(" · "))+'</p>').join("");
      const origin=t.origin?(t.origin.case+" / #"+t.origin.parent+" · "):"";
      const design=[t.decision?.purpose,t.decision?.expected,t.decision?.counterexample].filter(Boolean);
      return '<details><summary>'+esc(origin+(labels[t.state]||t.state))+'</summary>'+
        design.map(x=>'<p>'+esc(x)+'</p>').join("")+events+details("用例与请求记录",t)+'</details>';
    }).join("");
    html+=cardRow("关联记录复查",'<div class="basis">'+rows+
      ((ct.unbound||[]).length?'<p>缺少可核对主记录的操作 '+ct.unbound.length+' 项</p>':"")+
      '<p class="muted">仅核对本次新增记录与实际返回的列表。角色差异仍需对照业务要求。</p>'+
      details("关联操作与模型记录",ct)+'</div>');
  }
  const surface=s.surface_report;
  if(surface){
    const labels={observed:"两次看到新记录",compared:"已比较角色页面",restricted_observation:"记录可见，部分请求受限",
      not_observed:"未确认显示",owner_only:"只确认了创建者",no_entry:"未见可用导航",unavailable:"页面核对中断",
      model_unavailable:"模型选择未完成",missing_parent:"原始读写证据不足",unstable:"两次读取不一致",
      counterexample_hit:"页面出现未提交的对照值",denied:"拒绝访问",not_offered:"此身份未见该入口",
      visible:"正文可见",partial:"部分可见",unconfirmed:"页面状态未确认"};
    const blocks=(surface.trials||[]).map(t=>{
      const resource=s.plan?.surface?.resources?.find(r=>r.case===t.case);
      const turns=(t.rounds||[]).map(r=>{
        const rows=(r.reads||[]).map(x=>{
          const samples=x.pages.map(v=>v.error||("HTTP "+v.status+" · 匹配 "+v.hits.join(" / ")+
            " · 对照 "+v.controls.join(" / ")+(Object.keys(v.blocked||{}).length?" · 有请求受限":"")));
          return '<p>'+esc([x.actor,labels[x.state]||x.state,...samples].join("　"))+'</p>';
        }).join("");
        return '<p><b>'+esc("#"+r.call+"　"+(r.selected?.path||"停止或未执行"))+'</b></p>'+
          '<p>'+esc(r.decision?.purpose||r.error||"正在规划")+'</p>'+rows;
      }).join("");
      return '<details><summary>'+esc([t.case,resource?.path,labels[t.state]||"正在核对"].filter(Boolean).join(" · "))+
        '</summary><p>'+esc(resource?.goal || "")+'</p>'+turns+details("页面、选择与记录来源",t)+'</details>';
    }).join("");
    html+=cardRow("跨端核对",'<div class="basis">'+blocks+
      '<p class="muted">核对已写入的测试记录。每个页面用两个新会话读取。页面未显示记录，无法单独证明权限规则。</p></div>');
  }
  const rolePlan=s.automation?.role_collection;
  if(rolePlan){
    const res=s.role_collection_result, sample=rolePlan.selection||rolePlan.decision, actors={
      seed_admin:"创建者",reader:"读取成员",control:"对照成员"
    }, outcome={consistent:"样本一致",needs_review:"出现意外可见记录，待复核",
      inconclusive:"证据不足",blocked:"执行受阻",running:"执行中",unavailable:"条件不足",
      declined:"模型未选择",unsupported:"引用未匹配",planned:"已冻结",planning:"设计中",discovery:"正在发现入口"},
      reply={accepted:"提交已受理",denied:"访问被拒",matched:"读回一致",
        unexpected_visibility:"出现意外可见记录",blocked:"执行受阻",inconclusive:"证据不足"};
    const body=(res?.events||[]).map(ev=>{
      const event=ev.kind==="create"?"新建记录 "+ev.after:
        ev.kind==="recheck"?"独立会话复核":ev.after?"第 "+ev.after+" 次写入后":"写入前";
      const hits=ev.visible?.map((v,i)=>v?String.fromCharCode(65+i):null).filter(Boolean);
      return '<p>'+esc([event,actors[ev.actor],ev.status&&"HTTP "+ev.status,reply[ev.result]||"执行中",
        hits?.length&&"可见 "+hits.join("、"),ev.ms!=null&&ev.ms+" ms",ev.error].filter(Boolean).join(" · "))+'</p>';
    }).join("");
    const scope=rolePlan.contract;
    html+=cardRow("跨角色业务核对",'<div class="basis"><p><b>'+esc(sample?.title||"读取权限与对照")+'</b> · '+
      esc(s.interruption || ["interrupted","cancelled"].includes(s.status) ? "已中断，仅保留过程" :
        res?.state==="consistent" && !s.role_sample_complete ? "已记录，待归档复核" :
        outcome[res?.state||rolePlan.state]||"尚未执行")+'</p>'+
      (rolePlan.error==="NoDomainWitness"?'<p>未找到对应业务原文，未写入样本。</p>':'')+
      (rolePlan.state==="unsupported"?'<p>'+esc(rolePlan.error)+'</p>':'')+
      (scope?'<p>'+esc(scope.path+' · '+scope.records+' 条样本 · '+scope.permission)+'</p>':'')+
      (scope?.source?'<p>领域依据　'+esc(scope.source.quote)+'</p>':'')+
      (scope?.role_basis==="observation_only"?'<p class="muted">缺少该对象的权限要求。角色差异只作记录。</p>':'')+
      (sample?.expected?'<p>预期　'+esc(sample.expected)+'</p>':'')+
      (sample?.counterexample?'<p>反例　'+esc(sample.counterexample)+'</p>':'')+
      (sample?.reason?'<p>'+esc(sample.reason)+'</p>':'')+
      (body?'<details open><summary>执行记录 · '+res.events.length+'</summary>'+body+'</details>':'')+
      (res?'<p class="muted">仅核对本次样本的列表可见性。详情、其他权限和完整需求仍需分别验证。</p>':'')+
      details("模型计划、依据与回执",{plan:rolePlan,result:res})+'</div>');
  }
  const pairs=s.automation?.pairs;
  if (pairs) {
    const trials=s.pairs_result?.trials||[], chosen=pairs.selection?.cases||[];
    const phase={list:"读取列表",first:"详情 A",second:"详情 B",repeat:"复读 A",list_again:"复查列表"};
    const status={consistent:"样本一致",difference:"详情差异待复核",identity:"身份不足",insufficient:"缺少两个可区分样本",
      unsupported:"未识别响应结构",unstable:"列表数据已变",unavailable:"响应未确认",executing:"执行中"};
    html+=cardRow("列表与详情核对",
      (chosen.length?chosen.map(item=>{
        const entry=pairs.options[item.choice-1], t=trials.find(x=>x.choice===item.choice);
        const sample=t?.events?.[0]?.sample;
        return '<details><summary>'+esc([item.title,t?status[t.state]:"待执行",item.actor].join(" · "))+'</summary>'+
           [item.expectation,item.counterexample,sample&&("对照字段 "+sample.field+"　对象 "+sample.items.map(o=>"#"+o.id).join("、"))]
           .filter(Boolean).map(text=>'<p>'+esc(text)+'</p>').join("")+
           (t?.events||[]).map(ev=>'<p>'+esc([phase[ev.phase],ev.path,ev.status&&"HTTP "+ev.status,
            ev.count!=null&&ev.count+" 条",ev.elapsed_ms!=null&&ev.elapsed_ms+" ms",ev.error].filter(Boolean).join(" · "))+'</p>').join("")+
           (entry.basis||[]).map(ref=>'<p>'+esc([ref.path+" · "+ref.line,ref.quote].join("　"))+'</p>').join("")+
           details("冻结用例与响应摘要",{item,trial:t})+'</details>';
      }).join(""):'<p>'+esc(pairs.selection?.reason||pairs.error||"正在核对接口文档")+'</p>')+
      '<p class="muted">仅核对当前身份下两条样本的编号和区分字段。权限、写入和全量覆盖另行验证。</p>');
  }
  const broadcast=s.automation?.broadcast;
  if (broadcast) {
    const design=broadcast.selection||{}, contract=broadcast.contract, test=s.broadcast_result;
    const selected=broadcast.options?.[design.choice-1];
    const labels={offline:"初始离线",publish:"推送合成信号",online:"状态转为在线",viewer:"独立浏览器",playback:"第一段画面",change:"切换后画面",viewer_summary:"画面复核",stop:"回收信号源",offline_again:"恢复离线"};
    const state=test?.verdict==="verified"?"两段画面已核实":test?.verdict==="inconclusive"?"证据不足":
      test?"正在验证":contract?"已设计":design.choice===0?"未选择":"设计未完成";
    const lines=(test?.events||[]).map(e=>{
      const ev=e.data||{};
      const samples=ev.frames?.map(f=>((f.time_ms/1000).toFixed(1)+" 秒 · "+f.samples.length+" 个采样点")).join("，");
      return '<p>'+esc([labels[e.step]||e.step,samples,ev.role==="anonymous"?"无登录会话":null,
        ev.matched!=null?ev.matched+"/2 段 · "+ev.resources+" 个媒体响应":null,(e.ms/1000).toFixed(1)+" 秒"].filter(Boolean).join(" · "))+'</p>';
    });
    html+=cardRow("直播推流与观看",'<div class="basis"><b>'+esc(design.title||"独立播放验证")+' · '+esc(state)+'</b><p>'+
      esc(design.expectation||"未取得可复核的用例")+'</p>'+lines.join("")+
      '<details><summary>依据与反例</summary><p>'+esc(design.counterexample||"未选择")+'</p>'+
      (selected?.basis||[]).map(ref=>'<p>'+esc(ref.path+" · "+ref.line+"　"+ref.quote)+'</p>').join("")+
      '</details><p class="muted">仅核对本次信号与浏览器播放。权限、多端兼容和负载需单独验证。</p>'+
      details("冻结用例与执行记录",{contract,result:test})+'</div>');
  }
  const pref=preferenceTrace(s);
  if (pref) {
    const {run,selected,option}=pref;
    const phases={initial:"初始状态",enable:"收藏",retained:"刷新后",disable:"取消收藏",restored:"再次刷新"};
    const steps=(run?.sessions||[]).map(rec => '<details><summary>'+esc("记录 "+(rec.record===1?"A":"B")+" · "+rec.events.length+" / 5 步")+'</summary>'+
      rec.events.map(e=>'<p>'+esc([phases[e.phase],"界面 "+choiceBits(e.ui),
        "本地存储 "+(e.storage.filter(x=>x.present.some(Boolean)).map(x=>choiceBits(x.present)).join("、")||"未见所选标记"),
        "观察到 "+e.requests+" 次请求",e.denied?"已拦截 "+e.denied+" 次请求":null].filter(Boolean).join(" · "))+'</p>').join("")+
        (rec.error?'<p>'+esc("未完成 · "+rec.error)+'</p>':"")+'</details>').join("");
    html+=cardRow("浏览器本地偏好",'<div class="basis"><b>'+esc(selected.title)+'</b><p>'+esc(pref.label+" · "+option.entry)+'</p><p>'+
      esc(option.basis.path+" · "+option.basis.line+"　"+option.basis.quote)+'</p><p>'+esc("预期　"+selected.expected)+'</p><p>'+
      esc("反例　"+selected.counterexample)+'</p>'+steps+
      '<p class="muted">两次独立匿名会话。点击期间拦截网络请求，刷新时比较请求方法、地址和资源类型。只覆盖本次样本和观察时段。</p>'+
      details("用例、模型选择和分步证据",pref)+'</div>');
  }
  const lookup=s.automation?.lookup, trial=s.lookup_result;
  const survey=s.automation?.search_survey;
  if(survey?.observed?.length){
    const explain={redirected:"跳转",not_ready:"未就绪",identity:"需要身份验证",unavailable:"未能读取",
      restricted:"请求受限",no_search:"无可用检索控件",needs_records:"缺少可区分的记录",available:"已看到搜索入口"};
    const rows=survey.observed.map(x=>[x.actor,x.entry,x.http?"HTTP "+x.http:null,explain[x.state]||"观察中",x.error].filter(Boolean).join(" · "));
    html+=cardRow("检索入口",'<div class="basis">'+esc(Object.entries(survey.counts||{}).map(([k,n])=>explain[k]+" "+n).join("　"))+
      '<details><summary>各身份和页面</summary><pre>'+esc(rows.join("\n"))+'</pre></details></div>');
  }
  if(lookup?.contract){
    const selected=lookup.selection, option=lookup.options[selected.choice-1];
    const phase={hit:"标题检索",miss:"无匹配对照",repeat:"新会话复查"};
    const status={pass:"已核实",review:"待复核",blocked:"证据不足"};
    html+=cardRow("标题检索与反例",'<div class="basis"><b>'+esc(selected.title)+'</b><p>'+esc(option.basis.path+" · "+option.basis.line+" · "+option.basis.quote)+'</p><p>'+
      esc([option.actor,option.entry,option.form?.mode==="live_filter"?"页内过滤":null,status[trial?.verdict]||"等待执行"].filter(Boolean).join(" · "))+'</p>'+
      (trial?.reads||[]).map(r=>'<p>'+esc([phase[r.phase],r.error||"HTTP "+r.http,"匹配标题 "+(r.after?.filter(h=>h===lookup.contract.object).length??"—"),r.live_filter?(r.restored?"已恢复 "+r.cleared.length+" 条":"未恢复原列表"):null].filter(Boolean).join(" · "))+'</p>').join("")+
      details("模型选择与检索回执",{selected,option,trial})+'</div>');
  }
  const publication=s.automation?.publication, run=s.publication_result;
  if(publication?.contract){
    const selected=publication.selection;
    const option=publication.options[selected.choice-1];
    const phase={before:"发布前",after:"发布后",repeat:"新会话复读"};
    const status={pass:"两次读回一致",review:"结果有差异",blocked:"证据不足"};
    html+=cardRow("发布与匿名订阅",'<div class="basis"><b>'+esc(selected.title)+'</b><p>'+esc(option.basis.path+" · "+option.basis.line+" · "+option.basis.quote)+'</p><p>'+
      esc(option.actor+" → 匿名读者 · "+(status[run?.verdict]||"等待执行"))+'</p>'+
      (run?.reads||[]).map(r=>'<p>'+esc([phase[r.phase],r.kind.toUpperCase(),"HTTP "+r.http,"新标题 "+(r.matched??"—"),"无匹配对照 "+(r.negative??"—")].join(" · "))+'</p>').join("")+
      (run?.article ? '<p>'+esc("匿名正文 · "+({reobserved:"两个新会话读回同一标题和正文",review:"观测不一致，待复核",blocked:"证据不足"}[run.article.state]||"等待执行"))+'</p>'+
        details("正文与反例",run.article) : "")+
      (run?.revalidation ? details("订阅缓存复查（仅诊断）",run.revalidation) : "")+
      details("模型选择与订阅回执",{selected,option,run})+'</div>');
  }
  if(env?.assembly){
    const g=env.assembly;
    html+=cardRow("服务编排",'<div class="basis"><b>'+esc(states[g.state]||g.state)+'</b><p>'+esc(g.selection?.purpose||g.error||"")+'</p>'+details("组件来源与启动回执",g)+'</div>');
  }
  if(attempts.length || env?.ready?.partial) {
    html+=cardRow("环境恢复",'<div class="basis">'+
      (env.ready?.partial?'<p>首页异常，仅确认 '+esc(env.ready.probe)+' 可响应</p>':'')+
      attempts.map(t=>{
        const opt=t.options?.[(t.selection?.choice||0)-1] || (t.options?.length===1 && t.options[0]);
        const status=opt?.kind==="release_assets" && t.state==="verified" ? "已切换，同源脚本可用" :
          opt?.kind==="release_assets" && t.trial?.state==="rolled_back" ? "保留原实例" : states[t.state]||t.state;
        return '<details><summary>'+esc([methods[opt?.kind]||"恢复评估",status,t.response?.status && "HTTP "+t.response.status, t.after_collection?.count!=null&&t.before_collection?.count!=null&&("记录 "+t.before_collection.count+" → "+t.after_collection.count),(t.trial?.duration_ms??t.duration_ms)!=null && (((t.trial?.duration_ms??t.duration_ms)/1000).toFixed(1)+" s")].filter(Boolean).join(" · "))+
          '</summary><p>'+esc(t.selection?.purpose || t.error || "")+'</p>'+identitySurvey(t)+
          (opt?.kind==="pair_frontend"?
            '<p>'+esc([opt.ui?.directory,opt.backend?.directory,opt.probe].filter(Boolean).join(" → "))+'</p><p>'+
            esc([t.observed?.missing?.[opt.probe]?.reads?.map(r=>"原请求 "+r.status+(r.kind==="html"?" HTML":"")).join(" / "),
              t.pair_reads?.length?"全新会话读回 "+t.pair_reads.length+" 次":null,
              t.state==="ready"?"已切换":t.rollback?"保留原实例":null].filter(Boolean).join(" · "))+'</p>':"")+
          (["web_state","web_entry"].includes(opt?.kind)?
             '<p>'+esc([opt.directory,(opt.chain||[]).join(" → "),opt.lock].join(" · "))+'</p><p>'+
             esc([opt.runtime==="next-dev"?"Next.js 开发站点":opt.runtime==="node-service"?"Node.js 服务":"TypeScript 服务", "端口 "+opt.port,
               t.state==="ready"?"服务与网关已核实":"未确认启动"].join(" · "))+
             '</p>'+(opt.kind==="web_state"?'<p>'+esc((opt.providers||[]).map(x=>x.kind+' · '+x.field+
               ((t.data_services?.providers||[]).some(v=>v.service===x.service)?" 已就绪":" 未确认")).join("　"))+'</p>'+
               (opt.migration?'<p>'+esc([opt.migration.script,t.data_services?.migration?.exit_code!=null&&("退出码 "+t.data_services.migration.exit_code),
                t.data_services?.migration?.tables!=null&&("表数 "+t.data_services.before+" → "+t.data_services.migration.tables),
                t.data_services?.after!=null&&("启动后 "+t.data_services.after)].filter(Boolean).join(" · "))+'</p>':""):"")+
             '<p class="muted">仅用于隔离试运行，未核对生产部署。</p>':"")+
          (opt?.kind==="fixture_member"?'<p>来自 '+esc(opt.source+' · 第 '+opt.line+' 行')+'。仅准备测试身份，不计入真实邮箱验证。</p>'+(t.landings?.length?details("同一入口的身份对照",t.landings.map(v=>({身份:v.actor,入口:v.start||"/",实际到达:v.path,响应:v.status,要求邮箱验证:v.gate?"是":"否"}))):""):"")+details("失败现场、候选配置与回执",t)+'</details>';
      }).join("")+'</div>');
  }
  if (cmd) {
    const name=cmd.selection?.title||"命令行用例";
    html+=cardRow("命令行业务验证", '<div class="basis"><p>'+esc(name)+' · '+esc(result?(s.status==="running"?"执行中":trialStatus[result.verdict]):cmd.contract?"待执行":"未绑定")+'</p>'+
      '<p class="muted">独立记录，不能据此判定整个项目可交付。</p>'+
      details("需求原文与冻结步骤",cmd)+
      (result?.trials||[]).map((t,i)=>'<details><summary>第 '+(i+1)+' 轮 · '+t.records.length+' 步</summary>'+
        t.records.map(r=>details([labels[r.op],r.status==="running"?"执行中":r.exit===0?"进程正常":"进程异常",r.observation?.count!=null?"匹配 "+r.observation.count+" 条":"",r.duration_ms!=null?seconds(r.duration_ms):""].filter(Boolean).join(" · "),r)).join("")+'</details>').join("")+'</div>');
  }
  return html;
}
function choiceBits(values) {
  return ["A","B"].filter((_,i)=>values[i]===true).join("、")||"均未选中";
}
function preferenceTrace(s) {
  const plan=s.plan?.automation?.browser_preference||s.automation?.browser_preference;
  if(!plan?.contract||!plan.selection?.choice)return null;
  const selected=plan.selection,option=plan.options?.[selected.choice-1], run=s.preference_result;
  if(!option) return null;
  const state = run?.parent===s.digest&&s.digest ? run.verdict : null;
  const labels={consistent:"两条样本均与对照一致",storage_difference:"存储记录有差异",display_difference:"显示状态与操作不符",storage_unresolved:"未定位唯一存储项", requests_observed:"观察到额外网络请求",traffic_unknown:"刷新请求有差异",incomplete:"未获得完整记录",pending:"核对中"};
  return {option,selected,run,contract:plan.contract,label:labels[state]||(run?"记录待复核":"未执行")};
}
const pilotActions = {
  compare_pages: "比对列表与详情", compare_json: "复读接口样本", compare_content: "复查页面正文",
  revisit: "复查已创建对象", catalog: "入口目录", fill: "填写", enter: "确认输入",
  open: "打开", reload: "刷新", home: "回到首页", reveal: "展开", switch: "切换身份",
  create: "创建", create_api: "接口创建", read_api: "接口读取", compare_accounts: "双账号复查", search: "检索",
};
const actorLabels = {
  fixture_member: "临时样本成员", seed_admin: "初始管理员", reader: "读取成员", control: "对照成员", member: "普通成员",
  anonymous: "匿名", creator: "创建者", participant: "参与者", admin:"管理员",
};
const actorLabel = name => Object.hasOwn(actorLabels, name) ? actorLabels[name] : name;
const pilotAttempts = new Set(["create", "create_api", "search", "enter", "read_api", "compare_accounts", "compare_pages", "compare_json", "compare_content"]);
function formNote(row) {
  const counts = (view, field) => (view?.form_signals || []).reduce((n, f) => n + f[field], 0);
  const parts = [], view = row.after;
  if (row.action?.kind === "create" && row.authorization) {
    const submitted = row.status === "executed" && row.form_proof?.payload_checked;
    const repeated = submitted && (row.table_probe?.state === "returned" ||
      (row.list_probe?.reads?.length===2 && row.list_probe.reads.every(o=>o.outcome==="seen")) ||
      (row.location_reads?.length === 2 && row.location_reads.every(o => o.outcome === "same")));
    if (!submitted) parts.push("提交结果未确认");
    else if (!repeated) {
      const hits = view?.counts?.[row.action.slot] || 0;
      parts.push(hits ? "当前页面含标记，保存结果待复核" : "已收到响应，保存结果待复核");
    }
  }
  const profile=(view||row.before)?.form_profile;
  if (profile?.forms) {
    const labels={empty_required_menu:"必选菜单为空",submit_controls:"提交按钮需进一步确认",
      complex_controls:"含复合或受限控件",nonblank:"已有预填或勾选内容",no_creation_contract:"缺少可确认的新建操作"};
    const reasons=Array.from(new Set(profile.forms.flatMap(f=>f.reasons))).map(k=>labels[k]).filter(Boolean);
    if (reasons.length) parts.push("未提供新建操作 · "+reasons.join("、"));
  }
  if (view?.form_signals) {
    const invalid = counts(view, "flagged"), messages = counts(view, "messages"),
      missing = counts(view, "missing"), unavailable = counts(view, "unavailable");
    if (invalid || messages) parts.push("表单校验提示 " + messages + " 处，标记异常 " + invalid + " 项");
    if (missing) parts.push("尚有 " + missing + " 项必填");
    if (unavailable) parts.push(unavailable + " 个必选菜单无可用选项");
  }
  return parts.join(" · ");
}

function sampleNote(r) {
  const a = r.after?.sample;
  if (!a || r.status !== "executed") return "";
  const label = {same:"样本一致", denied:"对照身份被拒绝", difference:"样本有差异，待核对", unstable:"复读不稳定"};
  const scope = r.action.kind === "compare_pages"
    ? "两条记录的标题与对照标题"
    : r.action.kind === "compare_content" ? "正文 " + (r.action.baseline?.blocks?.length??"—") + " 块 · 顺序、字重与文本摘要"
    : r.action.baseline ? "当前响应 " + r.action.baseline.rows + " 条 · " + r.action.baseline.fields.join("、") : "未记录初始样本";
  return [actorLabel(r.actor) + " → " + actorLabel(a.peer),scope,a.checks.length + " 次读取",label[a.state] || "样本未核实"].join(" · ");
}
const previousLabel = {
  retained: "首条记录编号与提交字段未变",
  difference: "首条记录有差异",
  incomplete: "首条记录复查不完整",
};
const contrastLabels = {
  control_missing: "对照身份返回 404", control_forbidden: "对照身份返回 403",
  both_visible: "两个身份均可见", unstable: "与首次读回不一致", unverified: "未核实",
};

// Index only explicit edges in this job. A shared quote, route or title is
// insufficient to attach another case's work. Keep transport and evidence apart.
function stoppedGoal(r) {
  if (r.closure?.scope === "batch") return null;
  if (r.closure?.scope === "goal") {
    const n = r.closure.number;
    if (Number.isSafeInteger(n) && n > 0 && n === r.move?.goal && r.move?.choice === 0) {
      return r.batch?.[n - 1] || null;
    }
    return null;
  }
  return r.goal || (r.batch?.length === 1 ? r.batch[0] : null);
}

function draftTraces(s) {
  const drafts = s.automation?.discovery?.blueprints || [];
  const byId = new Map();
  const entries = drafts.map((draft, index) => {
    const trace = { draft, index, timeline: [], acted: false, observed: false };
    if (draft.id) byId.set(draft.id, byId.has(draft.id) ? null : trace);
    return trace;
  });
  const append = (id, title, note, record, acted, observed) => {
    const t = byId.get(id);
    if (!t) return;
    t.timeline.push({title, note, record, observed:!!observed});
    t.acted ||= !!acted;
    t.observed ||= !!observed;
  };
  const interrupted = s.interruption || ["interrupted", "cancelled"].includes(s.status);
  const closed = !interrupted && s.workflow_state === "COMPLETED" && s.sha256 &&
    ["completed", "blocked"].includes(s.status);
  const reviewIndex=s.draft_trace;
  if(closed && [1,2,3].includes(reviewIndex?.version) && reviewIndex.version===s.plan?.draft_trace_version && reviewIndex.parent===s.digest &&
     reviewIndex.rows?.length===entries.length && reviewIndex.rows.every((r,i)=>r.id===entries[i].draft.id)){
    reviewIndex.rows.forEach((r,i)=>{entries[i].progress=r;});
  }
  const pref=preferenceTrace(s);
  if(pref?.run && pref.run.parent===s.digest && s.digest){
    const acted=(pref.run.sessions||[]).some(r=>r.events?.some(x=>x.phase==="enable"));
    const observed=closed && pref.run.verdict==="consistent";
    append(pref.option.draft,"浏览器本地偏好 · "+pref.label,pref.selected.expected,pref,acted,observed);
  }
  const role = s.plan?.automation?.role_collection?.contract;
  const trial = s.role_collection_result;
  if (role && trial && s.digest && trial.parent === s.digest) {
    const events = trial.events || [];
    const sent = events.some(x => x.kind === "create" && x.sent === true);
    const observed = closed && s.role_sample_complete === true && trial.state === "consistent";
    const label = interrupted ? "已中断" : observed ? "独立回读与对照一致" :
      trial.state === "needs_review" ? "对照结果待复核" : closed ? "证据不足" : "尚未归档";
    const note = [role.path, events.length + " 步", "仅涉及本次样本"].join(" · ");
    for (const id of new Set([role.domain, role.roles].filter(Boolean))) {
      append(id, "跨角色样本 · " + label, note, {contract:role, result:trial}, sent, observed);
    }
  }
  const views = (s.plan?.automation?.discovery?.cases || []).filter(c =>
    c.kind === "linked-views" && c.view_draft);
  if (views.length) {
    const byCase = new Map();
    for (const group of s.coverage || []) for (const check of group.checks || []) {
      if (!byCase.has(check.contract_id)) byCase.set(check.contract_id, []);
      byCase.get(check.contract_id).push(check);
    }
    for (const c of views) {
      const checks = byCase.get(c.id) || [];
      const ids = new Set((c.assertions || []).map(x => x.id));
      const seen = new Set(checks.filter(x => ids.has(x.predicate_id) && x.evidence?.length &&
        !x.ambiguous && !x.operation_gaps?.length && ["pass","fail"].includes(x.verdict))
        .map(x => x.predicate_id));
      const complete = closed && ids.size && c.assertions.length === ids.size &&
        seen.size === ids.size && checks.length === ids.size;
      const status = interrupted ? "已中断" : complete ? "已取证" : "取证未完成";
      append(c.view_draft, "列表与详情 · " + status,
        [c.id, seen.size + " / " + ids.size + " 条断言有记录"].join(" · "),
        {case:c, checks}, false, complete);
    }
  }
  for (const [i, item] of (s.automation?.visibility?.cases || []).entries()) {
    const result = s.visibility_results?.[i];
    const state = {verified:"匿名可见范围已核实", review:"范围待复核", blocked:"证据不足"};
    append(item.contract?.draft, "公开范围 · " + (state[result?.state] || "尚未完成"),
      (result?.events || []).map(x => x.status && "HTTP " + x.status).filter(Boolean).join(" → "),
      {item, result}, result?.events?.some(x => x.phase === "create" && x.status), result?.state === "verified");
  }
  for (const flow of s.scenario_execution?.flows || []) {
    for (const r of flow.rounds || []) {
      if (!r.operation) continue;
      const observed = r.state === "observed" && r.readback;
      const outcome = observed ? (r.cross_role ? "跨身份读回" : "写入者读回") :
        r.state === "executing" ? "执行中" : "未核实";
      append(r.goal, "关联操作 " + r.call + " · " + outcome,
        [r.selection?.sample_text, r.selection?.purpose, r.path, previousLabel[r.initial], r.contrast && "对照访问被拒"].filter(Boolean).join(" · "),
        {parent:flow.parent_id, round:r}, r.events?.some(e => e.phase === "create" && e.status), observed);
    }
  }
  const pilot = s.pilot || {};
  const steps = pilot.steps || [];
  const byCall = new Map(steps.map(r => [r.call, r]));
  for (const r of steps) {
    for (const gap of r.deferred || []) {
      const id=r.batch?.[gap.goal-1], target=byId.get(id);
      if (!target) continue;
      target.stop=gap.required;
      append(id,"共同前提未满足",gap.observation,{call:r.call,goal:id,gap},false,false);
    }
    if (r.stop_detail?.required) {
      // A batch can span unrelated drafts. Only a single, explicit owner
      // can inherit the stop reason. The full batch stays in the pilot log.
      const goal = stoppedGoal(r);
      const target = goal && byId.get(goal);
      if (target) {
        target.stop = r.stop_detail.required;
        if (r.closure?.scope === "goal") {
          append(goal, "单项目标暂停", r.stop_detail.observation,
            {call:r.call, scope:r.closure, detail:r.stop_detail}, false, false);
        }
      }
    }
    if (!r.goal || r.status === "stop") continue;
    const kind = r.action?.kind, read = r.record_read, table = r.table_probe, obj = r.object_receipt;
    const done = r.status === "executed";
    const action = kind === "switch"
      ? "切换至" + actorLabel(r.action.actor)
      : [pilotActions[kind], read?.slot || r.action?.label || r.action?.collection].filter(Boolean).join(" ");
    const title = ["第 " + r.call + " 步", actorLabel(r.actor), action,
      r.http && "HTTP " + r.http,
      !done && ({thinking:"规划中", dispatched:"执行中", blocked:"受阻"}[r.status] || "未完成")];
    const notes = [r.move?.purpose, r.reason].filter(Boolean);
    if (r.restricted_view?.kind==="navigation_only") {
      const v=r.restricted_view;
      notes.push(v.path+" 已显示，"+(v.denied||[]).length+" 次后台请求受限。仅作入口线索。");
    }
    if (formNote(r)) notes.push(formNote(r));
    if (done && r.after?.account) {
      const check=r.after.account;
      const label={owner_only:"仅在创建者的两次响应中出现",shared:"两名成员各两次核对到同一编号",control_mismatch:"对照也有命中",owner_mismatch:"创建者读回不一致",peer_mismatch:"同级账号读回不一致",incomplete:"读取证据不足"};
      notes.push(check.ref+" · "+(label[check.state]||"待复核")+" · 仅限本次样本");
    }
    if (done && r.after?.list_read) notes.push("另一身份复查 · "+(r.after.list_read.outcome==="seen"?"行内唯一匹配":"未确认记录"));
    if (done && r.list_probe) notes.push("列表复查 "+r.list_probe.reads.filter(o=>o.outcome==="seen").length+" / 2 次匹配");
    if (done) {
      const labels={same:"一致",different:"与提交值不同，待复核",missing:"未显示",ambiguous:"列名不唯一",unaligned:"列未对齐",not_decimal:"格式待复核",unresolved:"无法定位"};
      const show=(who,rows)=>{for (const x of rows||[]) notes.push(who+" · "+x.field+" "+(labels[x.state]||"未核实"));};
      (r.list_probe?.reads||[]).forEach((x,i)=>show("创建者第 "+(i+1)+" 次",x.fields));
      show("另一身份",r.after?.list_read?.fields);
    }
    if (done && r.location_reads) notes.push("对象复查 "+r.location_reads.filter(o=>o.outcome==="same").length+" / 2 次匹配");
    if (done && r.after?.sample) notes.push(sampleNote(r));
    if (done && read) notes.push(read.slot + " · 页面命中 " + read.matches + " 次");
    if (done && obj) {
      notes.push(obj.same ? "编号与核对字段均相符" : obj.same_set ? "对照集合编号未变" : "未确认相符");
    }
    if (done && table) {
      notes.push(table.state === "returned" ? "服务端两次返回同一标记" : "服务端记录未核实");
      if (table.fields === "matched") notes.push("所选字段匹配");
      const visible = r.after?.counts?.[table.slot];
      if (Number.isInteger(visible)) notes.push("页面标记 " + visible + " 次");
    }
    append(r.goal, title.filter(Boolean).join(" · "), notes.join(" · "), r,
      done && pilotAttempts.has(kind), done && (Number.isInteger(read?.status) || Number.isInteger(obj?.status) || table?.state === "returned"));
  }
  for (const t of pilot.role_contrasts || []) {
    const source = byCall.get(t.edge?.call);
    if (!t.edge || !source || source.status !== "executed" || source.goal !== t.edge.goal) continue;
    append(source.goal, "身份复查 · " + (contrastLabels[t.state] || "未完成"),
      (t.observations || []).map(o => actorLabel(o.actor) + " HTTP " + o.status + " 命中 " + o.matches).join(" → ") +
        (t.state === "control_missing" ? "。404 无法单独证明访问被拒。" : ""),
      t, false, t.observations?.length);
  }
  for (const t of entries) for (const link of t.progress?.evidence || []) {
    if(link.channel!=="pilot_replay" || !link.readback) continue;
    const replay=pilot.replays?.[link.source-1], edge=replay?.edge;
    const writer=steps[edge?.write-1], reader=steps[edge?.read-1];
    if(!edge || replay.state!=="reobserved" || !reader || writer?.goal!==t.draft.id) continue;
    append(t.draft.id, "新会话复读 · "+(edge.cross_session?"另一身份":"同一身份"),
      "第 "+writer.call+" 步写入 → 第 "+reader.call+" 步读回 · "+actorLabel(edge.reader)+" · "+replay.path+
      " · 原标记唯一匹配，对照未命中", {writer,reader,replay},true,true);
  }
  const eventLabel={locate:"核对同一记录",peer:"第二成员读取",page:"浏览器显示",change:"更新临时记录",read_after:"重新读取"};
  for(const task of s.followup?.tasks||[]){
    for(const e of task.events||[]){
      const r=e.result||{}, borrowed=task.source.prepared_by && e.action==="locate";
      const observed=e.state==="observed" && !borrowed;
      const note=[borrowed?"复用测试数据":"",r.status?"HTTP "+r.status:"",
        e.action==="peer" && r.session_confirmed ? "已核对两名成员的身份":"",
        e.action==="page" && observed ? (r.matched?"显示与样本相符":"没有找到相符的显示内容"):"",
        e.action==="read_after" && observed ? (r.changed?"读到更新值":"读数与写入值不同"):"",
        e.state==="unknown"?"写入结果未知，未重复提交":e.state==="blocked"?"条件未满足":""].filter(Boolean).join(" · ");
      append(task.source.goal,eventLabel[e.action]||"关联操作",note,{event:e,source:task.source},observed,observed&&e.action!=="change");
    }
  }
  const planned=new Map();
  for (const b of s.pilot?.batches||[]) {
    for (const p of b.plan?.pathways||[]) planned.set(b.goals[p.goal-1],p);
  }
  for (const t of entries) {
    if (t.progress) {
      t.plan=planned.get(t.draft.id);
      const note=t.progress.stop;
      if(note?.channel==="review") {
        t.retro=s.business_plan?.rounds?.[note.call-1]?.decision?.gaps?.[note.index];
        if(t.retro) t.stop=t.retro.next_step;
      }
      t.acted=t.progress.progress==="attempt"||t.progress.progress==="readback";
      t.observed=t.progress.progress==="readback";
      for(const r of t.timeline) {
        if(r.record?.call && t.progress.readbacks.includes(r.record.call)) r.observed=true;
      }
    } else if(interrupted) {
      t.observed=false;
      for (const r of t.timeline) r.observed=false;
    }
  }
  return entries;
}

const draftPhases={readback:"有直接读回",attempt:"已尝试业务操作",limited_view:"仅见受限页面",preparation:"仅有过程记录",design:"仅完成设计"};
const draftReasons={unsupported_operation:"现有操作不支持",not_reached:"本批未推进到这一步",missing_basis:"依据不足",missing_identity:"缺少身份",missing_data:"缺少数据",missing_entry:"未发现入口",
  environment:"环境未就绪",external:"需要外部服务",no_progress:"未取得新证据",no_goal_reason:"批次结束，未说明此项原因",
  model_unknown:"组内有模型请求结果未知",time_budget:"本批探索时间用尽",requests_exhausted:"本批请求额度用尽",
  interrupted:"批次中断",operation_blocked:"有操作受阻",restricted_navigation:"后台请求受限",model_observed:"模型结束观察",
  no_protocol:"无适用的执行协议",not_dispatched:"未派发"};
function draftReason(row) {
  if (!row || row.context==="model_observed") return "";
  const label=draftReasons[row.context]||"原因待核对";
  return row.attribution==="retrospective"?"模型复盘 · "+label:row.attribution==="model"?"模型判断 · "+label:label;
}

function draftStatus(t) {
  if(t.progress) {
    const reason=t.progress.stop||!t.acted?draftReason(t.progress):"";
    return [draftPhases[t.progress.progress],reason].filter(Boolean).join(" · ");
  }
  const assigned = t.draft.cases?.length ? "共用依据的用例 " + t.draft.cases.join("、") : "";
  const status = t.observed ? "有读回记录" : t.acted ? "有业务尝试" : t.timeline.length ? "有过程记录" : "";
  return [assigned, status].filter(Boolean).join(" · ") || "暂无关联操作";
}

function draftList(s, discovery) {
  const traces = draftTraces(s);
  const linked = traces.filter(t => t.acted || t.observed);
  const rest = traces.filter(t => !t.acted && !t.observed);
  const inherited = traces.filter(t => typeof t.draft.call === "string" && t.draft.call.startsWith("sealed:")).length;
  const fromArchive = inherited ? '<p class="muted">本轮新设计 ' + (traces.length - inherited) +
    ' 条，复核后沿用 ' + inherited + ' 条。历史执行结果未计入本轮。</p>' : "";
  if(traces.length && traces.every(t=>t.progress)){
    const counts=Object.entries(draftPhases).map(([key,label])=>{
      const n=traces.filter(t=>t.progress.progress===key).length;
      return n?label+" "+n:"";
    }).filter(Boolean).join("　");
    const groups=new Map();
    for(const t of rest) {
      const reason=draftReason(t.progress)||draftPhases[t.progress.progress];
      if(!groups.has(reason)) groups.set(reason,[]);
      groups.get(reason).push(t);
    }
    const list=rows=>rows.map(t=>item("draft:"+t.index,t.draft.flow.title,draftStatus(t))).join("");
    return '<details class="drafts"><summary>模型业务草案 · '+traces.length+' 条</summary>'+
      '<p>'+esc(counts)+'</p><p class="muted">按实际进度归类。样本读回不代表整条用例通过。</p>'+
      fromArchive+list(linked)+Array.from(groups,([reason,rows])=>
        '<details class="draft-group"><summary>'+esc(reason)+" · "+rows.length+'</summary>'+list(rows)+'</details>').join("")+
      details("规划批次", discovery.draft_batches)+"</details>";
  }
  return '<details class="drafts"><summary>模型业务草案 · ' + traces.length + ' 条</summary>' +
    '<p class="muted">其中 ' + linked.length + ' 条有关联业务尝试或读回。分项记录不代表整条用例已通过。</p>' +
    fromArchive + linked.concat(rest).map(t => item("draft:" + t.index, t.draft.flow.title, draftStatus(t))).join("") +
    details("规划批次", discovery.draft_batches) + "</details>";
}

function relatedSamples(s, draft) {
  const groups = (s.relationship_review || []).filter(x => x.goal===draft.id);
  const captions = {matched:"两组写入与关联读回一致",difference:"关联读回有差异",incomplete:"尚未完成两组复查"};
  return groups.map(g=>{
    const rows = [0,1].map(i=>{
      const cells=g.records.map(j=>j.cells[i]);
      const terms=cells.map(c=>c.text).filter(Boolean);
      const names=cells.map(c=> c.text || "关联记录 #"+c.object_id);
      const proof=g.records.map((j,n)=>{
        const v=cells[n], role = v.actor==="creator" ? "创建者" : "参与者";
        return '<p><b>'+esc("操作 "+v.call+" · "+role+" · #"+v.object_id)+'</b><br>'+
          esc([j.collection,v.text,v.revisits.length?"复查步骤 "+v.revisits.join("、"):"尚无同用例复查"].filter(Boolean).join(" · "))+'</p>';
      }).join("");
      return '<details><summary>'+esc((i?"第二组　":"第一组　")+(terms.length ? terms : names).join(" · "))+
        '</summary>'+proof+'</details>';
    }).join("");
    const detail = g.readers.length ? g.readers.map(actorLabel).join("、")+"已复查" : "缺少同一身份的完整复查";
    return '<section class="draft-pair"><h3>'+esc(captions[g.state] || "关联记录")+'</h3>'+
      '<p class="muted">'+esc("同一父对象 · 两组各 "+g.records.length+" 条记录 · "+detail)+'</p>'+
      rows+'<p class="muted">仅核对接口返回的对象编号与提交字段，不计作整条用例通过。</p></section>';
  }).join("");
}

function draftDetail(s, index) {
  const t = draftTraces(s)[index];
  if (!t) return;
  const {draft, timeline} = t, f = draft.flow;
  const d = s.automation.discovery;
  const refs = (d.obligations || s.automation.baseline || []).filter(r => draft.refs?.includes(r.id));
  const text = lines => (lines || []).map(line => "<li>" + esc(line) + "</li>").join("");
  const latest = timeline.filter(r => r.observed).at(-1);
  const pairs = relatedSamples(s,draft);
  const prior = (d.draft_batches || []).find(b => b.call===draft.call)?.checkpoint;
  const origin = prior ? '<p class="muted">设计来自已封存任务 ' + esc(prior.parent.slice(0, 10)) +
    ' · 原调用 ' + esc(prior.number) + ' · 已重新核对原文</p>' + details("设计回执", prior) : "";
  const focus = latest && !pairs ? '<div class="read-summary"><b>' + esc(latest.title) +
    '</b><p>' + esc(latest.note) + '</p></div>' : "";
  const proposal=t.plan?'<details><summary>模型执行计划</summary><p>身份　'+esc(t.plan.actors.join(" → "))+
    '</p><p>操作　'+esc(t.plan.plan)+'</p><p>反例　'+esc(t.plan.countercheck)+'</p><p>备选路径　'+esc(t.plan.alternative)+'</p></details>':"";
  const review=t.retro?'<p><b>模型复盘</b>　'+esc(t.retro.explanation)+'</p>'+
    (t.retro.observations.length?'<p class="muted">关联操作　'+esc(t.retro.observations.map(n=>"#"+n).join("、"))+'</p>':""):"";
  const gap = t.stop
    ? '<p><b>模型提出的下一步</b>　' + esc(t.stop) + '</p>'
    : "";
  const records = timeline.map(r =>
    "<details><summary>" + esc(r.title) + "</summary>" +
    (r.note ? "<p>" + esc(r.note) + "</p>" : "") + details("操作原件", r.record) + "</details>").join("");
  panel(f.title, '<div class="draft-trace"><p class="muted">' + esc(draftStatus(t)) +
    ' · 仅列本次任务的直接关联记录</p>' + origin + '<h3>预期结果</h3><p>' + esc(f.expected) +
    '</p>' + pairs + focus + proposal + review + gap +
    (t.progress?details("进度来源与直接关联编号",t.progress):"")+'<h3>执行记录</h3>' +
    (records || '<p>暂无直接关联的分项或探索记录。</p>') +
    '<h3>用例设计</h3><p>' + esc((f.roles || []).join("、")) +
    '</p><ul>' + text(f.preconditions) + '</ul><ol>' + text(f.steps) +
    '</ol><h3>反例设计</h3><p>' + esc(f.counterexample) + '</p><h3>验收依据</h3>' +
    refs.map(r => "<details><summary>" + esc([r.path, r.line].filter(Boolean).join(" · ") || r.id) +
      "</summary><pre>" + esc(r.text) + "</pre>" + details("来源记录", r) + "</details>").join("") +
    details("草案原件", draft) + "</div>");
}

function explorationPanel(s, cardRow = card) {
  const j=s.pilot;
  if (!j) return "";
  const steps=j.steps || [], reads=j.readbacks || [];
  const labels = pilotActions;
  const status={thinking:"规划中",dispatched:"执行中",executed:"已操作",stop:"已停止",blocked:"受阻"};
  const counts=steps.filter(r=>r.status==="executed").length;
  const rechecks=steps.filter(r=>r.status==="executed" && r.action?.kind==="revisit" && r.object_receipt);
  const readStates={observed:"读到同一标记",refused:"服务拒绝访问",not_found:"未找到记录",login_required:"要求登录",unverified:"结果未确认"};
  const prerequisites = new Map();
  for (const r of steps) for (const v of [r.before, r.after]) {
    for (const item of v?.prerequisites || []) {
      const row={身份:v.actor,页面:v.path,必选字段:item.field,当时可选项:item.available};
      prerequisites.set(JSON.stringify(row),row);
    }
  }
  const groups=j.batches || [];
  const touched=new Set(steps.filter(r=>r.status==="executed" && !["switch","catalog"].includes(r.action?.kind)).map(r=>r.goal));
  const planned=new Set(groups.flatMap(b=>b.goals||[]));
  const policy=s.plan?.pilot;
  if (policy) {
    for (const id of policy.drafts || []) planned.add(id);
    const covered=new Set((s.automation?.discovery?.blueprints || [])
      .filter(b=>planned.has(b.id)).flatMap(b=>b.refs||[]));
    for (const id of policy.required || []) if (!covered.has(id)) planned.add(id);
  }
  const pending=[...planned].filter(k=>!touched.has(k));
  const acted=steps.filter(r=>r.status==="executed" && pilotAttempts.has(r.action?.kind));
  const goals=new Set(acted.map(r=>r.goal));
  const drafts=new Map((s.automation?.discovery?.blueprints || []).map(b=>[b.id,b.flow.title]));
  const reasonLabel={missing_basis:"缺少依据",missing_identity:"身份未准备",missing_data:"缺少业务数据",missing_entry:"未找到可执行入口",environment:"环境异常",external:"依赖外部服务",no_progress:"无新进展",observed:"已记录业务观察"};
  const stops=steps.filter(r=>r.stop_detail);
  const deferrals=new Map(steps.flatMap(r=>(r.deferred||[]).map(d=>[r.batch[d.goal-1],d])));
  const missed=[...planned].filter(id=>!goals.has(id)).map(id=>{
    const rows=steps.filter(r=>r.goal===id), blocked=rows.find(r=>r.status==="blocked");
    return {目标:drafts.get(id)||s.automation?.discovery?.obligations?.find(x=>x.id===id)?.text||id,
      进展:blocked?.reason||(rows.some(r=>r.status==="executed")?"仅观察或准备":"未执行"),
      停止原因:stops.find(r=>stoppedGoal(r)===id)?.stop_detail?.observation||deferrals.get(id)?.observation,
      ...(deferrals.has(id)?{原因分类:reasonLabel[deferrals.get(id).state],继续条件:deferrals.get(id).required,模型决策:deferrals.get(id).call}:{}),
      所在批次状态:groups.find(g=>g.goals?.includes(id))?.stop};
  });
  const flowLabels={locate:"原对象定位",peer:"第二成员读取",change:"编辑记录",page:"浏览器显示",read_after:"重新读取"};
  const flowStates={unknown:"写入结果未知",partial:"部分完成",observed:"已观察",unverified:"未核实",pending:"进行中",blocked:"受阻",difference:"读数存在差异",dispatch:"已提交",preparing:"准备中"};
  const goalTitles=new Map((s.plan?.automation?.discovery?.blueprints||[]).map(g=>[g.id,g.flow?.title]));
  const continuations=(s.followup?.tasks||[]).map(r=>{
    const title=goalTitles.get(r.source.goal)||"原业务目标";
    const line=r.events.map(e=>flowLabels[e.action]||e.action).join(" → ");
    const trace=r.events.map(e=>({操作:flowLabels[e.action],状态:flowStates[e.state],时间:e.started,响应:e.result?.status,
       成员身份已复查:e.result?.session_confirmed,内容已更新:e.result?.changed,页面显示相符:e.result?.matched,
       对象摘要:e.result?.object,异常:e.error}));
    const scope=r.evidence_index;
    const criteria=scope?.requirement;
    const reasons=scope?.gaps||[];
    const pending=r.turns.findLast(t=>t.decision?.action==="stop")?.decision?.reason;
    const basis=criteria?.basis?.map(o=>o.path&&o.line?o.path+" · "+o.line:"").filter(Boolean).join("、");
    const indicators=scope?.observations?.map(o=>({
      created_value:o.matched?"原始输入已读回":"读回内容不同",
      rendered_sample:o.matched?"浏览器显示与样本相符":"浏览器显示与样本不同",
      member_read:"第二成员读取 HTTP "+o.status+(o.owner_rechecked?"，创建者仍能读到原值":""),
      edited_value:o.matched?"编辑后独立读到新值":"编辑后读数不一致",
      list_times:"列表时间字段 "+Object.keys(o.times||{}).join("、")
    })[o.kind]).filter(Boolean);
    const detail=scope?[
      ["需求出处",basis],["预期",criteria?.expected],["反例",criteria?.counterexample],
      ["实际观察",indicators?.join("。")],["待核实",reasons.join("。")],["停止原因",pending]
    ].filter(([,v])=>v).map(([k,v])=>'<p><strong>'+k+'</strong>　'+esc(v)+'</p>').join(""):"";
    return '<details><summary>'+esc(title+" · "+flowStates[r.status])+'</summary><p>'+esc(line)+'</p>'+detail+
       details("逐步观测",trace)+details("操作依据",r.turns.map(t=>t.decision?.reason||t.error||"等待模型返回"))+'</details>';
  }).join("");
  const tableProbes=steps.filter(r=>r.table_probe);
  const tableState={returned:"两次返回同一记录",inconclusive:"记录未核实",unavailable:"无法复查"};
  return cardRow("自主探索",
    '<div class="basis"><p>'+counts+' 步操作 · '+acted.length+' 次业务尝试 · '+reads.length+' 次标记读回 · '+reads.filter(r=>r.cross_session).length+' 次跨会话读回</p>'+
    (continuations?"<h4>同一记录的后续验证</h4>"+continuations:"")+
    (tableProbes.length?details("服务端记录与页面显示",tableProbes.map(r=>({
      记录:r.table_probe.slot,入口:r.table_probe.path,服务器复读:tableState[r.table_probe.state]||"未核实",
      提交后页面可见标记:r.after?.counts?.[r.table_probe.slot]??"未观测",
      ...(r.table_probe.fields?{字段核对:({matched:"同一行两次匹配",difference:"返回字段有差异",unstable:"两次读取不一致",unverified:"未核实"})[r.table_probe.fields],比较字段:r.submitted_fields.fields.map(v=>v.field), ...(r.submitted_fields.clock?{提交时长分钟:r.submitted_fields.clock.minutes}:{})}:{}),
      响应:r.table_probe.observations.map(o=>({状态:o.status,匹配:o.cells?.matches,空白对照:o.cells?.absent,摘要:o.response_sha256}))}))):"")+
    '<p class="muted">探索结果仅供复核，不计入验收通过。</p>'+
    (groups.some(g=>g.stop==="time_budget")?details("已结束的探索时段",groups.flatMap((g,i)=>g.stop==="time_budget"?[{
      批次:i+1,秒数:Math.floor(g.window_closed.elapsed_ms/1000),已完成操作:g.operations,
      尚无业务尝试:g.without_business.length,原因:"已完成当前操作，剩余目标未核验"
    }]:[])):"")+
    (deferrals.size?details("模型暂缓的目标 · "+deferrals.size,Array.from(deferrals,([id,d])=>({
      目标:drafts.get(id)||id,原因分类:reasonLabel[d.state],依据:d.observation,继续条件:d.required,模型决策:d.call
    }))):"")+
    stops.map(r=>{
      const d=r.stop_detail, id=stoppedGoal(r);
      const owner=drafts.get(id) || (r.closure?.scope==="batch" ? "本批剩余目标" :
        id && r.closure?.scope==="goal" ? "目标 "+r.closure.number : "");
      return '<p><b>'+esc([owner,reasonLabel[d.category]||d.category].filter(Boolean).join(" · "))+'</b>　'+esc(d.observation)+'</p>'+
      (d.required?'<p>'+esc(d.required)+'</p>':"")+(d.alternatives?.length?details("考虑过的其他操作",d.alternatives):"");
    }).join("")+
    (prerequisites.size?details("待填写的必选项 · "+prerequisites.size,Array.from(prerequisites.values())):"")+
    (rechecks.length?details("同轮对象复查 · "+rechecks.length+" 次",rechecks.map(r=>({身份:r.actor,对象:r.action.collection,编号:r.action.root+" / "+r.action.step,响应:r.http,...(r.action.sample==="control_collection"?{对照集合:r.object_receipt.same_set===true?"编号未变":r.object_receipt.same_set===false?"检测到差异":"未完成",条数:r.object_receipt.count??"未知",匹配:r.object_receipt.matches??"未知"}:{同一对象:r.object_receipt.same?"相符":"未核实"})}))):"")+
    (missed.length?details("本轮探索尚无新业务尝试 · "+missed.length+" 个目标",missed):"")+
    (pending.length?'<p>'+esc(pending.length+" 个探索目标尚无页面或接口操作")+'</p>':"")+
    steps.map((r,i)=>'<details><summary>'+esc([i+1,r.actor,labels[r.action?.kind],r.action?.label || r.action?.field || r.action?.actor || r.action?.collection,status[r.status]].filter(Boolean).join(" · "))+
    '</summary><p>'+esc([r.move?.purpose,r.reason,r.http && "HTTP "+r.http,r.action?.source==="inventory" && "路由清单",r.object_receipt?(r.object_receipt.same?"对象与预期字段相符":"未确认同一对象"):r.after?.path].filter(Boolean).join(" · "))+'</p>'+
    (r.after?.sample?'<p>'+esc(sampleNote(r))+'</p>':"")+
    (r.sample_reads?details("分步读取 · "+r.sample_reads.length+" 次",r.sample_reads.map(t=>({
      身份:actorLabel(t.actor),页面:({list:"列表",first:"详情 A",second:"详情 B",json:"接口",content:"可见正文"})[t.view],
      地址:t.path,响应:t.status || "未确认",结果:({same:"一致",difference:"有差异",denied:"访问被拒绝",unavailable:"未核实"})[t.outcome],
      ...(t.view==="json" && t.observed?{当前响应记录数:t.observed.rows,字段:t.observed.fields}:{}),
      ...(t.view==="content" && t.observed?{正文块数:t.observed.blocks.length,
        加粗位置:t.observed.blocks.flatMap((b,i)=>b.weight>=600||b.emph?[i+1]:[]),
        含时间标签:t.observed.blocks.filter(b=>b.time).length}:{}),
      ...(t.matches?{比对次数:t.matches}:{}),
    }))):"")+
    (r.record_read?'<p>'+esc(r.record_read.slot+" · "+(readStates[r.record_read.state]||"结果未确认")+" · HTTP "+r.record_read.status+" · "+r.record_read.matches+" 个标记")+'</p>':"")+
    (formNote(r)?'<p>'+esc(formNote(r))+'</p>':"")+
    (r.form_proof?.payload_checked?'<p>'+esc("表单字段已核对 · "+r.form_proof.field+" · HTTP "+r.form_proof.status)+'</p>':"")+
    (r.after?.list_read ? details("另一身份复查列表",[{
      角色:r.after.list_read.actor,地址:r.after.list_read.path,标记:r.after.list_read.slot,
      记录命中:r.after.list_read.matches[0],未提交对照命中:r.after.list_read.matches[1],
      结果:r.after.list_read.outcome==="seen"?"唯一匹配":"未确认"
    }]) : "")+
    (r.list_probe ? details("创建后复查列表",r.list_probe.reads.map((o,i)=>({
      次序:i+1,角色:o.actor,地址:o.path,响应:o.status || "未取得",
      可见记录行:o.rows ?? "未知",记录命中:o.matches?.[0] ?? "未知",未提交对照命中:o.matches?.[1] ?? "未知",
      结果:({seen:"唯一匹配",unverified:"未确认",unavailable:"读取受阻"})[o.outcome]
    }))) : "")+
    (r.location_reads ? details("创建后复查对象",r.location_reads.map((o,i)=>({
      次序:i+1,角色:o.actor,地址:o.path,响应:o.status || "未取得",
      标题比对:({same:"唯一匹配", difference:"不匹配",denied:"未获访问权限",unavailable:"未核实"})[o.outcome]
    }))) : "")+
    (r.structured_fields?details("实际提交字段",r.action.inputs.map((i,n)=>{
      const pick=r.structured_fields.picks.find(p=>p.field===n+1);
      return {字段:i.field,类型:({marker:"唯一标记",detail:"合成内容",blank:"留空",select:"下拉选择",number:"数字",retained:"沿用原值"})[i.type],
        ...(pick?{选项:pick.option+" / "+i.count,选择依据:pick.via==="model"?"模型选择":"表单预设"}:{}),
        摘要:r.structured_fields.values[n]};
    })):"")+
    (r.countercheck?'<p>'+esc("检索对照 · "+r.countercheck.object+" · "+r.countercheck.actor+" · 上次命中 "+(r.countercheck.observed??"—")+" · 待核对"+(r.countercheck.next_query==="absent"?"无匹配条件":"清空后的结果"))+'</p>':"")+
    details("依据、候选操作与前后状态",r)+'</details>').join("")+
    (j.role_contrasts||[]).map(t=>'<details><summary>'+esc(t.edge.slot+" · 身份复查 · "+
      (contrastLabels[t.state]||"进行中"))+
      '</summary><p>'+esc(t.observations.map(x=>(x.actor==="reader"?"读取":"对照")+" HTTP "+x.status+" · 命中 "+x.matches).join(" → "))+
      '</p>'+(t.state==="control_missing"?"<p>404 只说明该身份未找到记录，无法单独证明权限规则。</p>":"")+
      details("用例、创建步骤及会话复查记录",t)+'</details>').join("")+
    (j.client_resets?.length?details("会话重建记录",j.client_resets):"")+details("分组与停止原因",j.batches)+details("同一对象读回",reads)+details("检索对照",j.contrasts || [])+(j.replays?.length?details("独立会话复读 · "+j.replays.filter(r=>r.state==="reobserved").length+" / "+j.replays.length+" 一致",j.replays):"")+'</div>');
}
function provenance(s, cardRow = card) {
  const a = s.automation,
    d = a?.discovery,
    env = a?.environment;
  const items = d?.obligations || a?.baseline || [];
  const statuses = new Map((s.acceptance?.rows || []).map(r=>[r.id,r.status]));
  const labels = {pass:"已验证",fail:"未满足",unmapped:"未覆盖",blocked:"受阻",review:"待复核",conflict:"依据冲突"};
  const full = {allow:"通过",reject:"拒绝",inconclusive:"依据不足"}[s.project_decision] || "未判定";
  const ledger = !a?.baseline ? "" : cardRow("交付范围 · "+full,
    '<p>必验 '+items.filter(i=>i.required).length+' 项 · 已验证 '+(s.acceptance?.counts?.pass||0)+' 项 · 未满足 '+(s.acceptance?.counts?.fail||0)+' 项</p>' +
    (s.input.scope_confirmed ? "" : "<p>范围未确认，仅报告已执行部分</p>") +
    items.filter(i=>i.required).map(i=>'<details><summary>'+esc((labels[statuses.get(i.id)]||"待执行")+" · "+i.text)+'</summary><pre>'+esc(JSON.stringify(i,null,2))+'</pre></details>').join("")+
    (a?.provenance?.inputs ? details("快照核对 · 文件 "+a.provenance.inputs.matched+" / "+a.provenance.inputs.git_entries+
      (a.environment?.git_links?" · 执行副本还原链接 "+a.environment.git_links.restored.length:""),
      {...a.provenance.inputs,restored:a.environment?.git_links}) : "")+
    (d?.draft_status ? draftList(s, d) : "") +
    (d?.interaction ? details("模型选路与业务操作",d.interaction) : "")+
    (s.live_decisions?.length ? details("执行期模型决策与补充读回",s.live_decisions) : "")+
    (s.business_controls?.length ? details("同字段前后对照",s.business_controls) : "")+
    details("全部依据与关联用例",items)+details("业务理解与反例",d?.semantics||[])+details("材料阅读与未采信引文",d?.reading||[])+
    (s.adaptive? details("只读探索记录（不计入通过）",s.adaptive):""));
  if (!env) return ledger;
  const cases = d?.cases || [],
    services = env.services || [];
  const notes = [...(env.warnings || []), ...(d?.limits || [])];
  return ledger+cardRow(
    "验收依据与范围",
    '<div class="basis"><p class="muted">' +
      esc(
        (d?.documents?.length || 0) +
          " 份文档 · " +
          (d?.operations?.length || 0) +
          " 个操作 · " +
          services.length +
          " 个容器",
      ) +
      "</p>" +
      (d?.inventory?.routes?.length
        ? details("框架路由清单 · " + d.inventory.routes.length + " 条（含动态路径，未计入验收项）",d.inventory.routes)
        : "") +
      (d?.inventory?.observed?.length
        ? details("页面导航记录 · " + d.inventory.observed.length + " 条",d.inventory.observed)
        : "") +
      routeSummary(s.route_review) +
      batchSummary(s, d, env) +
      cases
        .map(
          (c, i) =>
            '<details class="citation"><summary><span class="mono">' +
            String(i + 1).padStart(2, "0") +
            "</span>" +
            esc((c.strategy ? "跨角色 · " : "") + c.goal) +
            "</summary>" +
            c.basis
              .map(
                (ref) =>
                  '<p class="mono">' +
                  esc(ref.path) +
                  " · L" +
                  ref.line +
                  (ref.end > ref.line ? "–" + ref.end : "") +
                  "</p><pre>" +
                  esc(ref.quote) +
                  "</pre>",
              )
              .join("") +
            (c.assumption
              ? '<p class="muted">' + esc(c.assumption) + "</p>"
              : "") +
            strategyView(s, c) +
            "<small>执行步骤 · " +
            esc(c.steps.join(" → ")) +
            (d.sample_choices?.[c.id]
              ? " · 模型选样 " +
                esc(
                  d.sample_choices[c.id].options[d.sample_choices[c.id].choice],
                )
              : "") +
            "</small></details>",
        )
        .join("") +
      (notes.length
        ? '<p class="amber">' + esc(notes.join(" · ")) + "</p>"
        : "") +
      (d?.unmapped?.length
        ? details("未覆盖的文档接口 · " + d.unmapped.length, d.unmapped)
        : "") +
      (d?.excluded?.length
        ? details("外部依赖 · " + d.excluded.length, d.excluded)
        : "") +
      (s.diagnostics?.length ? details("运行时异常摘要", s.diagnostics) : "") +
      details("环境与依赖记录", env) +
      "</div>",
    label(cases.length + " 条候选用例", "neutral"),
  );
}
// The summary uses only recorded states. An exploration result never promotes a gate.
function audit(s,title,body,end="") {
  const a=s.automation||{},env=a.environment||{}, d=a.discovery||{};
  const observations={
    "公开范围验证":[s.visibility_results,a.visibility?.cases,"匿名访问样本"],
    "跨角色业务验证":[s.transfer_results,a.transfers?.cases,"仅限本次角色"],
    "关联业务操作":[s.scenario_execution?.flows,null,"关联操作"],
    "同级账号对照":[s.peer_result?.samples,null,"仅限对照账号"],
    "接口响应核对":[s.response_review?.samples,s.plan?.responses?.rules,"仅限已读字段"],
    "接口检索对照":[s.query_result?.samples,null,"检索样本"],
    "私有文本保存观察":[s.editor_report,null,"仅作观察"],
    "跨角色协作":[s.share_report,null,"协作样本"],
    "关联记录复查":[s.child_report,null,"关联记录"],
    "跨端核对":[s.surface_report,null,"仅限已测端"],
    "跨角色业务核对":[s.role_collection_result,null,"列表可见性"],
    "列表与详情核对":[s.pairs_result?.trials,a.pairs?.selection?.cases,"仅限所选对象"],
    "直播推流与观看":[s.broadcast_result,null,"合成信号"],
    "浏览器本地偏好":[s.preference_result,null,"仅限当前浏览器"],
    "标题检索与反例":[s.lookup_result,null,"检索样本"],
    "发布与匿名订阅":[s.publication_result,null,"匿名读取"],
    "服务编排":[env.assembly,null,"运行环境"],
    "环境恢复":[env.recovery,null,"环境操作"],
    "环境与用例设计":[a.preparation?.environment,d.blueprints,"环境准备进度"],
    "隔离测试身份":[d.test_identities||env.member_setup,null,"身份准备"],
    "自主探索":[s.pilot?.steps,null,"推断预期 · 仅作观察"],
    "命令行业务验证":[s.command_result,null,"仅限命令行"],
    "检索入口":[a.search_survey,null,"入口发现"]
  };
  const [source,targets,boundary]=observations[title]||[];
  const rows=Array.isArray(source)?source:source?[source]:[];
  const names={ready:"已就绪",verified:"已核实",pass:"通过",matched:"匹配",consistent:"样本一致",
    blocked:"受阻",unavailable:"不可用",review:"待复核",difference:"有差异",observed:"已观察",
    incomplete:"未完成",inconclusive:"证据不足",executed:"已操作",executing:"执行中",unverified:"未核实",stop:"已停止"};
  const counts=new Map();
  for(const r of rows){
    const key=r?.verdict||r?.state||r?.status;
    const text=names[key]||statusNames[key]||"见明细";
    counts.set(text,(counts.get(text)||0)+1);
  }
  const result=[...counts].map(([key,n])=>key+(rows.length>1?" "+n:"")).join(" · ");
  const scope=title.startsWith("交付范围");
  const sample=rows[0]?.path||rows[0]?.events?.[0]?.path||targets?.[0]?.path||
    (targets?.length?targets.length+" 项计划":rows.length?rows.length+" 条记录":s.input.repository||s.input.url||"—");
  const state=result||(scope?gateNames[s.project_decision]:null)||
    (boundary?(s.status==="running"?"执行中":"见明细"):"查看依据");
  return `<details class="audit"><summary><b>${esc(title)}</b><span title="${esc(sample)}">${esc(sample)}</span>
    <span>${esc(state)}</span><small>${esc(boundary||(scope?"项目门禁":"依据与范围"))}</small></summary>
    <div class="audit-body">${end}${body}</div></details>`;
}
function ledger(s) {
  const renderRow=(...args)=>audit(s,...args);
  const html=provenance(s,renderRow)+recoveryPanel(s,renderRow)+explorationPanel(s,renderRow);
  return html?'<section><div class="audit-head"><b>专项核对</b><span>路径 / 样本</span><span>记录状态</span><span>核对范围</span></div>'+html+'</section>':'<p>本次任务没有专项核对记录。</p>';
}
function assertions(checks) {
  const review=[],passed=[];
  checks.forEach((c,i)=>{
    const x=observed(c);
    const path=x.probe?.pointer||x.probe?.url||x.probe?.locator?.value||c.predicate_id;
    const html=`<div class="assertion">
      <button class="assert-title" data-detail="check:${i}">${label(statusNames[c.verdict]||c.verdict,c.verdict)}
      <b>${esc(x.title)}</b> <code>${esc(path)}</code>
      ${label(c.basis==="assumption"?"推断预期 · 仅作观察":criterionSource(c),"neutral")}
      <span class="link">核对证据 ↗</span></button>${compare(c,i)}</div>`;
    (c.verdict==="pass"?passed:review).push(html);
  });
  return [[review,"未通过与待复核",true],[passed,"已通过",!review.length]].map(([rows,title,open])=>
    rows.length?`<details class="assertions" ${open?"open":""}><summary>${title}　${rows.length}</summary>${rows.join("")}</details>`:"").join("");
}
function flow(s, checks) {
  const focus = Math.max(
    0,
    checks.findIndex((c) => c.verdict === "fail"),
  );
  const c = checks[focus];
  let actions = (s.actions || [])
    .map((t, i) =>
      item(
        "action:" + i,
        action(t.action),
        seconds(t.duration_ms) + " · " + t.contract_id,
        t.observed_value?.status && t.action.kind === "http_request"
          ? label(
              "HTTP " + t.observed_value.status,
              t.observed_value.status >= 400
                ? s.results?.find((r) => r.contract_id === t.contract_id)
                    ?.verdict === "pass"
                  ? "neutral"
                  : "fail"
                : "pass",
            )
          : label(t.ok ? "成功" : "未成功", t.ok ? "pass" : "blocked"),
      ),
    )
    .join("");
  const results = c
    ? card(
        "预期与实际",
        assertions(checks) +
          '<div class="footline"><span class="muted">' +
          (s.proof_count || 0) +
          ' 份执行证据</span><button class="link" data-tab="evidence">查看证据 ↗</button></div>',
        criterionSummary(checks),
      )
    : "";
  return results + (actions ? card("业务操作", actions) : "") + nativeReport(s) + requirements(s);
}
function requirements(s) {
  return (
    card(
      "验收要求",
      '<div class="pad desc">' +
        esc(s.input.requirements) +
        "</div>" +
        (s.coverage || [])
          .map((r, i) =>
            item(
              "requirement:" + i,
              r.text,
              r.reason,
              label(
                r.label,
                r.state === "verified"
                  ? "pass"
                  : r.state === "failed"
                    ? "fail"
                    : "blocked",
              ),
            ),
          )
          .join(""),
    )
  );
}
function findings(s, checks, remaining = null) {
  const mismatches = (s.results || []).filter((c) => c.verdict === "fail");
  let html = (remaining || mismatches)
    .map((r) => {
      const failed = checks.filter(
        (c) => c.verdict === "fail" && c.contract_id === r.contract_id,
      );
      const verified = s.findings?.some(
        (f) => f.id === r.contract_id && f.status === "confirmed",
      );
      const observation = failed.length && observed(failed[0]);
      const step = failed[0]?.steps?.find(
        (t) => t.action.id === observation.a?.action_id,
      )?.action;
      const message =
        step?.kind === "http_request" &&
        Number.isInteger(observation.right?.HTTP)
          ? step.method +
            " /" +
            step.url.replace(/^[/]/, "") +
            " 返回 HTTP " +
            observation.right.HTTP +
            "，未取得预期字段 " +
            (observation.probe?.pointer || "")
          : failed[0]?.quote || r.title;
      const body =
        '<div class="pad desc">' +
        esc(message) +
        "</div>" +
        failed.map((c) => compare(c, checks.indexOf(c))).join("") +
        '<div class="footline">' +
        esc(failed.length) +
        ' 个不符断言 · 同一业务用例<button class="link" data-tab="evidence">查看原件 ↗</button></div>';
      return card(
        r.title,
        body,
        label(verified ? "重复复现" : "待复核", "fail"),
      );
    })
    .join("");
  if (!html && !remaining)
    html = card(
      "业务核对",
      '<div class="pad desc">' +
        (s.results?.length && s.results.every((c) => c.verdict === "pass")
          ? "本次已执行的业务用例均通过。"
          : "当前没有可确认的业务失败。") +
        "</div>",
    );
  if (s.replay)
    html += card(
      "复现记录",
      item(
        "replay",
        s.replay.replays + " 次试验 · " + s.replay.confirmations + " 次确认",
        "原始 " +
          s.replay.original_planned_steps +
          " 步，复现 " +
          s.replay.reduced_planned_steps +
          " 步",
        label(
          s.replay.status === "verified" ? "已复现" : "待复核",
          s.replay.status === "verified" ? "pass" : "blocked",
        ),
      ),
    );
  return html + nativeReport(s);
}
function evidence(s, checks, originalsOnly = false) {
  return (
    (originalsOnly ? "" : card(
      "需求与观测",
      checkList(checks) || '<p class="pad muted">尚无已核验的观测</p>',
      label((s.proof_count || 0) + " 份证据", "neutral"),
    )) +
    card(
      "执行原件",
      (s.actions || [])
        .map((t, i) =>
          item(
            "action:" + i,
            action(t.action),
            short(t.evidence_id) + " · " + seconds(t.duration_ms),
            "查看 →",
          ),
        )
        .join("") +
        (s.network?.length
          ? item("network", "网络请求", s.network.length + " 条响应")
          : "") +
        item("plan", "验收方案与审批", short(s.digest)) +
        (s.model
          ? item(
              "model",
              "模型调用记录",
              ((s.model.actual_model_requests || 0)+(s.environment_model?.actual_model_requests||0)+(s.adaptive?.usage?.actual_model_requests||0)+(s.pilot?.usage?.actual_model_requests||0)+(s.surface_report?.usage?.actual_model_requests||0)+(s.child_report?.usage?.actual_model_requests||0)+(s.share_report?.usage?.actual_model_requests||0)+(s.editor_report?.usage?.actual_model_requests||0)+(s.business_plan?.usage?.actual_model_requests||0)+(s.followup?.usage?.actual_model_requests||0)+(s.scenario_execution?.usage?.actual_model_requests||0)+(s.live_decisions||[]).reduce((n,r)=>n+(r.usage?.actual_model_requests||0),0)) + " 次请求",
            )
          : "") +
        item("workflow", "openJiuwen 工作流", s.workflow_id) +
        item(
          "gate",
          "AcceptAnything 结果契约",
          s.result?.schema_version || "待判定",
        ),
    ) +
    (s.sha256
      ? card(
          "证据归档",
          '<div class="pad rows">SHA-256 · ' +
            technical(s.sha256) +
            '<a class="btn" href="/api/fusion/jobs/' +
            s.id +
            '/archive">' + (s.interruption || s.status==="interrupted" ? "下载中断记录" : "下载证据包") + ' ↓</a></div>',
        )
      : "")
  );
}
function gateBreakdown(s) {
  const reasons=s.result?.gate?.reasons||[], tasks=s.native||[], config=s.plan?.rules||[];
  const pending=reasons.some(r=>r.code==="rule_undetermined");
  const missing=reasons.some(r=>r.code==="missing_rule");
  const rows=tasks.flatMap(t=>t.report?.tests||[]);
  const count=state=>rows.filter(r=>r.status===state).length;
  const go = tasks.map(t=>t.report).filter(r=>r?.format==="go-test-json");
  const absent=reasons.some(r=>r.code==="no_business_record");
  const summary=pending?"已配置，暂无法判定":missing
    ?(config.length?"原报告未取得规则结论":"未配置")
    :config.length?"已配置 "+config.length+" 条":"—";
  const blockers=reasons.filter(r=>["missing_task","missing_report","incomplete_report","not_executed","rule_undetermined","no_business_record","invalid_evidence","missing_rule"].includes(r.code))
      .map(r=>r.code==="missing_rule" && config.length ? {...r,message:"已有冻结规则，原报告未取得有效判定"} : r);
  return {summary,blockers,absent,errors:count("error"),skips:count("skipped"),failures:count("failed"),
    packageErrors:go.reduce((n,r)=>n+(r.package_errors?.length||0),0),
    missingTests:go.reduce((n,r)=>n+(r.accounting?.missing_test_terminals||0),0),
    missingPackages:go.reduce((n,r)=>n+(r.accounting?.missing_package_terminals||0),0),
    terminations:go.reduce((n,r)=>n+(r.resources?.oom_kill_delta||0),0),
    excluded:tasks.reduce((n,t)=>n+(t.report?.excluded?.length||0),0)};
}

function aside(s, checks, compact = false) {
  const breakdown=gateBreakdown(s);
  const p = s.plan?.project,
    detailsOnly = s.input.parent
      ? "复用冻结方案"
      : s.input.mode === "sample"
        ? "人工对照用例"
        : s.model?.calls?.at(-1)?.underlying_call?.model || s.harness?.model || "未取得模型结果";
  const failed = (s.results || []).filter((r) => r.verdict === "fail").length;
  const status =
    s.status === "completed" || s.status === "blocked"
      ? (s.project_decision ? "交付 · "+gateNames[s.project_decision]+" / 已执行范围 · " : "") + gateNames[s.decision]
      : statusNames[s.status];
  const gated = s.status === "completed" || s.status === "blocked";
  const description = s.interruption || s.status === "interrupted"
    ? "执行中断，交付结论待定。" + ((s.interruption?.pending || s.pending_at_interruption || []).length ? "有操作或请求未确认，未自动重放。" : "已保留可用记录。")
    : !gated
    ? "待执行并核对全部检查。"
    : s.decision === "allow"
      ? s.automation
        ? "仅限本次提取的文档要求与已执行自测。"
        : "已选范围内的检查均通过。"
      : s.decision === "reject"
        ? "冻结规则要求全部检查通过。"
        : "当前证据不足，验收范围尚未全部核实。";
  const buttons =
    (s.automation && (gated || s.status === "interrupted")
      ? '<button class="btn" id="retry">重新自动验收 →</button>'
      : s.status === "completed" && s.run_id
        ? '<button class="btn" id="retry">按原标准复验 →</button>'
        : "") +
    (s.sha256
      ? '<a class="btn" href="/api/fusion/jobs/' +
        s.id +
        '/archive">下载证据包 ↓</a>'
      : "");
  const gates =
    '<section class="card pad gate"><span class="label">发布门禁 · OPA</span><h2 class="' +
    (colors[s.project_decision || s.decision] || "") +
    '">' +
    esc(status) +
    '</h2><p class="desc">' +
    esc(coverageCaveat(s, checks) && s.decision === "inconclusive"
      ? coverageCaveat(s, checks) : description) +
    '</p><div class="meta rows">' +
    row("已核验需求", confirmedRequirementCount(s)) +
    row("业务用例失败", s.results?.length ? failed : "—") +
    (gated ? row("门禁规则",breakdown.summary):"") +
    (s.native.length
      ? row("构建 / 自测失败",breakdown.failures) +
        (breakdown.errors ? row("执行异常",breakdown.errors) : "") +
        (breakdown.packageErrors ? row("Go 包异常",breakdown.packageErrors) : "") +
        (breakdown.missingTests ? row("Go 测试缺少终态",breakdown.missingTests) : "") +
        (breakdown.missingPackages ? row("Go 包缺少终态",breakdown.missingPackages) : "") +
        (breakdown.terminations ? row("Go 容器内存终止",breakdown.terminations) : "") +
        (breakdown.skips ? row("报告内跳过",breakdown.skips) : "") +
        (breakdown.excluded ? row("已排除",breakdown.excluded) : "")
      : "") +
    (s.findings
      ? row(
          "已确认 / 待复核",
          s.findings.filter((f) => f.status === "confirmed").length +
            " / " +
            s.findings.filter((f) => f.status === "review").length,
        )
      : "") +
    row(
      "不符断言",
      checks.length ? checks.filter((c) => c.verdict === "fail").length : "—",
    ) +
    (s.journeys && globalThis.ReportUI?.journeyReviewText
      ? row("业务复核", ReportUI.journeyReviewText(s))
      : row("业务执行原件", breakdown.absent?"未取得":s.integrity ? "已核验" : "待核验")) +
    "</div>" +
    (compact ? "" : buttons) +
    "</section>";
  const runtimes = { django: "Django", php: "PHP", js: "Node.js / 前端", py: "Python", go: "Go" };
  const stacks = new Set([
    ...(p?.stacks || []),
    ...(s.automation?.environment?.dependencies || [])
      .map((item) => runtimes[item.stack])
      .filter(Boolean),
  ]);
  if (stacks.size > 1) stacks.delete("待确认技术栈");
  const meta = card(
    "本次验收",
    '<div class="pad rows">' +
      row("用例来源", detailsOnly) +
      row(
        "验收环境",
        s.automation
          ? s.cleanup?.length === 0
            ? "临时容器已回收"
            : s.cleanup?.length
              ? "清理待核实"
              : "隔离容器"
          : s.input.url,
      ) +
      (p?.id
        ? row("代码仓库", p.provenance.repository) +
          row("快照",p.source_sha256)+row("文件数",p.files) +
          (p.provenance.commit ? row("提交", p.provenance.commit) : "") +
          (s.automation
            ? "<small>按固定提交创建隔离快照。</small>"
            : "<small>源码与站点分别验证，未证明部署版本一致。</small>")
        : row("源码范围", s.input.repository ? "未取得快照" : "仅站点")) +
      (stacks.size ? row("技术栈", [...stacks].join(" · ")) : "") +
      row("标准摘要", s.plan?.contract_digest||"—") +
      row("开始时间", dates(s.created)) +
      '<button class="link" data-detail="plan">查看冻结方案 ↗</button></div>',
  );
  if (compact) return {buttons, gates, meta, description, breakdown};
  return `<aside class="verdict-strip">${gates}
    <details class="metadata"><summary>任务信息　${esc(p?.provenance?.commit?.slice(0,10)||s.input.url||s.input.repository)}　·　标准 ${short(s.plan?.contract_digest)}　·　${esc(detailsOnly)}</summary>
    ${row("任务编号",s.id)}${meta}</details></aside>`;
}
function nativeActivity(s) {
  const a = s.native_activity;
  if (!a || s.status !== "running") return "";
  const details = [];
  const span = (start) => {
    const n = Math.max(0, Math.floor((Date.now()-Date.parse(start))/1000));
    return n < 60 ? n+" 秒" : Math.floor(n/60)+" 分 "+n%60+" 秒";
  };
  if (a.compilation) details.push("编译产物 "+a.compilation);
  if (a.migrations) details.push("迁移事件 "+a.migrations);
  if (a.finished) details.push((a.channel === "go_events" ? "测试终态 " : "完成事件 ")+a.finished);
  if (a.packages) details.push("包终态 "+a.packages);
  if (a.advanced) details.push("最近进展 "+span(a.advanced)+"前");
  if (!details.length) details.push("等待执行器返回进度或报告");
  return card("项目自测执行中",'<div class="item"><span class="text"><b>'+
    esc(a.index+" / "+a.total+"　"+a.runner)+'</b><small>'+esc(details.join(" · "))+
    '</small></span><span class="muted">'+esc(span(a.started))+'</span></div>'+
    (a.advanced ? '<p class="muted">进度事件仅用于观察运行状态，最终数量按完整报告统计。</p>':""));
}
function modelActivity(s) {
  const phases = {sending:"准备派发", waiting:"等待服务确认", accepted:"已受理", generating:"已开始生成"};
  const tasks = {interpret_requirements:"阅读需求", business_outline:"设计测试用例", restore_environment:"恢复环境",
    assemble_environment:"规划部署", autonomous_business:"选择业务操作", continue_business:"设计后续样本",
    transfer_plan:"规划跨角色操作", visibility_plan:"规划可见性对照", documented_readback:"选择接口对照",
    next_observation:"分析页面", interaction:"规划交互", broadcast_journey:"规划视频验证",
    linked_view_plan:"设计列表与详情核对", role_collection_plan:"规划跨角色列表核对", peer_comparison:"设计同级账号对照", query_contrast:"设计检索正反例", surface_readback:"选择跨端核对入口",extend_collection:"选择关联操作",private_text_sample:"选择私有样本观察",lookup_plan:"设计检索反例",browser_preference:"设计本地偏好复查"};
  const old = s.model_interruption, live = s.model_activity || [];
  const batches = [s.model, s.environment_model, s.adaptive?.usage, s.pilot?.usage, s.surface_report?.usage, s.child_report?.usage, s.share_report?.usage, s.editor_report?.usage, s.business_plan?.usage, s.followup?.usage,
    s.scenario_execution?.usage, ...(s.live_decisions || []).map(d=>d.usage)];
  const unknown = new Map(), deferred = new Map(), rejected = new Map(), invalid = new Map();
  for (const usage of batches) for (const c of usage?.calls || []) {
    const r = c.underlying_call || c;
    const id = r.call_id || r.request_id || r;
    if (r.outcome === "unknown" && r.request_sent) unknown.set(id, r);
    if (r.outcome === "not_sent" && !r.request_sent) deferred.set(id,r);
    if (r.outcome === "rejected" && r.request_sent) {
      const local = r.response_event === "complete" || r.turn_status === "completed";
      (local ? invalid : rejected).set(id,r);
    }
  }
  if (old) for (const r of old.records)
    if (old.unknown.includes(r.call_id)) unknown.set(r.call_id,r);
  const rows = (items, waiting) => items.map(r=>{
    const elapsed = waiting ? Date.now()-Date.parse(r.dispatch_at) : r.duration_ms;
    const name = r.request_id || r.early_turn_id || r.call_id;
    const status = waiting ? phases[r.stage] || "执行中" :
      old ? "已中断 · 未重发" :
      r.timeout_reason === "no_progress" ? "长时间无反馈" :
      r.timeout_reason === "total" ? "等待超时" :
      r.request_id ? "已受理 · 终态未知" : "未取得终态";
    return '<div class="item"><span class="text"><b>'+esc(tasks[r.task]||r.task)+
      '</b><small>'+esc([r.model || r.provider, status, name && "编号 "+String(name).slice(0,12)].filter(Boolean).join(" · "))+'</small></span>'+
      (elapsed >= 0 ? '<span class="muted">'+esc(seconds(Math.round(elapsed)))+'</span>' : "")+'</div>';
  }).join("");
  const exceptions = [
    [deferred, "未发送"], [rejected, "上游拒绝或未完成"], [invalid, "答复未通过本地校验"]
  ].filter(([calls]) => calls.size);
  const note = exceptions.map(([calls,label]) => {
    const entries = [...calls.values()];
    const causes = [...new Set(entries.map(v => v.cooldown ? "调用时处于限流期" :
      v.quota || v.provider_error === "usageLimitExceeded" ? "额度不足" :
      v.http_status >= 400 ? "HTTP "+v.http_status :
      v.health_failure ? "上游健康检查未通过" : null).filter(Boolean))];
    return details([label+" "+entries.length+" 次", ...causes].join(" · "),
      entries.map(v => ({操作:tasks[v.task]||v.task, 连接:v.provider, 模型:v.model||v.requested_model,
        调用编号:v.call_id, 回执:v.response_event||v.turn_status, 服务状态:v.http_status,
        原因:v.provider_error||v.health_failure||v.error_type, 等待秒数:v.cooldown?.remaining||v.retry_after_seconds})));
  }).join("");
  return (live.length ? card("模型执行中",rows(live,true)) : "") +
    (unknown.size ? card("模型调用结果未知",rows([...unknown.values()],false)+
      details("派发记录",[...unknown.values()])) : "") +
    (note ? card("模型调用异常", '<div class="basis">'+note+'</div>') : "");
}
function render(s) {
  const checks = tests(s),
    failed = (s.results || []).filter((c) => c.verdict === "fail").length;
  const failureCount =
    failed +
    s.native.reduce(
      (n, t) =>
        n + (t.report?.tests || []).filter((v) => v.status === "failed").length,
      0,
    );
  const old = s.input.parent,
    child = entries.find((r) => r.parent === s.id);
  const toggle =
    old || child
      ? '<div class="switch">' +
        [old || s.id, old ? s.id : child.id]
          .map(
            (id, i) =>
              '<button data-job="' +
              id +
              '" aria-pressed="' +
              (s.id === id) +
              '">' +
              (i ? "对照复验" : "初次验收") +
              "</button>",
          )
          .join("") +
        "</div>"
      : "";
  const title =
    s.input.repository && s.input.repository !== "@sample"
      ? s.input.repository
          .replace(/\/$/, "")
          .split("/")
          .at(-1)
          .replace(/\.git$/, "")
      : s.plan?.contracts?.[0]?.title || "交付验收";
  const heading =
    '<div class="hero split"><div class="intro"><div class="crumb"><a href="/#records">验收记录</a>　/　' +
    (s.experience ? "双角色交接" : s.automation ? "仓库验收" : "交付验收") + "　/　" +
    (old ? "复验" : "初验") +
    "　/　" +
    short(s.id) +
    "</div><h1>" +
    esc(title) +
    '</h1><p class="muted">' +
    esc(
      s.input.catalog
        ? (s.plan?.contracts?.length || 0) +
            " 条业务用例 · " +
            checks.length +
            " 项独立检查"
        : s.input.requirements,
    ) +
    "</p></div>" +
    toggle +
    "</div>";
  const tabs =
    '<nav class="tabs">' +
    [
      ["flow", "验收核对"+(checks.length?" "+checks.filter(c=>c.verdict==="fail").length+" 不符":"")],
      ["findings", "失败详情" + (failureCount ? "  " + failureCount : "")],
      ["explore", "专项核对与环境"],
      ["evidence", "证据原件 "+(s.proof_count??"")],
    ]
      .map(
        ([name, t]) =>
          '<button data-tab="' +
          name +
          '" aria-current="' +
          (name === tab ? "page" : "false") +
          '">' +
          t +
          "</button>",
      )
      .join("") +
    "</nav>";
  const gaps = s.gaps.length
    ? card(
        "待处理项",
        s.gaps
          .map((g, i) =>
            item(
              "gap:" + i,
              stages[g.source] || g.source,
              g.reason,
              label("待核对", "blocked"),
            ),
          )
          .join(""),
      )
    : "";
  const modern = globalThis.WB ? globalThis.ReportUI : null;
  const content = modern ? "" :
    tab === "findings"
      ? findings(s, checks)
      : tab === "evidence"
        ? evidence(s, checks)
        : tab==="explore"? ledger(s): flow(s, checks);
  const scroll = document.querySelector(".pipe")?.scrollLeft || 0;
  const tabOffset = document.querySelector("#root .tabs")?.scrollLeft || 0;
  const replay = $("replay")?.checked;
  const expanded=new Map();
  const remember=(node)=>node.className+"|"+node.querySelector(":scope > summary b")?.textContent+"|"+(node.matches(".audit,.metadata")?"":node.firstElementChild?.textContent);
  document.querySelectorAll("#root details").forEach(d=>expanded.set(remember(d),d.open));
  const state = modern?.capture();
  $("root").innerHTML = modern ? modern.render(s,checks,title,gaps) : heading+aside(s,checks)+pipeline(s)+review(s)+modelActivity(s)+nativeActivity(s)+
    (s.gaps.length?`<details class="gaps"><summary>待处理项　${s.gaps.length}</summary>${gaps}</details>`:"")+
    tabs+'<div class="stack">'+content+'</div>';
  $("root").querySelectorAll("details").forEach(d=>{const key=remember(d);if(expanded.has(key))d.open=expanded.get(key)});
  if ($("replay")) $("replay").checked = !!replay;
  const nav=document.querySelector("#root .tabs");
  if(nav)nav.scrollLeft=tabOffset;
  if (modern) return modern.restore(state);
  const pipe = document.querySelector(".pipe");
  if (pipe) {
    pipe.scrollLeft = scroll;
    const live = pipe.querySelector(".live");
    if (
      live &&
      live.getBoundingClientRect().right > pipe.getBoundingClientRect().right
    )
      pipe.scrollLeft +=
        live.getBoundingClientRect().right -
        pipe.getBoundingClientRect().left -
        60;
  }
}
function detail(key) {
  const s = current;
  const [name, n] = key.split(":");
  if (name === "draft") return draftDetail(s, n);
  const checks = tests(s);
  if (name === "check") {
    const c = checks[n];
    const x = observed(c);
    const screens=(c.steps||[]).filter(t=>t.artifact && t.action.kind!=="http_request");
    const matched=screens.findIndex(t=>t.action.id===x.a?.action_id);
    const pair=matched>=0?screens.slice(Math.max(0,matched-1),matched+1):[];
    const pictures=pair.map(t=>{
      const src="/api/fusion/jobs/"+s.id+"/screens/"+encodeURIComponent(t.artifact);
      return `<a target="_blank" rel="noopener" href="${src}">${esc(s.input.catalog?.operations?.find(o=>o.action.id===t.action.id)?.label||action(t.action))}<img src="${src}" alt="操作后截图"></a>`;
    }).join("");
    const list=globalThis.WB ? [...document.querySelectorAll("#root .assertions[open] .assert-title")] : [];
    const idx=list.findIndex(el=>el.dataset.detail===key);
    const move=delta=>idx>=0 && list[idx+delta] ? ()=>{
      const next=list[idx+delta];
      if(!next.isConnected)return WB.close();
      detail(next.dataset.detail);
    }:null;
    if(idx>=0){
      list.forEach((el,i)=>el.setAttribute("aria-current",String(i===idx)));
      list[idx].scrollIntoView({block:"nearest"});
    }
    panel(
      c.title,
      '<p class="desc">' +
        esc(c.quote) +
        '</p><div class="rows meta">' +
        row("判定", statusNames[c.verdict]) +
        row("检查编号", c.id) +
        row("预期或对照", show(x.left)) +
        row(
          "比较规则",
          {
            eq: "严格相等",
            number_eq: "数值相等",
            ne: "不等",
            contains: "包含",
          }[c.operator] || c.operator,
        ) +
        row(x.title, show(x.right)) +
        row("预期来源", criterionSource(c)) +
        "</div>" +
        '<div class="pictures">'+pictures+'</div>'+
        c.evidence
          .map(
            (e) =>
              '<div class="meta rows">' +
              row("证据类型", e.source_type) +
              row("观测值", show(e.value)) +
              technical(e.id) + "</div>",
          )
          .join("") +
        details("检查定义与执行证据", c),
      move(-1),move(1),list[idx],
    );
    return;
  }
  if (name === "native") {
    const task = s.native[n],
      r = task?.report;
    if (!r && task?.tool_diagnostic) {
      panel("项目自测 · 工具缺失",diagnosticPanel(task.tool_diagnostic));
      return;
    }
    const notes = (r?.tests || [])
      .filter((t) => t.status !== "passed")
      .map(
        (t) =>
          '<div class="rows">' +
          row(
            t.name,
            t.status === "failed"
              ? "失败"
              : t.expected_failure
                ? "预期失败"
                : t.status === "skipped"
                  ? "已跳过"
                  : "待核实",
          ) +
          row("报告现象", t.detail || "无可公开的说明") +
          (t.diagnostic?.location ? row("测试位置", t.diagnostic.location.path + ":" + t.diagnostic.location.line) : "") +
          (t.diagnostic?.original === "failed" && t.status === "error" ? row("原始结果", "测试失败，执行条件待核实") : "") +
          (t.output_sha256 ? row("输出摘要", t.output_sha256) : "") +
          "</div>",
      )
      .join("");
    panel(
      r?.format === "build"
        ? "构建结果"
        : r?.format === "go-test-json"
          ? "项目自测 · Go test"
          : "项目自测 · JUnit",
      r
        ? '<div class="rows">' +
            row("命令", r.command.join(" ")) +
            row("工作目录", r.workdir || ".") +
            (r.diagnostic ? row("执行异常",r.diagnostic) : "") +
            (r.worker_budget ? row("构建并发",r.worker_budget.cpu_quota+" 核配额") : "") +
            (r.preparation?.some(x=>x.record?.fixture) ? row("测试数据","独立测试库 · 已迁移并初始化") : "") +
            row(
              "通过",
              (r.tests || []).filter((t) => t.status === "passed").length,
            ) +
            (r.subtests?.passed
              ? row("另有子测试通过", r.subtests.passed)
              : "") +
            (r.deselected ? row("项目配置未选中", r.deselected) : "") +
            row("范围外跳过", r.excluded?.length || 0) +
            row("退出码", r.exit_code ?? "未知") +
            "</div>" +
            goEvidence(r) +
            notes +
            (r.unexpected_passes?.length
              ? details("预期失败却通过（XPASS）", r.unexpected_passes)
              : "") +
            (r.excluded?.length
              ? details("外部依赖与跳过原因", r.excluded)
              : "") +
            details("完整记录", r)
        : raw(task),
    );
    return;
  }
  if (name === "action") {
    const a = s.actions[n];
    const step = checks
      .flatMap((c) => c.steps)
      .find((t) => t.evidence_id === a.evidence_id);
    const image = step?.artifact
      ? '<img src="/api/fusion/jobs/' +
        s.id +
        "/screens/" +
        esc(step.artifact) +
        '" alt="操作后的脱敏截图">'
      : "";
    panel(
      action(a.action),
      image +
        '<div class="meta rows">' +
        row("执行", a.ok ? "成功" : "失败") +
        row("耗时", seconds(a.duration_ms)) +
        row("证据编号", a.evidence_id) +
        "</div>" +
        details("操作原件", a),
    );
    return;
  }
  if (name === "step") {
    const stage = s.stages.find((t) => t.name === n);
    const value = {
      intake: s.plan?.project,
      design: s.model || s.plan?.contracts,
      confirm: s.approval,
      native: s.native,
      business: s.actions,
      verify: s.counts,
      gate: s.result?.gate,
    }[n];
    panel(
      stages[n],
      '<div class="rows">' +
        row("状态", statusNames[stage?.status] || "等待中") +
        row("开始", stage ? dates(stage.started) : "—") +
        row("耗时", seconds(stage?.duration_ms) || "—") +
        "</div>" +
        (n==="gate" && value ? '<div class="rows">'+row("门禁规则",gateBreakdown(s).summary)+
          gateBreakdown(s).blockers.map(r=>row(r.source===s.id?"业务执行":r.source,r.message)).join("")+'</div>':"")+
        details("节点输入输出", { stage, value }),
    );
    return;
  }
  const [caption, obj] = {
    network: ["网络请求", s.network],
    model: ["模型调用记录", { usage: s.model, environment:s.environment_model, interruption:s.model_interruption, outputs: s.design_review, navigation:s.adaptive, feedback:s.live_decisions, exploration:s.pilot, continuation:s.scenario_execution }],
    gate: ["验收结果", s.result],
    workflow: [
      "工作流记录",
      {
        workflow_id: s.workflow_id,
        sdk: s.sdk_version,
        state: s.workflow_state,
        stages: s.stages,
      },
    ],
    plan: [
      "方案与审批",
      {
        digest: s.digest,
        plan: s.plan,
        approval: s.approval,
        actions: s.approvals,
      },
    ],

    gap: ["待处理项", s.gaps[n]],
    requirement: ["原文与覆盖", s.coverage?.[n]],
    replay: ["复现记录", s.replay],
  }[name];
  panel(caption, raw(obj));
}
async function poll() {
  clearTimeout(timer);
  const serial = ++epoch;
  try {
    const s = await api("jobs/" + selected);
    if (serial !== epoch) return;
    if (!current || JSON.stringify(s) !== JSON.stringify(current)) {
      current = s;
      render(s);
    }
    if (["running", "review"].includes(s.status))
      timer = setTimeout(poll, s.status === "review" ? 2300 : 850);
  } catch (e) {
    if (serial === epoch) {
      warn(e);
      $("root").innerHTML =
        '<div class="card pad meta"><h2>无法核验</h2><p class="desc">' +
        esc(e.message) +
        "</p></div>";
    }
  }
}
let submitting = false;
function controls(reset = true) {
  const auto = $("variant").value === "auto";
  if (auto) $("mode").value = "cloud";
  if (globalThis.WB) {
    $("intro-repo").hidden=!auto;
    $("start").classList.toggle("for-repo",auto);
    $("ref").placeholder=$("kind").value==="commit"?"填写完整提交 SHA":"留空使用默认分支";
    $("ref").required=auto && $("kind").value==="commit";
    $("notice").classList.toggle("model-missing",auto && config.model==="模型未配置");
    $("change-source").hidden=!$("launch").classList.contains("inline-form");
    $("start").querySelector("[data-close]").hidden=!$("change-source").hidden;
  }
  $("variant").querySelector("[value=auto]").disabled = !!parent;
  $("mode").closest("label").hidden = auto;
  $("requirements").closest("label").hidden = auto;
  $("requirements").required = !auto;
  $("independent").hidden = !auto;
  refreshReuse();
  $("repoTitle").textContent = auto ? "公开仓库地址" : "源码（选填）";
  $("repo").placeholder = auto
    ? "https://github.com/组织/仓库 或 GitLab 地址"
    : "本机绝对路径或 GitHub / GitLab HTTPS 地址";
  $("repo").required = auto;
  $("repo").type = auto ? "url" : "text";
  $("schema").closest("label").hidden = $("url").closest("label").hidden = auto;
  $("url").disabled = auto;
  $("custom").querySelector("details").hidden = auto;
  $("submit").disabled = submitting || (auto && config.model === "模型未配置");
  $("submit").textContent = auto
    ? "开始自动验收"
    : parent
      ? "核对复验计划"
      : "生成验收方案";
  const custom = $("variant").value === "custom",
    sample = $("mode").value === "sample";
  $("mode").querySelector("[value=sample]").disabled = custom;
  $("variant").querySelector("[value=custom]").disabled = sample;
  $("custom").hidden = !custom && !auto;
  $("url").required = custom;
  $("sampleValue").hidden = custom || auto;
  $("value").required = !custom && !auto;
  $("refs").hidden = !auto && !$("repo").value.startsWith("https://");
  if (auto) {
    if (config.model === "模型未配置") {
      $("notice").textContent = "当前服务未配置模型。配置模型并重启服务后，才能开始自动验收。";
      return;
    }
    $("notice").textContent =
      config.model +
      " 将收到公开文档摘录及候选操作。平台会解析版本、下载依赖，在独立容器中执行冻结方案，允许智能体按现场控件探索、在本次环境新增临时记录及关联子记录、跨身份读回，结束后回收环境。结果仅覆盖有依据的检查。";
    return;
  }
  if (reset && !parent)
    $("requirements").value = custom
      ? ""
      : sample
        ? config.sample_requirement
        : "在备注输入框填写「" +
          $("value").value +
          "」，点击保存后页面应显示保存成功，刷新页面后当前内容仍为「" +
          $("value").value +
          "」，独立查询接口返回的备注也必须是「" +
          $("value").value +
          "」。";
  $("notice").textContent =
    (custom
      ? "只接入服务器允许的地址和目录。"
      : "使用按运行隔离的测试站和两条自测基线。") +
    (parent
      ? "沿用初验标准与动作，不重新生成用例。"
      : sample
        ? "使用人工编写的对照方案，无模型调用。"
        : "公开模型会收到需求、可见控件与接口说明。请仅使用可公开的测试数据。") +
    "自测容器无外网连接，按需连接独立的临时测试数据库。";
}
let checkpointSource;
function refreshReuse() {
  const source = checkpointSource;
  const matching = source && $("variant").value === "auto"
    && $("kind").value === "commit" && $("ref").value.trim() === source.commit
    && $("repo").value.trim() === source.repository && $("brief").value === source.brief;
  const allowDesign = matching && source.design && $("confirmed").checked === source.confirmed;
  $("historyChoice").hidden = !matching;
  $("historyDesign").disabled = !allowDesign;
  const choice = $("historyMode");
  if (!matching || (!allowDesign && choice.value === "design")) choice.value = "fresh";
  $("historyNote").textContent = !matching ? "" :
      choice.value === "fresh" ? "这次将重新阅读、设计和执行。"
      : "仅沿用校验通过的原件。未决批次保留原请求，环境和执行结果重新获取。";
}

function openForm(old = null) {
  checkpointSource = null;
  parent = old?.automation ? null : old;
  $("start").reset();
  $("formError").textContent = "";
  $("mode").options[0].textContent = config.model;
  $("startTitle").textContent = parent ? "按原标准复验" : "配置验收";
  $("submit").textContent = parent ? "核对复验计划" : "生成验收方案";
  for (const k of ["mode", "requirements", "value", "catalog", "externalKeys"])
    $(k).disabled = !!parent;
  if (parent) {
    const r = old.input;
    $("variant").value =
      r.repository === "@sample"
        ? r.url.includes("/healthy/")
          ? "persistence_bug"
          : "healthy"
        : "custom";
    $("mode").value = r.mode;
    $("requirements").value = r.requirements;
    $("value").value = r.value;
    $("brief").value = r.brief || "";
    $("confirmed").checked = false;
    $("repo").value = r.repository;
    $("schema").value = r.schema_url;
    $("catalog").value = r.catalog ? JSON.stringify(r.catalog, null, 2) : "";
    $("externalKeys").value = (r.external_keys || []).join(", ");
    $("kind").value = r.ref_kind;
    $("ref").value = r.ref;
    $("url").value = r.url;
  }
  if (old?.automation) {
    $("variant").value = "auto";
    $("brief").value = old.request?.brief || old.input.brief || "";
    $("confirmed").checked = false;
    $("repo").value = old.input.repository;
    $("kind").value = old.automation.provenance?.commit
      ? "commit"
      : old.input.ref_kind;
    $("ref").value = old.automation.provenance?.commit || old.input.ref;
    $("startTitle").textContent = "重新自动验收";
    if (old.sha256 && old.approval?.approved && old.workflow_state === "COMPLETED"
        && old.automation.provenance?.commit && old.automation.discovery?.reading_version === 2
        && old.request && old.id) {
      checkpointSource = {
        id: old.id, repository: old.request.repository, brief: old.request.brief || "",
        commit: old.automation.provenance.commit, confirmed: !!old.request.scope_confirmed,
        design: old.request.ref_kind === "commit" && old.automation.discovery?.draft_version === 2
      };
    }
  }
  $("variant").options[2].disabled = false;
  controls();
  if ($("launch").classList.contains("inline-form")) $("launch").show();
  else $("launch").showModal();
  if ($("variant").value === "auto" && matchMedia("(pointer:fine)").matches) $("repo").focus({preventScroll:true});
}
$("start").onsubmit = async (ev) => {
  ev.preventDefault();
  if (submitting || $("submit").disabled) return;
  if(globalThis.WB && $("variant").value==="auto"){
    const message=WB.addressError("repo",$("repo").value.trim());
    if(message){
      $("formError").textContent=message;
      $("repo").focus();
      return;
    }
  }
  const isCustom = $("variant").value === "custom";
  const req = {
    requirements: $("requirements").value,
    url: isCustom
      ? $("url").value
      : config.sample_origin + "/app/" + $("variant").value + "/",
    schema_url: isCustom ? $("schema").value : "api/schema",
    repository: isCustom ? $("repo").value.trim() : "@sample",
    ref_kind: $("kind").value,
    ref: isCustom ? $("ref").value.trim() : "",
    value: isCustom ? "" : $("value").value,
    mode: $("mode").value,
    authorized: $("consent").checked,
    isolated: !isCustom,
    parent: parent?.id || null,
  };
  submitting = true;
  $("submit").disabled = true;
  try {
    if (isCustom) {
      req.external_keys = $("externalKeys")
        .value.split(/[,，\s]+/)
        .filter(Boolean);
      if (req.external_keys.some((x) => !/^[A-Z][A-Z0-9_]{1,99}$/.test(x)))
        throw new Error("只能填写大写环境变量名");
      if ($("catalog").value.trim()) {
        try {
          req.catalog = JSON.parse($("catalog").value);
        } catch {
          throw new Error("操作与检查目录需要有效 JSON");
        }
      }
    }
    const automatic = {
      repository: $("repo").value.trim(),
      brief: $("brief").value, scope_confirmed: $("confirmed").checked,
      authorized: req.authorized,
    };
    if ($("ref").value.trim() || $("kind").value === "commit")
      Object.assign(automatic, {
        ref_kind: $("kind").value,
        ref: $("ref").value.trim(),
      });
    refreshReuse();
    if (checkpointSource && $("historyMode").value !== "fresh") {
      automatic.resume_reading = checkpointSource.id;
      automatic.resume_design = $("historyMode").value === "design";
    }
    const x = await api(
      "jobs",
      $("variant").value === "auto" ? automatic : req,
    );
    $("launch").close();
    linkTo(x.id, "flow");
    entries = await api("jobs").catch(() => entries);
  } catch (e) {
    $("formError").textContent = e.message;
  } finally {
    submitting = false;
    $("submit").disabled = $("variant").value === "auto" && config.model === "模型未配置";
  }
};
$("mode").onchange = $("variant").onchange = () => controls();
$("value").oninput = () => {
  if ($("mode").value === "cloud") controls();
};
$("repo").oninput = () => controls(false);
$("kind").onchange=()=>controls(false);
for (const field of ["kind", "ref", "brief", "confirmed", "historyMode"])
  $(field).addEventListener("input", refreshReuse);
document.addEventListener("click", async (ev) => {
  const el = ev.target.closest("button");
  if (!el) return;
  try {
    if (globalThis.ReportUI?.handle(el)) return;
    if (el.hasAttribute("data-close")) {
      if(el.closest("dialog").classList.contains("inline-form")) return location.assign("/#overview");
      return el.closest("dialog").close();
    }
    if (el.id === "history") {
      entries = await api("jobs");
      return panel(
        "验收记录",
        entries
          .map(
            (s) =>
              '<button class="item" data-job="' +
              s.id +
              '"><span class="text">' +
              esc(s.url) +
              "<small>" +
              esc(dates(s.created)) +
              " · " +
              (s.mode === "sample" ? "人工对照" : "模型设计") +
              " · " +
              short(s.id) +
              "</small></span>" +
              label(statusNames[s.status], s.status) +
              "</button>",
          )
          .join("") || "暂无验收记录",
      );
    }
    if (el.id === "new") return openForm();
    if (el.id === "retry") return openForm(current);
    if (el.dataset.job) return linkTo(el.dataset.job);
    if (el.dataset.tab) return linkTo(selected, el.dataset.tab);
    if (el.dataset.detail) return detail(el.dataset.detail);
    if (el.dataset.approve) {
      const job = selected;
      el.disabled = true;
      await api("jobs/" + job + "/approve", {
        approved: el.dataset.approve === "yes",
        reviewer: "本机审阅人",
        digest: current.pending?.digest || current.digest,
        replay: $("replay")?.checked || false,
      });
      if (job === selected) {
        current = null;
        poll();
      }
    }
  } catch (e) {
    el.disabled = false;
    warn(e);
  }
});
async function init() {
  try {
    [config, entries] = await Promise.all([api("config"), api("jobs")]);
    const q = new URLSearchParams(location.search);
    const first =
      q.get("job") ||
      entries.find((s) => s.status === "review" || s.status === "running")
        ?.id ||
      entries.find((s) => s.status === "completed" && !s.parent)?.id ||
      entries[0]?.id;
    if (first && !q.has("new")) {
      linkTo(first, q.get("tab") || "flow", false);
    } else {
      ++epoch;
      clearTimeout(timer);
      current = null;
      globalThis.WB?.select("overview","配置验收");
      if ($("launch").open) $("launch").close();
      $("root").innerHTML = "";
      $("new").hidden = true;
      $("launch").classList.add("inline-form");
      openForm();
      const supplied=globalThis.WB?.handoff("repo",true);
      if(supplied){
        $("repo").value=supplied.value;
        $("kind").value=supplied.kind;
        $("ref").value=supplied.ref;
        $("change-source").onclick=e=>{
          if(document.referrer && new URL(document.referrer).origin===location.origin && new URL(document.referrer).pathname==="/"){
            e.preventDefault();
            history.back();
          }
        };
        controls(false);
        if(matchMedia("(pointer:fine)").matches) $("brief").focus({preventScroll:true});
      }
    }
  } catch (e) {
    warn(e);
  }
}
window.onpopstate = init;
init();
