// Shared across the static entry points. No build step required.
(() => {
  const $ = (id) => document.getElementById(id);
  const page = document.body.dataset.page;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const motions = new WeakMap();
  function reveal(node, direction = 0) {
    if (!node || reduce.matches || !node.animate) return;
    motions.get(node)?.cancel();
    const animation = node.animate(
      [
        { opacity: 0.55, transform: direction ? `translateX(${direction * 9}px)` : "translateY(5px)" },
        { opacity: 1, transform: "none" },
      ],
      { duration: 185, easing: "cubic-bezier(.2,.8,.2,1)" },
    );
    motions.set(node, animation);
  }
  reduce.addEventListener?.("change", () => {
    if (reduce.matches) {
      for (const node of document.querySelectorAll("body *")) motions.get(node)?.cancel();
    }
  });
  function moveIndicator(previous, next) {
    if (
      reduce.matches ||
      !previous ||
      previous === next ||
      !next?.offsetWidth ||
      !globalThis.KeyframeEffect ||
      !("pseudoElement" in KeyframeEffect.prototype)
    )
      return;
    const dx = previous.offsetLeft - next.offsetLeft;
    next.animate(
      [
        { transform: `translateX(${dx}px) scaleX(${previous.offsetWidth / next.offsetWidth})` },
        { transform: "none" },
      ],
      { pseudoElement: "::after", duration: 205, easing: "cubic-bezier(.2,.8,.2,1)" },
    );
  }
  function followStep(previous, next) {
    if (!next || previous === next || !next.offsetWidth) return;
    const track = next.parentElement;
    const bounds = track.getBoundingClientRect(),
      box = next.getBoundingClientRect();
    if (box.left < bounds.left || box.right > bounds.right)
      track.scrollBy({
        left: box.left - bounds.left - (bounds.width - box.width) / 2,
        behavior: reduce.matches ? "instant" : "smooth",
      });
    reveal(next.firstElementChild);
  }
  function addressError(type, value) {
    let url;
    if (!value) return type === "repo" ? "请填写公开仓库的 HTTPS 地址。" : "请填写已启动的测试地址。";
    try {
      url = new URL(value);
    } catch {
      return "请填写完整地址，包含协议和域名。";
    }
    if (url.password || url.username) return "请移除地址中的账号和密码。";
    if (type === "repo") {
      if (!/^https:\/\/(github|gitlab)\.com\//.test(value))
        return "请输入 github.com 或 gitlab.com 的 HTTPS 仓库地址。";
      const parts = value
        .replace(/^https:\/\/[^/]+\//, "")
        .replace(/\/+$/, "")
        .replace(/\.git$/, "")
        .split("/");
      if (
        value.length > 2048 ||
        parts.length < 2 ||
        (url.hostname === "github.com" && parts.length !== 2) ||
        parts.some((p) => !/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(p))
      )
        return "请填写仓库根地址，在代码版本中指定分支或提交。";
    } else {
      if (!["http:", "https:"].includes(url.protocol)) return "测试地址应以 http:// 或 https:// 开头。";
      if (url.origin === location.origin) return "这里需要被验收项目的地址，请勿填写工作台地址。";
    }
    return "";
  }
  function handoff(type, includeVersion = false) {
    const route = new URL(location.href);
    if (route.searchParams.get("from") !== "start") return "";
    route.searchParams.delete("from");
    history.replaceState(history.state, "", route);
    try {
      const entry = JSON.parse(sessionStorage.getItem("yz.handoff"));
      sessionStorage.removeItem("yz.handoff");
      if (
        entry?.type === type &&
        typeof entry.value === "string" &&
        Date.now() - entry.time < 60000 &&
        !addressError(type, entry.value)
      )
        return includeVersion
          ? {
              value: entry.value,
              kind: entry.kind === "commit" ? "commit" : "branch",
              ref: typeof entry.ref === "string" ? entry.ref : "",
            }
          : entry.value;
    } catch {}
    return "";
  }
  const esc = (s) => String(s ?? "").replace(/[<>&'"]/g, (c) => "&#" + c.charCodeAt(0) + ";");
  const paths = {
    overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    fusion: "M5 3h14v18H5z M9 8l2 2 4-4 M9 15h6",
    experience: "M3 7h17l-4-4 M21 17H4l4 4",
    verifyagent: "M3 5h7l2 3h9v12H3z M9 14h6m-3-3v6",
    source: "M7 7l-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
    showcase: "M3 4h18v16H3z M10 9l5 3-5 3z",
    workbench: "M9 3h6m-5 0v7L4 20h16l-6-10V3M8 14h8",
    records: "M4 4h16v16H4z M8 9h8 M8 14h5",
    history: "M3 4v6h6M3 10a9 9 0 1 1 1 7M12 7v5l4 2",
    evidence: "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
    guide: "M12 6Q7 3 3 5v14q5-2 9 1 4-3 9-1V5q-4-2-9 1v14",
    menu: "M3 4h18v16H3z M9 4v16",
    search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
    copy: "M9 9h11v12H9zM5 15H3V3h11v2",
  };
  const icon = (k) =>
    `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[k]}"/></svg>`;
  const titles = {
    overview: "新建验收",
    records: "验收记录",
    fusion: "交付验收",
    experience: "双角色交接",
    verifyagent: "网站与接口验收",
    source: "Python 接口验收",
    workbench: "自定义沙箱",
    showcase: "待办事项演示",
    history: "沙箱记录",
    evidence: "沙箱证据",
    guide: "使用指南",
  };
  const urls = {
    fusion: "/fusion",
    experience: "/experience",
    verifyagent: "/static/verifyagent.html",
    source: "/static/source-flow.html?history=1",
  };
  const current =
    page === "index"
      ? location.hash.slice(1) || "overview"
      : page === "fusion"
        ? location.search.includes("new=")
          ? "overview"
          : "records"
        : ["verifyagent", "source"].includes(page)
          ? /[?&](run|plan|history|view)=/.test(location.search)
            ? "records"
            : "overview"
          : page;
  const nav = (key) => {
    const local = page === "index" && !urls[key];
    const attr = local ? `data-view="${key}"` : `href="${urls[key] || "/#" + key}"`;
    const tag = local ? "button" : "a";
    return `<${tag} class="nav-item ${current === key ? "active" : ""}" data-nav="${key}" ${attr} title="${titles[key]}" aria-label="${titles[key]}">${icon(key)}<span>${titles[key]}</span>${key === "history" && local ? '<b id="history-count"></b>' : ""}</${tag}>`;
  };
  document.body.insertAdjacentHTML(
    "afterbegin",
    `
    <button id="sidebar-backdrop" aria-label="收起菜单" hidden></button>
    <aside id="sidebar" class="sidebar">
      <a href="/" class="brand"><img src="/static/brand.svg" width="25" height="25" alt=""><span>验真</span></a>
      <nav class="main-nav" aria-label="工作空间">
        ${nav("overview") + nav("records")}
        <small>示例体验</small>${nav("experience") + nav("showcase")}
        <small>测试沙箱</small>${nav("workbench") + nav("history") + nav("evidence")}
      </nav>
      <nav class="secondary-nav">${nav("guide")}
      </nav>
    </aside>
    <header class="topbar">
      <button id="toggle-sidebar" aria-controls="sidebar" aria-label="展开或收起导航">${icon("menu")}</button>
      <a href="/">工作空间</a><span>/</span><strong id="page-name">${titles[page] || titles.overview}</strong>
      ${page === "index" ? '<small id="service-status">连接中</small>' : ""}
      <button id="open-search" aria-label="搜索运行记录">${icon("search")}<span>搜索运行记录</span><kbd>⌘ K</kbd></button>
      <div id="wb-actions"></div>
    </header>
    <dialog id="search-dialog" aria-label="搜索运行记录">
      <div class="wb-line">${icon("search")}<input type="search" id="palette-search" placeholder="搜索名称、地址或任务编号" aria-label="搜索任务" autocomplete="off" role="combobox" aria-expanded="true" aria-controls="palette-results" aria-autocomplete="list"><button id="close-search" aria-label="关闭">Esc</button></div>
      <div id="palette-results" role="listbox" aria-label="匹配的验收记录"></div>
      <div class="palette-foot"><small role="status" id="search-note"></small><small>↑ ↓ 选择　↵ 打开</small></div>
    </dialog>
    <aside id="inspector" aria-labelledby="inspect-title" hidden>
      <div class="wb-line"><h2 id="inspect-title" tabindex="-1"></h2><button id="previous" aria-label="上一条">↑</button><button id="next" aria-label="下一条">↓</button><button id="dismiss" aria-label="关闭详情">×</button></div>
      <div id="inspect-content"></div>
    </aside>`,
  );
  const body = document.body;
  const mobile = matchMedia("(max-width:760px)");
  const expanded = () =>
    $("toggle-sidebar").setAttribute(
      "aria-expanded",
      mobile.matches
        ? body.classList.contains("sidebar-open")
        : !body.classList.contains("sidebar-collapsed"),
    );
  function closeSidebar() {
    const wasOpen = body.classList.contains("sidebar-open");
    body.classList.remove("sidebar-open");
    if (wasOpen) $("toggle-sidebar").focus({ preventScroll: true });
    $("sidebar-backdrop").hidden = true;
    expanded();
  }
  try {
    body.classList.toggle("sidebar-collapsed", localStorage.getItem("yz.compact") === "1");
  } catch {}
  expanded();
  mobile.addEventListener("change", closeSidebar);
  $("sidebar-backdrop").onclick = closeSidebar;
  $("toggle-sidebar").onclick = () => {
    if (mobile.matches) {
      if (body.classList.contains("sidebar-open")) return closeSidebar();
      body.classList.add("sidebar-open");
      $("sidebar-backdrop").hidden = false;
      ($("sidebar").querySelector(".active") || $("sidebar").querySelector("a")).focus({
        preventScroll: true,
      });
    } else {
      const main = document.querySelector("main");
      const before = main?.getBoundingClientRect().left;
      const compact = body.classList.toggle("sidebar-collapsed");
      if (main && !reduce.matches) {
        const dx = before - main.getBoundingClientRect().left;
        motions.get(main)?.cancel();
        motions.set(
          main,
          main.animate([{ transform: `translateX(${dx}px)` }, { transform: "translateX(0)" }], {
            duration: 200,
            easing: "cubic-bezier(.2,.8,.2,1)",
          }),
        );
      }
      try {
        localStorage.setItem("yz.compact", compact ? "1" : "0");
      } catch {}
    }
    expanded();
  };
  let trigger;
  const actionForKey = (event, node) => {
    const elements = [
      ...node.querySelectorAll("button:not(:disabled), a[href], input:not(:disabled), [tabindex='0']"),
    ].filter((el) => el.getClientRects().length);
    const first = elements[0],
      last = elements.at(-1);
    if (!first) return;
    if (!elements.includes(event.target) || event.target === (event.shiftKey ? first : last)) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
    }
  };
  function close() {
    if ($("inspector").hidden) return;
    document.querySelectorAll(".peek[aria-expanded]").forEach((btn) => btn.removeAttribute("aria-expanded"));
    $("inspector").hidden = true;
    body.classList.remove("inspecting");
    $("inspect-content").replaceChildren();
    document
      .querySelectorAll("[data-e][aria-current=true]")
      .forEach((el) => el.removeAttribute("aria-current"));
    document
      .querySelectorAll(".assert-title[aria-current]")
      .forEach((el) => el.removeAttribute("aria-current"));
    if (trigger?.isConnected) trigger.focus({ preventScroll: true });
    trigger = null;
  }
  function inspect(title, html, prev, next, source) {
    const moving = !$("inspector").hidden;
    if (source) trigger = source;
    else if (!$("inspector").contains(document.activeElement)) trigger = document.activeElement;
    $("inspect-title").textContent = title;
    $("inspect-content").innerHTML = html;
    if (moving) reveal($("inspect-content"));
    for (const [id, handler] of [
      ["previous", prev],
      ["next", next],
    ]) {
      $(id).hidden = !prev && !next;
      $(id).disabled = !handler;
      $(id).onclick = handler || null;
    }
    body.classList.add("inspecting");
    $("inspector").hidden = false;
    $("inspector").scrollTop = 0;
    $("inspect-title").focus({ preventScroll: true });
  }
  $("dismiss").onclick = close;
  document.addEventListener(
    "click",
    (e) => {
      if (
        !$("inspector").hidden &&
        matchMedia("(max-width:1150px)").matches &&
        !e.target.closest("#inspector,dialog,#sidebar,#sidebar-backdrop,#toggle-sidebar")
      ) {
        e.preventDefault();
        e.stopPropagation();
        close();
      }
    },
    true,
  );
  const copy = (value) =>
    `<span class="wb-copy"><code title="${esc(value)}">${esc(value)}</code><button type="button" aria-label="复制" data-copy-value="${esc(value)}">${icon("copy")}</button></span>`;
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-copy-value]");
    if (!b) return;
    try {
      await navigator.clipboard.writeText(b.dataset.copyValue);
      b.textContent = "✓";
    } catch {
      b.textContent = "请手动复制";
    }
    setTimeout(() => (b.innerHTML = icon("copy")), 1600);
  });
  const sources = [
    ["/api/runs", "沙箱", (r) => "/?run=" + encodeURIComponent(r.id)],
    ["/api/fusion/jobs", "交付验收", (r) => "/fusion?job=" + encodeURIComponent(r.id)],
    ["/api/verify/runs", "网站与接口", (r) => urls.verifyagent + "?run=" + encodeURIComponent(r.id)],
    [
      "/api/verify/source-flow/history",
      "Python 接口",
      (r) => "/static/source-flow.html?plan=" + encodeURIComponent(r.id),
    ],
  ];
  let records = [],
    epoch = 0,
    cache = [];
  const states = {
    queued: "等待执行",
    running: "执行中",
    review: "待审批",
    waiting_approval: "待审批",
    awaiting_confirmation: "待确认",
    completed: "执行结束",
    cancelled: "已取消",
    error: "执行异常",
    failed: "执行失败",
    blocked: "受阻",
    interrupted: "已中断",
    finalizing: "整理证据",
  };
  const continuationLabel = (kind) =>
    ({ business: "同版续验", reading: "复用原文", design: "复用设计" })[kind];
  const toRecord = ([path, group, url], r) => ({
    group,
    href: url(r),
    created: r.created || r.created_at,
    phase: r.status || r.state,
    status: states[r.status || r.state] || r.status || r.state || "状态未知",
    subject:
      r.url ||
      r.requirement ||
      r.target_name ||
      (r.planner ? "网站与接口 · " + r.planner : r.target) ||
      group,
    parent: r.parent,
    family: r.family,
    url: r.url,
    detail: continuationLabel(r.continuation) || (r.parent ? "复验" : r.mode ? "初验" : ""),
    id: r.id,
    title: [
      r.url ||
        r.requirement ||
        { reimbursement: "报销", todomvc: "TodoMVC" }[r.target] ||
        r.target_name ||
        r.target ||
        r.planner,
      r.scenario,
      states[r.status || r.state] || r.status || r.state,
    ]
      .filter(Boolean)
      .join(" · "),
  });
  function readSignal(signal) {
    if (!AbortSignal.any || !AbortSignal.timeout) return signal;
    return AbortSignal.any([signal, AbortSignal.timeout(12000)]);
  }
  async function projectRecords(signal) {
    const groups = sources.slice(1);
    const responses = await Promise.allSettled(
      groups.map(async (source) => {
        const response = await fetch(source[0], { signal: readSignal(signal) });
        if (!response.ok) throw Error();
        return (await response.json()).map((row) => toRecord(source, row));
      }),
    );
    const rows = responses.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
    rows.sort((a, b) => (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0));
    return { rows, failed: groups.filter((_, i) => responses[i].status === "rejected").map((g) => g[1]) };
  }
  function select(key, title = titles[key]) {
    const old = document.querySelector("[data-nav].active");
    const top = old?.getBoundingClientRect().top;
    document.querySelectorAll("[data-nav]").forEach((item) => {
      const active = item.dataset.nav === key;
      item.classList.toggle("active", active);
      if (active) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    });
    const currentItem = document.querySelector("[data-nav].active");
    if (old && old !== currentItem && currentItem && !mobile.matches && !reduce.matches) {
      const distance = top - currentItem.getBoundingClientRect().top;
      currentItem.animate([{ transform: `translateY(${distance}px)` }, { transform: "translateY(0)" }], {
        pseudoElement: "::before",
        duration: 210,
        easing: "cubic-bezier(.2,.8,.2,1)",
      });
    }
    $("page-name").textContent = title;
    document.title = title + " · 验真";
  }
  select(current, titles[page] || titles[current] || titles.overview);
  let subjects = new Map();
  function cacheProjects(rows) {
    subjects = new Map(
      rows.filter((r) => r.context).map((r) => [r.href, [r.subject, r.context, r.detail].join(" · ")]),
    );
  }
  function cacheRuns(rows) {
    cache = rows.map((r) => toRecord(sources[0], r));
  }
  let paletteRequest;
  let searching = false,
    failedSources = 0,
    selectedHref = "";
  const field = $("palette-search"),
    results = $("palette-results");
  function highlight(option, scroll = true) {
    const old = results.querySelector("[aria-selected=true]");
    if (old) old.setAttribute("aria-selected", "false");
    selectedHref = option?.getAttribute("href") || "";
    if (!option) {
      field.removeAttribute("aria-activedescendant");
      return;
    }
    option.setAttribute("aria-selected", "true");
    field.setAttribute("aria-activedescendant", option.id);
    if (scroll) option.scrollIntoView({ block: "nearest" });
  }
  function render() {
    const filter = $("palette-search").value.trim().toLowerCase();
    const list = records
      .filter((r) => [r.title, r.id, r.group, subjects.get(r.href)].join(" ").toLowerCase().includes(filter))
      .sort((a, b) => (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0));
    results.innerHTML =
      list
        .map(
          ({ group, id, title, href }, i) =>
            `<a class="palette-row" role="option" id="option-${i}" tabindex="-1" aria-selected="false" href="${esc(href)}"><small>${esc(group)}</small><span>${esc(subjects.get(href) || title)}</span><code>${esc(id.slice(0, 8))}</code></a>`,
        )
        .join("") ||
      `<p>${searching ? "正在读取记录…" : failedSources ? "部分来源读取失败，未找到其他匹配记录。" : filter ? "没有匹配的记录，请更换关键词。" : "还没有验收记录。"}</p>`;
    $("search-note").textContent = searching
      ? "正在读取记录…"
      : `${list.length} 条记录` + (failedSources ? ` · ${failedSources} 个来源暂不可用` : "");
    highlight(
      [...results.children].find((el) => el.getAttribute("href") === selectedHref) ||
        results.querySelector("a"),
      false,
    );
  }
  async function search() {
    const ticket = ++epoch;
    paletteRequest?.abort();
    paletteRequest = new AbortController();
    searching = true;
    selectedHref = "";
    failedSources = 0;
    field.value = "";
    $("search-dialog").showModal();
    field.focus();
    records = [...cache];
    render();
    const groups = await Promise.allSettled(
      sources.map(async (source) => {
        if (source[1] === "沙箱" && cache.length) return cache;
        const response = await fetch(source[0], { signal: readSignal(paletteRequest.signal) });
        if (!response.ok) throw Error();
        return (await response.json()).map((row) => toRecord(source, row));
      }),
    );
    if (ticket !== epoch) return;
    searching = false;
    records = groups.flatMap((group) => (group.status === "fulfilled" ? group.value : []));
    failedSources = groups.filter((g) => g.status === "rejected").length;
    render();
  }
  $("search-dialog").onclose = () => {
    paletteRequest?.abort();
    epoch++;
    field.removeAttribute("aria-activedescendant");
  };
  field.oninput = () => {
    selectedHref = "";
    render();
    results.scrollTop = 0;
  };
  field.onkeydown = (e) => {
    if (e.isComposing) return;
    const options = results.querySelectorAll("a");
    const current = results.querySelector("[aria-selected=true]");
    if (e.key === "Enter" && current) {
      e.preventDefault();
      $("search-dialog").close();
      current.click();
    } else if (options.length && ["ArrowDown", "ArrowUp"].includes(e.key)) {
      e.preventDefault();
      const index = [...options].indexOf(current);
      highlight(options[(index + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length]);
    }
  };
  $("search-dialog").onclick = (e) => {
    if (e.target !== $("search-dialog")) return;
    const r = e.target.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)
      e.target.close();
  };
  if (!/Mac|iPhone|iPad/.test(navigator.platform))
    $("open-search").querySelector("kbd").textContent = "Ctrl K";
  $("open-search").onclick = search;
  $("close-search").onclick = () => $("search-dialog").close();
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (!document.querySelector("dialog[open]:not(.inline-form)")) search();
    }
    if (e.isComposing) return;
    if (e.key === "Escape" && $("search-dialog").open) {
      e.preventDefault();
      $("search-dialog").close();
      return;
    }
    if (document.querySelector("dialog[open]:not(.inline-form)")) return;
    if (e.key === "Tab") {
      if (body.classList.contains("sidebar-open")) return actionForKey(e, $("sidebar"));
      if (!$("inspector").hidden && matchMedia("(max-width:1150px)").matches)
        return actionForKey(e, $("inspector"));
    }
    if (e.key === "Escape") {
      if (body.classList.contains("sidebar-open")) closeSidebar();
      else close();
    }
    if (
      !$("inspector").hidden &&
      !e.target.closest("textarea,input,select,[contenteditable],[role=tab]") &&
      ["ArrowDown", "ArrowUp"].includes(e.key)
    ) {
      const b = $(e.key === "ArrowDown" ? "next" : "previous");
      if (!b.hidden) {
        e.preventDefault();
        b.click();
      }
    }
  });
  document.addEventListener("DOMContentLoaded", () => {
    const actions = document.querySelector("[data-wb-actions]");
    if (actions) $("wb-actions").append(...actions.children);
  });
  if (page !== "experience")
    fetch("/api/experience")
      .then((r) => {
        if (r.status === 404)
          document.querySelectorAll('a[href="/experience"]').forEach((a) => {
            a.title = "使用 bootstrap.py 启动评审体验站";
            a.onclick = (e) => {
              e.preventDefault();
              closeSidebar();
              inspect(
                "双角色交接",
                "<p>当前服务未启用评审体验。请从项目根目录启动评审站，打开控制台输出的体验地址。</p>" +
                  copy("python3 bootstrap.py"),
              );
            };
          });
      })
      .catch(() => {});
  window.WB = {
    readSignal,
    addressError,
    handoff,
    moveIndicator,
    followStep,
    reveal,
    cacheProjects,
    select,
    continuationLabel,
    projectRecords,
    close,
    inspect,
    copy,
    search,
    cacheRuns,
    closeSidebar,
  };
})();
