"use strict";
// The dashboard: a small hash router over Overview, New investigation, Investigations,
// one investigation, and Account. All data comes from the API, which checks the login
// on every call; a 401 sends the browser back to the login page.
(function () {
  const view = $("#view");
  const LEVELS = ["critical", "high", "medium", "low", "none"];
  const STAGES = ["recon", "intrusion", "exploitation", "data_theft"];
  const MODES = {
    sensitive: ["Sensitive", "Threshold 0.7, the preregistered default. Catches more."],
    quiet: ["Quiet", "Threshold 0.8. Fewer false alarms, misses more attacks."],
  };
  let me = null;
  const guest = document.body.hasAttribute("data-guest");   // /sample: one report, no account (sample.html)
  // On a plan that cannot save (Free) the last report is kept in this browser only, for 24 hours, so a refresh
  // does not lose it: one IndexedDB record { user, at, data }, where data is exactly what the server sent this
  // account (locked parts are already absent). Removed on log out, for another account and after 24 hours.
  // Every failure (private mode, quota) is silent: the page then works as if nothing was kept.
  const Keep = (() => {
    const DB = "talon-keep", ST = "last", KEY = "report", DAY = 24 * 3600 * 1000;
    const open = () => new Promise((ok, no) => {
      const q = indexedDB.open(DB, 1);
      q.onupgradeneeded = () => q.result.createObjectStore(ST);
      q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error);
    });
    const run = async (mode, fn) => {
      const db = await open();
      try {
        return await new Promise((ok, no) => {
          const tx = db.transaction(ST, mode), r = fn(tx.objectStore(ST));
          tx.oncomplete = () => ok(r.result); tx.onerror = tx.onabort = () => no(tx.error);
        });
      } finally { db.close(); }
    };
    const clear = () => run("readwrite", (s) => s.delete(KEY)).catch(() => {});
    return {
      put: (user, data) => run("readwrite", (s) => s.put({ user, at: Date.now(), data }, KEY)).catch(() => {}),
      async get(user) {
        try {
          const r = await run("readonly", (s) => s.get(KEY));
          if (!r) return null;
          if (r.user !== user || !(Date.now() - r.at < DAY)) { await clear(); return null; }
          return r.data;
        } catch { return null; }
      },
      clear,
    };
  })();
  const keepUser = () => me && me.username;
  const outTo = async (url) => { await Promise.race([Keep.clear(), new Promise((ok) => setTimeout(ok, 800))]); location.replace(url); };
  const put = (...nodes) => view.replaceChildren(...nodes.filter(Boolean));
  let mode = "sensitive";
  try { if (localStorage.getItem("aai-mode") === "quiet") mode = "quiet"; } catch { /* private mode */ }
  /** The detection mode, remembered in this browser for the New investigation page. */
  function setMode(k) {
    mode = k;
    try { localStorage.setItem("aai-mode", k); } catch { /* private mode */ }
    for (const r of document.querySelectorAll('input[name="mode"]')) r.checked = r.value === k;
  }

  /** Settings tab: save new investigations to the account (default yes). */
  function saveByDefault() {
    try { return localStorage.getItem("aai-save") !== "0"; } catch { return true; }
  }

  async function call(path, opts) {
    try { return await api(path, opts); }
    catch (e) {
      if (e.status === 401 || e.status === 503) location.replace("/login");
      throw e;
    }
  }

  // ---------------------------------------------------------------- shell
  function setPage(title, actions = []) {
    $("#page-title").textContent = title;
    $("#page-actions").replaceChildren(...actions);
    document.title = `${title} · TALON INVESTIGATOR`;
  }
  function setNav(route) {
    const links = [...document.querySelectorAll(".side-nav a")];
    links.forEach((a) => {
      if (a.dataset.route === route) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    // The small "01 / OVERVIEW" line above the page title: the section's place in the sidebar.
    const i = links.findIndex((a) => a.dataset.route === route);
    const k = $("#page-kicker");
    if (k) {
      const name = i < 0 ? (route === "new" ? "NEW INVESTIGATION" : String(route || "").toUpperCase()) : links[i].title.split(" ")[0].toUpperCase();
      if (i < 0) k.replaceChildren(name);   // a page without a number: only its name
      else k.replaceChildren(el("i", {}, String(i + 1).padStart(2, "0")), ` / ${name}`);
    }
  }
  function closeMenu() {
    $("#side").classList.remove("open");
    $("#scrim").hidden = true;
    $("#menu").setAttribute("aria-expanded", "false");
  }
  function failed(err) {
    put(el("div", { class: "notice error", role: "alert" }, err.message || String(err)));
  }
  function loading() {
    put(el("p", { class: "muted" }, el("span", { class: "spinner" }), "  Loading…"));
  }

  async function route() {
    closeMenu();
    Falcon.favicon("watch");
    const [, name, arg, section] = (location.hash || "#/home").split("/");
    refreshSide();
    if (name !== "search" && document.activeElement !== $("#side-q")) $("#side-q").value = "";
    try {
      if (name === "new") { setNav("new"); return renderNew(); }
      if (name === "history") { setNav("history"); return await renderHistory(); }
      if (name === "attackers") { setNav("attackers"); return await renderAttackers(arg); }
      if (name === "recent") { setNav("recent"); return await renderRecent(); }
      if (name === "notifications") { setNav("notifications"); return await renderNotifications(arg || "all"); }
      if (name === "search") { setNav("search"); return await renderSearch(); }
      if (name === "inv" && arg) { setNav("history"); return await renderInvestigation(arg, section || (pref("aai-invtab", "summary") === "visitors" ? "visitors" : "summary")); }
      if (name === "account") { setNav("account"); return await renderAccount(arg || "profile"); }
      setNav("home");
      return await renderHome();
    } catch (e) { failed(e); }
    finally { view.focus({ preventScroll: true }); }
  }

  // ---------------------------------------------------------------- tooltip (charts)
  const tip = el("div", { class: "tip", role: "status", hidden: true });
  document.body.append(tip);
  function hoverTip(node, text) {
    const showAt = (x, y) => { tip.textContent = text; tip.hidden = false; tip.style.left = `${Math.min(x + 14, innerWidth - 270)}px`; tip.style.top = `${y + 14}px`; };
    node.addEventListener("mousemove", (e) => showAt(e.clientX, e.clientY));
    node.addEventListener("mouseleave", () => { tip.hidden = true; });
    node.addEventListener("focus", () => { const r = node.getBoundingClientRect(); showAt(r.left, r.top); });
    node.addEventListener("blur", () => { tip.hidden = true; });
  }

  // ---------------------------------------------------------------- overview
  async function renderHome() {
    setPage("Overview", [el("a", { class: "btn btn-primary btn-small", href: "#/new" }, "New investigation")]);
    if (me) $("#page-title").textContent = `Hi, ${me.username}`;   // the greeting; the browser tab still says "Overview"
    loading();
    const s = await call("/api/stats");
    if (!s.investigations) {
      const p = await myPlan();
      if (!opens(p, "save")) {
        put(emptyState("Your reports are not saved on Free", "Your last report stays in this browser for 24 hours. Pro keeps your investigations and shows your totals here."),
          el("p", { class: "center" }, soon("Pro")));
        return;
      }
      put(emptyState("No investigations yet", "The falcon is waiting. Upload an access log to see who attacked the site, how far they got and what to block."));
      return;
    }
    const t = s.totals;
    const blocked = s.actions.block || 0;
    const last = s.recent[0] || {};
    put(
      el("a", { class: "verdict-link", href: `#/inv/${last.id}` }, verdict(last.attack_requests || 0, last.sessions_flagged || 0, last.filename)),
      el("section", { class: "kpis", "aria-label": "Totals over all your investigations" },
        kpi("Logs investigated", num(s.investigations), `latest ${fmtDate(s.recent[0]?.created_at)}`),
        kpi("Requests read", num(t.parsed), "across all logs"),
        kpi("Attack requests", num(t.attack_requests), `${pct(t.attack_requests / Math.max(1, t.parsed))} of requests`, "threat"),
        kpi("Visitors flagged", num(t.sessions_flagged), `of ${num(t.sessions_total)} visitors`),
        kpi("Suggested blocks", num(blocked), `${num(s.actions.rate_limit || 0)} rate limits`)),
      el("div", { class: "grid grid-2" },
        panel("Attack requests per log", `last ${s.trend.length} investigations`, trendChart(s.trend, Math.min(8, Object.keys(s.types).length))),
        panel("Attack types", "requests, all logs", typeBars(s.types))),
      el("div", { class: "grid grid-2e" },
        panel("Visitors by risk", `${num(s.levels.none || 0)} more with no risk`, levelRows(s.levels)),
        panel("How far attackers got", "visitors that reached each stage", stageBars(s.stages))),
      el("div", { class: "grid grid-2" },
        (s.locked || []).includes("attackers")
          ? panel("Most dangerous visitors", "across all your logs", lockBox("Attackers across your logs", "Follow the same attacker through every log you saved, with one block list.", "Max"))
          : panel("Most dangerous visitors", "highest risk seen", [attackersTable(s.top_attackers),
            s.top_attackers.length && s.top_attackers.length < FEW ? nextStep("#/attackers", "See every attacker", "All your logs, with one block list.") : null]),
        panel("Recent investigations", null, [recentList(s.recent),
          s.recent.length < FEW ? nextStep("#/new", "Investigate another log", "Compare another day, or another site.") : null])),
    );
  }
  /** The falcon's verdict on one log: red eye when attacks were found, green when it looks clean. */
  function verdict(attacks, flagged, filename, size = 64) {
    const bad = attacks > 0 || flagged > 0;
    const f = Falcon.make({ size, state: bad ? "threat" : "safe", label: bad ? "Attacks found" : "No attacks found" });
    return el("section", { class: `verdict ${bad ? "bad" : "good"}` }, f,
      el("div", {},
        el("div", { class: "verdict-k" }, filename ? `Latest log · ${filename}` : "This log"),
        el("div", { class: "verdict-v" }, bad ? `${num(attacks)} attack requests · ${num(flagged)} suspicious visitors` : "No attacks found"),
        el("div", { class: "verdict-s" }, bad ? "The falcon's eye is red: open the visitors to see who did what and what to block." : "The falcon's eye is green: nothing in this log looks like an attack.")));
  }
  function emptyState(title, text) {
    return el("div", { class: "panel empty" }, Falcon.make({ size: 96, state: "sleep" }),
      el("h2", {}, title), el("p", {}, text),
      el("div", { class: "empty-go" }, el("a", { class: "btn btn-primary", href: "#/new" }, "Investigate a log"), sampleLink()));
  }
  // A made-up log for people who have none at hand (backend/app/sample.py): its report opens at once and never counts.
  const sampleLink = () => el("a", { class: "btn btn-ghost", href: "#/inv/sample" }, "Try a sample log");
  function kpi(k, v, sub, cls) {
    return el("div", { class: `kpi ${cls || ""}` }, el("div", { class: "kpi-k" }, k), el("div", { class: "kpi-v" }, v), el("div", { class: "kpi-s" }, sub));
  }
  function panel(title, sub, body) {
    return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, title), sub ? el("span", { class: "panel-sub" }, sub) : null), body);
  }

  // ---------------------------------------------------------------- plans (backend/app/plans.py)
  // The server takes out what a plan does not open; these boxes say what is missing and where to get it.
  let planCache = null;
  /** The account's plan, fetched once per page load (and again after a new analysis). */
  function myPlan(fresh = false) {
    if (fresh || !planCache) planCache = call("/api/plan").catch(() => null);
    return planCache;
  }
  const opens = (p, f) => !p || (p.opens || []).includes(f);   // no answer from the server: show, the API still decides
  // Paid plans are not on sale yet: a locked part names its plan with a quiet "Coming soon" (no button, no link).
  const soon = (plan) => el("span", { class: "soon" }, `Part of ${plan}. Coming soon.`);
  const BETA_NOTE = "TALON is in beta. Features may change and results can be wrong, so review them before you act.";
  const betaNote = () => el("p", { class: "beta-note muted small" }, el("span", { class: "beta-tag" }, "Beta"), BETA_NOTE);
  function lockBox(title, text, needs = "Pro") {
    return el("div", { class: "lock" },
      el("div", { class: "lock-head" }, el("span", { class: "lock-icon", "aria-hidden": "true" }, "\u{1F512}"), el("strong", {}, title),
        el("span", { class: "badge plan-" + needs.toLowerCase() }, `${needs} and above`)),
      el("p", { class: "muted small" }, text),
      soon(needs));
  }
  function lockPage(title, text, needs) {
    return el("div", { class: "panel empty lock-page" }, Falcon.make({ size: 96, state: "sleep" }),
      el("h2", {}, title), el("p", {}, text),
      soon(needs));
  }

  function trendChart(trend, rows = 0) {
    const W = 640, H = Math.max(220, 36 * rows - 43), L = 44, B = 28, T = 10;
    const max = Math.max(1, ...trend.map((d) => d.attack_requests));
    const step = niceStep(max);
    const top = Math.ceil(max / step) * step;
    const y = (v) => T + (H - T - B) * (1 - v / top);
    const slot = (W - L) / Math.max(trend.length, 1);
    const bw = Math.min(42, slot * 0.6);
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Attack requests in the last ${trend.length} logs` });
    for (let v = 0; v <= top; v += step) {
      svg.append(el("line", { class: v ? "grid-line" : "axis", x1: L, x2: W, y1: y(v), y2: y(v) }),
        el("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, num(v)));
    }
    trend.forEach((d, i) => {
      const x = L + slot * i + (slot - bw) / 2;
      const h = Math.max(d.attack_requests ? 2 : 0, y(0) - y(d.attack_requests));
      const r = Math.min(4, bw / 2, h);
      // Rounded top, square base: a path keeps the bar anchored to the axis.
      const p = `M${x},${y(0)} V${y(0) - h + r} Q${x},${y(0) - h} ${x + r},${y(0) - h} H${x + bw - r} Q${x + bw},${y(0) - h} ${x + bw},${y(0) - h + r} V${y(0)} Z`;
      const bar = el("path", { class: "bar", d: p, tabindex: 0, role: "link", "aria-label": `${d.filename}: ${d.attack_requests} attack requests` });
      bar.addEventListener("click", () => { location.hash = `#/inv/${d.id}`; });
      bar.addEventListener("keydown", (e) => { if (e.key === "Enter") location.hash = `#/inv/${d.id}`; });
      hoverTip(bar, `${d.filename}\n${num(d.attack_requests)} attack requests of ${num(d.parsed)}\n${fmtDate(d.created_at)}`);
      svg.append(bar);
      svg.append(el("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle" }, new Date(d.created_at * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short" })));
    });
    return el("div", { class: "trend" }, svg, el("p", { class: "note" }, "Click a bar to open that investigation."));
  }
  function niceStep(max) {
    const raw = max / 4, mag = 10 ** Math.floor(Math.log10(raw));
    return [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) || mag * 10;
  }
  function hbars(items, cls) {
    const max = Math.max(1, ...items.map(([, v]) => v));
    return el("div", { class: `hbars${items.length < 4 ? " few" : ""}` }, items.map(([label, v]) =>
      el("div", { class: "hbar" }, el("span", {}, label),
        el("div", { class: "hbar-track" }, el("div", { class: `hbar-fill ${cls || ""}${v ? "" : " zero"}`, style: `width:${(100 * v) / max}%` })),
        el("span", { class: "hbar-v" }, num(v)))));
  }
  function typeBars(types) {
    const items = Object.entries(types);
    if (!items.length) return el("p", { class: "muted" }, "No attacks found yet.");
    const top = items.slice(0, 7);
    const rest = items.slice(7).reduce((a, [, v]) => a + v, 0);
    if (rest) top.push(["other", rest]);
    return hbars(top.map(([k, v]) => [nice(k), v]));
  }
  function stageBars(stages) {
    return hbars(STAGES.map((s) => [nice(s), stages[s] || 0]), "stage");
  }
  /** Flagged visitors by risk, one bar per level. Visitors with no risk are left out: they would hide the rest. */
  function levelRows(levels) {
    const shown = LEVELS.filter((l) => l !== "none");
    const box = hbars(shown.map((l) => [nice(l), levels[l] || 0]));
    box.querySelectorAll(".hbar-fill").forEach((f, i) => f.classList.add(`lv-${shown[i]}-bar`));
    return box;
  }
  function attackersTable(list) {
    if (!list.length) return el("p", { class: "muted" }, "No flagged visitors yet.");
    return el("div", { class: "table-wrap" }, el("table", { class: "t" },
      el("thead", {}, el("tr", {}, el("th", {}, "Visitor"), el("th", {}, "Risk"), el("th", {}, "Action"), el("th", { class: "num" }, "Logs"))),
      el("tbody", {}, list.map((a) => el("tr", {},
        el("td", { class: "ipcell" }, ipShow(a.ip)),
        el("td", {}, el("span", { class: `badge lv-${a.risk_level}` }, `${nice(a.risk_level)} ${a.risk_score}`)),
        el("td", {}, Object.keys(a.actions).filter(Boolean).map((x) => el("span", { class: `badge act-${x}`, style: "margin-right:4px" }, nice(x)))),
        el("td", { class: "num" }, a.seen_in))))));
  }
  function recentList(items) {
    return el("div", { class: "table-wrap" }, el("table", { class: "t" },
      el("tbody", {}, items.map((it) => linkRow(`#/inv/${it.id}`,
        el("td", {}, el("div", {}, it.filename || "log"), el("div", { class: "small muted" }, fmtDate(it.created_at))),
        el("td", { class: "num" }, el("div", {}, `${num(it.attack_requests)} attacks`), el("div", { class: "small muted" }, `${num(it.parsed)} requests`)))))));
  }
  // A short list keeps its rows at their own height; this link takes the room left beside a taller card.
  const FEW = 4;
  function nextStep(href, title, text) {
    return el("a", { class: "next-step", href }, el("strong", {}, title), el("span", { class: "small muted" }, text));
  }
  function linkRow(href, ...cells) {
    const tr = el("tr", { class: "link", tabindex: 0 }, ...cells);
    tr.addEventListener("click", () => { location.hash = href; });
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") location.hash = href; });
    return tr;
  }

  // ---------------------------------------------------------------- new investigation
  const SCAN_WORDS = ["Circling", "Soaring", "Scouting", "Hovering", "Eyeing the log", "Tracking", "Stalking", "Sharpening talons",
    "Swooping", "Diving", "Ruffling feathers", "Perching", "Hunting", "Falconing", "Gliding", "Taloning"];
  const shuffled = (list) => {
    const a = [...list];
    for (let k = a.length - 1; k > 0; k--) { const j = Math.floor(Math.random() * (k + 1)); [a[k], a[j]] = [a[j], a[k]]; }
    return a;
  };
  // The models people can pick on New investigation. A new model is one more line here; when there are two,
  // send the chosen id to /investigate (the server has only one model now, so nothing is sent yet).
  const MODELS = [{ id: "peregrine", name: "Peregrine", note: "Our current model" }];
  function renderNew() {
    setPage("New investigation");
    let file = null;
    const input = el("input", { type: "file", accept: ".log,.txt,.json,.gz,text/plain,application/json,application/gzip,application/x-gzip", hidden: true });
    const fileLine = el("div", { class: "file" });
    const drop = el("div", { class: "drop", tabindex: 0, role: "button", "aria-label": "Choose a log file" },
      el("svg", { width: 44, height: 44, viewBox: "0 0 44 44", "aria-hidden": "true" },
        el("rect", { x: 9, y: 6, width: 26, height: 32, rx: 4, fill: "none", stroke: "currentColor", "stroke-width": 2, opacity: ".5" }),
        el("path", { d: "M22 28V16m-5 5 5-5 5 5", fill: "none", stroke: "currentColor", "stroke-width": 2.2, "stroke-linecap": "round", "stroke-linejoin": "round" })),
      el("h2", {}, "Drop an access log here"),
      el("p", {}, "or click to choose one. Nginx or Apache combined, JSON lines, IIS or W3C, plain or .gz."),
      el("p", {}, "A saved result (.json) opens without running the models again."),
      fileLine, input);
    const go = el("button", { class: "btn btn-primary btn-wide", type: "button", disabled: true }, "Investigate");
    const msg = el("div", { class: "notice", role: "alert", hidden: true });
    const hawk = Falcon.make({ size: 120, state: "scan", label: "Investigating" });
    // While it runs: one falcon word that changes every 2.2 s (shuffled, no repeat until all were shown).
    const scanWord = el("div", { class: "scan-word", "aria-hidden": "true" });
    const scanSub = el("div", { class: "scan-sub" }, "Reading every request in your log");
    const scanSay = el("span", { class: "sr-only", role: "status" }, "Investigation running");
    const savedModel = pref("aai-model", MODELS[0].id);
    const model = dropdown("new-model", "Model", MODELS.map((m) => [m.id, m.name, m.note]),
      MODELS.some((m) => m.id === savedModel) ? savedModel : MODELS[0].id, (v) => setPref("aai-model", v));
    const modelPick = el("div", { class: "model-pick" }, el("span", { class: "set-label" }, "Model"), model);
    const scanBox = el("div", { class: "scanbox", hidden: true }, hawk, el("div", { class: "scan-text" }, scanWord, scanSub, scanSay));
    let wordTimer = null, fadeTimer = null;
    const stopWords = () => { clearInterval(wordTimer); clearTimeout(fadeTimer); wordTimer = fadeTimer = null; scanWord.classList.remove("out"); };
    const startWords = () => {
      stopWords();
      let order = [], last = "";
      const next = () => {
        if (!order.length) { order = shuffled(SCAN_WORDS); if (order[0] === last) order.push(order.shift()); }
        return (last = order.shift());
      };
      const calm = document.documentElement.classList.contains("calm") || matchMedia("(prefers-reduced-motion: reduce)").matches;
      scanSub.hidden = false;
      scanSay.textContent = "Investigation running";
      scanWord.textContent = `${next()}…`;
      wordTimer = setInterval(() => {
        const word = `${next()}…`;
        if (calm) { scanWord.textContent = word; return; }
        scanWord.classList.add("out");
        fadeTimer = setTimeout(() => { scanWord.textContent = word; scanWord.classList.remove("out"); }, 200);
      }, 2200);
    };
    const endWords = (text) => { stopWords(); scanWord.textContent = text; scanSub.hidden = true; scanSay.textContent = text; };
    const steps = el("ol", { class: "progress", hidden: true },
      ["Uploading the log", "Scoring every request", "Following each visitor", "Naming attacks, stages and fixes"].map((s) => el("li", {}, s)));
    const modes = el("fieldset", { class: "mode", style: "border:0;padding:0;margin:0" }, el("legend", { class: "sr-only" }, "Detection mode"),
      Object.entries(MODES).map(([k, [name, text]]) => {
        const r = el("input", { type: "radio", name: "mode", value: k });
        r.checked = k === mode;
        r.addEventListener("change", () => setMode(k));
        return el("label", {}, r, el("strong", {}, name), el("span", {}, text));
      }));

    const pick = (f) => {
      file = f || null;
      fileLine.textContent = file ? `${file.name}  (${file.size < 104858 ? `${Math.max(1, Math.round(file.size / 1024))} KB` : `${(file.size / 1048576).toFixed(1)} MB`}${/\.gz$/i.test(file.name) ? ", compressed" : ""})` : "";
      go.disabled = !file;
      go.textContent = file && /\.json$/i.test(file.name) ? "Open saved result" : "Investigate";
      msg.hidden = true;
    };
    drop.addEventListener("click", () => input.click());
    drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); pick(e.dataTransfer.files[0]); });
    input.addEventListener("change", () => pick(input.files[0]));

    go.addEventListener("click", async () => {
      if (!file) return;
      msg.hidden = true;
      if (/\.json$/i.test(file.name)) {
        try {
          const data = JSON.parse(await file.text());
          if (!data || !Array.isArray(data.sessions)) throw new Error("This file is not a saved investigation.");
          current = { key: "file", data, saved: false };
          location.hash = "#/inv/file/summary";
          return;
        } catch (e) { msg.className = "notice error"; msg.textContent = `Could not open the file: ${e.message}`; msg.hidden = false; return; }
      }
      try { if ("Notification" in window && Notification.permission === "default") Notification.requestPermission(); } catch { /* not supported */ }
      go.disabled = true;
      model.disabled = true;
      go.replaceChildren(el("span", { class: "spinner" }), "Investigating…");
      steps.hidden = false;
      scanBox.hidden = false;
      Falcon.setState(hawk, "scan");
      startWords();
      const items = [...steps.children];
      let i = 0;
      const mark = () => items.forEach((li, k) => { li.className = k < i ? "done" : k === i ? "now" : ""; });
      mark();
      const timer = setInterval(() => { if (i < items.length - 1) { i++; mark(); } }, 1600);
      try {
        const fd = new FormData();
        fd.append("file", file);
        const r = await call(`/investigate?mode=${encodeURIComponent(mode)}${saveByDefault() ? "" : "&save=false"}`, { method: "POST", body: fd });
        const bad = (r.sessions_flagged || 0) > 0 || (r.sessions || []).some((x) => (x.timeline || []).some((t) => t.is_attack));
        Falcon.setState(hawk, bad ? "threat" : "safe");
        desktopAlert(bad ? "Attacks found" : "Log looks clean", `${file.name}: ${num(r.sessions_flagged || 0)} suspicious visitors.`);
        endWords(bad ? "Attacks found. Opening the case file…" : "Nothing found. Opening the result…");
        items.forEach((li) => { li.className = "done"; });
        await new Promise((ok) => setTimeout(ok, 1100));
        if (r.id) location.hash = `#/inv/${r.id}`;
        else if ((r.locked || []).includes("save")) {            // Free: kept in this browser for 24 hours (Keep)
          await Keep.put(keepUser(), r);
          current = { key: "last", data: r, saved: false }; location.hash = "#/inv/last";
        } else { current = { key: "file", data: r, saved: false }; location.hash = "#/inv/file"; }   // "do not save" setting
      } catch (e) {
        msg.className = "notice error"; msg.textContent = e.message; msg.hidden = false;
        steps.hidden = true;
        scanBox.hidden = true;
        go.disabled = false; go.textContent = "Investigate";
      } finally { clearInterval(timer); stopWords(); model.disabled = false; }
    });

    const planLine = el("p", { class: "plan-line", hidden: true });
    myPlan(true).then((p) => {
      if (!p) return;
      const a = (p.usage && p.usage.analyses) || {};
      const badge = el("span", { class: `badge plan-${p.plan}` }, `${p.name} plan`);
      if (a.limit == null) {
        planLine.replaceChildren(badge, ` Unlimited analyses · files up to ${p.max_upload_mb} MB`);
      } else if (a.left > 0) {
        planLine.replaceChildren(badge, ` ${a.left} of ${a.limit} free analyses left this month · files up to ${p.max_upload_mb} MB`);
      } else {
        planLine.replaceChildren(badge, ` You've used your ${a.limit} free analyses this month. More on the 1st. `, el("span", { class: "soon" }, "Unlimited analyses: part of Pro. Coming soon."));
        planLine.classList.add("plan-out");
      }
      planLine.hidden = false;
    });

    const noLog = el("div", { class: "no-log" },
      el("div", {}, el("strong", {}, "No log at hand?"), el("span", {}, "Open the report of a made-up log. It does not use one of your analyses.")), sampleLink());
    put(el("div", { class: "upload" }, el("div", { class: "upload-main" }, drop, noLog),
      el("section", { class: "panel run" }, el("h2", {}, "Detection mode"), modelPick, modes, planLine, go, scanBox, steps, msg,
        el("p", { class: "note" }, "Paths, passwords, tokens and e-mails are masked before results are saved. Results are visible to your account only."))));
  }

  // ---------------------------------------------------------------- investigations list
  async function renderHistory() {
    setPage("Investigations", [el("a", { class: "btn btn-primary btn-small", href: "#/new" }, "New investigation")]);
    loading();
    const p = await myPlan();
    if (!opens(p, "save")) {
      put(lockPage("Save your investigations", "On Free your last report stays in this browser for 24 hours. Pro keeps every investigation, without limit.", "Pro"));
      return;
    }
    const { investigations: list } = await call("/api/investigations");
    if (!list.length) {
      put(emptyState("Nothing here yet", "Every log you investigate is saved here for your account."));
      return;
    }
    put(el("section", { class: "panel" }, el("div", { class: "table-wrap" }, el("table", { class: "t history" },
      el("thead", {}, el("tr", {}, el("th", {}, "Log"), el("th", { class: "hide-sm" }, "Run"), el("th", { class: "num" }, "Requests"),
        el("th", { class: "num" }, "Attack requests"), el("th", { class: "num hide-sm" }, "Flagged visitors"), el("th", { class: "hide-sm" }, "Mode"), el("th", {}, ""))),
      el("tbody", {}, list.map((it) => {
        const del = deleteButton(it.id, () => route());
        const tr = linkRow(`#/inv/${it.id}`,
          el("td", {}, el("div", { class: "logcell" },
            Falcon.make({ size: 26, state: (it.attack_requests || it.sessions_flagged) ? "threat" : "safe", label: (it.attack_requests || it.sessions_flagged) ? "Attacks found" : "Clean" }),
            el("div", {}, el("div", {}, it.filename || "log"), el("div", { class: "small muted" }, it.format || "")))),
          el("td", { class: "hide-sm nowrap small" }, fmtDate(it.created_at)),
          el("td", { class: "num" }, num(it.parsed)),
          el("td", { class: "num" }, num(it.attack_requests)),
          el("td", { class: "num hide-sm" }, `${num(it.sessions_flagged)} / ${num(it.sessions_total)}`),
          el("td", { class: "hide-sm" }, nice(it.mode)),
          el("td", { class: "num" }, del));
        return tr;
      }))))));
  }
  function deleteButton(id, after) {
    // Two clicks instead of a browser dialog: "Delete", then "Confirm".
    const b = el("button", { class: "btn btn-danger btn-small", type: "button" }, "Delete");
    let armed = false;
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!armed) { armed = true; b.textContent = "Confirm delete"; setTimeout(() => { armed = false; b.textContent = "Delete"; }, 4000); return; }
      b.disabled = true;
      try { await call(`/api/investigations/${id}`, { method: "DELETE" }); after(); }
      catch (err) { b.textContent = "Failed"; }
    });
    return b;
  }

  // ---------------------------------------------------------------- one investigation
  // One investigation is split into sections, picked from the sidebar: Summary, Visitors,
  // Attack requests, Fixes and rules. The result is fetched once and kept while you switch.
  let current = null;            // { key, data, saved }
  const SECTIONS = [["summary", "Summary"], ["visitors", "Visitors"], ["requests", "Attack requests"], ["fixes", "Fixes and rules"]];
  /** Tabs at the top of one investigation, with counts. */
  function caseTabs(key, section, counts) {
    return el("nav", { class: "case-tabs", "aria-label": "This investigation" }, SECTIONS.map(([id, label]) => {
      const a = el("a", { href: `#/inv/${key}/${id}` }, label, counts[id] != null ? el("span", { class: "count" }, num(counts[id])) : null);
      if (id === section) a.setAttribute("aria-current", "page");
      return a;
    }));
  }

  // "Needs a look": the detector's score is between REVIEW_FROM and the mode's threshold, so the request is not
  // called an attack, but the model was close. A review mark only; detection and verdicts are not changed.
  const REVIEW_FROM = 0.5;
  let reviewTo = 0.7;
  let openLook = false;
  const needsLook = (r) => !r.is_attack && r.attack_prob != null && r.attack_prob >= REVIEW_FROM && r.attack_prob < reviewTo;

  async function renderInvestigation(key, section) {
    if (!current || current.key !== String(key)) {
      if (key === "file") { location.hash = "#/new"; return; }
      if (key === "sample") return openSample();
      setPage("Investigation");
      loading();
      if (key === "last") {                                     // after a refresh on Free: the copy in this browser
        const kept = await Keep.get(keepUser());
        if (!kept) { location.hash = "#/new"; return; }
        current = { key: "last", data: kept, saved: false };
        window.scrollTo(0, 0);
        return showInvestigation(current, section);
      }
      current = { key: String(key), data: await call(`/api/investigations/${Number(key)}`), saved: true };
    }
    showInvestigation(current, section);
  }

  /** The sample log: a short scan, then its report. The server made the report with the same models as any log. */
  async function openSample() {
    setPage("Sample log");
    const calm = document.documentElement.classList.contains("calm") || matchMedia("(prefers-reduced-motion: reduce)").matches;
    const hawk = Falcon.make({ size: 120, state: "scan", label: "Reading the sample log" });
    const word = el("div", { class: "scan-word" }, "Reading the sample log…");
    put(el("section", { class: "panel sample-scan" }, el("div", { class: "scanbox", role: "status" }, hawk,
      el("div", { class: "scan-text" }, word, el("div", { class: "scan-sub" }, "A made-up shop, its visitors and a few attackers")))));
    const [data] = await Promise.all([api(`/api/sample${guest ? "?guest=true" : ""}`), new Promise((ok) => setTimeout(ok, calm ? 0 : 1500))]);
    if (!sampleOpen()) return;                                   // left the page while it was loading
    Falcon.setState(hawk, "threat");
    word.textContent = "Attacks found. Opening the report…";
    await new Promise((ok) => setTimeout(ok, calm ? 0 : 900));
    if (!sampleOpen()) return;
    current = { key: "sample", data, saved: false };
    window.scrollTo(0, 0);
    showInvestigation(current, location.hash.split("/")[3] || "summary");
  }
  const sampleOpen = () => guest || location.hash.startsWith("#/inv/sample");
  function sampleBanner() {
    return el("div", { class: "notice banner sample-note" },
      el("span", {}, el("strong", {}, "Sample log. "), "The visitors and the attacks are made up. The report is what TALON really found in it",
        guest ? ", as the Free plan shows it." : ". It did not use one of your analyses."),
      guest ? null : el("a", { class: "btn btn-primary btn-small", href: "#/new" }, "Investigate your own log"));
  }
  function guestEnd() {
    return el("section", { class: "panel guest-end" }, el("div", {}, el("h2", {}, "Now try it on your own site"),
      el("p", { class: "muted" }, "The Free plan reads 10 logs a month, up to 10 MB each.")),
      el("a", { class: "btn btn-primary", href: "/signup" }, "Create account"));
  }

  let locked = new Set();     // parts of the open investigation the plan does not show (plans.gate)
  function showInvestigation({ key, data, saved }, section) {
    locked = new Set(data.locked || []);
    const exportBtn = el("button", { class: "btn btn-ghost btn-small", type: "button", title: locked.has("download") ? "Download as JSON is on Pro and above" : null },
      locked.has("download") ? "Save as JSON \u{1F512}" : "Save as JSON");
    if (locked.has("download")) { exportBtn.disabled = true; exportBtn.setAttribute("aria-disabled", "true"); exportBtn.title = "Part of Pro. Coming soon."; }
    exportBtn.addEventListener("click", () => { if (!locked.has("download")) download(data); });
    setPage(data.filename || "Investigation", [exportBtn, saved ? deleteButton(data.id, () => { current = null; location.hash = "#/history"; }) : null].filter(Boolean));

    const sessions = data.sessions || [];
    reviewTo = Number(data.threshold) || 0.7;
    const timeline = sessions.flatMap((s) => (s.timeline || []).map((t) => ({ ...t, ip: s.ip })));
    const attacks = timeline.filter((t) => t.is_attack).length;
    const toReview = timeline.filter(needsLook).length;
    const payload = timeline.filter((t) => t.label === "attack").length;
    const blocked = sessions.filter((s) => s.action === "block" && s.risk_score > 0).length;
    const flaggedCount = data.sessions_flagged ?? sessions.filter((x) => x.risk_score > 0).length;
    const fixList = mergedFixes(sessions), ruleLines = mergedRules(sessions);

    Falcon.favicon(attacks > 0 ? "threat" : "safe");
    const sampled = key === "sample";
    if (sampled) setPage("Sample log", []);
    const endNote = () => (guest ? el("div", { class: "guest-foot" }, guestEnd(), betaNote()) : betaNote());
    const banners = [
      caseTabs(key, section, { visitors: flaggedCount, requests: attacks, fixes: locked.has("fixes") ? (data.fixes_count || 0) : fixList.length }),
      sampled ? sampleBanner() : !saved ? (locked.has("save")
        ? el("div", { class: "notice warn banner" }, "Kept in this browser for 24 hours. Pro saves every report. ", el("span", { class: "soon" }, "Coming soon."))
        : el("div", { class: "notice warn banner" }, "Opened from a file. This result is not saved to your account.")) : null,
    ];
    const sectionHead = (title, sub) => el("div", { class: "section-head" }, el("h2", {}, title), sub ? el("p", { class: "muted" }, sub) : null);

    if (section === "visitors") return put(...banners, visitorsPanel(sessions), endNote());
    if (section === "requests") {
      return put(...banners, sectionHead("Attack requests", "Every request in the log, with the visitor it came from. Untick the box to see normal requests too."),
        el("section", { class: "panel" }, timelineTable({ timeline: [...timeline].sort((x, y) => String(x.timestamp).localeCompare(String(y.timestamp))) }, { showIp: true })), endNote());
    }
    if (section === "fixes") {
      return put(...banners, sectionHead("Fixes and rules", "What to change in the site, the addresses to block, and WAF rules for this log."),
        el("div", { class: "grid grid-2 fixes-grid" },
          el("section", { class: "panel" }, fixesPart(fixList, data)),
          el("section", { class: "panel rules-side" }, locked.has("rules")
            ? lockBox("Block rules", "Ready block rules for every flagged visitor in this log: Nginx, Apache, iptables, ModSecurity or a plain list.", "Pro")
            : el("div", { class: "rules-card" }, blockListOf(sessions.filter((x) => x.action === "block" && x.risk_score > 0).map((x) => x.ip)),
               mergedRulesBox(ruleLines)))), endNote()) || fitRulesCard();
    }

    // Summary
    const types = {};
    for (const t of timeline) if (t.is_attack && t.attack_type) types[t.attack_type] = (types[t.attack_type] || 0) + 1;
    const levels = Object.fromEntries(LEVELS.map((l) => [l, sessions.filter((s) => s.risk_level === l).length]));
    const stages = Object.fromEntries(STAGES.map((st) => [st, sessions.filter((s) => (s.stage_path || []).includes(st)).length]));
    const top = sessions.filter((s) => s.risk_score > 0).sort((a, b) => critical(b) - critical(a) || b.risk_score - a.risk_score).slice(0, 5);
    put(...banners,
      verdict(attacks, flaggedCount, null),
      el("section", { class: "kpis summary", "aria-label": "Summary" },
        kpi("Requests read", num(data.parsed ?? timeline.length), `${num(data.skipped || 0)} lines skipped, ${data.format || "unknown format"}`),
        kpi("Visitors flagged", `${num(flaggedCount)} / ${num(data.sessions_total ?? sessions.length)}`, levelText(sessions)),
        kpi("Attack requests", num(attacks), `${num(payload)} by payload, ${num(attacks - payload)} by behaviour${toReview ? ` · ${num(toReview)} need a look` : ""}`, "threat"),
        kpi("Suggested blocks", num(blocked), `${num(sessions.filter((s) => s.action === "rate_limit").length)} rate limits`),
        kpi("Mode", nice(data.mode || "sensitive"), `threshold ${data.threshold ?? "–"}${data.seconds ? `, ${data.seconds} s` : ""}`)),
      ...campaignPanels(data.campaigns),
      lookPanel(timeline, key),
      el("div", { class: "grid grid-2e" },
        panel("Visitors by risk", `${num(levels.none || 0)} more with no risk`, levelRows(levels)),
        locked.has("stages")
          ? panel("How far attackers got", "attack stages", lockBox("Attack stages", "How far each attacker got (recon, intrusion, exploitation, data theft) and their likely next step.", "Pro"))
          : panel("How far attackers got", "visitors that reached each stage", stageBars(stages))),
      el("div", { class: "grid grid-2" },
        panel("Most dangerous visitors", el("a", { href: `#/inv/${key}/visitors` }, "See all visitors"),
          top.length ? el("div", { class: "table-wrap" }, el("table", { class: "t" },
            el("thead", {}, el("tr", {}, el("th", {}, "Visitor"), el("th", {}, "Risk"), el("th", {}, "Action"))),
            el("tbody", {}, top.map((v) => el("tr", {},
              el("td", { class: "ipcell" }, ipShow(v.ip)),
              el("td", {}, el("span", { class: `badge lv-${v.risk_level}` }, `${nice(v.risk_level)} ${v.risk_score}`)),
              el("td", {}, el("span", { class: `badge act-${v.action || "allow"}` }, nice(v.action || "allow")))))))) : el("p", { class: "muted" }, "No flagged visitors.")),
        panel("Attack types", "attack requests in this log", typeBars(Object.fromEntries(Object.entries(types).sort((a, b) => b[1] - a[1]))))), endNote());
  }

  // Distributed campaigns (backend/app/campaigns.py): many addresses, same browser name, only probe requests.
  // Shown for the admin; the per-visitor verdicts are not changed by them.
  function campaignPanels(list) {
    return (list || []).map((c) => {
      const rules = c.addresses.filter(plainIp).map((ip) => `deny ${ip};`).join("\n");
      const copy = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Copy block rules");
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(rules); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
        setTimeout(() => { copy.textContent = "Copy block rules"; }, 2000);
      });
      const open = el("details", { class: "campaign-ips" }, el("summary", {}, `Show the ${num(c.addresses.length)} addresses`),
        el("pre", { class: "rules" }, c.addresses.map(ipShow).join("\n")));
      return el("section", { class: "panel campaign" },
        el("div", { class: "panel-head" }, el("h2", {}, "Possible distributed campaign"), locked.has("rules") ? null : copy),
        el("p", { class: "campaign-lead" },
          el("strong", {}, `${num(c.addresses.length)} addresses`), " sent only probe requests with the same browser name. ",
          "Each one alone looks like a mistyped link; together they are one tool."),
        el("dl", { class: "facts" },
          el("dt", {}, "Browser name"), el("dd", { class: "mono small" }, c.user_agent),
          el("dt", {}, "Requests"), el("dd", {}, `${num(c.requests)} from ${num(c.visitors)} visitors`),
          el("dt", {}, "Answers"), el("dd", {}, Object.entries(c.statuses || {}).map(([k, v]) => `${k} × ${num(v)}`).join(", ")),
          el("dt", {}, "Examples"), el("dd", { class: "mono small" }, (c.examples || []).join("  "))),
        open,
        el("p", { class: "note" }, "Shown for review. Each visitor's risk and action in this log are not changed by this card."));
    });
  }

  // Summary card: requests the detector was close to calling attacks (see needsLook).
  function lookPanel(timeline, key) {
    const list = timeline.filter(needsLook).sort((a, b) => b.attack_prob - a.attack_prob);
    if (!list.length) return null;
    const all = el("a", { href: `#/inv/${key}/requests` }, `See all ${num(list.length)}`);
    all.addEventListener("click", () => { openLook = true; });
    return el("section", { class: "panel look-panel" },
      el("div", { class: "panel-head" }, el("h2", {}, "Needs a look"), all),
      el("p", { class: "muted", style: "margin:0 0 12px" },
        `${num(list.length)} request${list.length === 1 ? "" : "s"} the detector was close to calling an attack (score from ${REVIEW_FROM} up to ${reviewTo}). Not counted as attacks; worth a quick check.`),
      el("div", { class: "table-wrap" }, el("table", { class: "t" },
        el("thead", {}, el("tr", {}, el("th", {}, "Visitor"), el("th", {}, "Request"), el("th", { class: "num" }, "Score"))),
        el("tbody", {}, list.slice(0, 5).map((r) => el("tr", {},
          el("td", { class: "ipcell" }, ipShow(r.ip)),
          el("td", { class: "req" }, `${r.method} ${r.path}`, r.body ? el("div", { class: "muted" }, `body: ${r.body}`) : null),
          el("td", { class: "num" }, Number(r.attack_prob).toFixed(3))))))));
  }

  function visitorsPanel(sessions) {
    let openId = null;
    const search = el("input", { class: "search", type: "search", placeholder: "Filter by address, type or stage", "aria-label": "Filter visitors" });
    const flagged = el("input", { type: "checkbox" });
    flagged.checked = true;
    const tbody = el("tbody");
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      const list = sessions.filter((s) => (!flagged.checked || s.risk_score > 0) && (!q || haystack(s).includes(q)))
        .sort((a, b) => critical(b) - critical(a) || (b.risk_score || 0) - (a.risk_score || 0) || (b.requests || 0) - (a.requests || 0));
      if (!list.length) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 7, class: "muted", style: "padding:28px 0;text-align:center" },
          sessions.length ? (flagged.checked && !q ? "No visitor was flagged in this log. Untick “Flagged only” to see everyone." : "No visitor matches the filter.") : "No requests in this log.")));
        return;
      }
      const rows = [];
      for (const s of list) {
        const open = s.session === openId;
        const what = [...new Set([...(s.attack_types || []), ...(s.behaviours || [])])];
        const tr = el("tr", { class: `s link${open ? " open" : ""}`, tabindex: 0, "aria-expanded": String(open) },
          el("td", {}, el("span", { class: `badge lv-${s.risk_level}` }, `${nice(s.risk_level)} ${s.risk_score}`)),
          el("td", { class: "ipcell" }, ipShow(s.ip), s.trusted ? el("div", { class: "small", style: "color:var(--clean);margin-top:2px", title: "On your trusted list: shown, never blocked" }, "Trusted") : null,
            s.campaign ? el("div", { class: "small", style: "color:var(--threat);margin-top:2px", title: "Part of a possible distributed campaign (see Summary)" }, `Campaign ${s.campaign}`) : null,
            (() => { const n = (s.timeline || []).filter(needsLook).length; return n ? el("div", { class: "small", style: "color:var(--warn);margin-top:2px", title: "Requests the detector was close to calling attacks" }, `${n} to review`) : null; })()),
          el("td", { class: "what" }, what.length ? what.map((w) => el("span", { class: "chip" }, nice(w))) : el("span", { class: "muted small" }, "Normal browsing")),
          el("td", { class: "num" }, num(s.requests)),
          el("td", { class: "hide-sm" }, s.stage ? nice(s.stage) : "–"),
          el("td", {}, el("span", { class: `badge act-${s.action || "allow"}` }, nice(s.action || "allow"))));
        const toggle = () => { openId = open ? null : s.session; draw(); };
        tr.addEventListener("click", toggle);
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
        rows.push(tr);
        if (open) rows.push(el("tr", { class: "open" }, el("td", { colspan: 6, class: "detail" }, sessionDetail(s))));
      }
      tbody.replaceChildren(...rows);
    };
    search.addEventListener("input", draw);
    flagged.addEventListener("change", draw);
    draw();
    return el("section", { class: "panel" },
      el("div", { class: "toolbar" }, el("h2", {}, "Visitors"), el("span", { class: "grow" }), search, el("label", { class: "check" }, flagged, "Flagged only")),
      el("div", { class: "table-wrap" }, el("table", { class: "t sessions" },
        el("colgroup", {}, el("col", { class: "c-risk" }), el("col", { class: "c-ip" }), el("col"), el("col", { class: "c-req" }), el("col", { class: "c-stage" }), el("col", { class: "c-act" })),
        el("thead", {}, el("tr", {}, ["Risk", "Visitor", "What happened", "Requests", "Stage", "Action"].map((h, i) => el("th", { class: i === 3 ? "num" : null }, h)))),
        tbody)),
      el("p", { class: "note" }, "A visitor is one address and browser, with gaps under 30 minutes. Select a row for the reasons, the stage and that visitor's requests."));
  }
  function mergedFixes(sessions) {
    const seen = new Map();
    for (const s of sessions) for (const f of s.fixes || []) {
      const m = f.matches?.[0];
      if (m && !seen.has(m.title)) seen.set(m.title, f);
    }
    return [...seen.values()];
  }
  function mergedRules(sessions) {
    return [...new Set(sessions.flatMap((s) => s.waf_rules || []))];
  }
  // One set of rules for the whole report. The per-visitor lines repeat a lot: the addresses are already in the
  // block list, and the same pattern comes back for every visitor, so each rule is kept once.
  function fitRulesCard() {
    // Sticky only when the whole rules card fits in the window; otherwise it scrolls with the page.
    const side = document.querySelector(".rules-side");
    if (side) side.classList.toggle("no-stick", side.getBoundingClientRect().height > innerHeight - 32);
  }
  function mergeRules(lines) {
    const seen = new Set(), modsec = [], crs = new Set(), http = [], server = [];
    const once = (key) => !seen.has(key) && seen.add(key);
    for (const line of lines) {
      if (/^SecRule REMOTE_ADDR "@ipMatch /.test(line) || /^# nginx: deny /.test(line)) continue;
      const advice = line.match(/^# also enable OWASP CRS rule group (.+)$/);
      if (advice) { crs.add(advice[1]); continue; }
      if (line.startsWith("# nginx: ")) {
        for (const part of line.split("\n")) {
          const text = part.replace(/^# nginx: /, "");
          if (once(text)) (text.startsWith("limit_req_zone") ? http : server).push(text);
        }
        continue;
      }
      if (once(line.replace(/id:\d+/, "id:"))) modsec.push(line);
    }
    return {
      modsec: [...(crs.size ? ["# Turn on these OWASP CRS rule groups first:", ...[...crs].sort().map((g) => `#   ${g}`), ""] : []), ...modsec].join("\n").trimEnd(),
      nginx: [...(http.length ? ["# inside http { }", ...http, ""] : []), ...(server.length ? ["# inside server { }", ...server] : [])].join("\n").trimEnd(),
      count: modsec.length + http.length + server.length,
    };
  }
  /** The report's WAF part: the merged rules, ModSecurity or Nginx, in a box of its own height. */
  function mergedRulesBox(lines) {
    const m = mergeRules(lines);
    const kinds = [["modsec", "ModSecurity"], ["nginx", "Nginx"]].filter(([k]) => m[k]);
    if (!m.count || !kinds.length) return el("div", { class: "waf-part" }, el("div", { class: "rules-head" }, el("h3", {}, "WAF rules")),
      el("p", { class: "muted" }, "No extra rules: the block list above is enough."));
    let kind = kinds[0][0];
    const out = el("pre", { class: "codebox" });
    const fill = () => { out.textContent = m[kind]; };
    const seg = el("div", { class: "seg small", role: "radiogroup", "aria-label": "WAF rule format" }, kinds.map(([k, name]) => {
      const b = el("button", { type: "button", role: "radio", "aria-checked": String(k === kind) }, name);
      b.addEventListener("click", () => { kind = k; for (const x of seg.children) x.setAttribute("aria-checked", String(x === b)); fill(); });
      return b;
    }));
    const copy = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Copy");
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(m[kind]); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1500);
    });
    fill();
    return el("div", { class: "waf-part" }, el("div", { class: "rules-head tool-row" }, el("h3", {}, `WAF rules, ${num(m.count)}`), el("div", { class: "tool-set" }, seg, copy)), out,
      el("p", { class: "note" }, "Review before use. Addresses are in the block list above."));
  }
  function haystack(s) {
    return [s.ip, s.risk_level, s.stage, s.action, s.campaign ? "campaign" : "", ...(s.behaviours || []), ...(s.attack_types || [])]
      .concat((s.attack_types || []).map(nice)).map((x) => String(x || "").toLowerCase()).join(" ");
  }
  function levelText(sessions) {
    const parts = LEVELS.filter((l) => l !== "none").map((l) => [l, sessions.filter((s) => s.risk_level === l).length]).filter(([, n]) => n);
    return parts.length ? parts.map(([l, n]) => `${n} ${l}`).join(", ") : "none flagged";
  }

  function sessionDetail(s) {
    const left = el("div", {},
      el("h3", {}, "Why"),
      s.reasons?.length ? el("ul", { class: "reasons" }, s.reasons.map((r) => el("li", {}, r))) : el("p", { class: "muted" }, "Nothing suspicious."),
      s.login_after_failures ? el("div", { class: "notice error", style: "margin-top:10px" }, "A login succeeded after the failed attempts. Check this account.") : null,
      ...(locked.has("stages")
        ? [el("h3", {}, "Attack stage and next step"), lockBox("Attack stages", "How far this visitor got and what they are likely to try next.", "Pro")]
        : [el("h3", {}, "Attack stage"), stageBar(s), el("h3", {}, "Steps and likely next step"), steps(s)]));
    const right = el("div", {},
      el("h3", {}, "Suggested action"),
      el("p", {}, el("span", { class: `badge act-${s.action || "allow"}` }, nice(s.action || "allow")), " ", el("span", { class: "muted small" }, s.action_reason || "")),
      fixes(s));
    return el("div", { class: "detail" }, el("div", { class: "detail-grid" }, left, right),
      verdictBox(s),
      el("h3", {}, `Requests, ${num((s.timeline || []).length)}`), timelineTable(s));
  }

  // "Was this right?" on one visitor of a saved investigation. The verdicts are the real labelled data the
  // models cannot get anywhere else; they are used for training only when the consent box is ticked.
  async function verdictsOf(inv) {
    if (!inv.verdicts) inv.verdicts = call(`/api/investigations/${Number(inv.data.id)}/feedback`).then((r) => r.verdicts).catch(() => []);
    return inv.verdicts;
  }
  function verdictBox(s) {
    if (!current || !current.saved || !current.data.id) return null;
    const inv = current;
    const status = el("span", { class: "small muted" });
    const note = el("input", { class: "input", placeholder: "Optional note", maxlength: 300, "aria-label": "Optional note" });
    const consent = el("input", { type: "checkbox" });
    const mk = (verdict, label, cls) => {
      const b = el("button", { class: `btn ${cls} btn-small`, type: "button", "data-verdict": verdict }, label);
      b.addEventListener("click", async () => {
        b.disabled = true;
        try {
          await call("/api/feedback", { method: "POST", json: { verdict, investigation_id: Number(inv.data.id), visitor: s.ip, note: note.value, consent: consent.checked } });
          inv.verdicts = null;
          status.textContent = "Thank you. Saved.";
          mark(verdict);
        } catch (err) { status.textContent = err.message; }
        b.disabled = false;
      });
      return b;
    };
    const attack = mk("attack", "Real attack", "btn-ghost"), fa = mk("false_alarm", "False alarm", "btn-ghost");
    const mark = (verdict) => { attack.classList.toggle("picked", verdict === "attack"); fa.classList.toggle("picked", verdict === "false_alarm"); };
    verdictsOf(inv).then((list) => { const mine = list.find((v) => v.visitor === s.ip); if (mine) { mark(mine.verdict); status.textContent = "You answered before. You can change it."; } });
    return el("div", { class: "vfb" },
      el("span", { class: "vfb-q" }, "Was the call on this visitor right?"), attack, fa, note,
      el("label", { class: "check" }, consent, "OK to use my answer to improve TALON"), status);
  }
  function stageBar(s) {
    const seen = new Set(s.stage_path || []);
    if (!seen.size) return el("p", { class: "muted" }, "No attack stage reached.");
    return el("div", {},
      el("div", { class: "stages" }, STAGES.map((st) => el("span", { class: st === s.stage ? "top" : seen.has(st) ? "seen" : "" }, nice(st)))),
      el("p", { class: "note" }, `Order seen: ${s.stage_path.map(nice).join(", then ")}.`));
  }
  function steps(s) {
    const seen = s.steps || [], next = s.next_steps || [];
    if (!seen.length && !next.length) return el("p", { class: "muted" }, "No attack steps.");
    return el("div", {},
      seen.length ? el("p", {}, "Seen: ", seen.map((x) => el("span", { class: "chip" }, nice(x)))) : null,
      next.length ? el("p", { style: "margin-top:6px" }, "Likely next: ", next.map(([st, p]) => el("span", { class: "chip" }, `${nice(st)} ${Math.round(p * 100)}%`))) : null,
      el("p", { class: "note" }, "The next-step guess comes from lab attacks and could not be measured on real attackers."));
  }
  // How to fix starts at Pro: on Free the server sends only how many fixes are ready (plans.gate, fixes_count).
  const fixWord = (n) => `${num(n)} fix${n === 1 ? "" : "es"} ready`;
  function fixesPart(fixList, data) {
    if (locked.has("fixes")) {
      const n = data.fixes_count || 0;
      return n ? lockBox(fixWord(n), "Step-by-step fixes for every attack in this log, with their OWASP and CWE references.", "Pro")
        : el("p", { class: "muted" }, "No fixes needed for this log.");
    }
    return fixList.length ? fixes({ fixes: fixList }) : el("p", { class: "muted" }, "No fixes needed: no attack found.");
  }
  function fixes(s) {
    if (locked.has("fixes")) {
      if (!(s.attack_types || []).length) return null;
      return el("div", {}, el("h3", {}, "How to fix"), lockBox("How to fix", "Step-by-step fixes for what this visitor tried, with their OWASP and CWE references.", "Pro"));
    }
    const list = (s.fixes || []).filter((f) => f.matches?.length);
    if (!list.length) return null;
    return el("div", {}, el("h3", {}, "How to fix"), list.map((f) => {
      const m = f.matches[0];
      return el("div", { class: "fix" }, el("strong", {}, `${nice(f.step)}: ${m.title}`),
        el("div", { class: "meta" }, [m.owasp, m.cwe].filter(Boolean).join(", ")),
        el("ul", {}, (m.fix || []).map((x) => el("li", {}, x))),
        el("div", { class: "meta" }, `Source: ${m.source}`));
    }));
  }
  function rules(s) {
    const r = s.waf_rules || [];
    if (!r.length) return null;
    const text = r.join("\n");
    const copy = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Copy");
    copy.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(text); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1500);
    });
    return el("div", {}, el("div", { class: "rules-head" }, el("h3", {}, "WAF rules"), copy), el("pre", { class: "rules" }, text),
      el("p", { class: "note" }, "Review before use. Lines starting with # are Nginx settings or advice."));
  }
  function timelineTable(s, { showIp = false } = {}) {
    const t = s.timeline || [];
    const only = el("input", { type: "checkbox" });
    only.checked = showIp;
    const look = el("input", { type: "checkbox" });
    const nLook = t.filter(needsLook).length;
    if (showIp && openLook && nLook) { look.checked = true; only.checked = false; }
    openLook = false;
    const tbody = el("tbody");
    // Phones get the list 20 at a time; wider screens show it all (up to 500).
    const PAGE = window.matchMedia("(max-width: 860px)").matches ? 20 : 500;
    let shown = PAGE;
    const more = el("button", { class: "btn btn-ghost btn-small", type: "button" });
    const moreRow = el("div", { class: "show-more" }, more);
    const fill = () => {
      const rows = t.filter((r) => look.checked ? needsLook(r) : (!only.checked || r.is_attack)).slice(0, 500);
      more.textContent = `Show ${Math.min(PAGE, rows.length - shown)} more of ${num(rows.length)}`;
      moreRow.hidden = rows.length <= shown;
      tbody.replaceChildren(...rows.slice(0, shown).map((r) =>
      el("tr", { class: r.is_attack ? "attack" : "" },
        el("td", { class: "nowrap" }, fmtTime(r.timestamp).slice(11) || "–"),
        showIp ? el("td", { class: "ipcell" }, ipShow(r.ip) || "–") : null,
        el("td", { class: "req" }, `${r.method} ${r.path}`, r.body ? el("div", { class: "muted" }, `body: ${r.body}`) : null),
        el("td", {}, r.status ?? "–"),
        el("td", { class: "num" }, r.attack_prob == null ? "–" : Number(r.attack_prob).toFixed(needsLook(r) ? 3 : 2)),
        el("td", {}, r.attack_type ? nice(r.attack_type) : r.is_attack ? "Attack" : "–",
          r.reasons?.length ? el("div", { class: "muted small" }, r.reasons.join("; ")) : null),
        el("td", { class: "hide-sm" },
          needsLook(r) ? el("span", { class: "chip look", title: "The detector was close to calling this an attack. A review mark only; it never changes detection." }, "Needs a look") : null,
          r.unusual ? el("span", { class: "chip", title: "Rare in this log. A review mark only; it never changes detection." }, "Unusual") : null))));
    };
    more.addEventListener("click", (e) => { e.stopPropagation(); shown += PAGE; fill(); });
    only.addEventListener("change", () => { if (only.checked) look.checked = false; shown = PAGE; fill(); });
    look.addEventListener("change", () => { if (look.checked) only.checked = false; shown = PAGE; fill(); });
    look.addEventListener("click", (e) => e.stopPropagation());
    only.addEventListener("click", (e) => e.stopPropagation());
    fill();
    return el("div", {},
      el("div", { class: "checks" }, el("label", { class: "check" }, only, "Attack requests only"),
        nLook ? el("label", { class: "check" }, look, `Needs a look only (${num(nLook)})`) : null),
      el("div", { class: "table-wrap" }, el("table", { class: "t timeline" },
        el("thead", {}, el("tr", {}, ["Time", showIp ? "Visitor" : null, "Request", "Status", "Score", "Type and why", "Review"].filter(Boolean)
          .map((h) => el("th", { class: h === "Score" ? "num" : h === "Review" ? "hide-sm" : null }, h)))),
        tbody)),
      moreRow,
      t.length > 500 ? el("p", { class: "note" }, `Showing the first 500 of ${num(t.length)} requests. The saved JSON has all of them.`) : null,
      el("p", { class: "note" }, `Score is the detector's attack probability. A request is an attack by payload when the score reaches the mode's threshold, or by behaviour from the whole visit. "Needs a look": score from ${REVIEW_FROM} up to the threshold.`));
  }
  function download(data) {
    const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 1)], { type: "application/json" })),
      download: `${String(data.filename || "log").replace(/\.[^.]+$/, "")}-investigation.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ---------------------------------------------------------------- account
  // ---------------------------------------------------------------- sidebar data (counts, recent logs)
  let sideList = null;           // the latest /api/investigations answer
  async function refreshSide() {
    try { sideList = (await call("/api/investigations")).investigations; } catch { return; }
    const visitors = attackerList(sideList);
    const ci = $("#cnt-inv"), ca = $("#cnt-att");
    ci.hidden = !sideList.length; ci.textContent = num(sideList.length);
    ca.hidden = !visitors.length; ca.textContent = num(visitors.length);
    drawNotifications();
    drawQuick();
    const box = $("#side-recent");
    box.hidden = !sideList.length;
    const here = location.hash.startsWith("#/inv/") ? (location.hash.split("/")[2] || "") : "";
    box.replaceChildren(el("div", { class: "side-label side-label-link" }, el("span", { class: "lbl" }, "Recent"),
        el("a", { class: "lbl", href: "#/recent" }, "See all")),
      ...sideList.slice(0, 4).map((it) => {
        const bad = (it.attack_requests || it.sessions_flagged) > 0;
        const a = el("a", { href: `#/inv/${it.id}`, title: it.filename || "log" },
          el("span", { class: `rdot ${bad ? "bad" : "ok"}`, "aria-hidden": "true" }),
          el("span", { class: "rname" }, it.filename || "log"),
          el("span", { class: `rnum ${bad ? "bad" : ""}` }, bad ? num(it.attack_requests) : "clean"));
        // The open report: its Recent link is the one highlighted item (not Investigations as well).
        if (String(it.id) === here) { a.setAttribute("aria-current", "page"); document.querySelectorAll(".side-nav a[aria-current]").forEach((x) => x.removeAttribute("aria-current")); }
        return a;
      }));    fitRecent();
  }

  // Short windows: Recent gives up its last links first (whole links, never half of one), then hides; Quick access stays.
  function fitRecent() {
    const box = $("#side-recent");
    if (!box || !sideList || !sideList.length) return;
    const links = [...box.querySelectorAll("a[href^='#/inv/']")];
    box.hidden = false;
    links.forEach((x) => { x.hidden = false; });
    for (let k = links.length - 1; k >= 0 && box.scrollHeight > box.clientHeight + 1; k--) links[k].hidden = true;
    if (links.every((x) => x.hidden) || box.scrollHeight > box.clientHeight + 1) box.hidden = true;
  }
  let fitTimer = null;
  addEventListener("resize", () => { clearTimeout(fitTimer); fitTimer = setTimeout(fitRecent, 120); });

  // Quick access (sidebar): shortcuts into the latest saved log, the trusted list and this month's usage.
  const QUICK_ICONS = {
    visitors: '<circle cx="7" cy="6" r="2.6"/><path d="M2.5 15c.5-2.6 2.2-4 4.5-4s4 1.4 4.5 4"/><path d="M12 4.2a2.4 2.4 0 0 1 0 4.4M13.5 11.3c1.2.6 1.9 1.9 2.1 3.7"/>',
    block: '<circle cx="9" cy="9" r="6.5"/><path d="M4.4 13.6 13.6 4.4"/>',
    trusted: '<path d="M9 2 3.5 4.2v4.3c0 3.4 2.3 5.9 5.5 7.5 3.2-1.6 5.5-4.1 5.5-7.5V4.2z"/><path d="m6.4 9 1.9 1.9 3.4-3.6"/>',
    plan: '<rect x="2.5" y="3.5" width="13" height="11" rx="2"/><path d="M5.5 11.5v-2M9 11.5V7M12.5 11.5V8.5"/>',
  };
  const quickIcon = (k) => {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    for (const [a, v] of [["width", "16"], ["height", "16"], ["viewBox", "0 0 18 18"], ["aria-hidden", "true"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "1.6"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"]]) s.setAttribute(a, v);
    s.innerHTML = QUICK_ICONS[k];   // fixed markup from this file, never user data
    return s;
  };
  // Quick access: the card a link leads to lights up at its edge once it is in view, and its title takes the focus.
  const ARRIVE = { "#/attackers/visitors": "#att-visitors", "#/attackers/block": "#att-block", "#/account/settings": ".trusted-panel", "#/account/plan": ".plan-panel" };
  let arriveTimer = null;
  function arriveAt(href, e) {
    const sel = ARRIVE[href];
    if (!sel) return;
    if (location.hash === href && e) e.preventDefault();      // the page is open already: light the card again
    clearInterval(arriveTimer);
    let tries = 0;
    arriveTimer = setInterval(() => {
      const card = location.hash === href && document.querySelector(sel);
      if (!card && ++tries < 50) return;
      clearInterval(arriveTimer);
      if (card) light(card);
    }, 80);
  }
  function light(card) {
    const h = card.querySelector("h2");
    if (h) { h.setAttribute("tabindex", "-1"); h.classList.add("arrive-focus"); h.focus({ preventScroll: true }); }
    card.scrollIntoView({ block: "start" });
    const calm = document.documentElement.classList.contains("calm") || matchMedia("(prefers-reduced-motion: reduce)").matches;
    card.classList.remove("arrived", "arrived-still");
    void card.offsetWidth;                                     // restart the animation on a second click
    if (calm) { card.classList.add("arrived-still"); setTimeout(() => card.classList.remove("arrived-still"), 1800); }
    else { card.classList.add("arrived"); card.addEventListener("animationend", () => card.classList.remove("arrived"), { once: true }); }
  }
  async function drawQuick() {
    const box = $("#side-quick");
    const p = await myPlan(true);
    const latest = (sideList || [])[0];
    const open = pref("aai-quick", "open") !== "closed";
    const fold = el("button", { class: "quick-fold", type: "button", "aria-expanded": String(open), "aria-controls": "quick-links", "aria-label": open ? "Fold quick access" : "Open quick access" },
      el("span", { class: "dd-arrow", "aria-hidden": "true" }));
    const link = (href, icon, text, extra = {}, count = null) => el("a", { href, ...extra }, quickIcon(icon), el("span", { class: "rname" }, text),
      count == null ? "" : el("span", { class: "rnum" }, count));
    const a = p && p.usage && p.usage.analyses;
    // "Suspicious visitors" and "Block list" open the Attackers page (every saved log) on the plans that include it;
    // on the others they are shown locked and open the Attackers page's locked view. Trusted addresses: its own plan rule.
    const all = !p || opens(p, "attackers");
    const flaggedAll = attackerList(sideList || []);
    const locked = (href, icon, text, needs) => el("a", { href, class: "locked", "aria-label": `${text}, included in ${needs}`, title: `Included in ${needs}` },
      quickIcon(icon), el("span", { class: "rname" }, text), el("span", { class: "lock-icon", "aria-hidden": "true" }, "\u{1F512}"),
      el("span", { class: `badge plan-${needs.toLowerCase()}`, "aria-hidden": "true" }, needs));
    const vis = all ? link("#/attackers/visitors", "visitors", "Suspicious visitors", { title: "Every flagged visitor in your saved logs" }, latest ? num(flaggedAll.length) : null)
      : locked("#/attackers", "visitors", "Suspicious visitors", "Max");
    const blk = all ? link("#/attackers/block", "block", "Block list", { title: "One block list for all your saved logs" }, latest ? num(flaggedAll.filter((x) => x.action === "block").length) : null)
      : locked("#/attackers", "block", "Block list", "Max");
    const trusted = !p || opens(p, "trusted") ? link("#/account/settings", "trusted", "Trusted addresses") : locked("#/account/settings", "trusted", "Trusted addresses", "Pro");
    const links = el("div", { class: "quick-links", id: "quick-links", hidden: !open },
      vis, blk, trusted,
      link("#/account/plan", "plan", "Plan and usage", {}, a && a.limit != null ? `${num(a.used)} / ${num(a.limit)}` : null));
    for (const x of links.querySelectorAll("a:not(.locked)")) x.addEventListener("click", (e) => arriveAt(x.getAttribute("href"), e));
    fold.addEventListener("click", () => {
      const now = links.hidden;
      links.hidden = !now; setPref("aai-quick", now ? "open" : "closed"); fitRecent();
      fold.setAttribute("aria-expanded", String(now)); fold.setAttribute("aria-label", now ? "Fold quick access" : "Open quick access");
    });
    // The plan under the user name (bottom of the sidebar), from the same answer; empty when it failed.
    const planLine = p && p.name ? `${p.name} plan` : "";
    $("#who-plan").textContent = planLine;
    $("#who-link").setAttribute("aria-label", p && p.name ? `Your plan: ${p.name}` : "Your plan");
    $("#who-link").title = [me && me.username, planLine].filter(Boolean).join(", ");
    box.replaceChildren(el("div", { class: "side-label side-label-link" }, el("span", { class: "lbl" }, "Quick access"), fold), links);
    box.hidden = false;
    fitRecent();
  }

  /** Every flagged visitor over all saved logs: highest risk seen, how many logs, latest log. */
  function attackerList(items) {
    const map = new Map();
    for (const it of items) {
      for (const v of it.flagged_visitors || it.top_sessions || []) {
        if (!v.ip) continue;
        const a = map.get(v.ip) || { ip: v.ip, risk_score: -1, risk_level: "none", action: "allow", logs: 0, last: it, types: new Set(), seen: [] };
        // The attacker's history (Attackers page): every saved log it was flagged in (once per log, even when it
        // came back in several visits), with the time range of that log and its highest risk there.
        const prev = a.seen.find((x) => x.id === it.id);
        if (!prev) {
          a.logs += 1;
          a.seen.push({ id: it.id, filename: it.filename, from: it.log_start || it.created_at, to: it.log_end || it.created_at, risk_level: v.risk_level, risk_score: v.risk_score || 0 });
        } else if ((v.risk_score || 0) > prev.risk_score) Object.assign(prev, { risk_level: v.risk_level, risk_score: v.risk_score || 0 });
        (v.attack_types || []).forEach((t) => a.types.add(t));
        if ((v.risk_score || 0) > a.risk_score) Object.assign(a, { risk_score: v.risk_score || 0, risk_level: v.risk_level, action: v.action || "allow" });
        map.set(v.ip, a);
      }
    }
    return [...map.values()].sort((x, y) => y.risk_score - x.risk_score || y.logs - x.logs);
  }

  // ---------------------------------------------------------------- recent: one card per log, by day
  async function renderRecent() {
    setPage("Recent", [el("a", { class: "btn btn-primary btn-small", href: "#/new" }, "New investigation")]);
    loading();
    const items = (await call("/api/investigations")).investigations;
    if (!items.length) { put(emptyState("Nothing here yet", "Every log you investigate shows up here, newest first.")); return; }
    const day = (sec) => { const d = new Date(sec * 1000); d.setHours(0, 0, 0, 0); return d.getTime(); };
    const today = day(Date.now() / 1000), dayMs = 86400000;
    const label = (t) => t === today ? "Today" : t === today - dayMs ? "Yesterday"
      : new Date(t).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" });
    const groups = new Map();
    for (const it of items) { const k = day(it.created_at); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(it); }
    put(...[...groups].map(([k, list]) => el("section", { class: "day" },
      el("h2", { class: "day-title" }, label(k), el("span", { class: "muted" }, `${list.length} log${list.length > 1 ? "s" : ""}`)),
      el("div", { class: "log-cards" }, list.map(logCard)))));
  }
  function logCard(it) {
    const bad = (it.attack_requests || it.sessions_flagged) > 0;
    const lv = it.levels || {};
    const total = LEVELS.reduce((n, l) => n + (lv[l] || 0), 0) || 1;
    const types = Object.keys(it.types || {}).slice(0, 3);
    const a = el("a", { class: `log-card ${bad ? "bad" : "good"}`, href: `#/inv/${it.id}` },
      el("div", { class: "lc-top" },
        Falcon.make({ size: 40, state: bad ? "threat" : "safe", label: bad ? "Attacks found" : "Clean" }),
        el("div", { class: "lc-name" }, el("strong", {}, it.filename || "log"),
          el("span", { class: "small muted" }, `${new Date(it.created_at * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })} · ${it.format || "log"} · ${nice(it.mode || "sensitive")}`))),
      el("div", { class: "lc-stats" },
        el("div", {}, el("b", { class: bad ? "threat" : "" }, num(it.attack_requests || 0)), el("span", {}, "attack requests")),
        el("div", {}, el("b", {}, `${num(it.sessions_flagged || 0)}/${num(it.sessions_total || 0)}`), el("span", {}, "visitors flagged")),
        el("div", {}, el("b", {}, num(it.parsed || 0)), el("span", {}, "requests"))),
      el("div", { class: "lc-risk", "aria-label": "Visitors by risk" }, LEVELS.filter((l) => lv[l]).map((l) =>
        el("i", { class: `lv-bg-${l}`, style: `flex:${lv[l] / total}`, title: `${nice(l)} ${lv[l]}` }))),
      el("div", { class: "lc-tags" }, types.length ? types.map((t) => el("span", { class: "chip" }, nice(t))) : el("span", { class: "chip ok" }, "No attacks")));
    return a;
  }

  // ---------------------------------------------------------------- notifications (bell in the top bar)
  // Built from your saved investigations: finished logs, critical visitors and visitors that came back.
  // Which ones you have read is remembered in this browser only.
  let readUntil = 0;
  try { readUntil = Number(localStorage.getItem("aai-notif-read") || 0); } catch { /* private mode */ }
  function notifications(limit = 30) {
    const out = [];
    for (const it of sideList || []) {
      const bad = (it.attack_requests || it.sessions_flagged) > 0;
      out.push({ time: it.created_at, tone: bad ? "bad" : "good", href: `#/inv/${it.id}`,
        title: bad ? `${num(it.attack_requests)} attack requests in ${it.filename || "a log"}` : `${it.filename || "A log"} looks clean`,
        text: bad ? `${num(it.sessions_flagged)} suspicious visitors. Open the case.` : "No attack found." });
      for (const v of (it.flagged_visitors || it.top_sessions || []).filter((x) => x.risk_level === "critical").slice(0, 3)) {
        out.push({ time: it.created_at + 0.001, tone: "bad", href: `#/inv/${it.id}/visitors`,
          title: `Critical visitor ${ipShow(v.ip)}`, text: `In ${it.filename || "a log"}. Suggested action: ${nice(v.action || "block")}.` });
      }
    }
    for (const a of attackerList(sideList || []).filter((x) => x.logs > 1).slice(0, 5)) {
      out.push({ time: a.last.created_at + 0.002, tone: "warn", href: "#/attackers",
        title: `${ipShow(a.ip)} came back`, text: `Seen in ${a.logs} of your logs. Consider blocking it.` });
    }
    return out.sort((x, y) => y.time - x.time).slice(0, limit);
  }
  function notifItem(n, { onClick } = {}) {
    const a = el("a", { class: `notif-item ${n.tone}${n.time > readUntil ? " unread" : ""}`, href: n.href },
      el("span", { class: "nd", "aria-hidden": "true" }),
      el("span", { class: "nt" }, el("strong", {}, n.title), el("span", {}, n.text), el("small", {}, fmtDate(n.time))));
    if (onClick) a.addEventListener("click", onClick);
    return a;
  }
  const NOTIF_FILTERS = { all: ["All", () => true], unread: ["Unread", (n) => n.time > readUntil],
    threats: ["Threats", (n) => n.tone !== "good"], clean: ["Clean logs", (n) => n.tone === "good"] };
  async function renderNotifications(filter) {
    if (!NOTIF_FILTERS[filter]) filter = "all";
    const read = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Mark all as read");
    read.addEventListener("click", () => { markAllRead(); renderNotifications(filter); });
    setPage("Notifications", [read]);
    loading();
    sideList = (await call("/api/investigations")).investigations;
    const all = notifications(500);
    const tabs = el("nav", { class: "case-tabs", "aria-label": "Filter notifications" }, Object.entries(NOTIF_FILTERS).map(([k, [label, keep]]) =>
      el("a", { href: `#/notifications/${k}`, "aria-current": k === filter ? "page" : null },
        label, el("span", { class: "count" }, num(all.filter(keep).length)))));
    const list = all.filter(NOTIF_FILTERS[filter][1]);
    if (!list.length) {
      put(tabs, emptyState(filter === "unread" ? "All caught up" : "No notifications yet",
        filter === "unread" ? "You have read everything. New results show up here." : "Results of your investigations show up here."));
      return;
    }
    const day = (sec) => { const d = new Date(sec * 1000); d.setHours(0, 0, 0, 0); return d.getTime(); };
    const today = day(Date.now() / 1000), dayMs = 86400000;
    const label = (t) => t === today ? "Today" : t === today - dayMs ? "Yesterday"
      : new Date(t).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" });
    const groups = new Map();
    for (const n of list) { const k = day(n.time); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(n); }
    put(tabs, ...[...groups].map(([k, items]) => el("section", { class: "day" },
      el("h2", { class: "day-title" }, label(k), el("span", { class: "muted" }, `${items.length}`)),
      el("div", { class: "panel notif-page" }, items.map((n) => notifItem(n))))));
  }
  function drawNotifications() {
    const list = notifications();
    const unread = list.filter((n) => n.time > readUntil).length;
    const badge = $("#bell-count");
    badge.hidden = !unread; badge.textContent = unread > 9 ? "9+" : String(unread);
    $("#bell").setAttribute("aria-label", unread ? `Notifications, ${unread} unread` : "Notifications");
    const cn = $("#cnt-notif");
    if (cn) { cn.hidden = !unread; cn.textContent = num(unread); }
    $("#notif-list").replaceChildren(...(list.length ? list.slice(0, 8).map((n) => notifItem(n, { onClick: () => toggleNotif(false) }))
      : [el("p", { class: "muted small notif-empty" }, "Nothing yet. Results of your investigations show up here.")]));
  }
  function toggleNotif(open) {
    const panel = $("#notif-panel");
    panel.hidden = !open;
    $("#bell").setAttribute("aria-expanded", String(open));
  }
  function markAllRead() {
    readUntil = Date.now() / 1000;
    try { localStorage.setItem("aai-notif-read", String(readUntil)); } catch { /* private mode */ }
    drawNotifications();
  }
  /** Desktop alert when an investigation finishes while you are in another tab. */
  function desktopAlert(title, body) {
    try { if (document.hidden && "Notification" in window && Notification.permission === "granted") new Notification(title, { body, icon: "/static/img/icon.svg" }); }
    catch { /* not supported */ }
  }

  // ---------------------------------------------------------------- attackers and block list
  // The address comes from the log, so an attacker can choose its text. Only a plain IP goes into a line that
  // people paste into a terminal or a server's settings.
  const plainIp = (ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || (/^[0-9a-f:]{2,39}$/i.test(ip) && ip.includes(":"));
  // Each format turns the whole list of addresses into text (ModSecurity: one rule for all of them).
  const eachLine = (f) => (ips) => ips.map(f).join("\n");
  const BLOCK_FORMATS = {
    nginx: ["Nginx", eachLine((ip) => `deny ${ip};`)],
    apache: ["Apache", eachLine((ip) => `Require not ip ${ip}`)],
    iptables: ["iptables", eachLine((ip) => `${ip.includes(":") ? "ip6tables" : "iptables"} -A INPUT -s ${ip} -j DROP`)],
    modsec: ["ModSecurity", (ips) => ips.length ? `SecRule REMOTE_ADDR "@ipMatch ${ips.join(",")}" "id:1000000,phase:1,deny,status:403,log,msg:'TALON block list'"` : ""],
    plain: ["Plain list", eachLine((ip) => ip)],
  };
  /** The addresses to block in one log, in the format the server uses (the same formats as the Attackers page). */
  function blockListOf(all) {
    const ips = all.filter(plainIp);
    if (!ips.length) return null;
    let fmt = BLOCK_FORMATS[pref("aai-blockfmt", "nginx")] ? pref("aai-blockfmt", "nginx") : "nginx";
    const out = el("pre", { class: "codebox" });
    const fill = () => { out.textContent = BLOCK_FORMATS[fmt][1](ips); };
    const fmts = el("div", { class: "seg small", role: "radiogroup", "aria-label": "Block list format" }, Object.entries(BLOCK_FORMATS).map(([k, [name]]) => {
      const b = el("button", { type: "button", role: "radio", "aria-checked": String(k === fmt) }, name);
      b.addEventListener("click", () => { fmt = k; setPref("aai-blockfmt", k); for (const x of fmts.children) x.setAttribute("aria-checked", String(x === b)); fill(); });
      return b;
    }));
    const copy = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Copy");
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(out.textContent); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1500);
    });
    fill();
    return el("div", { class: "blocklist" }, el("div", { class: "rules-head tool-row" }, el("h3", {}, `Block list, ${num(ips.length)} address${ips.length === 1 ? "" : "es"}`), el("div", { class: "tool-set" }, copy)), fmts, out);   // five formats do not fit beside the button in this column: the switch goes under the title
  }
  const toSec = (t) => (typeof t === "number" ? t : Date.parse(t) / 1000) || 0;
  /** One attacker's history: every saved log it was flagged in (open to jump there). */
  function attackerHistory(a) {
    const d = el("details", { class: "seen-in" }, el("summary", {}, String(a.logs)),
      el("ul", {}, a.seen.map((x) => el("li", {}, el("a", { href: `#/inv/${x.id}/visitors` }, x.filename || "log"),
        el("span", { class: "muted small" }, ` ${fmtDate(toSec(x.from))} · ${nice(x.risk_level || "none")} ${x.risk_score}`)))));
    d.addEventListener("click", (e) => e.stopPropagation());
    return d;
  }
  async function renderAttackers(part) {
    setPage("Attackers");
    loading();
    const p = await myPlan();
    if (!opens(p, "attackers")) {
      put(lockPage("Attackers across all your logs", "Follow the same attacker through every log you saved, see who came back, and copy one block list for Nginx, Apache, iptables or a plain list.", "Max"));
      return;
    }
    const list = attackerList(sideList || (await call("/api/investigations")).investigations);
    if (!list.length) { put(emptyState("No attackers yet", "Visitors the falcon flags in your logs are gathered here, with a block list you can copy.")); return; }
    const blocks = list.filter((a) => a.action === "block" && plainIp(a.ip));
    let fmt = BLOCK_FORMATS[pref("aai-blockfmt", "nginx")] ? pref("aai-blockfmt", "nginx") : "nginx";
    const out = el("pre", { class: "codebox" });
    const fill = () => { out.textContent = BLOCK_FORMATS[fmt][1](blocks.map((a) => a.ip)) || "No visitor needs a block."; };
    const fmts = el("div", { class: "seg small", role: "radiogroup", "aria-label": "Block list format" }, Object.entries(BLOCK_FORMATS).map(([k, [name]]) => {
      const b = el("button", { type: "button", role: "radio", "aria-checked": String(k === fmt) }, name);
      b.addEventListener("click", () => { fmt = k; setPref("aai-blockfmt", k); for (const x of fmts.children) x.setAttribute("aria-checked", String(x === b)); fill(); });
      return b;
    }));
    const copy = el("button", { class: "btn btn-primary btn-small", type: "button" }, "Copy block list");
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(out.textContent); copy.textContent = "Copied"; }
      catch { copy.textContent = "Select and copy by hand"; }
      setTimeout(() => { copy.textContent = "Copy block list"; }, 1800);
    });
    fill();
    // The table shows the first 25 visitors; "Show all N" opens the rest (the numbers and the block list count everyone).
    const SHOW = 25;
    const rows = list.map((a) => linkRow(`#/inv/${a.last.id}/visitors`,
      el("td", { class: "ipcell" }, ipShow(a.ip)),
      el("td", {}, el("span", { class: `badge lv-${a.risk_level}` }, `${nice(a.risk_level)} ${a.risk_score}`)),
      el("td", {}, el("span", { class: `badge act-${a.action}` }, nice(a.action))),
      el("td", { class: "hide-sm small muted att-types" }, [...a.types].map(nice).join(", ") || "behaviour"),
      el("td", { class: "hide-sm small nowrap" }, fmtDate(Math.min(...a.seen.map((x) => toSec(x.from)))), el("div", { class: "muted" }, fmtDate(Math.max(...a.seen.map((x) => toSec(x.to)))))),
      el("td", { class: "num" }, attackerHistory(a))));
    const visitors = panel("All flagged visitors", "highest risk seen in any log",
      el("div", { class: "table-wrap" }, el("table", { class: "t attackers-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "Visitor"), el("th", {}, "Risk"), el("th", {}, "Action"), el("th", { class: "hide-sm att-types" }, "Attack types"), el("th", { class: "hide-sm" }, "First and last seen"), el("th", { class: "num" }, "Logs"))),
        el("tbody", {}, rows))));
    visitors.id = "att-visitors";
    if (rows.length > SHOW) {
      let all = false;
      const more = el("button", { class: "btn btn-ghost", type: "button" });
      const draw = () => { rows.forEach((r, i) => { r.hidden = !all && i >= SHOW; }); more.textContent = all ? "Show fewer" : `Show all ${num(rows.length)}`; };
      more.addEventListener("click", () => { all = !all; draw(); if (!all) visitors.scrollIntoView({ block: "start" }); });
      draw();
      visitors.append(el("div", { class: "show-more" }, more));
    }
    put(el("section", { class: "kpis four" },
        kpi("Flagged visitors", num(list.length), `over ${num((sideList || []).length)} logs`),
        kpi("To block", num(blocks.length), "action: block", "threat"),
        kpi("To rate-limit", num(list.filter((a) => a.action === "rate_limit").length), "action: rate limit"),
        kpi("Seen in 2+ logs", num(list.filter((a) => a.logs > 1).length), "came back")),
      el("section", { class: "panel block-card", id: "att-block" },
        el("div", { class: "block-head tool-row" }, el("h2", { tabindex: "-1" }, "Block list"), el("div", { class: "tool-set" }, fmts, copy)),
        el("p", { class: "muted small" }, `${num(blocks.length)} visitors the models say to block. Paste the lines into your server's config.`),
        out),
      visitors);
    // #/attackers/visitors and #/attackers/block (Quick access): open the page at that card, with focus on its title.
    const target = part === "block" ? $("#att-block") : part === "visitors" ? visitors : null;
    if (target) {
      const h = target.querySelector("h2");
      h.setAttribute("tabindex", "-1");
      requestAnimationFrame(() => { target.scrollIntoView({ block: "start" }); h.focus({ preventScroll: true }); });
    }
  }

  // ---------------------------------------------------------------- search (sidebar box)
  async function renderSearch() {
    const q = $("#side-q").value.trim().toLowerCase();
    setPage(q ? `Search: ${q}` : "Search");
    const items = sideList || (await call("/api/investigations")).investigations;
    if (!q) { put(emptyState("Search your logs", "Type a log name or a visitor address in the search box at the top.")); return; }
    const logs = items.filter((it) => (it.filename || "").toLowerCase().includes(q));
    const ips = attackerList(items).filter((a) => a.ip.toLowerCase().includes(q));
    if (!logs.length && !ips.length) { put(emptyState("Nothing found", `No log name or flagged visitor matches "${q}".`)); return; }
    put(el("div", { class: "grid grid-2 search-grid" },
      panel("Logs", `${num(logs.length)} found`, logs.length ? recentList(logs) : el("p", { class: "muted" }, "No log name matches.")),
      panel("Flagged visitors", `${num(ips.length)} found`, ips.length ? el("div", { class: "table-wrap" }, el("table", { class: "t" },
        el("tbody", {}, ips.map((a) => linkRow(`#/inv/${a.last.id}/visitors`,
          el("td", { class: "ipcell" }, ipShow(a.ip)),
          el("td", {}, el("span", { class: `badge lv-${a.risk_level}` }, `${nice(a.risk_level)} ${a.risk_score}`)),
          el("td", { class: "num small muted" }, `${a.logs} log${a.logs > 1 ? "s" : ""}`)))))) : el("p", { class: "muted" }, "No flagged visitor matches."))));
  }

  const ACCOUNT_TABS = [["profile", "Profile"], ["plan", "Plan"], ["security", "Password"], ["settings", "Settings"], ["feedback", "Feedback"], ["delete", "Delete account"]];
  function accountTabs(tab) {
    return el("nav", { class: "case-tabs", "aria-label": "Account" }, ACCOUNT_TABS.map(([id, label]) => {
      const a = el("a", { href: `#/account/${id}`, class: id === "delete" ? "danger-tab" : null }, label);
      if (id === tab) a.setAttribute("aria-current", "page");
      return a;
    }));
  }

  async function renderAccount(tab = "profile") {
    if (!ACCOUNT_TABS.some(([id]) => id === tab)) tab = "profile";
    setPage("Account");
    loading();
    const info = await call("/me");
    const cur = el("input", { class: "input", type: "password", id: "a-cur", autocomplete: "current-password", required: true });
    const nw = el("input", { class: "input", type: "password", id: "a-new", autocomplete: "new-password", required: true });
    const nw2 = el("input", { class: "input", type: "password", id: "a-new2", autocomplete: "new-password", required: true });
    const code = el("input", { class: "input code", id: "a-code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7, required: true });
    const msg = el("div", { class: "notice", role: "alert", hidden: true });
    const btn = el("button", { class: "btn btn-primary", type: "submit" }, info.has_password ? "Change password" : "Set password");
    const send = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Send code to my e-mail");
    send.addEventListener("click", async () => {
      send.disabled = true;
      try {
        const r = await api("/api/account/code", { method: "POST" });
        msg.className = "notice ok"; msg.textContent = `Code sent to ${r.sent_to}. It works for 10 minutes.`; msg.hidden = false;
        code.otpFocus();
      } catch (err) { msg.className = "notice error"; msg.textContent = err.message; msg.hidden = false; }
      setTimeout(() => { send.disabled = false; }, 30000);
    });
    const form = el("form", { class: "form", novalidate: true }, userHint(),
      info.has_password ? el("div", { class: "field" }, el("label", { for: "a-cur" }, "Current password"), cur)
        : el("p", { class: "note" }, "You log in with Google or GitHub, so this account has no password yet. Set one to change your e-mail or user name, or to delete the account."),
      el("div", { class: "field" },
        el("div", { class: "field-row" },
          el("div", { class: "field" }, el("label", { for: "a-new" }, "New password"), nw),
          el("div", { class: "field" }, el("label", { for: "a-new2" }, "Repeat it"), nw2)),
        passwordMeter(nw, () => [info.username, info.email || ""])),
      el("div", { class: "field" }, el("div", { class: "code-row" }, el("label", { for: "a-code" }, "Code from your e-mail"), send), code),
      btn, msg,
      el("p", { class: "note" }, "Saving it logs out every session of this account, and we e-mail you a notice."));
    otp(code);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.hidden = true;
      if (nw.value !== nw2.value) { msg.className = "notice error"; msg.textContent = "The two new passwords are different."; msg.hidden = false; return; }
      btn.disabled = true;
      try {
        await api("/api/account/password", { method: "POST", json: { current_password: cur.value, new_password: nw.value, code: code.value } });
        cur.value = nw.value = nw2.value = "";
        msg.className = "notice ok"; msg.textContent = "Password saved. Log in again."; msg.hidden = false;
        setTimeout(() => outTo("/login"), 1800);
      } catch (err) { msg.className = "notice error"; msg.textContent = err.message; msg.hidden = false; btn.disabled = false; }
      finally { code.otpReset(); }
    });
    // One tab at a time: Plan, Profile (account facts + trusted addresses), Password, Feedback, Delete account.
    const profile = el("section", { class: "panel account-facts" }, el("div", { class: "panel-head" }, el("h2", {}, "Your account")),
      el("dl", { class: "facts" },
        el("dt", {}, "User name"), el("dd", {}, info.username),
        el("dt", {}, "E-mail"), el("dd", {}, info.email || "None yet"),
        el("dt", {}, "Member since"), el("dd", {}, fmtDate(info.created_at)),
        el("dt", {}, "Last login"), el("dd", {}, fmtDate(info.last_login)),
        el("dt", {}, "Two-step login"), el("dd", {}, "Always on, codes by e-mail")),
      el("p", { class: "note" }, info.connected.length ? `You can log in with ${info.connected.map((p) => PROVIDER_NAMES[p]).join(" or ")}${info.has_password ? " or your password" : ""}, then a code sent to this e-mail.` : "Every login needs your password and a code sent to this e-mail."));
    const body = {
      plan: () => planPanel(),
      profile: () => el("div", { class: "account tabbed account-profile" }, activityPanel(),
        el("div", { class: "account-col" }, profile, sessionsPanel()),
        el("div", { class: "account-col" }, usernamePanel(info), emailPanel(info)),
        info.connected.length ? connectedPanel(info) : null),
      settings: () => { const [left, right] = settingsPanel(); return el("div", { class: "account tabbed account-settings" }, el("div", { class: "account-col" }, left), el("div", { class: "account-col" }, right, trustedPanel())); },
      security: () => el("div", { class: "account-narrow" }, el("section", { class: "panel password-panel" }, el("div", { class: "panel-head" }, el("h2", {}, info.has_password ? "Change password" : "Set a password")), form)),
      feedback: () => el("div", { class: "account-narrow" }, feedbackPanel()),
      delete: () => el("div", { class: "account-narrow" }, deletePanel()),
    }[tab]();
    put(accountTabs(tab), body);
  }

  // Google and GitHub: which ones open this account, and a way to stop that (needs the password).
  const PROVIDER_NAMES = { google: "Google", github: "GitHub" };
  // Every form that asks for the password also holds the account name, hidden, for the browser's password manager.
  // Without it the browser takes the nearest text box as the user name and fills the search box with the e-mail.
  const userHint = () => el("input", { type: "text", name: "username", autocomplete: "username", value: (me && me.username) || "",
    readonly: true, hidden: true, tabindex: "-1", "aria-hidden": "true" });
  function connectedForm(row) {
    const f = el("form", { class: "connected-form", novalidate: true }, userHint(), row);
    f.addEventListener("submit", (e) => e.preventDefault());   // the Disconnect buttons do the work
    return f;
  }
  function connectedPanel(info) {
    const pw = el("input", { class: "input", id: "c-pass", type: "password", autocomplete: "current-password", maxlength: 256 });
    const m = noticeLine();
    const rows = info.connected.map((p) => {
      const b = el("button", { class: "btn btn-ghost btn-small", type: "button" }, `Disconnect ${PROVIDER_NAMES[p]}`);
      b.addEventListener("click", async () => {
        m.clear();
        if (!pw.value) { m.say("error", "Type your password first."); return; }
        b.disabled = true;
        try { await call("/api/account/disconnect", { method: "POST", json: { provider: p, password: pw.value } }); renderAccount("profile"); }
        catch (err) { m.say("error", err.message); b.disabled = false; }
      });
      return b;
    });
    return el("section", { class: "panel account-wide" }, el("div", { class: "panel-head" }, el("h2", {}, "Connected sign-in")),
      info.has_password
        ? [connectedForm(el("div", { class: "connected-row" }, el("div", { class: "field" }, el("label", { for: "c-pass" }, "Your password"), pw), rows)), m]
        : el("p", { class: "note" }, `${info.connected.map((p) => PROVIDER_NAMES[p]).join(" and ")}. Set a password first if you want to disconnect it.`));
  }

  // Small helpers for the account forms: a notice line that shows ok/error text.
  function noticeLine() {
    const m = el("div", { class: "notice", hidden: true, role: "status" });
    m.say = (kind, text) => { m.className = `notice ${kind}`; m.textContent = text; m.hidden = false; };
    m.clear = () => { m.hidden = true; };
    return m;
  }

  // New user name: the name and the current password.
  function usernamePanel(info) {
    const name = el("input", { class: "input", id: "u-name", value: info.username, maxlength: 32, autocomplete: "username", autocapitalize: "none", spellcheck: "false" });
    const pw = el("input", { class: "input", id: "u-pass", type: "password", autocomplete: "current-password", maxlength: 256 });
    const msg = noticeLine();
    const btn = el("button", { class: "btn btn-primary", type: "submit" }, "Save user name");
    const form = el("form", { class: "form-stack", novalidate: true }, userHint(),
      el("div", { class: "field-row" },
        el("div", { class: "field" }, el("label", { for: "u-name" }, "User name"), name),
        el("div", { class: "field" }, el("label", { for: "u-pass" }, "Your password"), pw)),
      btn, msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); msg.clear(); btn.disabled = true;
      try {
        const r = await call("/api/account/username", { method: "POST", json: { username: name.value.trim(), password: pw.value } });
        pw.value = ""; info.username = r.username;
        msg.say("ok", "Saved. Use the new name, or your e-mail, to log in.");
        if (me) me.username = r.username;
        $("#who-name").textContent = r.username;
        $("#avatar").textContent = r.username.slice(0, 1).toUpperCase();
      } catch (err) { msg.say("error", err.message); }
      btn.disabled = false;
    });
    return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Change user name")), form);
  }

  // New e-mail in two steps: password + new address -> code to the NEW address -> confirm. The old address is told.
  function emailPanel(info) {
    const mail = el("input", { class: "input", id: "e-new", type: "email", maxlength: 254, autocomplete: "email", placeholder: "new@example.com" });
    const pw = el("input", { class: "input", id: "e-pass", type: "password", autocomplete: "current-password", maxlength: 256 });
    const code = el("input", { class: "input code", id: "e-code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 });
    const msg = noticeLine();
    const send = el("button", { class: "btn btn-primary", type: "submit" }, "Send code to the new e-mail");
    const confirmBtn = el("button", { class: "btn btn-primary", type: "button" }, "Confirm new e-mail");
    const step2 = el("div", { class: "form-stack", hidden: true },
      el("div", { class: "field" }, el("label", { for: "e-code" }, "Code from the new e-mail"), code), confirmBtn);
    const form = el("form", { class: "form-stack", novalidate: true }, userHint(),
      el("p", { class: "note" }, `Now: ${info.email || "none"}. Codes go to the new address after you confirm it.`),
      el("div", { class: "field-row" },
        el("div", { class: "field" }, el("label", { for: "e-new" }, "New e-mail"), mail),
        el("div", { class: "field" }, el("label", { for: "e-pass" }, "Your password"), pw)),
      send, step2, msg);
    otp(code);
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); msg.clear(); send.disabled = true;
      try {
        const r = await call("/api/account/email/code", { method: "POST", json: { email: mail.value.trim(), password: pw.value } });
        pw.value = ""; step2.hidden = false;
        msg.say("ok", `Code sent to ${r.sent_to}. It works for 10 minutes.`);
        code.otpFocus();
      } catch (err) { msg.say("error", err.message); }
      setTimeout(() => { send.disabled = false; }, 30000);
    });
    confirmBtn.addEventListener("click", async () => {
      msg.clear(); confirmBtn.disabled = true;
      try {
        const r = await call("/api/account/email", { method: "POST", json: { code: code.value } });
        info.email = r.email; step2.hidden = true; mail.value = "";
        msg.say("ok", `Done. Your e-mail is now ${r.email}. We told the old address.`);
      } catch (err) { msg.say("error", err.message); code.otpReset(); }
      confirmBtn.disabled = false;
    });
    return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Change e-mail")), form);
  }

  // What this account has done so far (from the saved investigations).
  function activityPanel() {
    // A strip of three numbers across the tab (no card of its own); dashes until /api/stats answers, and on an error.
    const box = el("section", { class: "kpis three account-wide", "aria-label": "Your activity" });
    const show = (saved, flagged, blocked) => box.replaceChildren(
      kpi("Saved investigations", saved, "in your account"),
      kpi("Flagged visitors", flagged, "in all saved logs"),
      kpi("Visitors to block", blocked, "suggested by TALON"));
    show("–", "–", "–");
    call("/api/stats").then((st) => {
      const flagged = Object.entries(st.levels || {}).filter(([l]) => l !== "none").reduce((n, [, v]) => n + v, 0);
      show(num(st.investigations || 0), num(flagged), num((st.actions && st.actions.block) || 0));
    }).catch(() => {});
    return box;
  }

  // Sign out on every device, e.g. after using a shared computer.
  function sessionsPanel() {
    const btn = el("button", { class: "btn btn-ghost", type: "button" }, "Sign out on all devices");
    const msg = noticeLine();
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try { await call("/api/account/logout-all", { method: "POST" }); outTo("/login"); }
      catch (err) { msg.say("error", err.message); btn.disabled = false; }
    });
    return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Devices")),
      el("div", { class: "devices-row" }, el("p", { class: "note" }, "Used a shared or lost computer? This ends every login, this one too."), btn), msg);
  }

  // Settings kept in this browser: the default detection mode and desktop notifications.
  /** A drop-down list in the site's style (the browser's own <select> list can't be styled).
   *  Returns the button; read or set its .value, toggle .disabled. Keyboard: arrows, Enter, Escape. */
  function dropdown(id, label, options, value, onChange) {
    const text = el("span", { class: "dd-text" });
    const btn = el("button", { class: "dd-btn", type: "button", id, "aria-haspopup": "listbox", "aria-expanded": "false", "aria-label": label }, text,
      el("span", { class: "dd-arrow", "aria-hidden": "true" }));
    const list = el("ul", { class: "dd-list", role: "listbox", hidden: true });
    const wrap = el("div", { class: "dd" }, btn, list);
    let current = value, active = 0;
    const items = options.map(([v, t, note], i) => {
      const li = el("li", { role: "option", "data-value": v }, t, note ? el("small", { class: "dd-note" }, note) : "");
      li.addEventListener("mousedown", (e) => e.preventDefault());
      li.addEventListener("click", () => pick(i));
      li.addEventListener("mousemove", () => mark(i));
      list.append(li);
      return li;
    });
    const show = () => {
      const i = options.findIndex(([v]) => v === current);
      text.textContent = options[i < 0 ? 0 : i][1];
      items.forEach((li, j) => li.setAttribute("aria-selected", String(j === i)));
    };
    const mark = (i) => { active = i; items.forEach((li, j) => li.classList.toggle("active", j === i)); };
    const close = () => { list.hidden = true; btn.setAttribute("aria-expanded", "false"); document.removeEventListener("click", outside, true); };
    const outside = (e) => { if (!wrap.contains(e.target)) close(); };
    const open = () => {
      list.hidden = false; btn.setAttribute("aria-expanded", "true");
      mark(Math.max(0, options.findIndex(([v]) => v === current)));
      document.addEventListener("click", outside, true);
    };
    function pick(i) {
      close(); btn.focus();
      const v = options[i][0];
      if (v === current) return;
      current = v; show(); onChange(v);
    }
    btn.addEventListener("click", () => (list.hidden ? open() : close()));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { close(); return; }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (list.hidden) { open(); return; }
        mark((active + (e.key === "ArrowDown" ? 1 : options.length - 1)) % options.length);
      } else if ((e.key === "Enter" || e.key === " ") && !list.hidden) { e.preventDefault(); pick(active); }
    });
    btn.addEventListener("blur", () => setTimeout(() => { if (!wrap.contains(document.activeElement)) close(); }, 0));
    show();
    Object.defineProperties(wrap, {
      value: { get: () => current, set: (v) => { current = v; show(); } },
      disabled: { get: () => btn.disabled, set: (d) => { btn.disabled = d; if (d) close(); } },
    });
    return wrap;
  }

  function settingsPanel() {
    const radios = Object.entries(MODES).map(([k, [label, text]]) => {
      const r = el("input", { type: "radio", name: "set-mode", value: k });
      r.checked = mode === k;
      r.addEventListener("change", () => { setMode(k); toast("Settings saved"); });
      return el("label", { class: "check setting" }, r, el("span", {}, el("b", {}, label), " ", el("span", { class: "muted small" }, text)));
    });
    const notifState = () => !("Notification" in window) ? "Not supported in this browser."
      : Notification.permission === "granted" ? "On. You get a desktop notice when an investigation ends while the tab is hidden."
      : Notification.permission === "denied" ? "Blocked in the browser settings for this site." : "Off.";
    const notifText = el("p", { class: "note" }, notifState());
    const notifBtn = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Turn on desktop notifications");
    notifBtn.hidden = !("Notification" in window) || Notification.permission !== "default";
    notifBtn.addEventListener("click", async () => {
      try { await Notification.requestPermission(); } catch { /* not supported */ }
      notifText.textContent = notifState(); notifBtn.hidden = Notification.permission !== "default";
    });
    const toggle = (text, on, change) => {
      const box = el("input", { type: "checkbox" });
      box.checked = on;
      box.addEventListener("change", () => { change(box.checked); toast("Settings saved"); });
      return el("label", { class: "check setting" }, box, el("span", {}, text));
    };
    const saveToggle = toggle("Save every new investigation to my account",
      saveByDefault(), (on) => { try { localStorage.setItem("aai-save", on ? "1" : "0"); } catch { /* private mode */ } });
    const saveNote = el("p", { class: "note" }, "Untick it to look at a log without keeping the result.");
    myPlan().then((p) => {
      if (opens(p, "save")) return;
      saveToggle.hidden = true;
      saveNote.textContent = "On Free your last report stays in this browser for 24 hours. Saving every report is part of Pro. Coming soon.";
    });
    const slimToggle = toggle("Compact sidebar (icons only)", $("#shell").classList.contains("slim"),
      (on) => { if ($("#shell").classList.contains("slim") !== on) $("#collapse").click(); });
    const dataBtn = el("a", { class: "btn btn-ghost btn-small", href: "/api/account/export", download: "talon-my-data.json" }, "Download my data");
    // A row of small radio choices, kept in this browser under `key`.
    const choices = (key, fallback, options, after) => {
      const name = `set-${key}`;
      return el("div", { class: "set-row", role: "radiogroup" }, options.map(([value, label]) => {
        const r = el("input", { type: "radio", name, value });
        r.checked = pref(key, fallback) === value;
        r.addEventListener("change", () => { setPref(key, value); if (after) after(value); toast("Settings saved"); });
        return el("label", { class: "check setting" }, r, el("span", {}, label));
      }));
    };
    // Auto-delete is kept on the server (backend/app/accounts.py), so it works on every device.
    const keepMsg = el("span", { class: "small muted" });
    const keep = dropdown("set-keep", "Delete saved investigations",
      [["0", "Never"], ["30", "After 30 days"], ["90", "After 90 days"], ["365", "After 1 year"]], "0", async (value) => {
        keep.disabled = true; keepMsg.textContent = "";
        try {
          const r = await api("/api/account/settings", { method: "POST", json: { retention_days: Number(value) } });
          toast(r.removed ? `Settings saved. ${num(r.removed)} older investigation${r.removed === 1 ? " was" : "s were"} deleted.` : "Settings saved");
          if (r.removed) refreshSide();
        } catch (err) { keepMsg.textContent = err.message; }
        keep.disabled = false;
      });
    keep.disabled = true;
    call("/api/account/settings").then((r) => { keep.value = String(r.retention_days); keep.disabled = false; })
      .catch(() => { keepMsg.textContent = "Could not load this setting. Reload the page and try again."; });
    const maskToggle = toggle("Hide the last part of each IP address on screen (203.0.113.xxx)",
      pref("aai-mask", "0") === "1", (on) => setPref("aai-mask", on ? "1" : "0"));
    const calmToggle = toggle("Reduce motion (no falcon animation, fades or moving effects)",
      pref("aai-calm", "0") === "1", (on) => { setPref("aai-calm", on ? "1" : "0"); document.documentElement.classList.toggle("calm", on); });
    const tourBtn = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Take the tour again");
    tourBtn.addEventListener("click", startTour);
    const tz = choices("aai-tz", "local", [["local", `This device (${Intl.DateTimeFormat().resolvedOptions().timeZone || "local time"})`], ["utc", "UTC"]]);
    const invTab = choices("aai-invtab", "summary", [["summary", "Summary"], ["visitors", "Visitors"]]);
    const blockFmt = choices("aai-blockfmt", "nginx", Object.entries(BLOCK_FORMATS).map(([k, [n]]) => [k, n]));
    // Two columns: what is analysed and kept on the left; how it looks, block lists and notices on the right.
    const left = el("section", { class: "panel" },
      el("div", { class: "form-stack" },
        el("h3", { class: "set-h" }, "Default detection mode"),
        el("p", { class: "note" }, "Used on the New investigation page. You can still change it there for one log."),
        ...radios,
        el("h3", { class: "set-h" }, "Investigations"), saveToggle,
        saveNote,
        el("div", { class: "set-line" }, el("span", {}, "Delete saved investigations"), keep, keepMsg),
        el("p", { class: "note" }, "Older ones are deleted for good, with your answers on them. This setting is kept on your account, so it works on every device."),
        el("h3", { class: "set-h" }, "Desktop notifications"), notifText, notifBtn,
        el("h3", { class: "set-h" }, "Your data"),
        el("p", { class: "note" }, "One JSON file with your account, every saved investigation, your trusted addresses and your feedback."),
        dataBtn,
        el("h3", { class: "set-h" }, "Tour"),
        el("div", { class: "set-line" }, el("span", {}, "New here, or showing it to a colleague?"), tourBtn)));
    const right = el("section", { class: "panel" },
      el("div", { class: "form-stack" },
        el("h3", { class: "set-h" }, "Display"), maskToggle,
        el("p", { class: "note" }, "Handy when you share your screen. Copied block lists still have the full addresses."),
        el("span", { class: "set-label" }, "Show times in"), tz,
        el("span", { class: "set-label" }, "Open an investigation on"), invTab,
        calmToggle, slimToggle,
        el("h3", { class: "set-h" }, "Attackers"),
        el("span", { class: "set-label" }, "Block list format"), blockFmt,
        el("p", { class: "note" }, "Apart from auto-delete, these settings are kept in this browser.")));
    return [left, right];
  }

  // Delete the account and everything saved in it. Needs the password (backend/app/accounts.py).
  function deletePanel() {
    const pw = el("input", { class: "input", id: "d-pass", type: "password", autocomplete: "current-password", maxlength: 256 });
    const msg = el("div", { class: "notice", hidden: true, role: "alert" });
    const btn = el("button", { class: "btn btn-danger", type: "submit" }, "Delete my account");
    const form = el("form", { class: "form-stack", novalidate: true }, userHint(),
      el("p", { class: "note" }, "This deletes your account and every saved investigation. It cannot be undone. Your uploaded logs are not stored, so there is nothing else to remove."),
      el("div", { class: "field" }, el("label", { for: "d-pass" }, "Your password"), pw), btn, msg);
    let armed = false;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.hidden = true;
      if (!pw.value) { msg.className = "notice error"; msg.textContent = "Type your password to confirm."; msg.hidden = false; return; }
      if (!armed) { armed = true; btn.textContent = "Click again to delete for good"; setTimeout(() => { armed = false; btn.textContent = "Delete my account"; }, 5000); return; }
      btn.disabled = true;
      try {
        await api("/api/account", { method: "DELETE", json: { password: pw.value } });
        outTo("/");
      } catch (err) { msg.className = "notice error"; msg.textContent = err.message; msg.hidden = false; btn.disabled = false; armed = false; btn.textContent = "Delete my account"; }
    });
    return el("section", { class: "panel danger-panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Delete account")), form);
  }

  // The account's plan (Free / Pro / Max / Ultra, backend/app/plans.py): what it opens and, on Free, what is left.
  function planPanel() {
    const body = el("div", { class: "plan-body" }, el("p", { class: "muted small" }, "Loading…"));
    const bar = (used, limit) => {
      const pct = Math.min(100, Math.round((used / limit) * 100));
      const fill = el("div", { class: `usage-fill${pct >= 100 ? " full" : ""}` });
      fill.style.width = `${Math.max(pct, 2)}%`;      // set through the DOM: the CSP blocks inline style attributes
      return el("div", { class: "usage" }, el("div", { class: "usage-track" }, fill));
    };
    myPlan(true).then((p) => {
      if (!p || !p.usage || !p.usage.analyses) throw new Error("The server is running an older version. Restart it to see your plan.");
      const a = p.usage.analyses;
      const free = p.plan === "free";
      const resets = a.resets_at ? new Date(a.resets_at * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "long" }) : "";
      const fact = (label, ...value) => el("div", {}, el("dt", {}, label), ...value);
      body.replaceChildren(
        el("div", { class: "plan-top" },
          el("div", {}, el("p", { class: "plan-name" }, p.name), el("p", { class: "plan-for" }, p.for)),
          free ? "" : el("span", { class: "muted small" }, "Free during the beta")),
        el("dl", { class: "plan-facts" },
          a.limit == null
            ? fact("Analyses this month", el("dd", {}, "Unlimited"))
            : fact("Analyses this month", el("dd", {}, `${num(a.used)} of ${num(a.limit)}`), bar(a.used, a.limit),
                resets ? el("p", { class: "muted small plan-resets" }, `${a.left ? `${num(a.left)} left` : "All used"}, more on ${resets}`) : ""),
          fact("Saved investigations", el("dd", {}, opens(p, "save") ? num(p.usage.saved) : "Not saved")),
          fact("Largest log", el("dd", {}, `${p.max_upload_mb} MB`))),
        el("p", { class: "plan-includes-title" }, "What you get"),
        el("ul", { class: "plan-features" }, p.features.map((f) => el("li", {}, f))),
        free ? el("p", { class: "plan-soon" }, "Paid plans are coming soon.") : "");
    }).catch((err) => { body.replaceChildren(el("div", { class: "notice error" }, err.message)); });
    return el("section", { class: "panel plan-panel" },
      el("div", { class: "panel-head" }, el("h2", {}, "Your plan"), el("a", { class: "plan-all", href: "/#pricing" }, "See all plans \u2192")),
      body);
  }


  // A free comment and a 1-5 rating, from the Account page.
  function feedbackPanel() {
    const text = el("textarea", { class: "input", rows: 4, maxlength: 1000, placeholder: "What worked, what did not, what is missing?", "aria-label": "Your feedback" });
    // Five stars; click a star to rate, click the same star again to clear (the rating is optional).
    let stars = 0;
    const starBtns = [1, 2, 3, 4, 5].map((n) => el("button", { class: "star", type: "button", "aria-label": `${n} of 5 stars`, "aria-pressed": "false" }, "\u2605"));
    const paint = (upTo) => starBtns.forEach((b, i) => { b.classList.toggle("on", i < upTo); b.setAttribute("aria-pressed", String(i < stars)); });
    starBtns.forEach((b, i) => {
      b.addEventListener("click", () => { stars = stars === i + 1 ? 0 : i + 1; paint(stars); });
      b.addEventListener("mouseenter", () => paint(i + 1));
    });
    const rating = el("div", { class: "stars", role: "group", "aria-label": "Rating, optional" }, starBtns);
    rating.addEventListener("mouseleave", () => paint(stars));
    const msg = el("div", { class: "notice", hidden: true, role: "status" });
    const btn = el("button", { class: "btn btn-primary", type: "submit" }, "Send feedback");
    const consent = el("input", { type: "checkbox" });
    const form = el("form", { class: "form-stack", novalidate: true }, text,
      el("div", { class: "fb-row fb-rate" }, el("span", { class: "small muted" }, "Your rating:"), rating),
      el("div", { class: "fb-foot" },
        el("label", { class: "check setting" }, consent, el("span", {}, "OK to use my feedback to improve TALON")), btn), msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.hidden = true;
      btn.disabled = true;
      try {
        await call("/api/feedback", { method: "POST", json: { verdict: "comment", note: text.value, rating: stars || null, consent: consent.checked } });
        text.value = ""; stars = 0; paint(0); consent.checked = false;
        msg.className = "notice ok"; msg.textContent = "Thank you. We read every message."; msg.hidden = false;
      } catch (err) { msg.className = "notice error"; msg.textContent = err.message; msg.hidden = false; }
      btn.disabled = false;
    });
    return el("section", { class: "panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Send feedback")), form);
  }

  // Addresses this account trusts (office NAT, own proxy, monitoring). Their visitors are still scored and
  // shown in every investigation, but never blocked or rate-limited (backend/app/trusted.py).
  function trustedPanel() {
    const addr = el("input", { class: "input", id: "t-addr", placeholder: "e.g. 203.0.113.7", maxlength: 64, autocomplete: "off", required: true });
    const note = el("input", { class: "input", id: "t-note", placeholder: "Optional", maxlength: 80, autocomplete: "off" });
    const msg = el("div", { class: "notice", role: "alert", hidden: true });
    const btn = el("button", { class: "btn btn-primary", type: "submit" }, "Add address");
    const list = el("tbody");
    const empty = el("p", { class: "muted small trusted-empty" }, "No trusted addresses yet.");
    const table = el("div", { class: "table-wrap", hidden: true }, el("table", { class: "t" },
      el("thead", {}, el("tr", {}, el("th", {}, "Address"), el("th", {}, "Note"), el("th", {}, ""))), list));
    const say = (cls, text) => { msg.className = `notice ${cls}`; msg.textContent = text; msg.hidden = false; };
    async function load() {
      let items = [];
      try { items = await call("/api/trusted"); } catch (err) { say("error", err.message); }
      table.hidden = !items.length;
      empty.hidden = !!items.length;
      drawQuick();
      list.replaceChildren(...(items.length ? items.map((t) => {
        const del = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Remove");
        del.addEventListener("click", async () => {
          del.disabled = true;
          try { await call(`/api/trusted/${t.id}`, { method: "DELETE" }); msg.hidden = true; load(); }
          catch (err) { say("error", err.message); del.disabled = false; }
        });
        return el("tr", {}, el("td", { class: "ipcell" }, t.address), el("td", {}, t.note || el("span", { class: "muted small" }, "–")), el("td", {}, del));
      }) : []));
    }
    const form = el("form", { class: "form trusted-form", novalidate: true },
      el("div", { class: "trusted-row" },
        el("div", { class: "field" }, el("label", { for: "t-addr" }, "IP or network"), addr),
        el("div", { class: "field" }, el("label", { for: "t-note" }, "Note"), note),
        btn),
      msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.hidden = true;
      btn.disabled = true;
      try {
        const r = await call("/api/trusted", { method: "POST", json: { address: addr.value, note: note.value } });
        addr.value = note.value = "";
        say("ok", `${r.address} added. It applies to new investigations.`);
        load();
      } catch (err) { say("error", err.message); }
      finally { btn.disabled = false; }
    });
    load();
    myPlan().then((p) => { if (!opens(p, "trusted")) empty.remove(), form.replaceWith(lockBox("Trusted addresses", "Mark your own addresses so they are never blocked.", "Pro")); });
    return el("section", { class: "panel trusted-panel" }, el("div", { class: "panel-head" }, el("h2", {}, "Trusted addresses")),
      el("p", { class: "note" }, "Your own addresses, such as an office behind one IP or your reverse proxy: one IP, or a whole network like 203.0.113.0/24. Their visitors are still scored and shown, but never blocked or rate-limited."),
      form, empty, table);
  }

  // ---------------------------------------------------------------- start
  async function boot() {
    try { me = await api("/me"); }
    catch { location.replace("/login"); return; }
    if (!/^#\/inv\/last/.test(location.hash)) Keep.get(keepUser());   // drops a copy of another account or older than 24 h
    $("#who-name").textContent = me.username;
    $("#avatar").textContent = me.username.slice(0, 1).toUpperCase();
    $("#shell").hidden = false;
    $("#logout").addEventListener("click", async () => {
      try { await api("/logout", { method: "POST" }); } catch { /* already out */ }
      outTo("/login");
    });
    $("#menu").addEventListener("click", () => {
      $("#side").classList.add("open"); $("#scrim").hidden = false; $("#menu").setAttribute("aria-expanded", "true");
    });
    $("#scrim").addEventListener("click", closeMenu);
    // Collapse the sidebar to icons; remembered in this browser only.
    const setSlim = (on) => {
      $("#shell").classList.toggle("slim", on);
      const b = $("#collapse");
      b.setAttribute("aria-pressed", String(on));
      b.setAttribute("aria-label", on ? "Expand the sidebar" : "Collapse the sidebar");
      b.title = on ? "Expand the sidebar" : "Collapse the sidebar";
      try { localStorage.setItem("aai-slim", on ? "1" : "0"); } catch { /* private mode */ }
    };
    let slim = false;
    try { slim = localStorage.getItem("aai-slim") === "1"; } catch { /* private mode */ }
    setSlim(slim);
    $("#collapse").addEventListener("click", () => setSlim(!$("#shell").classList.contains("slim")));
    // The sidebar says nothing while all is well; it speaks only when analysis cannot run.
    api("/health").then((h) => { $("#server").hidden = !!h.model_loaded; }).catch(() => { $("#server").hidden = false; });
    // Notifications: open the panel from the bell; it closes on a click outside or Escape.
    $("#bell").addEventListener("click", (e) => { e.stopPropagation(); toggleNotif($("#notif-panel").hidden); });
    $("#notif-panel").addEventListener("click", (e) => e.stopPropagation());
    $("#notif-read").addEventListener("click", markAllRead);
    $("#notif-all").addEventListener("click", () => toggleNotif(false));
    document.addEventListener("click", () => toggleNotif(false));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") toggleNotif(false); });
    // Search box: results update as you type.
    const q = $("#side-q");
    // Read-only until a person uses it: a password manager cannot fill a saved e-mail into it and open Search.
    const writable = () => { q.readOnly = false; };
    q.addEventListener("pointerdown", writable); q.addEventListener("focus", writable);
    q.addEventListener("blur", () => { q.readOnly = true; });
    q.addEventListener("input", () => {
      if (document.activeElement !== q) { q.value = ""; return; }
      if (location.hash.startsWith("#/search")) renderSearch(); else location.hash = "#/search";
    });
    q.addEventListener("keydown", (e) => { if (e.key === "Escape") { q.value = ""; q.blur(); location.hash = "#/home"; } });
    $(".top-search").addEventListener("click", () => q.focus());
    // Keyboard shortcuts: / search, N new, G then O/I/A.
    let g = false;
    document.addEventListener("keydown", (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName)) return;
      const k = e.key.toLowerCase();
      if (k === "/") { e.preventDefault(); q.focus(); return; }
      if (g) { g = false; const to = { o: "#/home", i: "#/history", a: "#/attackers" }[k]; if (to) location.hash = to; return; }
      if (k === "g") { g = true; setTimeout(() => { g = false; }, 1200); return; }
      if (k === "n") location.hash = "#/new";
    });
    window.addEventListener("hashchange", route);
    route();
    if (me.tour) setTimeout(startTour, 700);   // a new account, once the first page is drawn
  }
  function startTour() {
    Tour.start({ name: me.username, plan: me.plan, done: () => {
      if (me.tour) api("/api/account/tour-done", { method: "POST" }).catch(() => { /* it opens again next time */ });
      me.tour = false;
    } });
  }
  /** /sample, without an account: the same report pages, and nothing else of the dashboard. */
  async function guestRoute() {
    const section = location.hash.split("/")[3] || "summary";
    if (current) { showInvestigation(current, section); view.focus({ preventScroll: true }); return; }
    try { await openSample(); } catch (e) { failed(e); }
  }
  if (guest) { window.addEventListener("hashchange", guestRoute); guestRoute(); } else boot();
})();
