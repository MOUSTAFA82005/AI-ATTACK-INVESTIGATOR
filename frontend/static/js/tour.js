"use strict";
// The first-visit tour: the falcon walks a new account through the dashboard, one spotlight at a time.
// Tour.start({ name, plan, done }) runs it; `done` is called once, when it is finished or skipped.
// Positions are set through the CSS object model, so the strict CSP (no inline styles) still holds.
(function () {
  const GAP = 18, EDGE = 12;
  const PHONE = "(max-width: 860px)";
  const free = (plan) => !plan || plan === "free";

  // target: selectors, first one on the page wins; a step whose target is not there is skipped.
  // route: the page the step belongs to. side: the target sits in the sidebar (a drawer on phones).
  const STEPS = (name, plan) => [
    { title: `Welcome, ${name}`, text: "TALON reads your web server's access log and tells you who attacked, how, and how far they got. A quick look around takes less than a minute.", next: "Show me around" },
    { route: "#/new", target: ["[data-tour=drop]", ".drop"], title: "Drop a log here", text: "Any Nginx, Apache, IIS or JSON access log. TALON works out the format by itself." },
    { route: "#/new", target: ["[data-tour=mode]", ".mode"], title: "Choose how careful to be", text: "Sensitive catches more. Quiet raises fewer false alarms. You can run the same log with both." },
    { side: true, target: ["[data-tour=history]", '.side-nav a[data-route="history"]'], title: "Your investigations",
      text: free(plan) ? "Every finished log opens as a case file. Saving case files here starts with the Pro plan." : "Every finished log is saved here as a case file: visitors, attack requests, fixes and block rules." },
    { side: true, target: ["[data-tour=quick]", "#side-quick"], title: "Quick access",
      text: free(plan) ? "Shortcuts to the pages you will use most. The ones with a lock open on bigger plans." : "One click to what you need most: suspicious visitors, your block list, the addresses you trust and your usage." },
    { side: true, target: ["[data-tour=who]", ".side .who"], title: "Your plan", text: free(plan) ? "See how many analyses you have left this month." : "See what your plan includes and how much you have used." },
    { route: "#/new", title: "You're ready", text: "Start with a log from yesterday, or one from a day that felt strange. No log at hand? Try the sample log on this page. You can take this tour again from Account, Settings.", next: "Start my first investigation", last: true },
  ];

  let live = null; // only one tour at a time

  const find = (step) => {
    for (const s of step.target || []) {
      const n = document.querySelector(s);
      if (n && !n.closest("[hidden]")) return n;
    }
    return null;
  };
  const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
  // A page slides in when it opens: measuring its parts before it stops would put the ring off their edges.
  const settled = (n) => Promise.race([wait(900), Promise.allSettled(document.getAnimations()
    .filter((a) => a.effect && a.effect.target && a.effect.target.contains(n) && a.effect.getComputedTiming().endTime !== Infinity)
    .map((a) => a.finished))]);

  function start({ name = "", plan = "free", done = () => {} } = {}) {
    if (live) return;
    const steps = STEPS(name, plan).filter((s) => !s.side || find(s));
    const back = document.activeElement;
    const ring = el("div", { class: "tour-ring", "aria-hidden": "true" });
    const hawk = window.Falcon.make({ size: 46, state: "safe" });
    const count = el("span", { class: "tour-count" });
    const title = el("h2", { id: "tour-title", tabindex: "-1" });
    const text = el("p", { id: "tour-text" });
    const dots = el("div", { class: "tour-dots", "aria-hidden": "true" }, steps.map(() => el("i")));
    const skip = el("button", { class: "tour-skip", type: "button" }, "Skip tour");
    const prev = el("button", { class: "btn btn-ghost btn-small", type: "button" }, "Back");
    const next = el("button", { class: "btn btn-primary btn-small", type: "button" }, "Next");
    const card = el("section", { class: "tour-card", role: "dialog", "aria-modal": "true", "aria-labelledby": "tour-title", "aria-describedby": "tour-text" },
      el("div", { class: "tour-head" }, hawk, count), title, text, dots,
      el("div", { class: "tour-foot" }, skip, el("div", { class: "tour-go" }, prev, next)));
    const layer = el("div", { class: "tour" }, ring, card);
    const shell = document.getElementById("shell");
    let at = -1, moving = false, target = null;

    const sized = new ResizeObserver(() => place()); // the page can still grow or shrink behind the ring
    const drawer = (open) => {
      if (!matchMedia(PHONE).matches) return;
      const side = document.getElementById("side");
      if (side.classList.contains("open") !== open) document.getElementById(open ? "menu" : "scrim").click();
    };

    function place() {
      const W = innerWidth, H = innerHeight, c = card.getBoundingClientRect();
      const r = target && target.getBoundingClientRect();
      ring.classList.toggle("none", !r);
      if (!r) {
        ring.style.cssText = `left:${W / 2}px;top:${H / 2}px;width:0;height:0`;
        card.style.left = `${(W - c.width) / 2}px`; card.style.top = `${Math.max(EDGE, (H - c.height) / 2)}px`;
        return;
      }
      const own = getComputedStyle(target), pad = parseFloat(own.borderTopWidth) ? 0 : 6; // a part with its own border gets the ring exactly on it
      const x = Math.max(4, r.left - pad), y = Math.max(4, r.top - pad);
      const w = Math.min(W - 4, r.right + pad) - x, h = Math.min(H - 4, r.bottom + pad) - y;
      ring.style.cssText = `left:${x}px;top:${y}px;width:${w}px;height:${h}px;border-radius:${(parseFloat(own.borderTopLeftRadius) || 8) + pad}px`;
      const clampX = (v) => Math.min(Math.max(EDGE, v), W - c.width - EDGE);
      const clampY = (v) => Math.min(Math.max(EDGE, v), H - c.height - EDGE);
      const spots = [
        [x + w + GAP + c.width + EDGE <= W, x + w + GAP, clampY(y + h / 2 - c.height / 2)],
        [y + h + GAP + c.height + EDGE <= H, clampX(x + w / 2 - c.width / 2), y + h + GAP],
        [y - GAP - c.height >= EDGE, clampX(x + w / 2 - c.width / 2), y - GAP - c.height],
        [x - GAP - c.width >= EDGE, x - GAP - c.width, clampY(y + h / 2 - c.height / 2)],
      ];
      const [, left, top] = spots.find(([fits]) => fits) || [0, clampX(W), H - c.height - EDGE];
      card.style.left = `${left}px`; card.style.top = `${top}px`;
    }

    async function go(to, dir) {
      if (moving) return;
      moving = true;
      let i = to;
      for (;; i += dir) {
        const s = steps[i];
        if (!s) { moving = false; return; }
        if (s.route && location.hash !== s.route) { location.hash = s.route; await wait(80); }
        drawer(Boolean(s.side));
        for (let n = 0; n < 15 && s.target && !find(s); n++) await wait(60); // the page may still be drawing
        target = s.target ? find(s) : null;
        if (!s.target || target) break;
      }
      if (!live) return;
      const s = steps[i];
      at = i;
      if (target) target.scrollIntoView({ block: "center", behavior: "instant" });
      if (s.side && matchMedia(PHONE).matches) await wait(380); // the drawer slides in
      if (!live) return;
      if (target) await settled(target);
      if (!live) return;
      sized.disconnect(); if (target) sized.observe(target);
      title.textContent = s.title; text.textContent = s.text;
      count.textContent = `${i + 1} of ${steps.length}`;
      [...dots.children].forEach((d, k) => { d.className = k === i ? "on" : k < i ? "past" : ""; });
      prev.hidden = i === 0;
      skip.hidden = Boolean(s.last);
      next.textContent = s.next || "Next";
      hawk.classList.remove("land"); void hawk.getBoundingClientRect(); hawk.classList.add("land");
      place();
      layer.classList.add("in");
      title.focus({ preventScroll: true });
      moving = false;
    }

    function finish() {
      if (!live) return;
      live = null;
      removeEventListener("resize", place); removeEventListener("scroll", place, true);
      document.removeEventListener("keydown", keys, true);
      sized.disconnect();
      drawer(false);
      shell.inert = false;
      layer.classList.remove("in");
      setTimeout(() => layer.remove(), 260);
      if (back && back.isConnected && back !== document.body) back.focus({ preventScroll: true });
      done();
    }
    const forward = () => (steps[at] && steps[at].last ? finish() : go(at + 1, 1));
    function keys(e) {
      if (e.key === "Escape") finish();
      else if (e.key === "ArrowRight") forward();
      else if (e.key === "ArrowLeft") { if (at > 0) go(at - 1, -1); }
      else if (e.key === "Tab" || e.key === "Enter" || e.key === " ") { e.stopPropagation(); return; }
      e.preventDefault(); e.stopPropagation(); // the page's own shortcuts wait until the tour is over
    }

    live = { finish };
    skip.addEventListener("click", finish);
    prev.addEventListener("click", () => go(at - 1, -1));
    next.addEventListener("click", forward);
    addEventListener("resize", place); addEventListener("scroll", place, true);
    document.addEventListener("keydown", keys, true);
    shell.inert = true; // nothing behind the tour can be clicked or reached with Tab
    document.body.append(layer);
    go(0, 1);
  }

  window.Tour = { start };
})();
