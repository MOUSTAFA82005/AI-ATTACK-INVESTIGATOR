"use strict";
// Log in (password, then an e-mailed code), set a forgotten password, and create an account (password, then confirm the e-mail).
(function () {
  const views = ["v-login", "v-code", "v-forgot", "v-forgot-code", "v-new-pass", "v-signup", "v-setup", "v-finish", "v-link", "v-done"];
  let social = false;         // the server has keys for Google or GitHub
  let ticket = null;          // proof from the server that the first step passed; kept only in memory

  // Grow or shrink the card smoothly instead of jumping to the new height.
  let resizeRun = 0;
  function resizeCard(change) {
    const run = ++resizeRun;
    const card = $(".auth-card");
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!card || reduce) { change(); return; }
    const from = card.offsetHeight;
    card.classList.remove("resizing");
    card.style.height = "";
    change();
    const to = card.offsetHeight;
    if (Math.abs(to - from) < 2) return;
    card.style.height = from + "px";
    void card.offsetHeight;
    card.classList.add("resizing");
    card.style.height = to + "px";
    const done = (ev) => {
      if ((ev && ev.target !== card) || run !== resizeRun) return;
      card.removeEventListener("transitionend", done);
      card.classList.remove("resizing");
      card.style.height = "";
    };
    card.addEventListener("transitionend", done);
    setTimeout(done, 500);
  }
  function show(id) {
    resizeCard(() => {
      for (const v of views) $("#" + v).hidden = v !== id;
      $("#social").hidden = !(social && (id === "v-login" || id === "v-signup"));
    });
    const signup = ["v-signup", "v-setup", "v-finish", "v-done"].includes(id);
    $("#tab-login").setAttribute("aria-selected", String(!signup));
    $("#tab-signup").setAttribute("aria-selected", String(signup));
    const reset = ["v-forgot", "v-forgot-code", "v-new-pass"].includes(id);
    document.title = (signup ? "Create account" : reset ? "New password" : "Log in") + " · TALON INVESTIGATOR";
    const first = $("#" + id).querySelector("input:not([readonly])");
    if (first) first.focus();
  }
  function say(form, text, kind = "error") {
    const box = form.querySelector(".notice");
    box.hidden = !text;
    box.className = `notice ${kind}`;
    box.textContent = text || "";
  }
  // The falcon beside the form reacts: a shake on a mistake, a green eye on success.
  let calm = 0;
  function mood(state) {
    const f = document.querySelector("#side-falcon .falcon");
    if (!f || !window.Falcon) return;
    Falcon.setState(f, state);
    clearTimeout(calm);
    if (state === "error") calm = setTimeout(() => Falcon.setState(f, "watch"), 1400);
  }
  async function busy(form, fn) {
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try { await fn(); } catch (e) {
      say(form, e.message); mood("error");
      const code = form.querySelector(".otp-source");
      if (code && code.otpReset) { code.otpReset(); code.otpShake(); code.otpFocus(); }
    } finally { btn.disabled = false; }
  }

  otp($("#l-code"));
  otp($("#s-code"));
  otp($("#r-code"));

  // Already logged in? Go straight to the dashboard.
  api("/me").then(() => location.replace("/app")).catch(() => {});

  const sentTo = (view, who) => { for (const b of $("#" + view).querySelectorAll(".sent-to")) b.textContent = who; };

  $("#v-login").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    busy(f, async () => {
      say(f, "");
      const r = await api("/login", { method: "POST", json: { login: $("#l-user").value.trim(), password: $("#l-pass").value } });
      ticket = r.ticket;
      $("#l-pass").value = "";
      $("#l-code").otpReset();
      say($("#v-code"), "");
      sentTo("v-code", r.sent_to);
      show("v-code");
    });
  });

  $("#v-code").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    busy(f, async () => {
      try {
        await api("/login/code", { method: "POST", json: { ticket, code: $("#l-code").value } });
      } catch (err) {
        if (err.status === 401) { ticket = null; show("v-login"); say($("#v-login"), err.message); mood("error"); return; }
        throw err;
      }
      ticket = null;
      mood("safe");
      await new Promise((ok) => setTimeout(ok, 650));
      location.replace("/app");
    });
  });

  // ---------------------------------------------------------------- forgot password: account, code, new password
  let account = { username: "", email: "" };   // known only after the code was right
  const newRules = passwordMeter($("#r-pass"), () => [account.username, account.email]);
  $("#r-rules").replaceWith(newRules);

  $("#l-forgot").addEventListener("click", () => {
    $("#r-user").value = $("#l-user").value.trim();
    say($("#v-forgot"), "");
    show("v-forgot");
  });
  // 401 in the later steps means the time is over: back to the first one with the reason.
  async function resetStep(path, json) {
    try { return (await api(path, { method: "POST", json: { ticket, ...json } })) || {}; }
    catch (err) {
      if (err.status !== 401) throw err;
      ticket = null; show("v-forgot"); say($("#v-forgot"), err.message); mood("error");
      return null;
    }
  }
  $("#v-forgot").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    busy(f, async () => {
      say(f, "");
      const who = $("#r-user").value.trim();
      if (!who) throw new Error("Type your user name or e-mail.");
      ticket = (await api("/login/forgot", { method: "POST", json: { login: who } })).ticket;
      $("#r-code").otpReset();
      say($("#v-forgot-code"), "");
      sentTo("v-forgot-code", who);
      show("v-forgot-code");
    });
  });
  $("#v-forgot-code").addEventListener("submit", (e) => {
    e.preventDefault();
    busy(e.currentTarget, async () => {
      const r = await resetStep("/login/forgot/code", { code: $("#r-code").value });
      if (!r) return;
      ticket = r.ticket;
      account = r;
      $("#r-name").value = r.username;
      $("#r-pass").value = $("#r-pass2").value = "";
      newRules.redraw();
      say($("#v-new-pass"), "");
      sentTo("v-new-pass", r.username);
      show("v-new-pass");
    });
  });
  $("#v-new-pass").addEventListener("submit", (e) => {
    e.preventDefault();
    busy(e.currentTarget, async () => {
      const weak = passwordRules($("#r-pass").value, account.username, account.email).find(([, ok]) => !ok);
      if (weak) throw new Error(`The password needs: ${weak[0].toLowerCase()}.`);
      if ($("#r-pass").value !== $("#r-pass2").value) throw new Error("The two passwords are different.");
      if (!(await resetStep("/login/forgot/password", { password: $("#r-pass").value }))) return;
      ticket = null;
      $("#r-pass").value = $("#r-pass2").value = $("#l-pass").value = "";
      $("#l-user").value = account.username;
      mood("safe");
      show("v-login");
      say($("#v-login"), "Password saved. Log in with the new one.", "ok");
      $("#l-pass").focus();
    });
  });

  // Live password checklist on sign-up (the server checks the same rules).
  const signupRules = passwordMeter($("#s-pass"), () => [$("#s-name").value.trim(), $("#s-user").value.trim()]);
  $("#s-rules").replaceWith(signupRules);
  // Closed beta: the server says whether sign-up needs an invite code.
  api("/api/signup-info").then((i) => { if (i.invite_only) { $("#s-invite").required = true; resizeCard(() => { $("#s-invite-row").hidden = false; }); } }).catch(() => {});
  for (const id of ["#s-name", "#s-user"]) $(id).addEventListener("input", () => signupRules.redraw());

  $("#v-signup").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    busy(f, async () => {
      const weak = passwordRules($("#s-pass").value, $("#s-name").value.trim(), $("#s-user").value.trim()).find(([, ok]) => !ok);
      if (weak) throw new Error(`The password needs: ${weak[0].toLowerCase()}.`);
      if (!$("#s-agree").checked) throw new Error("Please agree to the Terms and the Privacy Policy.");
      if ($("#s-pass").value !== $("#s-pass2").value) throw new Error("The two passwords are different.");
      const r = await api("/signup", { method: "POST", json: { username: $("#s-name").value.trim(), email: $("#s-user").value.trim(), password: $("#s-pass").value, accept_terms: true, invite: $("#s-invite").value.trim() } });
      $("#s-pass").value = $("#s-pass2").value = "";
      ticket = r.ticket;
      $("#s-code").otpReset();
      say($("#v-setup"), "");
      sentTo("v-setup", r.sent_to);
      show("v-setup");
    });
  });

  $("#v-setup").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.currentTarget;
    busy(f, async () => {
      let done;
      try {
        done = await api("/signup/verify", { method: "POST", json: { ticket, code: $("#s-code").value } });
      } catch (err) {
        if (err.status === 401) { ticket = null; show("v-signup"); say($("#v-signup"), err.message); mood("error"); return; }
        throw err;
      }
      ticket = null;
      const ready = done.status === "active";
      $("#done-title").textContent = ready ? "Account ready" : "Request sent";
      $("#done-text").textContent = done.message;
      $("#done-go").textContent = ready ? "Log in now" : "Back to log in";
      mood("safe");
      show("v-done");
    });
  });

  // "Send a new code": the same ticket gets a fresh code (the server allows one every 30 s).
  for (const b of document.querySelectorAll("[data-resend]")) {
    b.addEventListener("click", async () => {
      const form = b.closest("form");
      b.disabled = true;
      try {
        const r = await api("/code/resend", { method: "POST", json: { ticket, purpose: b.dataset.resend } });
        say(form, r.sent_to ? `A new code is on its way to ${r.sent_to}.` : "If the account exists, a new code is on its way.", "ok");
        form.querySelector(".otp-source").otpReset();
        form.querySelector(".otp-source").otpFocus();
      } catch (err) {
        say(form, err.message);
      } finally {
        setTimeout(() => { b.disabled = false; }, 30000);
      }
    });
  }

  for (const b of document.querySelectorAll("[data-back]")) b.addEventListener("click", () => { ticket = null; show(b.dataset.back); });
  for (const a of document.querySelectorAll(".tabs a")) {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      history.replaceState(null, "", a.getAttribute("href"));
      ticket = null;
      show(a.id === "tab-signup" ? "v-signup" : "v-login");
    });
  }

  // ---------------------------------------------------------------- Google and GitHub (backend/app/social.py)
  const PROBLEMS = {
    cancelled: "Sign-in was cancelled. Nothing was changed.",
    expired: "That sign-in took too long or was opened in another browser. Try again.",
    failed: "The sign-in did not work. Try again, or use your e-mail and password.",
    email: "That account has no confirmed e-mail address. Confirm it there first, or sign up with your e-mail.",
    other: "This e-mail already has an account made with the other button. Use that one.",
    waiting: "Your account is waiting for approval by the project team.",
    disabled: "This account cannot log in now. Ask the project team.",
    busy: "Too many attempts. Try again in a minute.",
    mails: "Too many codes were sent to your e-mail. Try again in an hour.",
    mail: "We could not send the code to your e-mail. Try again in a few minutes.",
  };
  const start = location.pathname.startsWith("/signup") ? "v-signup" : "v-login";
  const query = new URLSearchParams(location.search);
  if (location.search) history.replaceState(null, "", location.pathname);
  show(start);
  if (Object.hasOwn(PROBLEMS, query.get("problem") || "")) say($("#v-login"), PROBLEMS[query.get("problem")]);

  api("/auth/providers").then((r) => {
    for (const a of document.querySelectorAll("[data-provider]")) a.hidden = !r.providers.includes(a.dataset.provider);
    social = r.providers.length > 0;
    if (social && (!$("#v-login").hidden || !$("#v-signup").hidden)) resizeCard(() => { $("#social").hidden = false; });
  }).catch(() => {});

  if (query.has("finish")) {
    api("/auth/pending").then((p) => {
      if (p.action === "code") { askCode(p); return; }
      const view = p.action === "link" ? "v-link" : "v-finish";
      sentTo(view, p.email);
      for (const s of $("#" + view).querySelectorAll(".provider")) s.textContent = p.provider;
      if (p.username) $("#f-name").value = p.username;
      $("#f-invite").required = p.invite_only;
      $("#f-invite-row").hidden = !p.invite_only;
      show(view);
    }).catch((err) => { show("v-login"); say($("#v-login"), err.message); });
  }

  // Google and GitHub are only the first step: the e-mailed code is always the second.
  function askCode(r) {
    ticket = r.ticket;
    $("#l-code").otpReset();
    say($("#v-code"), "");
    sentTo("v-code", r.sent_to);
    show("v-code");
  }
  // 401 here means the ten minutes are over: back to the first page with the reason.
  async function lastStep(path, json) {
    try { return await api(path, { method: "POST", json }); }
    catch (err) {
      if (err.status !== 401) throw err;
      show("v-login"); say($("#v-login"), err.message); mood("error");
      return null;
    }
  }
  $("#v-finish").addEventListener("submit", (e) => {
    e.preventDefault();
    busy(e.currentTarget, async () => {
      if (!$("#f-agree").checked) throw new Error("Please agree to the Terms and the Privacy Policy.");
      const r = await lastStep("/auth/finish", { username: $("#f-name").value.trim(), accept_terms: true, invite: $("#f-invite").value.trim() });
      if (!r) return;
      if (r.status === "code") { askCode(r); return; }
      $("#done-title").textContent = "Request sent";
      $("#done-text").textContent = r.message;
      $("#done-go").textContent = "Back to log in";
      show("v-done");
    });
  });
  $("#v-link").addEventListener("submit", (e) => {
    e.preventDefault();
    busy(e.currentTarget, async () => {
      const r = await lastStep("/auth/link", { password: $("#k-pass").value });
      $("#k-pass").value = "";
      if (r) askCode(r);
    });
  });
})();
