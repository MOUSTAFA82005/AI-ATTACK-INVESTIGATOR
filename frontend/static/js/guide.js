// Guide pages: motion while scrolling, copy buttons, the filter over the list of guides, the marked line in "On this page", and closing the phone menu. The text works without it.
"use strict";

for (const pre of document.querySelectorAll("main pre.cmd, main pre.code")) {
  if (!navigator.clipboard) break;  // plain HTTP: the browser does not allow it
  const box = document.createElement("div");
  box.className = "copy-box";
  pre.replaceWith(box);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.textContent = "Copy";
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      button.textContent = "Copied";
      button.classList.add("done");
    } catch {
      button.textContent = "Failed";
    }
    setTimeout(() => { button.textContent = "Copy"; button.classList.remove("done"); }, 1600);
  });
  box.append(pre, button);
}

const links = [...document.querySelectorAll(".toc a")];
const heads = links.map((a) => document.getElementById(a.hash.slice(1)));
function mark() {
  let now = 0;
  heads.forEach((h, i) => { if (h.getBoundingClientRect().top < 140) now = i; });
  if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) now = links.length - 1;
  links.forEach((a, i) => a.classList.toggle("on", i === now));
}
if (links.length) {
  addEventListener("scroll", mark, { passive: true });
  addEventListener("resize", mark);
  mark();
}

const menu = document.getElementById("menu");
menu.addEventListener("click", (e) => { if (e.target.closest("a")) menu.open = false; });

// A filter over the list, by title and group. Added here because it does nothing without this script.
for (const nav of document.querySelectorAll(".side nav, .menu nav")) {
  const box = document.createElement("div");
  box.className = "find";
  const input = document.createElement("input");
  input.type = "search";
  input.placeholder = "Find a guide";
  input.setAttribute("aria-label", "Find a guide");
  const none = document.createElement("p");
  none.textContent = "No guide with this name.";
  none.setAttribute("role", "status");
  none.hidden = true;
  box.append(input, none);
  nav.prepend(box);
  const page = nav.querySelector(".side-page");
  input.addEventListener("input", () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    let left = 0;
    for (const group of nav.querySelectorAll(".side-group")) {
      const head = group.querySelector(".side-head").textContent;
      let shown = 0;
      for (const li of group.querySelectorAll("li")) {
        const text = `${head} ${li.textContent} ${li.firstElementChild.pathname}`.toLowerCase();
        const was = li.hidden;
        li.hidden = !words.every((w) => text.includes(w));
        li.classList.toggle("back", was && !li.hidden);
        if (!li.hidden) shown += 1;
      }
      group.hidden = !shown;
      left += shown;
    }
    none.hidden = left > 0;
    if (page) page.hidden = words.length > 0;
  });
}

const here = document.querySelector(".side a[aria-current]");
const list = document.querySelector(".side");
if (here && here.offsetTop > list.clientHeight - 80) list.scrollTop = here.offsetTop - list.clientHeight / 2;

// Boxes below the first screen come in when they are reached. Plain text is never hidden, and nothing is without this script.
if ("IntersectionObserver" in window && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const seen = new IntersectionObserver((entries) => {
    entries.filter((e) => e.isIntersecting).forEach((e, i) => {
      e.target.style.setProperty("--d", `${Math.min(i, 5) * 0.05}s`);
      e.target.classList.replace("wait", "seen");
      seen.unobserve(e.target);
    });
  }, { rootMargin: "0px 0px -40px" });
  for (const box of document.querySelectorAll("main .cards a, main .copy-box, main pre.out, main .table-wrap, main .shot, main .guide-try, main .pager a")) {
    if (box.getBoundingClientRect().top < innerHeight) continue;
    box.classList.add("wait");
    seen.observe(box);
  }
}
