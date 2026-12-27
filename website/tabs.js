// Shows one example at a time. Without this script all of them are visible.
"use strict";
for (const box of document.querySelectorAll("[data-tabs]")) {
  const list = box.querySelector(".tabs");
  const tabs = [...list.querySelectorAll("button")];
  const panel = (tab) => document.getElementById(tab.getAttribute("aria-controls"));

  const show = (tab) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      panel(t).hidden = !on;
    }
  };

  list.setAttribute("role", "tablist");
  for (const t of tabs) {
    t.setAttribute("role", "tab");
    panel(t).setAttribute("role", "tabpanel");
    panel(t).setAttribute("aria-labelledby", t.id);
    t.addEventListener("click", () => show(t));
  }
  list.addEventListener("keydown", (e) => {
    const at = tabs.indexOf(document.activeElement);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (at < 0 || to === undefined) return;
    e.preventDefault();
    const next = tabs[(to + tabs.length) % tabs.length];
    show(next);
    next.focus();
  });
  list.hidden = false;
  show(tabs[0]);
}
