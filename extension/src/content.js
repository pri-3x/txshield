/*
 * TxShield content script (isolated world). Receives check requests from the
 * in-page interceptor, asks the background worker to analyze them, and shows
 * the warning. All text is set with textContent; nothing from the report or
 * the page is ever parsed as HTML.
 *
 * It runs in every frame. Warnings are always drawn in the top frame, so a
 * request from a tiny or hidden frame cannot hide its own warning.
 */
(function () {
  "use strict";
  const lib = globalThis.TxShieldLib;
  if (!lib || globalThis.__txshieldContent) return;
  globalThis.__txshieldContent = true;

  const inFrame = window.top !== window;
  const NOUN = { transaction: "transaction", signature: "signature request", permission: "permission request", network: "network change" };

  function reply(id, type, extra) {
    // An opaque origin (sandboxed frame) can only be addressed as "*".
    const target = window.origin === "null" ? "*" : window.origin;
    window.postMessage(Object.assign({ source: "txshield-content", id, type }, extra || {}), target);
  }

  window.addEventListener("message", async (ev) => {
    const d = ev.data;
    if (ev.source !== window || !d || d.source !== "txshield-inpage" || d.type !== "check" || typeof d.id !== "string") return;
    reply(d.id, "ack");
    let decision = "reject"; // if anything here fails, the wallet stays closed
    try {
      decision = await handle(d);
    } finally {
      reply(d.id, "decision", { decision });
    }
  });

  /** Draws in the top frame: directly, or by way of the background worker. */
  async function present(view) {
    if (!inFrame) return draw(view);
    try {
      const res = await chrome.runtime.sendMessage({ type: "txshield:present", view });
      if (res && res.ok) return res.decision;
    } catch {
      // The worker stopped or the top frame has no content script.
    }
    return draw(view);
  }

  function draw(view) {
    if (view.type === "checking") return showChecking(view.noun);
    if (view.type === "checked") return hideChecking();
    if (view.type === "toast") return toast(view.text);
    if (view.type === "ask") return ask(view.vm);
    return undefined;
  }

  if (!inFrame && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (!msg || sender.id !== chrome.runtime.id || sender.tab) return false;
      if (msg.type === "txshield:ping") sendResponse({ ok: true }); // the popup asks whether this page is covered
      if (msg.type !== "txshield:draw") return false;
      Promise.resolve(draw(msg.view)).then((decision) => sendResponse({ ok: true, decision }));
      return true;
    });
  }

  async function handle(d) {
    const built = lib.toCheck(d, window.origin);
    if (built.skip) return "continue";
    const noun = NOUN[built.kind] || "request";
    const fail = (message) => present({ type: "ask", vm: { error: message, noun, frame: inFrame ? window.origin : "" } });
    if (!built.ok) return fail(built.kind === "permission" || built.kind === "network" ? built.error : `TxShield could not read this ${noun}: ${built.error}.`);
    present({ type: "checking", noun });
    let res;
    try {
      res = await chrome.runtime.sendMessage({ type: "txshield:analyze", kind: built.kind, request: built.request });
    } catch {
      res = { ok: false, error: "The TxShield extension is not responding. Reload the page and try again." };
    }
    await present({ type: "checked" });
    if (!res || !res.ok) return fail(res && res.error ? res.error : `TxShield could not check this ${noun}.`);
    const settings = res.settings || {};
    if (!built.note && lib.decide(res.report, settings.threshold) === "allow") {
      present({ type: "toast", text: lib.notice(res.report, settings) });
      return "continue";
    }
    const vm = (built.kind === "signature" ? lib.signatureViewModel : lib.viewModel)(res.report, settings, built.request);
    return present({ type: "ask", vm: { ...vm, noun, note: built.note, frame: inFrame ? window.origin : "" } });
  }

  // --- DOM ---------------------------------------------------------------

  // Only generic font names: a page could define a font called "Inter" or
  // "Geist" whose letters are swapped, and the warning would then be drawn
  // with it. The same reason for !important: the page may style our element.
  const CSS = `
  :host { all: initial !important; direction: ltr !important; unicode-bidi: isolate !important; }
  * { box-sizing: border-box; }
  .low, .error { --tone: 176 188 192; --tone-ink: #dfe5e6; --tint: .35; }
  .moderate { --tone: 240 196 58; --tone-ink: #fbdf85; --tint: .75; }
  .elevated { --tone: 240 142 54; --tone-ink: #ffc592; --tint: .9; }
  .high { --tone: 242 92 40; --tone-ink: #ffb79c; --tint: 1; }
  .critical { --tone: 240 42 78; --tone-ink: #ffb6c1; --tint: 1.25; }

  dialog { position: fixed; inset: 0; width: 100vw; height: 100vh; max-width: none; max-height: none; margin: 0; border: 0; outline: none; overflow: hidden; }
  dialog::backdrop { background: none; }
  .backdrop[open] { display: flex; align-items: center; justify-content: center; padding: 16px; background: rgb(4 6 8 / .78); color: #ccd3d5; font: 15px/1.5 system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
  .card { display: flex; flex-direction: column; width: 100%; max-width: 480px; max-height: calc(100vh - 32px); overflow: hidden; border: 1px solid; border-color: rgb(255 255 255 / .26) rgb(var(--tone) / .42) rgb(var(--tone) / .32) rgb(255 255 255 / .18); border-radius: 24px; background: linear-gradient(160deg, rgb(var(--tone) / calc(.26 * var(--tint))), rgb(var(--tone) / calc(.05 * var(--tint))) 46%, rgb(var(--tone) / calc(.1 * var(--tint)))), #0c0f13; box-shadow: inset 0 1px 0 rgb(255 255 255 / .16), 0 40px 120px -30px rgb(var(--tone) / calc(.5 * var(--tint))), 0 24px 64px rgb(0 0 0 / .6); }
  .scroll { min-height: 0; overflow: auto; padding: 18px 22px 20px; display: flex; flex-direction: column; gap: 18px; }
  .brand { display: flex; align-items: center; gap: 9px; color: #f4f7f5; font-size: 14px; letter-spacing: .05em; }
  .brand b { font-weight: 700; }
  .where { margin-left: auto; color: #ccd3d5; font-size: 13px; letter-spacing: 0; text-align: right; }

  .verdict { display: flex; align-items: flex-start; gap: 18px; }
  .verdict > div:first-child { flex: 1; min-width: 0; }
  h2 { margin: 0; color: #f4f7f5; font-size: 22px; line-height: 1.27; font-weight: 600; letter-spacing: -.012em; overflow-wrap: anywhere; }
  h3 { margin: 0 0 8px; color: #f4f7f5; font-size: 14px; font-weight: 600; }
  p { margin: 0; overflow-wrap: anywhere; }
  .verdict p { margin-top: 10px; }
  .score { flex: none; display: flex; flex-direction: column; align-items: center; width: 92px; color: var(--tone-ink); font-size: 13px; font-weight: 600; line-height: 1.3; text-align: center; }
  .ring { position: relative; display: grid; place-items: center; width: 84px; height: 84px; margin-bottom: 8px; }
  .ring svg { position: absolute; inset: 0; transform: rotate(-90deg); }
  .ring circle { fill: none; stroke-width: 8; stroke: rgb(255 255 255 / .16); }
  .ring circle.on { stroke: rgb(var(--tone)); }
  .ring b { color: #f4f7f5; font-size: 28px; font-weight: 600; line-height: 1; letter-spacing: -.02em; font-variant-numeric: tabular-nums; }
  .ring small { display: block; margin-top: 3px; color: #ccd3d5; font-size: 11px; font-weight: 400; letter-spacing: 0; }

  ul { margin: 0; padding: 0; list-style: none; }
  .rows { border: 1px solid rgb(255 255 255 / .12); border-radius: 14px; background: rgb(255 255 255 / .045); }
  .rows li { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; padding: 10px 14px; }
  .rows li + li { border-top: 1px solid rgb(255 255 255 / .09); }
  .amt { min-width: 0; color: #f4f7f5; font-weight: 600; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
  .out .amt { color: var(--tone-ink); }
  .tag { flex: none; color: #a3adb0; font-size: 13px; }
  .mono { font-family: monospace; font-size: 13px; }
  .nothing { padding: 10px 14px; border: 1px dashed rgb(255 255 255 / .26); border-radius: 14px; color: #f4f7f5; font-weight: 600; }
  .why { display: grid; gap: 8px; }
  .why li { display: grid; grid-template-columns: 68px 1fr; gap: 10px; align-items: baseline; color: #f4f7f5; }
  .sev { justify-self: start; padding: 1px 9px; border-radius: 999px; color: var(--tone-ink); background: rgb(var(--tone) / .16); box-shadow: inset 0 0 0 1px rgb(var(--tone) / .42); font-size: 12px; font-weight: 600; text-transform: capitalize; }
  .fine { color: #a3adb0; font-size: 13px; line-height: 1.45; }
  a { color: #7fe3cf; }

  .decide { flex: none; display: grid; gap: 14px; padding: 16px 22px 20px; border-top: 1px solid rgb(255 255 255 / .12); background: rgb(4 6 9 / .5); }
  .ack { display: flex; gap: 10px; align-items: flex-start; color: #f4f7f5; font-size: 14px; cursor: pointer; }
  .ack input { flex: none; width: 18px; height: 18px; margin: 1px 0 0; accent-color: #f4f7f5; cursor: pointer; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; }
  button { flex: 1 1 160px; min-height: 46px; padding: 0 18px; border-radius: 999px; font: 600 15px system-ui, sans-serif; cursor: pointer; }
  .reject { border: 1px solid #fff; background: #f4f7f5; color: #07090c; }
  .reject:hover { background: #fff; }
  .continue { border: 1px solid rgb(255 255 255 / .26); background: rgb(255 255 255 / .07); color: #f4f7f5; }
  .continue:hover:not(:disabled) { border-color: rgb(255 255 255 / .5); }
  .continue:disabled { color: #a3adb0; border-color: rgb(255 255 255 / .12); background: transparent; cursor: not-allowed; }
  :focus-visible { outline: 2px solid #7fe3cf; outline-offset: 2px; }

  .toast { position: fixed; inset: auto 16px 16px auto; margin: 0; }
  .toast:popover-open { display: flex; align-items: flex-start; gap: 11px; max-width: min(380px, calc(100vw - 32px)); padding: 13px 18px 13px 14px; border: 1px solid; border-color: rgb(255 255 255 / .24) rgb(255 255 255 / .12) rgb(255 255 255 / .08) rgb(255 255 255 / .16); border-radius: 18px; background: linear-gradient(135deg, rgb(255 255 255 / .1), transparent 50%), #10151a; box-shadow: 0 18px 44px rgb(0 0 0 / .5); color: #f4f7f5; font: 14px/1.45 system-ui, sans-serif; overflow-wrap: anywhere; }
  .toast svg { flex: none; }
  .busy svg { animation: pulse 1.2s ease-in-out infinite alternate; }
  @keyframes pulse { to { opacity: .4; } }

  @media (max-width: 440px) {
    .scroll { padding: 16px 16px 18px; }
    .decide { padding: 14px 16px 16px; }
    .verdict { flex-direction: column-reverse; gap: 14px; }
    .score { flex-direction: row; width: auto; gap: 12px; font-size: 15px; }
    .ring { width: 64px; height: 64px; margin: 0; }
    .ring b { font-size: 22px; }
    .ring small { display: none; }
  }
  @media (prefers-reduced-motion: reduce) { .busy svg { animation: none; } }
  `;

  let sheet = null;
  function mount() {
    // A plain <div>: a page can register a custom tag name for itself, and
    // would then be handed the closed shadow root of every such element.
    const host = document.createElement("div");
    host.dataset.txshield = "";
    const shadow = host.attachShadow({ mode: "closed" });
    if (!sheet) {
      sheet = new CSSStyleSheet();
      sheet.replaceSync(CSS);
    }
    shadow.adoptedStyleSheets = [sheet];
    // Not in <body>: whatever hides the body would hide the warning too.
    document.documentElement.appendChild(host);
    // A page that shrinks itself with "zoom" must not shrink this.
    const zoom = host.currentCSSZoom;
    return { host, shadow, unzoom: zoom > 0 && zoom !== 1 ? String(1 / zoom) : "" };
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function svg(tag, attrs, children) {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    (children || []).forEach((c) => e.appendChild(c));
    return e;
  }

  const logo = () =>
    svg("svg", { width: 18, height: 20, viewBox: "0 0 24 27", "aria-hidden": "true" }, [
      svg("path", { d: "M12 .75 1.25 4.6v8.4c0 6.3 4.3 10.9 10.75 13.2 6.45-2.3 10.75-6.9 10.75-13.2V4.6L12 .75Z", fill: "#f4f7f5" }),
      svg("path", { d: "M6.25 10.5h11.5", stroke: "#07090c", "stroke-width": 2.4 }),
      svg("path", { d: "M6.25 15.25h6.5", stroke: "#2f9c8d", "stroke-width": 2.4 }),
    ]);

  /** 0 to 100 as five arcs, one per risk band, like the dashboard. No score (null) leaves them empty. */
  function scoreRing(score, label) {
    const GAP = 2;
    const arc = (from, length, cls) => svg("circle", { cx: 50, cy: 50, r: 46, pathLength: 100, "stroke-dasharray": `${length} 100`, "stroke-dashoffset": -from, class: cls });
    const arcs = [];
    for (let band = 0; band < 5; band++) {
      const from = band * 20 + GAP / 2;
      arcs.push(arc(from, 20 - GAP, ""));
      const filled = Math.min(20 - GAP, (score || 0) - from);
      if (filled > 0) arcs.push(arc(from, filled, "on"));
    }
    const box = el("div", "score");
    const ring = el("div", "ring");
    ring.appendChild(svg("svg", { viewBox: "0 0 100 100", "aria-hidden": "true" }, arcs));
    const number = el("b", "", score === null ? "?" : String(score));
    if (score !== null) number.appendChild(el("small", "", " of 100"));
    ring.appendChild(number);
    box.appendChild(ring);
    box.appendChild(el("span", "", label));
    return box;
  }

  /** A short message in the corner, in the browser's top layer, above everything on the page. */
  function corner(text, cls) {
    const m = mount();
    const t = el("div", cls);
    t.popover = "manual";
    t.style.zoom = m.unzoom;
    t.setAttribute("role", "status");
    t.appendChild(logo());
    t.appendChild(el("span", "", text));
    m.shadow.appendChild(t);
    t.showPopover();
    return m.host;
  }

  let checking = null;
  function showChecking(noun) {
    hideChecking();
    const host = corner(`TxShield is checking this ${noun || "request"}…`, "toast busy");
    // The frame that asked may be gone before it can take the notice down.
    checking = { host, timer: setTimeout(hideChecking, 15000) };
  }
  function hideChecking() {
    if (!checking) return;
    clearTimeout(checking.timer);
    checking.host.remove();
    checking = null;
  }

  function toast(text) {
    const host = corner(text, "toast");
    setTimeout(() => host.remove(), Math.max(6000, text.length * 60));
  }

  function section(title, items, cls) {
    const sec = el("section");
    sec.appendChild(el("h3", "", title));
    const ul = el("ul", cls);
    items.forEach((li) => ul.appendChild(li));
    sec.appendChild(ul);
    return sec;
  }

  function assetRow(a, dir) {
    const li = el("li", dir);
    li.appendChild(el("span", "amt", `${dir === "out" ? "−" : "+"}${a.label}${a.unverified ? "*" : ""}`));
    if (a.entireBalance) li.appendChild(el("span", "tag", "entire balance"));
    else if (a.address) li.appendChild(el("span", "tag mono", lib.shortHex(a.address)));
    return li;
  }

  /** Asks about one request at a time, so that no click can answer two of them. */
  let asking = Promise.resolve();
  function ask(vm) {
    const answer = asking.then(() => askNow(vm));
    asking = answer.catch(() => {});
    return answer;
  }

  // Registered before the page can register anything, so it hears Escape first.
  let onEscape = null;
  window.addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "Escape" || !e.isTrusted || !onEscape) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      onEscape();
    },
    true,
  );

  const SEEN_FOR = 500; // ms the warning must have been in plain view before "Continue" works
  const MAX_RAISES = 30;

  /** Shows the warning; resolves "continue" or "reject". */
  function askNow(vm) {
    return new Promise((resolve) => {
      const { host, shadow, unzoom } = mount();
      // A modal dialog is drawn above everything, and the page behind it can
      // neither be clicked nor take the keyboard focus.
      const backdrop = el("dialog", "backdrop");
      backdrop.style.zoom = unzoom;
      backdrop.setAttribute("role", "alertdialog");
      backdrop.setAttribute("aria-labelledby", "txs-title");
      backdrop.setAttribute("aria-describedby", "txs-desc");
      const card = el("div", "card");
      backdrop.appendChild(card);
      shadow.appendChild(backdrop);

      // A low score says nothing when the request was not fully checked.
      const noScore = vm.error || (vm.unchecked && vm.category === "low");
      card.classList.add(vm.error ? "error" : vm.category);
      const body = el("div", "scroll");
      card.appendChild(body);

      const brand = el("div", "brand");
      brand.appendChild(logo());
      const name = el("span");
      name.appendChild(el("b", "", "TX"));
      name.appendChild(document.createTextNode("SHIELD"));
      brand.appendChild(name);
      if (!vm.error) brand.appendChild(el("span", "where", `${vm.targetLabel} · ${vm.chainName}`));
      body.appendChild(brand);

      const verdict = el("div", "verdict");
      const says = el("div");
      const title = el("h2", "", vm.error ? `This ${vm.noun || "request"} could not be checked` : vm.headline);
      title.id = "txs-title";
      says.appendChild(title);
      const more = vm.error || vm.unchecked || vm.description;
      if (more) says.appendChild(el("p", "", more));
      if (vm.unchecked && vm.description) says.appendChild(el("p", "", vm.description));
      if (vm.note) says.appendChild(el("p", "", vm.note));
      if (vm.frame) says.appendChild(el("p", "", `Asked by a page embedded in this one: ${vm.frame === "null" ? "a sandboxed frame" : vm.frame}`));
      says.id = "txs-desc";
      verdict.appendChild(says);
      verdict.appendChild(scoreRing(noScore ? null : vm.score, vm.error ? "Not checked" : noScore ? "Not fully checked" : vm.categoryLabel));
      body.appendChild(verdict);

      if (!vm.error) {
        if (vm.simulated) {
          if (vm.sends.length) body.appendChild(section(vm.sendsTitle || "You send", vm.sends.slice(0, 6).map((a) => assetRow(a, "out")), "rows"));
          if (vm.receives.length) body.appendChild(section(vm.receivesTitle || "You receive", vm.receives.slice(0, 6).map((a) => assetRow(a, "in")), "rows"));
          else if (vm.receivesNothing) body.appendChild(el("p", "nothing", vm.kind === "signature" ? "You get nothing back." : "You receive nothing."));
          if (vm.recipients.length) body.appendChild(el("p", "fine", `Assets go to ${vm.recipients.join(", ")}.`));
        } else if (!vm.unchecked) {
          body.appendChild(el("p", "fine", vm.notSimulatedReason));
        }
        if (vm.permissions.length) {
          const rows = vm.permissions.map((p) => {
            const li = el("li", "out");
            li.appendChild(el("span", "amt", `${p.spender} to take ${p.what}`));
            if (p.signed) li.appendChild(el("span", "tag", "signature"));
            return li;
          });
          body.appendChild(section("You allow", rows, "rows"));
        }
        if (vm.reasons.length) {
          const rows = vm.reasons.map((r) => {
            const li = el("li");
            // "medium" is drawn like moderate risk, "info" and "low" without a colour.
            li.appendChild(el("span", `sev ${r.severity === "medium" ? "moderate" : /^(high|critical)$/.test(r.severity) ? r.severity : "low"}`, r.severity));
            li.appendChild(el("span", "", r.count > 1 ? `${r.title} (×${r.count})` : r.title));
            return li;
          });
          body.appendChild(section("Why", rows, "why"));
        }
        if (vm.recommendation) body.appendChild(section("What to do", [el("li", "", vm.recommendation)], ""));
      }

      const foot = el("p", "fine");
      if (vm.anyUnverified) foot.appendChild(document.createTextNode("* token name and decimals reported by the token contract, unverified. "));
      foot.appendChild(document.createTextNode(vm.disclaimer || "TxShield checks are heuristics and not exhaustive."));
      if (vm.reportUrl) {
        const a = el("a", "", "Full report");
        a.href = vm.reportUrl;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        foot.appendChild(document.createTextNode(" "));
        foot.appendChild(a);
      }
      body.appendChild(foot);

      // The buttons stay in view however long the warning is.
      const decide = el("div", "decide");
      const severe = !vm.error && (vm.category === "critical" || vm.category === "high");
      const reject = el("button", "reject", "Reject");
      reject.type = "button";
      const cont = el("button", "continue", vm.error ? "Continue without check" : "Continue to wallet");
      cont.type = "button";
      if (severe) {
        const label = el("label", "ack");
        const box = document.createElement("input");
        box.type = "checkbox";
        label.appendChild(box);
        label.appendChild(el("span", "", "I understand the risk and still want to open my wallet."));
        decide.appendChild(label);
        cont.disabled = true;
        box.addEventListener("change", () => (cont.disabled = !box.checked));
      }
      const actions = el("div", "actions");
      actions.appendChild(reject);
      actions.appendChild(cont);
      decide.appendChild(actions);
      card.appendChild(decide);

      // The page can still open a dialog of its own on top, cover this one
      // with something that lets clicks through, or remove it. The browser
      // says whether the card is really in plain view; if not, it is raised
      // again, and if the page keeps at it, the request is rejected.
      let seenSince = 0; // 0: not in plain view
      let raises = 0;
      const eye = new IntersectionObserver(
        (entries) => {
          if (!entries[entries.length - 1].isVisible) seenSince = 0;
          else if (!seenSince) seenSince = performance.now();
        },
        { trackVisibility: true, delay: 100 },
      );
      eye.observe(card);

      function onTop() {
        const r = reject.getBoundingClientRect();
        const [x, y] = [r.left + r.width / 2, r.top + r.height / 2];
        if (x < 0 || y < 0 || x > innerWidth || y > innerHeight) return true; // a tiny window: cannot tell
        return card.contains(shadow.elementFromPoint(x, y));
      }
      let covered = 0;
      const guard = setInterval(() => {
        if (host.parentNode !== document.documentElement) return done("reject");
        if (document.hidden) return undefined;
        covered = seenSince ? 0 : covered + 1;
        if (backdrop.open && onTop() && covered < 3) return undefined; // the observer needs a moment
        covered = 0;
        if (++raises > MAX_RAISES) {
          done("reject");
          return toast("TxShield rejected this request, because the page kept covering its warning.");
        }
        const focused = shadow.activeElement;
        if (backdrop.open) backdrop.close();
        backdrop.showModal();
        return (focused || reject).focus();
      }, 200);

      function done(decision) {
        clearInterval(guard);
        eye.disconnect();
        onEscape = null;
        if (backdrop.open) backdrop.close(); // gives the focus back to the page
        host.remove();
        resolve(decision);
      }
      // Only real clicks and key presses count, not ones made by a script.
      onEscape = () => done("reject");
      backdrop.addEventListener("cancel", (e) => e.preventDefault());
      reject.addEventListener("click", (e) => e.isTrusted && done("reject"));
      cont.addEventListener("click", (e) => {
        if (e.isTrusted && seenSince && performance.now() - seenSince >= SEEN_FOR) done("continue");
      });
      backdrop.showModal();
      reject.focus();
    });
  }
})();
