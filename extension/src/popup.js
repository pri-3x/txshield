/* The toolbar popup: is TxShield working, where, and when does it step in. */
(function () {
  "use strict";
  const lib = globalThis.TxShieldLib;
  const store = globalThis.TxShieldSettings;
  const $ = (id) => document.getElementById(id);

  function state({ title, text, off, fix, action }) {
    $("title").textContent = title;
    $("text").textContent = text;
    $("state").classList.toggle("off", Boolean(off));
    $("fix").hidden = !fix;
    $("fix").textContent = fix || "";
    $("fix").onclick = action || null;
  }

  const openSettings = () => chrome.runtime.openOptionsPage().then(() => window.close());

  /**
   * Whether the page in front is covered. Chrome adds the extension only to
   * pages that load after it was installed or updated; one that was already
   * open does not answer. null: not a web page, nothing to cover.
   */
  async function pageCovered() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    // The address is readable because opening the popup grants "activeTab".
    if (!tab || !/^https?:/.test(tab.url || "")) return { covered: null };
    const covered = await chrome.tabs.sendMessage(tab.id, { type: "txshield:ping" }, { frameId: 0 }).then((r) => Boolean(r && r.ok), () => false);
    return { covered, tab };
  }

  /** Reloads the page and waits until the extension answers from it. */
  async function reload(tab, settings) {
    state({ title: "Reloading the page…", text: "This takes a moment.", off: true });
    await chrome.tabs.reload(tab.id);
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 250));
      if ((await pageCovered()).covered) return check(settings);
    }
    return state({ title: "TxShield can’t work on this page.", text: "Chrome does not allow extensions here, or the page has not loaded. Don’t use your wallet on it.", off: true });
  }

  async function check(settings) {
    $("networks").hidden = true;
    if (!settings.agreed) {
      return state({ title: "TxShield is off.", text: "It needs your OK before it sends anything to be checked. Until then, every request stops and asks you first.", off: true, fix: "Read and turn on", action: openSettings });
    }
    const base = lib.normalizeApiUrl(settings.apiUrl);
    if (!base || !(await store.allowed(base))) {
      return state({ title: "TxShield is not set up.", text: "Choose the server that checks your requests.", off: true, fix: "Open settings", action: openSettings });
    }
    const res = await lib.serverInfo(settings, undefined, store.savedToken);
    if (res.status === 429) {
      return state({ title: "TxShield is not ready yet.", text: `${lib.ASKED_TOO_OFTEN} Until then, every request stops and asks you first.`, off: true, fix: "Try again", action: () => check(settings) });
    }
    if (!res.ok) {
      const refused = res.status === 401 || res.status === 403;
      return state({
        title: refused ? "The server refused the key." : "TxShield can’t check right now.",
        text: `${refused ? `${base} needs a valid API key.` : `${lib.DEFAULTS.ownServer ? `The server at ${base}` : "The TxShield server"} is not answering.`} Until this is fixed, every request stops and asks you first.`,
        off: true,
        fix: refused ? "Open settings" : "Try again",
        action: refused ? openSettings : () => check(settings),
      });
    }
    const { covered, tab } = await pageCovered();
    if (covered === false) {
      state({
        title: "This page is not protected yet.",
        text: "It was already open when TxShield was installed or updated. Reload it, and any other page like it, before you use your wallet.",
        off: true,
        fix: "Reload this page",
        action: () => reload(tab, settings),
      });
    } else {
      state({ title: "TxShield is on.", text: "It checks what a site asks for before your wallet opens. It cannot sign, send or see your keys." });
    }
    const names = store.names(res.info);
    $("chains").replaceChildren(
      ...(names.length ? names : ["None"]).map((name) => {
        const li = document.createElement("li");
        li.textContent = name;
        return li;
      }),
    );
    $("elsewhere").textContent = `On ${names.length ? "any other network" : "every network"}, TxShield stops and says that it could not fully check.`;
    $("networks").hidden = false;
  }

  $("settings").addEventListener("click", openSettings);
  $("threshold").addEventListener("change", (e) => chrome.storage.sync.set({ threshold: Number(e.target.value) }));

  store.load().then((settings) => {
    const level = document.querySelector(`input[name="threshold"][value="${Number(settings.threshold)}"]`);
    if (level) level.checked = true;
    const dashboard = lib.normalizeApiUrl(settings.dashboardUrl);
    if (dashboard) $("dashboard").href = dashboard;
    $("dashboard").hidden = !dashboard;
    return check(settings);
  });
})();
