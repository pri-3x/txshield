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

  async function check(settings) {
    $("networks").hidden = true;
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
        text: `${refused ? `${base} needs a valid API key.` : `The server at ${base} is not answering.`} Until this is fixed, every request stops and asks you first.`,
        off: true,
        fix: refused ? "Open settings" : "Try again",
        action: refused ? openSettings : () => check(settings),
      });
    }
    state({ title: "TxShield is on.", text: "It checks what a site asks for before your wallet opens. It cannot sign, send or see your keys." });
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
