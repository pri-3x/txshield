/* TxShield options page. */
(function () {
  "use strict";
  const lib = globalThis.TxShieldLib;
  const store = globalThis.TxShieldSettings;
  const $ = (id) => document.getElementById(id);
  let saved = {};

  // The packages for other people use one server; its address is not a choice.
  for (const e of document.querySelectorAll("[data-build]")) e.hidden = (e.dataset.build === "own") !== lib.DEFAULTS.ownServer;

  function say(id, text, bad) {
    $(id).textContent = text;
    $(id).className = bad ? "err" : "";
  }

  /** The form's values, or null after pointing at the field that is wrong. */
  function read(where) {
    const apiUrl = lib.normalizeApiUrl($("apiUrl").value);
    const dashboardUrl = $("dashboardUrl").value.trim() ? lib.normalizeApiUrl($("dashboardUrl").value) : "";
    $("apiUrl").setAttribute("aria-invalid", String(!apiUrl));
    $("dashboardUrl").setAttribute("aria-invalid", String(dashboardUrl === null));
    if (!apiUrl || dashboardUrl === null) {
      say(where, `Enter the ${apiUrl ? "dashboard" : "server"} address as http:// or https://, without a username or password.`, true);
      $(apiUrl ? "dashboardUrl" : "apiUrl").focus();
      return null;
    }
    return { ...saved, apiUrl, dashboardUrl, threshold: Number(document.querySelector('input[name="threshold"]:checked').value), apiKey: $("apiKey").value.trim() };
  }

  async function connect(v) {
    say("connection", "Looking for the server…");
    // An address that is not saved yet gets its own token, not the saved server's.
    let token = "";
    const throwaway = { get: async () => token, set: async (t) => void (token = t) };
    const res = await lib.serverInfo(v, undefined, v.apiUrl === saved.apiUrl ? store.savedToken : throwaway);
    if (!res.ok) {
      const why = res.status === 429 ? lib.ASKED_TOO_OFTEN : res.status === 401 || res.status === 403 ? "The server refused the key." : res.status ? `The server answered with an error (${res.status}).` : "No TxShield server is answering at that address.";
      return say("connection", why, true);
    }
    const names = store.names(res.info);
    say("connection", names.length ? `Connected. Networks: ${names.join(", ")}.` : "Connected, but the server has no network, so it cannot fully check anything.", !names.length);
  }

  $("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const v = read("status");
    if (!v) return;
    if (!(await store.requestAccess(v.apiUrl))) return say("status", "Not saved: Chrome was not allowed to contact that server.", true);
    await chrome.storage.sync.set({ apiUrl: v.apiUrl, dashboardUrl: v.dashboardUrl, threshold: v.threshold });
    await chrome.storage.local.set({ apiKey: v.apiKey });
    saved = v;
    say("status", "Saved.");
    connect(v);
  });

  $("test").addEventListener("click", async () => {
    const v = read("connection");
    if (!v) return;
    if (!(await store.requestAccess(v.apiUrl))) return say("connection", "Chrome was not allowed to contact that server.", true);
    connect(v);
  });

  /** Either the question whether anything may be sent, or the settings. */
  async function show() {
    const settings = (saved = await store.load());
    $("title").textContent = settings.agreed ? "Settings" : "Turn on TxShield";
    $("ask").hidden = settings.agreed;
    $("form").hidden = !settings.agreed;
    for (const id of ["apiUrl", "dashboardUrl", "apiKey"]) $(id).value = settings[id];
    const level = document.querySelector(`input[name="threshold"][value="${Number(settings.threshold)}"]`) || document.querySelector('input[name="threshold"]');
    level.checked = true;
    const base = lib.normalizeApiUrl(settings.apiUrl);
    if (settings.agreed && base && (await store.allowed(base))) connect({ ...settings, apiUrl: base });
  }

  for (const [id, change] of [["agree", store.agree], ["disagree", store.disagree]]) {
    $(id).addEventListener("click", async () => {
      await change();
      await show();
      scrollTo(0, 0);
    });
  }
  show();
})();
