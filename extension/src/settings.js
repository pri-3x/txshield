/* Shared by the popup and the settings page: stored settings and the state of the server. */
globalThis.TxShieldSettings = (function () {
  "use strict";
  const lib = globalThis.TxShieldLib;

  async function load() {
    const sync = await chrome.storage.sync.get({ apiUrl: lib.DEFAULTS.apiUrl, dashboardUrl: lib.DEFAULTS.dashboardUrl, threshold: lib.DEFAULTS.threshold });
    // The API key stays on this device (not synced).
    const local = await chrome.storage.local.get({ apiKey: "" });
    return { ...sync, ...local };
  }

  // The same anonymous token the background worker uses.
  const savedToken = {
    get: async () => (await chrome.storage.local.get({ installToken: "" })).installToken,
    set: (installToken) => chrome.storage.local.set({ installToken }),
  };

  const originOf = (url) => `${new URL(url).origin}/*`;
  /** Chrome lets the extension contact a server only after the user agreed. */
  const allowed = (url) => chrome.permissions.contains({ origins: [originOf(url)] });
  const requestAccess = async (url) => (await allowed(url)) || chrome.permissions.request({ origins: [originOf(url)] });

  const names = (info) => (info.chains || []).map((c) => lib.chainName(c.chainId));

  return { load, savedToken, allowed, requestAccess, names };
})();
