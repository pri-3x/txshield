/* Shared by the popup and the settings page: stored settings and the state of the server. */
globalThis.TxShieldSettings = (function () {
  "use strict";
  const lib = globalThis.TxShieldLib;

  const load = async () => lib.settingsFrom(await chrome.storage.sync.get(lib.STORED.sync), await chrome.storage.local.get(lib.STORED.local));

  /** Records that the user agreed to what the settings page says is sent. */
  const agree = () => chrome.storage.local.set({ consent: lib.CONSENT });
  /** Takes it back: nothing is sent from now on. The anonymous token goes too. */
  const disagree = () => chrome.storage.local.remove(["consent", "installToken"]);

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

  return { load, agree, disagree, savedToken, allowed, requestAccess, names };
})();
