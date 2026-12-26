/*
 * TxShield background service worker: holds the settings and calls the
 * TxShield API. Pages never see the API URL or key; content scripts only
 * receive the analysis result.
 */
importScripts("lib.js");
const lib = globalThis.TxShieldLib;

const loadSettings = async () => lib.settingsFrom(await chrome.storage.sync.get(lib.STORED.sync), await chrome.storage.local.get(lib.STORED.local));

// The anonymous install token stays on this device (never synced). It
// identifies no person; the server does not store it.
const installTokens = {
  async get() {
    return (await chrome.storage.local.get({ installToken: "" })).installToken;
  },
  async set(token) {
    await chrome.storage.local.set({ installToken: token });
  },
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only our own content scripts (which run in tabs) may ask.
  if (!msg || sender.id !== chrome.runtime.id || !sender.tab) return false;
  if (msg.type === "txshield:present") {
    // A request came from an embedded frame: draw it in the page's top frame.
    chrome.tabs.sendMessage(sender.tab.id, { type: "txshield:draw", view: msg.view }, { frameId: 0 }).then(sendResponse, () => sendResponse({ ok: false }));
    return true;
  }
  if (msg.type !== "txshield:analyze") return false;
  (async () => {
    const settings = await loadSettings();
    const res = await lib.analyze(settings, msg.request, undefined, installTokens, msg.kind);
    // Settings the content script needs; never the API key.
    sendResponse({ ...res, settings: { threshold: settings.threshold, dashboardUrl: settings.dashboardUrl } });
  })();
  return true; // async response
});

// The settings page explains what is sent and asks for the user's OK: on a new
// install, and after an update that changed what they agreed to.
chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === "install" || (details.reason === "update" && !(await loadSettings()).agreed)) chrome.runtime.openOptionsPage();
});
