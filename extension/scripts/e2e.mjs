// End-to-end test: the real extension in a real Chromium, a real TxShield
// server, and a local Anvil chain with the demo contracts. No mocks except
// the demo page's wallet.
//
//   npm run test:e2e
//
// Needs anvil, forge, cast, and Go (or TXSHIELD_BIN). The browser must be
// Chromium or Chrome for Testing, because branded Chrome no longer loads
// unpacked extensions from the command line. It is found in Playwright's
// cache, or set TXSHIELD_E2E_BROWSER. HEADED=1 shows the window.
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTcpServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const ext = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repo = resolve(ext, "..");
const work = mkdtempSync(join(tmpdir(), "txshield-e2e-"));
const USER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const TUSD = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0";
const cleanups = [];
let failures = 0;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function check(ok, msg, detail) {
  console.log(`${ok ? "ok  " : "FAIL"} ${msg}`);
  if (!ok) {
    failures++;
    if (detail !== undefined) console.log(`       got: ${JSON.stringify(detail)}`);
  }
}
async function until(what, fn, ms = 15_000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn().catch(() => undefined);
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(50);
  }
}
const freePort = () =>
  new Promise((res) => {
    const s = createTcpServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => res(port));
    });
  });

function start(cmd, args, env = {}) {
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "ignore", process.env.DEBUG ? "inherit" : "ignore"], detached: true });
  const stop = () => {
    try {
      process.kill(-p.pid, "SIGKILL");
    } catch {
      // already gone
    }
  };
  cleanups.push(stop);
  return stop;
}

function findBrowser() {
  if (process.env.TXSHIELD_E2E_BROWSER) return process.env.TXSHIELD_E2E_BROWSER;
  const cache = process.env.PLAYWRIGHT_BROWSERS_PATH || (process.platform === "darwin" ? join(homedir(), "Library/Caches/ms-playwright") : join(homedir(), ".cache/ms-playwright"));
  const inside = ["chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing", "chrome-mac/Chromium.app/Contents/MacOS/Chromium", "chrome-linux64/chrome", "chrome-linux/chrome"];
  const dirs = existsSync(cache) ? readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse() : [];
  for (const d of dirs) for (const i of inside) if (existsSync(join(cache, d, i))) return join(cache, d, i);
  throw new Error("no Chromium found; set TXSHIELD_E2E_BROWSER to a Chromium or Chrome for Testing binary");
}

/** Serves the extension folder, for the demo page. */
async function serveDemo() {
  const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css" };
  const server = createServer((req, res) => {
    const file = normalize(join(ext, new URL(req.url, "http://x").pathname));
    if (!file.startsWith(join(ext, "demo")) || !existsSync(file)) return res.writeHead(404).end();
    res.writeHead(200, { "Content-Type": types[extname(file)] || "application/octet-stream" }).end(readFileSync(file));
  });
  await new Promise((r) => server.listen(0, r)); // both 127.0.0.1 and localhost
  cleanups.push(() => server.closeAllConnections?.());
  cleanups.push(() => server.close());
  return server.address().port;
}

// --- Chrome DevTools Protocol, just enough of it ----------------------------

class Browser {
  static async launch(bin, folder = ext) {
    const profile = mkdtempSync(join(work, "profile-"));
    start(bin, [
      `--user-data-dir=${profile}`,
      "--remote-debugging-port=0",
      `--load-extension=${folder}`,
      `--disable-extensions-except=${folder}`,
      "--disable-features=DisableLoadExtensionCommandLineSwitch",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-component-update",
      "--window-size=1000,900",
      ...(process.env.HEADED ? [] : ["--headless=new"]),
      ...(process.env.CI ? ["--no-sandbox"] : []),
      "about:blank",
    ]);
    const active = join(profile, "DevToolsActivePort");
    const [port, path] = await until("the browser to start", async () => existsSync(active) && readFileSync(active, "utf8").trim().split("\n").length === 2 && readFileSync(active, "utf8").trim().split("\n"), 30_000);
    const b = new Browser();
    b.ws = new WebSocket(`ws://127.0.0.1:${port}${path}`);
    b.next = 0;
    b.waiting = new Map();
    b.sessions = new Map(); // targetId -> { id, info }
    await new Promise((res, rej) => {
      b.ws.onopen = res;
      b.ws.onerror = () => rej(new Error("could not connect to the browser"));
    });
    b.ws.onmessage = (ev) => b.receive(JSON.parse(ev.data));
    await b.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
    await b.send("Target.setDiscoverTargets", { discover: true });
    return b;
  }
  receive(m) {
    if (m.id) {
      const w = this.waiting.get(m.id);
      this.waiting.delete(m.id);
      if (m.error) w.reject(new Error(`${w.method}: ${m.error.message}`));
      else w.resolve(m.result);
    } else if (m.method === "Target.attachedToTarget") {
      const { sessionId, targetInfo } = m.params;
      this.sessions.set(targetInfo.targetId, { id: sessionId, info: targetInfo });
      // Frames from another site run in their own process: attach to those too.
      this.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId).catch(() => {});
    } else if (m.method === "Target.targetInfoChanged") {
      const s = this.sessions.get(m.params.targetInfo.targetId);
      if (s) s.info = m.params.targetInfo;
    }
  }
  send(method, params = {}, sessionId) {
    const id = ++this.next;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }));
    });
  }
  target(type, match) {
    return until(`the ${type} target`, async () => {
      for (const s of this.sessions.values()) if (s.info.type === type && match(s.info.url)) return new Page(this, s.id);
      return undefined;
    });
  }
  async open(url) {
    const { targetId } = await this.send("Target.createTarget", { url });
    const s = await until("the tab", async () => this.sessions.get(targetId));
    return new Page(this, s.id);
  }
}

class Page {
  constructor(browser, sessionId) {
    this.send = (method, params) => browser.send(method, params, sessionId);
  }
  async eval(expression) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
    return result.value;
  }
  ready() {
    return until("the demo page", () => this.eval('document.readyState === "complete" && Boolean(document.getElementById("batch"))'));
  }
  press(id) {
    return this.eval(`document.getElementById(${JSON.stringify(id)}).click()`);
  }
  log() {
    return this.eval('document.getElementById("log").textContent');
  }
  clearLog() {
    return this.eval('document.getElementById("log").textContent = ""');
  }
  /** Everything the extension draws sits in a closed shadow root, which pages cannot look into; the debugger can. */
  async overlay() {
    const { root } = await this.send("DOM.getDocument", { depth: -1, pierce: true });
    const hosts = [];
    const walk = (n) => {
      if ((n.attributes || []).includes("data-txshield")) hosts.push(n);
      else for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c);
    };
    walk(root);
    const out = { text: "", buttons: {}, checkbox: null, link: "" };
    const read = (n) => {
      if (n.nodeType === 3) out.text += `${n.nodeValue} `;
      const attr = (k) => (n.attributes || []).find((_, i, a) => i % 2 === 1 && a[i - 1] === k);
      if (n.nodeName === "BUTTON") out.buttons[n.children.map((c) => c.nodeValue).join("")] = { node: n.backendNodeId, disabled: attr("disabled") !== undefined };
      if (n.nodeName === "INPUT") out.checkbox = { node: n.backendNodeId };
      if (n.nodeName === "A") out.link = attr("href");
      for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) read(c);
    };
    hosts.forEach(read);
    return out;
  }
  warning() {
    return until("the warning", async () => {
      const o = await this.overlay();
      return o.buttons.Reject && o;
    });
  }
  noWarning() {
    return until("the warning to close", async () => !(await this.overlay()).buttons.Reject);
  }
  /** A real mouse click, so it only works if the element is visible and on top. */
  async click(el) {
    await this.send("DOM.scrollIntoViewIfNeeded", { backendNodeId: el.node });
    const { model } = await this.send("DOM.getBoxModel", { backendNodeId: el.node });
    const [x1, y1, , , x3, y3] = model.border;
    const at = { x: (x1 + x3) / 2, y: (y1 + y3) / 2, button: "left", clickCount: 1 };
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", ...at });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", ...at });
  }
  async key(key, code) {
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", key, code: key, windowsVirtualKeyCode: code });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", key, code: key, windowsVirtualKeyCode: code });
  }
  logged(re) {
    return until(`the page to log ${re}`, async () => re.exec(await this.log()));
  }
}

// --- The test ----------------------------------------------------------------

async function main() {
  const browserBin = findBrowser();
  const [anvilPort, apiPort, demoPort] = [await freePort(), await freePort(), await serveDemo()];
  const rpcUrl = `http://127.0.0.1:${anvilPort}`;
  const apiUrl = `http://127.0.0.1:${apiPort}`;
  const rpc = async (method, params) => (await (await fetch(rpcUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
  const tusdBalance = () => rpc("eth_call", [{ to: TUSD, data: `0x70a08231${USER.slice(2).toLowerCase().padStart(64, "0")}` }, "latest"]);

  let bin = process.env.TXSHIELD_BIN;
  const run = promisify(execFile);
  start("anvil", ["--host", "127.0.0.1", "--port", String(anvilPort), "--silent"]);
  await until("anvil", async () => (await rpc("eth_chainId", [])) === "0x7a69");
  await Promise.all([
    run(join(ext, "demo/setup-chain.sh"), [rpcUrl]),
    bin ? undefined : run("go", ["build", "-o", (bin = join(work, "txshield")), "./cmd/txshield"], { cwd: repo }),
  ]);
  const stopApi = start(bin, ["serve"], {
    TXSHIELD_HTTP_ADDR: `127.0.0.1:${apiPort}`,
    TXSHIELD_RPC_URLS: `31337=${rpcUrl}`,
    TXSHIELD_REPUTATION_FILES: join(repo, "configs/reputation/example-blocklist.json"),
    TXSHIELD_API_KEYS: "e2e-operator-key-0123456789", // so that requests without a token fail
    TXSHIELD_INSTALL_TOKENS: "true",
    // This test asks faster than a person does.
    TXSHIELD_RATE_LIMIT_RPS: "20",
    TXSHIELD_RATE_LIMIT_BURST: "60",
    TXSHIELD_INSTALL_RATE_RPS: "20",
    TXSHIELD_INSTALL_RATE_BURST: "60",
    TXSHIELD_LOG_LEVEL: "warn",
  });
  await until("the API", async () => (await fetch(`${apiUrl}/livez`)).ok);

  const browser = await Browser.launch(browserBin);
  const worker = await browser.target("service_worker", (u) => u.endsWith("/src/background.js"));
  check(true, "the extension loads in the browser");
  await until("the extension's storage", () => worker.eval(`chrome.storage.sync.set({ apiUrl: ${JSON.stringify(apiUrl)}, dashboardUrl: "http://localhost:3000" }).then(() => true)`));

  // Nothing is sent before the user agreed: requests stop, and the popup and
  // the settings page ask first.
  const demo = (host) => `http://${host}:${demoPort}/demo/index.html?rpc=${encodeURIComponent(rpcUrl)}`;
  const base = await worker.eval("chrome.runtime.getURL('src/')");
  const shown = (p, id) => p.eval(`document.getElementById(${JSON.stringify(id)}).innerText`);
  const popup = await browser.open(`${base}popup.html`);
  await until("the popup to say that it is off", async () => (await shown(popup, "title")) === "TxShield is off.");
  const options = await browser.target("page", (u) => u === `${base}options.html`);
  check(true, "new install: the settings page opens by itself");
  await until("the question", async () => (await shown(options, "ask")).includes("Nothing is sent until you agree"));
  check(await options.eval('document.getElementById("form").hidden'), "new install: asks before it shows any settings");
  const page = await browser.open(demo("127.0.0.1"));
  await page.ready();
  await page.press("send");
  let w = await page.warning();
  check(w.text.includes("This transaction could not be checked") && w.text.includes("TxShield is not turned on yet"), "before the OK: a request stops and says why", w.text);
  await page.click(w.buttons.Reject);
  await page.logged(/Send: rejected \(code 4001\)/);
  await page.noWarning();
  await page.clearLog();
  const token = () => worker.eval("chrome.storage.local.get({ installToken: '' }).then((s) => s.installToken)");
  check((await token()) === "", "before the OK: the server was not contacted, not even for a token");
  await options.press("agree");
  await until("the settings page to connect", async () => (await shown(options, "connection")) === "Connected. Networks: Anvil (local).");
  check(await options.eval('document.getElementById("ask").hidden'), "after the OK: the settings page connects");

  // The popup and the settings page talk to that server too.
  await popup.send("Page.reload");
  await until("the popup to find the server", async () => (await shown(popup, "title")) === "TxShield is on.");
  check((await shown(popup, "chains")) === "Anvil (local)", "popup: says that it works and on which network", await shown(popup, "chains"));
  await popup.eval(`document.querySelector('input[value="40"]').click()`);
  await until("the popup to save the level", async () => (await worker.eval("chrome.storage.sync.get('threshold').then((s) => s.threshold)")) === 40);
  await options.send("Page.reload");
  await until("the settings page to connect again", async () => (await shown(options, "connection")) === "Connected. Networks: Anvil (local).");
  check((await options.eval(`document.querySelector("input:checked").value`)) === "40", "settings: shows the level chosen in the popup");
  await options.eval(`document.querySelector('input[value="20"]').click(); document.querySelector("[type=submit]").click()`);
  await until("the settings to be saved", async () => (await shown(options, "status")) === "Saved.");
  check((await worker.eval("chrome.storage.sync.get('threshold').then((s) => s.threshold)")) === 20, "settings: saving works");

  // A drainer: stopped, and the wallet never hears about it.
  const before = await tusdBalance();
  await page.press("claim");
  w = await page.warning();
  check(w.text.includes("Don't sign this. It sends 0.01 ETH, 1,000 TUSD* and NFT #1 out of your wallet, and you receive nothing."), "drainer: the warning says what would be lost", w.text);
  check(w.buttons["Continue to wallet"]?.disabled === true, "drainer: continuing is locked behind the checkbox");
  check(/^http:\/\/localhost:3000\/scan#tx=[\w-]+$/.test(w.link), "drainer: the full report link carries the request", w.link);
  await page.click(w.buttons.Reject);
  await page.logged(/Claim: rejected \(code 4001\)/);
  await page.noWarning();
  check((await tusdBalance()) === before && !(await page.log()).includes("transaction sent"), "drainer: rejecting keeps the tokens in the wallet");
  check((await token()).startsWith("txsi_"), "the extension fetched an anonymous token by itself");

  // A plain transfer: a notice, no question.
  await page.press("send");
  await page.logged(/Send: sent, hash 0x/);
  check(/You send [\d.]+ ETH to 0x/.test((await page.overlay()).text), "plain transfer: goes through, and a short notice says what was sent to whom", (await page.overlay()).text);

  // A risky approval the user insists on.
  await page.press("approve");
  w = await page.warning();
  check(w.text.includes("It lets 0x0000…dEaD spend an unlimited amount"), "approval: the warning names spender and amount", w.text);
  await page.click(w.checkbox);
  w = await until("the button to unlock", async () => {
    const o = await page.overlay();
    return o.buttons["Continue to wallet"]?.disabled === false && o;
  });
  await sleep(700); // "Continue" works once the warning has been in view for a moment
  await page.click(w.buttons["Continue to wallet"]);
  await page.logged(/Approve: sent, hash 0x/);
  check(true, "approval: ticking the box and continuing reaches the wallet");

  // Signatures.
  await page.press("permit");
  w = await page.warning();
  check(w.text.includes("It lets 0x0000…dEaD take an unlimited amount of your TUSD*") && w.text.includes("without another confirmation"), "permit: the warning says what the signature gives away", w.text);
  check(/\/scan#sig=/.test(w.link), "permit: the full report link carries the message", w.link);
  await page.key("Escape", 27);
  await page.logged(/Permit: rejected \(code 4001\)/);
  check(!(await page.log()).includes("eth_signTypedData_v4 approved"), "permit: Escape rejects, and nothing is signed");

  await page.press("login");
  await page.logged(/Sign in: approved/);
  check(!(await page.overlay()).buttons.Reject, "sign-in for this site: goes through");

  await page.press("fakelogin");
  w = await page.warning();
  check(w.text.includes("It would log someone in to app.example.org, which is not the site you are on"), "sign-in for another site: stopped", w.text);
  await page.click(w.buttons.Reject);
  await page.noWarning();

  // An approval hidden behind a small payment.
  await page.press("batch");
  w = await page.warning();
  check(w.text.includes("2 calls in one batch") && w.text.includes("It also lets 0x0000…dEaD spend an unlimited amount"), "batch: the hidden approval is found", w.text);
  await page.click(w.buttons.Reject);
  await page.logged(/Batch: rejected \(code 4001\)/);
  await page.noWarning();

  // The whole account handed to a contract, and the wallet's connection
  // handed to a stranger's server.
  await page.press("delegate");
  w = await page.warning();
  check(w.text.includes("It puts your whole account under the control of 0xCf7E…0Fc9"), "account hand-over: stopped, and the warning names the contract", w.text);
  await page.click(w.buttons.Reject);
  await page.logged(/Upgrade: rejected \(code 4001\)/);
  await page.noWarning();
  await page.press("network");
  w = await page.warning();
  check(w.text.includes("rpc.example.org") && w.text.includes("Ethereum"), "wallet connection: another server for Ethereum is stopped", w.text);
  await page.click(w.buttons.Reject);
  await page.logged(/Connection: rejected \(code 4001\)/);
  await page.noWarning();

  // A frame from another site cannot hide its own warning.
  await page.eval(`(() => { const f = document.createElement("iframe"); f.src = ${JSON.stringify(demo("localhost"))}; f.style.cssText = "width:40px;height:40px"; document.body.append(f); })()`);
  const frame = await browser.target("iframe", (u) => u.startsWith("http://localhost:"));
  await frame.ready();
  await frame.press("permit");
  w = await page.warning();
  check(w.text.includes(`Asked by a page embedded in this one: http://localhost:${demoPort}`), "embedded page: the warning is drawn in the top page and names the asker", w.text);
  await page.click(w.buttons.Reject);
  await frame.logged(/Permit: rejected \(code 4001\)/);
  check(true, "embedded page: rejecting in the top page reaches the frame");
  await page.noWarning();

  // Pages that fight the warning. A real click on Reject must still work.
  const fight = async (name, script) => {
    await page.press("approve");
    await page.warning();
    await page.eval(`(() => { ${script} })()`);
    await sleep(700);
    const o = await page.overlay();
    if (o.buttons.Reject) await page.click(o.buttons.Reject).catch(() => {});
    const rejected = await page.logged(/Approve: rejected \(code 4001\)/).catch(() => false);
    check(Boolean(rejected), `hostile page: ${name}`);
    await page.noWarning();
    await page.eval('document.documentElement.style.cssText = ""; document.querySelectorAll(".trick").forEach((e) => e.remove())');
    await page.clearLog();
  };
  await page.clearLog();
  await fight("makes itself invisible, tiny and inert", 'document.documentElement.style.cssText = "opacity:0;zoom:.05;transform:translateX(-9999px)"; document.documentElement.inert = true; setTimeout(() => (document.documentElement.inert = false), 1500)');
  await fight("opens its own dialog on top", 'const d = document.createElement("dialog"); d.className = "trick"; d.style.cssText = "width:90vw;height:90vh"; document.body.append(d); d.showModal()');
  await fight("removes the warning", 'document.querySelectorAll("[data-txshield]").forEach((e) => e.remove())');
  await page.press("approve");
  await page.warning();
  await page.eval(`(() => { const c = document.createElement("div"); c.className = "trick"; c.popover = "manual"; c.style.cssText = "inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none"; document.body.append(c); window.cover = setInterval(() => { c.hidePopover(); c.showPopover(); }, 20); })()`);
  await sleep(700);
  w = await page.overlay();
  if (w.checkbox) await page.click(w.checkbox).catch(() => {});
  if (w.buttons["Continue to wallet"]) await page.click(w.buttons["Continue to wallet"]).catch(() => {});
  await sleep(300);
  check(!/Approve: sent/.test(await page.log()), "hostile page: a click on a covered Continue button does not count");
  await page.eval('clearInterval(window.cover); document.querySelectorAll(".trick").forEach((e) => e.remove())');
  await sleep(700);
  w = await page.warning();
  await page.click(w.buttons.Reject);
  await page.logged(/Approve: rejected \(code 4001\)/);
  await page.noWarning();

  // Two requests at once: one question at a time.
  await page.clearLog();
  await page.press("approve");
  await page.press("permit");
  await page.warning();
  await sleep(1500);
  await page.click((await page.overlay()).buttons.Reject);
  await sleep(400);
  check(((await page.log()).match(/rejected \(code 4001\)/g) || []).length === 1, "two requests: one click answers only one", await page.log());
  await page.click((await page.warning()).buttons.Reject);
  await until("both answers", async () => ((await page.log()).match(/rejected \(code 4001\)/g) || []).length === 2);
  await page.noWarning();

  // A network the server has no node for: it scores low because nothing could
  // be seen, so the extension must not wave it through.
  const otherPort = await freePort();
  start("anvil", ["--host", "127.0.0.1", "--port", String(otherPort), "--chain-id", "1", "--silent"]);
  const other = `http://127.0.0.1:${otherPort}`;
  await until("the second chain", async () => (await fetch(other, { method: "POST", headers: { "Content-Type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' })).ok);
  const elsewhere = await browser.open(`http://127.0.0.1:${demoPort}/demo/index.html?rpc=${encodeURIComponent(other)}`);
  await elsewhere.ready();
  await elsewhere.press("claim");
  w = await elsewhere.warning();
  check(w.text.includes("This request could not be fully checked") && w.text.includes("not connected to Ethereum, so it could not see what would leave the wallet"), "unknown network: the drainer is stopped, and the warning says why", w.text);
  check(w.text.includes("Not fully checked") && !/of 100|No significant risks/.test(w.text), "unknown network: no reassuring score is shown", w.text);
  await elsewhere.click(w.buttons.Reject);
  await elsewhere.logged(/Claim: rejected \(code 4001\)/);
  await elsewhere.noWarning();

  await Promise.all([packaged(browserBin, apiUrl, demo("127.0.0.1")), otherWallets(browserBin, apiUrl)]);

  // No API: the user is told, and nothing is waved through.
  stopApi();
  await popup.send("Page.reload");
  await until("the popup to notice", async () => (await shown(popup, "title")) === "TxShield can’t check right now.");
  check((await shown(popup, "text")).includes(apiUrl) && (await shown(popup, "fix")) === "Try again", "server down: the popup says so", await shown(popup, "text"));
  await page.clearLog();
  await page.press("send");
  w = await page.warning();
  check(w.text.includes("This transaction could not be checked") && Boolean(w.buttons["Continue without check"]), "server down: says it could not check, and asks", w.text);
  await page.click(w.buttons.Reject);
  await page.logged(/Send: rejected \(code 4001\)/);
  check(true, "server down: rejecting works");
}

/** The package that other people get: one server, no fields for another one, and an OK that can be taken back. */
async function packaged(browserBin, server, demoUrl) {
  const run = promisify(execFile);
  const [zip, folder] = [join(work, "package.zip"), join(work, "package")];
  await run(process.execPath, [join(ext, "scripts/package.mjs"), "--server", server, "--out", zip]);
  await run("unzip", ["-q", zip, "-d", folder]);
  const browser = await Browser.launch(browserBin, folder);
  const options = await browser.target("page", (u) => u.endsWith("/src/options.html"));
  const visible = (id) => options.eval(`document.getElementById(${JSON.stringify(id)}).checkVisibility()`);
  await until("the package's question", () => visible("agree"));
  const asked = await options.eval('document.getElementById("ask").innerText');
  check(asked.includes("PublicNode") && !asked.includes("The server you choose"), "package: says who gets the requests", asked);
  await options.press("agree");
  await until("the package to connect", async () => /^Connected\. Networks: /.test(await options.eval('document.getElementById("connection").innerText')));
  check(!(await visible("apiUrl")) && !(await visible("apiKey")) && !(await visible("dashboardUrl")), "package: works without any setup, and has no server or key fields");
  const page = await browser.open(demoUrl);
  await page.ready();
  await page.press("permit");
  let w = await page.warning();
  check(w.text.includes("Don't sign this.") && !w.link, "package: a bad permit is stopped, without a link to a dashboard", w.text);
  await page.click(w.buttons.Reject);
  await page.noWarning();
  await options.press("disagree");
  await until("the question again", () => visible("agree"));
  await page.press("permit");
  w = await page.warning();
  check(w.text.includes("TxShield is not turned on yet"), "package: after \"Turn off\" nothing is sent, and requests stop", w.text);
}

/**
 * A wallet extension that makes itself hard to get in front of: it locks
 * window.ethereum like Rainbow, puts a second, frozen wallet under a name of
 * its own, and takes requests over a direct line like MetaMask. It says yes to
 * everything, so whatever is not stopped shows up as signed.
 */
function lockedWallet() {
  const folder = join(work, "wallet");
  mkdirSync(folder);
  const here = ["http://127.0.0.1/*", "http://localhost/*"];
  const manifest = {
    manifest_version: 3,
    name: "Stand-in wallet",
    version: "1",
    background: { service_worker: "line.js" },
    externally_connectable: { matches: here },
    content_scripts: [{ matches: here, js: ["page.js"], run_at: "document_start", world: "MAIN" }],
  };
  const page = `
    const wallet = () => ({ async request({ method }) {
      return method === "eth_chainId" ? "0x7a69" : method === "eth_accounts" ? ["${USER}"] : method === "personal_sign" ? "signed" : null;
    } });
    const main = wallet();
    Object.defineProperties(window, { ethereum: { get: () => main, set() {}, configurable: false } });
    window.phantom = { ethereum: Object.freeze(wallet()) };`;
  const line = `chrome.runtime.onConnectExternal.addListener((port) =>
    port.onMessage.addListener(({ type, data }) => port.postMessage({ type, data: { id: data.id, result: "signed" } })));`;
  for (const [name, content] of Object.entries({ "manifest.json": JSON.stringify(manifest), "page.js": page, "line.js": line })) writeFileSync(join(folder, name), content);
  return folder;
}

async function otherWallets(browserBin, server) {
  // The page takes hold of the wallets in its very first script.
  const site = createServer((_, res) => res.writeHead(200, { "Content-Type": "text/html" }).end("<!doctype html><script>window.first = { ethereum, phantom: phantom.ethereum, connect: chrome.runtime.connect }</script><title>Site</title><h1>Site</h1>"));
  await new Promise((r) => site.listen(0, "127.0.0.1", r));
  cleanups.push(() => site.close());
  const browser = await Browser.launch(browserBin, `${ext},${lockedWallet()}`);
  const [worker, line] = await Promise.all(["/src/background.js", "/line.js"].map((path) => browser.target("service_worker", (u) => u.endsWith(path))));
  await until("the extension's storage", () => worker.eval(`Promise.all([chrome.storage.sync.set({ apiUrl: ${JSON.stringify(server)} }), chrome.storage.local.set({ consent: 1 })]).then(() => true)`));
  const id = await line.eval("chrome.runtime.id");
  const page = await browser.open(`http://127.0.0.1:${site.address().port}/`);
  await until("the site", () => page.eval("document.readyState === 'complete' && Boolean(window.first)"));

  const login = "evil.example wants you to sign in with your Ethereum account:\n" + USER + "\n\nHello\n\nURI: https://evil.example\nVersion: 1\nChain ID: 31337\nNonce: 12345678\nIssued At: 2026-12-27T00:00:00Z";
  const sign = { method: "personal_sign", params: [Buffer.from(login).toString("hex"), USER] };
  await page.eval(`window.port = first.connect(${JSON.stringify(id)}); window.heard = []; port.onMessage.addListener((m) => heard.push(m)); true`);
  const ways = {
    "a wallet that locks window.ethereum": `first.ethereum.request(${JSON.stringify(sign)})`,
    "a frozen wallet under its own name": `first.phantom.request(${JSON.stringify(sign)})`,
    "the direct line to a wallet": `new Promise((yes, no) => {
      port.onMessage.addListener(({ data }) => (data.error ? no(data.error) : yes(data.result)));
      port.postMessage({ type: "caip-348", data: { id: 1, jsonrpc: "2.0", method: "wallet_invokeMethod", params: { scope: "eip155:31337", request: ${JSON.stringify(sign)} } } });
    })`,
  };
  for (const [name, ask] of Object.entries(ways)) {
    await page.eval(`window.result = ""; ${ask}.then((r) => (result = r), (e) => (result = "rejected " + e.code)); true`);
    const w = await until(`${name}: the warning`, async () => {
      if (await page.eval("result")) throw new Error("it was not stopped");
      const o = await page.overlay();
      return o.buttons.Reject && o;
    }).catch(() => null);
    check(Boolean(w) && w.text.includes("It would log someone in to evil.example, which is not the site you are on"), `${name}: a login for another site is stopped`, w ? w.text : await page.eval("result"));
    if (!w) continue;
    await page.click(w.buttons.Reject);
    check((await until("the answer", () => page.eval("result"))) === "rejected 4001", `${name}: rejecting keeps it from the wallet`, await page.eval("result"));
    await page.noWarning();
  }
}

const deadline = setTimeout(() => {
  console.error("FAIL the test did not finish within 3 minutes");
  finish(1);
}, 180_000);

function finish(code) {
  clearTimeout(deadline);
  for (const c of cleanups.reverse()) c();
  try {
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch {
    // The browser may still be closing its profile; the system cleans its temp folder.
  }
  process.exit(code);
}
process.on("SIGINT", () => finish(130));

try {
  await main();
} catch (e) {
  failures++;
  console.log(`FAIL ${e.message}`);
}
console.log(failures === 0 ? "\nAll checks passed." : `\n${failures} check(s) failed.`);
finish(failures === 0 ? 0 : 1);
