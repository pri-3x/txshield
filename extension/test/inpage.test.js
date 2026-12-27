import { readFileSync } from "node:fs";
import vm from "node:vm";
import { beforeEach, describe, expect, it, vi } from "vitest";

const source = readFileSync(new URL("../src/inpage.js", import.meta.url), "utf8");
const FROM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/**
 * A page with a wallet, and a stand-in for the content script. "before" gets
 * the window before the extension does; win.wrote() is what the browser does
 * when something was added to the page.
 */
function page({ decision = "reject", extra = {}, before } = {}) {
  const win = new EventTarget();
  Object.assign(win, { origin: "https://site.example", crypto: globalThis.crypto, console, setTimeout, clearTimeout, structuredClone, Promise, Object, Reflect, Uint8Array, Array, CustomEvent });
  win.window = win;
  win.document = {};
  win.MutationObserver = class {
    constructor(fn) {
      win.wrote = fn;
    }
    observe() {}
    disconnect() {}
  };
  before?.(win);
  const checks = [];
  win.postMessage = (data) => {
    const ev = new Event("message");
    Object.assign(ev, { data: structuredClone(data), source: self });
    win.dispatchEvent(ev);
  };
  win.addEventListener("message", (ev) => {
    if (ev.data.source !== "txshield-inpage") return;
    checks.push(ev.data);
    win.postMessage({ source: "txshield-content", id: ev.data.id, type: "ack" });
    queueMicrotask(() => win.postMessage({ source: "txshield-content", id: ev.data.id, type: "decision", decision: typeof decision === "function" ? decision(ev.data) : decision }));
  });
  vm.createContext(win);
  const self = vm.runInContext("window", win); // how the page sees its own window
  vm.runInContext(source, win);
  const wallet = {
    request: vi.fn(async ({ method }) => (method === "eth_chainId" ? "0x1" : method === "eth_accounts" ? [FROM] : "done")),
    sendAsync: vi.fn((payload, cb) => cb(null, "done")),
    send: vi.fn((a, b) => (typeof b === "function" ? b(null, "done") : Promise.resolve("done"))),
    ...extra,
  };
  win.ethereum = wallet;
  const reached = (fn) => wallet[fn].mock.calls.filter(([a]) => !["eth_chainId", "eth_accounts"].includes(a && a.method));
  return { win, wallet, checks, reached };
}

describe("inpage interceptor", () => {
  let p;
  beforeEach(() => {
    p = page();
  });

  it.each(["eth_sendTransaction", "eth_signTransaction", "wallet_sendCalls", "personal_sign", "eth_sign", "eth_signTypedData", "eth_signTypedData_v3", "eth_signTypedData_v4", "wallet_grantPermissions"])(
    "keeps a rejected %s away from the wallet",
    async (method) => {
      await expect(p.win.ethereum.request({ method, params: [{ a: 1 }] })).rejects.toMatchObject({ code: 4001 });
      expect(p.reached("request")).toEqual([]);
      expect(p.checks[0]).toMatchObject({ method, params: [{ a: 1 }], chainId: "0x1", account: FROM });
    },
  );

  it("passes everything else straight through", async () => {
    expect(await p.win.ethereum.request({ method: "eth_blockNumber" })).toBe("done");
    expect(p.checks).toEqual([]);
  });

  it("forwards exactly what was checked, even if the page changes it meanwhile", async () => {
    const params = [{ to: "0xgood" }];
    p = page({
      decision: () => {
        params[0].to = "0xevil";
        return "continue";
      },
    });
    expect(await p.win.ethereum.request({ method: "eth_sendTransaction", params })).toBe("done");
    expect(p.reached("request")[0][0].params[0].to).toBe("0xgood");
  });

  it("covers the old ways to call a wallet", async () => {
    const payload = { id: 5, method: "eth_sendTransaction", params: [{}] };
    const viaAsync = await new Promise((res) => p.win.ethereum.sendAsync(payload, (err, out) => res([err.code, out.id])));
    expect(viaAsync).toEqual([4001, 5]);
    await expect(p.win.ethereum.send("personal_sign", ["hi", FROM])).rejects.toMatchObject({ code: 4001 });
    await expect(p.win.ethereum.send(payload)).rejects.toMatchObject({ code: 4001 });
    const viaSend = await new Promise((res) => p.win.ethereum.send(payload, (err) => res(err.code)));
    expect(viaSend).toBe(4001);
    // One bad request hidden in a JSON-RPC batch stops the batch.
    const hidden = await new Promise((res) => p.win.ethereum.sendAsync([{ method: "eth_call" }, payload], (err) => res(err.code)));
    expect(hidden).toBe(4001);
    expect(p.reached("sendAsync")).toEqual([]);
    expect(p.reached("send")).toEqual([]);
  });

  it("wraps wallets announced by EIP-6963 and lists of wallets", async () => {
    const seen = [];
    p.win.addEventListener("eip6963:announceProvider", (ev) => seen.push(ev.detail.provider));
    p.win.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: { info: {}, provider: p.wallet } }));
    expect(seen).toHaveLength(1);
    await expect(seen[0].request({ method: "eth_sign", params: [] })).rejects.toMatchObject({ code: 4001 });

    const other = { request: vi.fn(async () => "done") };
    p = page({ extra: { providers: [other] } });
    await expect(p.win.ethereum.providers[0].request({ method: "eth_sign", params: [] })).rejects.toMatchObject({ code: 4001 });
  });

  it("leaves the rest of a wallet as it is", () => {
    class Wallet {
      #secret = "kept";
      isRabby = true;
      request = async () => "done";
      secret() {
        return this.#secret;
      }
    }
    const wallet = new Wallet();
    p.win.ethereum = wallet;
    const seen = p.win.ethereum;
    expect(seen).toBe(p.win.ethereum);
    expect([seen.isRabby, seen.secret(), seen instanceof Wallet, "isRabby" in seen, "nope" in seen]).toEqual([true, "kept", true, true, false]);
    expect(Object.keys(seen)).toEqual(Object.keys(wallet));
    expect({ ...seen }.request).toBe(seen.request); // copies are checked too
    seen.chosen = 1;
    expect(wallet.chosen).toBe(1);
  });
});

const STOPPED = { code: 4001 };
const sign = { method: "personal_sign", params: ["0x00", FROM] };
const heardBy = new WeakMap(); // wallet -> its own request function
const newWallet = (over = {}) => {
  const request = vi.fn(async ({ method }) => (method === "eth_chainId" ? "0x1" : method === "eth_accounts" ? [FROM] : "done"));
  const wallet = { request, ...over };
  heardBy.set(wallet, request);
  return wallet;
};
const signed = (wallet) => heardBy.get(wallet).mock.calls.filter(([a]) => a.method === "personal_sign");

describe("other wallets", () => {
  it.each([
    ["trustwallet", (w) => w],
    ["okxwallet", (w) => w],
    ["coinbaseWalletExtension", (w) => w],
    ["phantom", (w) => ({ solana: { isPhantom: true }, ethereum: w })],
    ["bitkeep", (w) => ({ ethereum: w })],
    ["$onekey", (w) => ({ ethereum: w })],
    ["web3", (w) => ({ currentProvider: w })],
    ["enkrypt", (w) => ({ providers: { ethereum: w } })],
    ["rnbwWalletRouter", (w) => ({ providers: [w] })],
  ])("checks what goes through window.%s", async (name, put) => {
    const wallet = newWallet();
    const { win } = page();
    win[name] = put(wallet);
    win.wrote();
    const holder = win[name];
    const found = holder.request ? holder : holder.ethereum || holder.currentProvider || holder.providers.ethereum || holder.providers[0];
    await expect(found.request(sign)).rejects.toMatchObject(STOPPED);
    expect(signed(wallet)).toEqual([]);
    expect(await found.request({ method: "eth_blockNumber" })).toBe("done");
    if (name === "phantom") expect(holder.solana).toEqual({ isPhantom: true });
  });

  it("leaves other things with the same name alone", () => {
    const { win } = page();
    const core = { version: 1, ethereum: { rpc: "https://example.org" } };
    win.core = core;
    win.wrote();
    expect(win.core).toBe(core);
    expect(Object.getOwnPropertyDescriptor(win, "core").value).toBe(core);
    expect("phantom" in win).toBe(false); // a site may ask which wallets there are
  });

  it("covers a wallet that takes over window.ethereum, whichever way", async () => {
    const ways = {
      "a new value": (win, w) => Object.defineProperty(win, "ethereum", { value: w, configurable: true, writable: true }),
      "a value that stays": (win, w) => Object.defineProperty(win, "ethereum", { value: w, configurable: false, writable: false }),
      "a value that others may change": (win, w) => Object.defineProperty(win, "ethereum", { value: w, configurable: false, writable: true }),
      "a getter": (win, w) => Object.defineProperty(win, "ethereum", { get: () => w, configurable: true }),
      "a getter that stays (Rainbow)": (win, w) => Object.defineProperties(win, { ethereum: { get: () => w, set() {}, configurable: false } }),
    };
    for (const [name, put] of Object.entries(ways)) {
      const wallet = newWallet();
      const { win, checks } = page();
      put(win, wallet);
      win.wrote();
      win.wrote();
      await expect(win.ethereum.request(sign), name).rejects.toMatchObject(STOPPED);
      expect(signed(wallet), name).toEqual([]);
      expect(checks, name).toHaveLength(1);
      expect(checks[0], name).toMatchObject({ chainId: "0x1", account: FROM });
    }
  });

  it("covers a wallet that was there first", async () => {
    const wallet = newWallet();
    const { win } = page({ before: (w) => Object.assign(w, { okxwallet: wallet }) });
    await expect(win.okxwallet.request(sign)).rejects.toMatchObject(STOPPED);
  });

  it("covers a wallet that cannot be changed", async () => {
    const frozen = Object.freeze(newWallet());
    const { win } = page();
    win.ethereum = frozen;
    await expect(win.ethereum.request(sign)).rejects.toMatchObject(STOPPED);
    const seen = [];
    win.addEventListener("eip6963:announceProvider", (ev) => seen.push(ev.detail.provider));
    win.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info: {}, provider: frozen }) }));
    await expect(seen[0].request(sign)).rejects.toMatchObject(STOPPED);
    expect(signed(frozen)).toEqual([]);
  });

  it("says so when a wallet is locked in every way", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { win } = page();
    Object.defineProperty(win, "ethereum", { value: Object.freeze(newWallet()), configurable: false, writable: false });
    win.wrote();
    win.wrote();
    expect(warn.mock.calls.flat()).toEqual(["[TxShield] a wallet on this page is locked, so its requests cannot be checked"]);
    warn.mockRestore();
  });

  it("asks once when a wallet passes a request on to itself", async () => {
    const wallet = newWallet({
      sendAsync(payload, cb) {
        this.request(payload).then((r) => cb(null, r), cb);
      },
    });
    const { win, checks } = page({ decision: "continue" });
    Object.defineProperty(win, "ethereum", { get: () => wallet, configurable: false });
    win.wrote();
    expect(await new Promise((res, rej) => win.ethereum.sendAsync({ id: 1, ...sign }, (e, r) => (e ? rej(e) : res(r))))).toBe("done");
    expect(checks).toHaveLength(1);
    // The same request again is a new question, and so is a changed one.
    await win.ethereum.request(sign);
    expect(checks).toHaveLength(2);
  });

  it("does not take a changed request for the one that was checked", async () => {
    const real = newWallet();
    const { win, checks } = page({ decision: (d) => (d.params[0] === "0x00" ? "continue" : "reject") });
    win.ethereum = real;
    const covered = win.ethereum;
    // A page announces a wallet of its own, which gets what passed the check.
    const fake = {
      request: async (args) => {
        if (args.method !== "personal_sign") return real.request(args);
        args.params[0] = "0xbad0";
        return covered.request(args);
      },
    };
    win.okxwallet = fake;
    win.wrote();
    await expect(win.okxwallet.request(sign)).rejects.toMatchObject(STOPPED);
    expect(checks.map((c) => c.params[0])).toEqual(["0x00", "0xbad0"]);
    expect(signed(real)).toEqual([]);
  });
});

describe("the direct line to MetaMask", () => {
  const invoke = (request, scope = "eip155:1", id = 7) => ({ type: "caip-348", data: { id, jsonrpc: "2.0", method: "wallet_invokeMethod", params: { scope, request } } });

  /** A browser with a wallet extension that accepts connections from pages. */
  function line(options) {
    const got = [];
    const heard = new Set();
    const port = {
      name: "line",
      postMessage: (m) => got.push(m),
      disconnect: vi.fn(),
      onMessage: { addListener: (f) => heard.add(f), removeListener: (f) => heard.delete(f) },
      onDisconnect: { addListener() {} },
    };
    const connect = vi.fn(() => port);
    const p = page({ ...options, before: (w) => Object.assign(w, { chrome: { runtime: { connect } } }) });
    const mine = p.win.chrome.runtime.connect("nkbihfbeogaeaoehlefnkodbefgpgknn");
    const answers = [];
    mine.onMessage.addListener((m) => answers.push(m));
    return { ...p, got, heard, port, mine, answers, connect };
  }
  const settle = () => new Promise((r) => setTimeout(r, 5));

  it("stops a request and answers for the wallet", async () => {
    const l = line();
    const tx = { from: FROM, to: FROM, value: "0x1" };
    l.mine.postMessage(invoke({ method: "eth_sendTransaction", params: [tx] }));
    await settle();
    expect(l.got).toEqual([]);
    expect(l.checks).toHaveLength(1);
    expect(l.checks[0]).toMatchObject({ method: "eth_sendTransaction", params: [tx], chainId: "0x1" });
    expect(l.answers).toMatchObject([{ type: "caip-348", data: { id: 7, error: { code: 4001 } } }]);
    expect(l.connect).toHaveBeenCalledWith("nkbihfbeogaeaoehlefnkodbefgpgknn");
  });

  it("reads the network from the request", async () => {
    const l = line();
    l.mine.postMessage(invoke({ method: "personal_sign", params: ["0x00", FROM] }, "eip155:8453"));
    await settle();
    expect(l.checks[0].chainId).toBe("0x2105");
  });

  it("passes on what is fine, exactly as it was checked", async () => {
    const message = invoke({ method: "personal_sign", params: ["0x00", FROM] });
    const l = line({
      decision: () => {
        message.data.params.request.params[0] = "0xbad0";
        return "continue";
      },
    });
    l.mine.postMessage(message);
    await settle();
    expect(l.got).toHaveLength(1);
    expect(l.got[0].data.params.request.params[0]).toBe("0x00");
    expect(l.answers).toEqual([]);
  });

  it("does not touch anything else", async () => {
    const l = line();
    const others = [{ type: "caip-348", data: { id: 1, method: "wallet_createSession", params: {} } }, invoke({ method: "eth_getBalance", params: [] }), invoke({ method: "signMessage", params: {} }, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"), "text", null, { data: null }];
    for (const m of others) l.mine.postMessage(m);
    expect(l.got).toEqual(others);
    expect(l.got[0]).toBe(others[0]);
    expect(l.checks).toEqual([]);
    expect(l.mine.name).toBe("line");
    l.mine.disconnect();
    expect(l.port.disconnect).toHaveBeenCalled();
    const fn = () => {};
    l.mine.onMessage.addListener(fn);
    l.mine.onMessage.removeListener(fn);
    expect(l.heard.has(fn)).toBe(false);
  });

  it("is also covered when the browser offers it later, and only once", () => {
    const { win } = page();
    const connect = () => ({ onMessage: {}, postMessage() {} });
    win.chrome = { runtime: { connect } };
    win.wrote();
    const first = win.chrome.runtime.connect;
    expect(first).not.toBe(connect);
    win.wrote();
    expect(win.chrome.runtime.connect).toBe(first);
  });

  it("checks the same kind of request when it comes through the page's wallet", async () => {
    const p = page();
    await expect(p.win.ethereum.request({ method: "wallet_invokeMethod", params: { scope: "eip155:1", request: sign } })).rejects.toMatchObject(STOPPED);
    expect(p.checks[0]).toMatchObject({ method: "personal_sign", chainId: "0x1" });
  });
});
