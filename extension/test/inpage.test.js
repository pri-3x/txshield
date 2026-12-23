import { readFileSync } from "node:fs";
import vm from "node:vm";
import { beforeEach, describe, expect, it, vi } from "vitest";

const source = readFileSync(new URL("../src/inpage.js", import.meta.url), "utf8");
const FROM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/** A page with a wallet, and a stand-in for the content script. */
function page({ decision = "reject", extra = {} } = {}) {
  const win = new EventTarget();
  Object.assign(win, { origin: "https://site.example", crypto: globalThis.crypto, console, setTimeout, clearTimeout, structuredClone, Promise, Object, Uint8Array, Array, CustomEvent });
  win.window = win;
  const checks = [];
  win.postMessage = (data) => {
    const ev = new Event("message");
    Object.assign(ev, { data, source: self });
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
});
