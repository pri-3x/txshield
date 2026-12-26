/*
 * TxShield in-page interceptor. Runs in the page's JavaScript world at
 * document_start, in every frame. It wraps EIP-1193 wallet providers
 * (window.ethereum and EIP-6963 announced providers) so that transactions,
 * batches, and signature requests are checked by TxShield before the
 * wallet's confirmation opens.
 *
 * Limits (documented in extension/README.md): this is best-effort
 * protection for requests made through the normal provider API. A
 * page that deliberately evades the extension (by grabbing the provider
 * first or answering the messages below itself) is out of scope; wallet-level
 * integration is the robust option.
 */
(function () {
  "use strict";
  if (window.__txshieldInpage) return;
  Object.defineProperty(window, "__txshieldInpage", { value: true });

  // Everything that can move assets or give someone else the power to, and
  // what decides which server the wallet believes.
  const CHECKED = new Set([
    "eth_sendTransaction",
    "eth_signTransaction",
    "wallet_sendCalls",
    "personal_sign",
    "eth_sign",
    "eth_signTypedData",
    "eth_signTypedData_v1",
    "eth_signTypedData_v3",
    "eth_signTypedData_v4",
    "wallet_grantPermissions",
    "wallet_requestExecutionPermissions",
    "wallet_addEthereumChain",
  ]);
  const ACK_TIMEOUT_MS = 2000; // no answer from the content script: extension not active
  const wrapped = new WeakMap(); // original provider -> wrapper
  const wrappers = new WeakSet();

  function rpcError(code, message) {
    const e = new Error(message);
    e.code = code;
    return e;
  }

  function newId() {
    const a = new Uint8Array(16);
    crypto.getRandomValues(a);
    return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** Asks the content script to check a request; resolves "continue" or "reject". */
  function check(payload) {
    return new Promise((resolve) => {
      const id = newId();
      let acked = false;
      const ackTimer = setTimeout(() => {
        if (!acked) {
          window.removeEventListener("message", onMessage);
          console.warn("[TxShield] extension did not respond; the request was not checked");
          resolve("continue");
        }
      }, ACK_TIMEOUT_MS);
      function onMessage(ev) {
        const d = ev.data;
        if (ev.source !== window || !d || d.source !== "txshield-content" || d.id !== id) return;
        if (d.type === "ack") {
          acked = true;
          clearTimeout(ackTimer);
          return;
        }
        if (d.type === "decision") {
          clearTimeout(ackTimer);
          window.removeEventListener("message", onMessage);
          resolve(d.decision === "continue" ? "continue" : "reject");
        }
      }
      window.addEventListener("message", onMessage);
      // An opaque origin (sandboxed frame) can only be addressed as "*"; the
      // message still goes to this window alone.
      const target = window.origin === "null" ? "*" : window.origin;
      window.postMessage({ source: "txshield-inpage", type: "check", id, ...payload }, target);
    });
  }

  async function guard(provider, args) {
    let chainId;
    let account;
    try {
      chainId = await provider.request({ method: "eth_chainId" });
      const accounts = await provider.request({ method: "eth_accounts" });
      if (Array.isArray(accounts)) account = accounts[0];
    } catch {
      // Leave gaps; the content script reports what is missing.
    }
    const decision = await check({ method: args.method, params: args.params, chainId, account });
    if (decision !== "continue") throw rpcError(4001, "TxShield: request rejected after a security warning");
  }

  /** A copy the page cannot change while the check runs: what is checked is what the wallet gets. */
  function snapshot(args) {
    try {
      return structuredClone(args);
    } catch {
      return JSON.parse(JSON.stringify(args));
    }
  }

  const isChecked = (p) => Boolean(p) && typeof p === "object" && CHECKED.has(p.method);

  /** Old callback-style calls; payload can be a JSON-RPC batch (array). */
  function withCallback(provider, payload, cb, forward) {
    const copy = snapshot(payload);
    const list = (Array.isArray(copy) ? copy : [copy]).filter(isChecked);
    list
      .reduce((prev, p) => prev.then(() => guard(provider, p)), Promise.resolve())
      .then(
        () => forward(copy),
        (err) => cb(err, Array.isArray(copy) ? undefined : { id: copy.id, jsonrpc: "2.0", error: { code: err.code, message: err.message } }),
      );
  }

  const needsCheck = (payload) => (Array.isArray(payload) ? payload.some(isChecked) : isChecked(payload));

  function wrap(provider) {
    if (!provider || typeof provider !== "object" || wrappers.has(provider)) return provider;
    if (wrapped.has(provider)) return wrapped.get(provider);
    if (typeof provider.request !== "function") return provider;

    const request = async function (args) {
      if (!isChecked(args)) return provider.request(args);
      const copy = snapshot(args);
      await guard(provider, copy);
      return provider.request(copy);
    };
    // Legacy callback API (web3.js 0.x style).
    const sendAsync = function (payload, cb) {
      if (!needsCheck(payload)) return provider.sendAsync(payload, cb);
      withCallback(provider, payload, cb, (p) => provider.sendAsync(p, cb));
    };
    // Legacy send(): (method, params), (payload, callback) or (payload).
    const send = function (a, b) {
      if (typeof a === "string") {
        if (!CHECKED.has(a)) return provider.send(a, b);
        const copy = snapshot({ method: a, params: b });
        return guard(provider, copy).then(() => provider.send(copy.method, copy.params));
      }
      if (!needsCheck(a)) return provider.send(a, b);
      if (typeof b === "function") return withCallback(provider, a, b, (p) => provider.send(p, b));
      const copy = snapshot(a);
      return guard(provider, copy).then(() => provider.send(copy));
    };

    const proxy = new Proxy(provider, {
      get(target, prop) {
        if (prop === "request") return request;
        if (prop === "sendAsync" && typeof target.sendAsync === "function") return sendAsync;
        if (prop === "send" && typeof target.send === "function") return send;
        if (prop === "__txshield") return true;
        const v = Reflect.get(target, prop, target);
        // Several wallets installed: some expose the others as a list.
        if (prop === "providers" && Array.isArray(v)) return v.map(wrap);
        return typeof v === "function" ? v.bind(target) : v;
      },
    });
    wrapped.set(provider, proxy);
    wrappers.add(proxy);
    return proxy;
  }

  // window.ethereum: wrap whatever is (or later gets) assigned.
  try {
    let current = window.ethereum;
    Object.defineProperty(window, "ethereum", {
      configurable: true,
      enumerable: true,
      get() {
        return current ? wrap(current) : current;
      },
      set(v) {
        current = v;
      },
    });
  } catch {
    console.warn("[TxShield] could not hook window.ethereum");
  }

  // EIP-6963: re-announce providers wrapped. Our capture listener runs
  // before the page's listeners because this script runs first.
  window.addEventListener(
    "eip6963:announceProvider",
    (ev) => {
      const d = ev.detail;
      if (!d || !d.provider || wrappers.has(d.provider)) return;
      ev.stopImmediatePropagation();
      const detail = Object.freeze(Object.assign({}, d, { provider: wrap(d.provider) }));
      window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail }));
    },
    true,
  );
})();
