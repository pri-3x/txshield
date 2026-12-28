/*
 * TxShield in-page interceptor. Runs in the page's JavaScript world at
 * document_start, in every frame. It wraps the ways a page can reach a wallet
 * so that transactions, batches, and signature requests are checked by
 * TxShield before the wallet's confirmation opens:
 *   - wallets announced by EIP-6963, which is how sites find them today
 *   - window.ethereum and the names that wallets use for themselves
 *   - the direct line to a wallet's extension (chrome.runtime.connect), which
 *     MetaMask Connect uses instead of the two above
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
  const covered = new WeakMap(); // original object -> what the page gets instead
  const ours = new WeakSet(); // objects that already check
  const approved = new WeakMap(); // parameters on their way to the wallet -> what they were when checked

  const isObject = (v) => Boolean(v) && typeof v === "object";
  const isWallet = (v) => isObject(v) && typeof v.request === "function";

  const warned = new Set();
  function warnOnce(text) {
    if (warned.has(text)) return;
    warned.add(text);
    console.warn(`[TxShield] ${text}`);
  }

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

  /** The wallet's network and account. Gaps are reported by the content script. */
  async function whoAsks(wallet) {
    const who = {};
    try {
      who.chainId = await wallet.request({ method: "eth_chainId" });
      const accounts = await wallet.request({ method: "eth_accounts" });
      if (Array.isArray(accounts)) who.account = accounts[0];
    } catch {
      // leave the gaps
    }
    return who;
  }

  // Some wallets pass a request from one of their functions to the next. It is
  // not checked twice, unless it was changed on the way.
  const isApproved = (params) => isObject(params) && approved.has(params) && approved.get(params) === asText(params);
  function asText(params) {
    try {
      return JSON.stringify(params);
    } catch {
      return NaN; // equal to nothing, so it is checked again
    }
  }

  /**
   * The request that has to be checked, or null. MetaMask's Multichain API
   * (CAIP-27) puts it inside another one, together with the network.
   */
  function toCheck(args) {
    if (!isObject(args)) return null;
    if (args.method === "wallet_invokeMethod" && isObject(args.params)) {
      const { scope, request } = args.params;
      const inner = toCheck(request);
      const evm = /^eip155:(\d{1,16})$/.exec(String(scope));
      return inner && evm ? { ...inner, chainId: `0x${Number(evm[1]).toString(16)}` } : inner;
    }
    if (!CHECKED.has(args.method)) return null;
    return isApproved(args.params) ? null : { method: args.method, params: args.params };
  }

  /** Resolves when the request may go on to the wallet, and throws when it may not. */
  async function guard(args, who) {
    const inner = toCheck(args);
    if (!inner) return;
    const { chainId, account } = await who();
    const decision = await check({ method: inner.method, params: inner.params, chainId: inner.chainId ?? chainId, account });
    if (decision !== "continue") throw rpcError(4001, "TxShield: request rejected after a security warning");
    if (isObject(inner.params)) approved.set(inner.params, asText(inner.params));
  }

  /** A copy the page cannot change while the check runs: what is checked is what the wallet gets. */
  function snapshot(args) {
    try {
      return structuredClone(args);
    } catch {
      return JSON.parse(JSON.stringify(args));
    }
  }

  const needsCheck = (payload) => (Array.isArray(payload) ? payload.some((p) => toCheck(p)) : Boolean(toCheck(payload)));

  /** The wallet's functions, with the check in front. */
  function guarded(wallet) {
    const who = () => whoAsks(wallet);
    // Old callback-style calls; the payload can be a JSON-RPC batch (array).
    const withCallback = (payload, cb, forward) => {
      const copy = snapshot(payload);
      (Array.isArray(copy) ? copy : [copy])
        .reduce((prev, p) => prev.then(() => guard(p, who)), Promise.resolve())
        .then(
          () => forward(copy),
          (err) => cb(err, Array.isArray(copy) ? undefined : { id: copy.id, jsonrpc: "2.0", error: { code: err.code, message: err.message } }),
        );
    };
    const out = {
      async request(args) {
        if (!needsCheck(args)) return wallet.request(args);
        const copy = snapshot(args);
        await guard(copy, who);
        return wallet.request(copy);
      },
    };
    // Legacy callback API (web3.js 0.x style).
    if (wallet.sendAsync) {
      out.sendAsync = (payload, cb) => {
        if (!needsCheck(payload)) return wallet.sendAsync(payload, cb);
        withCallback(payload, cb, (p) => wallet.sendAsync(p, cb));
      };
    }
    // Legacy send(): (method, params), (payload, callback) or (payload).
    if (wallet.send) {
      out.send = (a, b) => {
        if (typeof a === "string") {
          if (!needsCheck({ method: a, params: b })) return wallet.send(a, b);
          const copy = snapshot({ method: a, params: b });
          return guard(copy, who).then(() => wallet.send(copy.method, copy.params));
        }
        if (!needsCheck(a)) return wallet.send(a, b);
        if (typeof b === "function") return withCallback(a, b, (p) => wallet.send(p, b));
        const copy = snapshot(a);
        return guard(copy, who).then(() => wallet.send(copy));
      };
    }
    return out;
  }

  /** The wallet's own functions, whatever happens to the object they came from. */
  function rawFunctions(provider) {
    const raw = {};
    for (const name of ["request", "sendAsync", "send"]) {
      const fn = provider[name];
      if (typeof fn === "function") raw[name] = fn.bind(provider);
    }
    return raw;
  }

  /**
   * Stands in for an object. Some properties are replaced, others are passed
   * through a function first. The proxy is made around an empty object: around
   * the original, the browser would insist on the original value of everything
   * that the wallet has locked.
   */
  function standIn(target, replaced, passed = {}) {
    const proxy = new Proxy(Object.create(Object.getPrototypeOf(target)), {
      get(_, prop) {
        if (Object.hasOwn(replaced, prop)) return replaced[prop];
        const v = Reflect.get(target, prop, target);
        if (Object.hasOwn(passed, prop)) return passed[prop](v);
        return typeof v === "function" && prop !== "constructor" ? v.bind(target) : v;
      },
      set: (_, prop, value) => Reflect.set(target, prop, value, target),
      has: (_, prop) => Reflect.has(target, prop),
      deleteProperty: (_, prop) => Reflect.deleteProperty(target, prop),
      ownKeys: () => Reflect.ownKeys(target),
      getOwnPropertyDescriptor(_, prop) {
        const d = Reflect.getOwnPropertyDescriptor(target, prop);
        return d && { value: proxy[prop], writable: true, enumerable: d.enumerable, configurable: true };
      },
    });
    ours.add(proxy);
    return proxy;
  }

  const uncovered = (v) => isWallet(v) && !ours.has(v);
  /** The Ethereum wallets that an object holds: wallets for several networks, and lists of wallets. */
  const inside = ({ ethereum, currentProvider, providers: p }) => [ethereum, currentProvider, ...(Array.isArray(p) ? p : isObject(p) ? [p.ethereum] : [])];
  const coverList = (v) => (Array.isArray(v) ? v.map(cover) : cover(v));

  /** What the page gets instead of a wallet, or of an object that holds one. */
  function cover(value) {
    if (!isObject(value) || ours.has(value)) return value;
    if (covered.has(value)) return covered.get(value);
    if (!isWallet(value) && !inside(value).some(uncovered)) return value;
    const proxy = standIn(value, isWallet(value) ? guarded(rawFunctions(value)) : {}, { ethereum: cover, currentProvider: cover, providers: coverList });
    covered.set(value, proxy);
    return proxy;
  }

  const locked = new WeakSet(); // wallets that cannot be changed

  /** For a wallet whose place in the page is locked: puts the check into the wallet's own object. */
  function coverInPlace(value) {
    if (!isObject(value)) return;
    for (const v of [value, ...inside(value)]) {
      if (!uncovered(v) || locked.has(v)) continue;
      const fns = Object.entries(guarded(rawFunctions(v)));
      for (const [name, fn] of fns) {
        // Fails without an error, or with one, when the wallet does not allow it.
        if (!Reflect.set(v, name, fn)) Reflect.defineProperty(v, name, { value: fn, configurable: true, writable: true, enumerable: true });
      }
      if (fns.every(([name, fn]) => v[name] === fn)) {
        ours.add(v);
        continue;
      }
      locked.add(v);
      warnOnce("a wallet on this page is locked, so its requests cannot be checked");
    }
  }

  // The names under which wallets put themselves into the page, besides
  // window.ethereum. Sites use them to reach one certain wallet.
  const NAMES = ["ethereum", "web3", "trustwallet", "trustWallet", "coinbaseWalletExtension", "phantom", "okxwallet", "okexchain", "rabby", "rainbow", "bitkeep", "bitgetWallet", "binancew3w", "BinanceChain", "bybitWallet", "gatewallet", "$onekey", "zerionWallet", "avalanche", "core", "safepalProvider", "safepal", "tokenpocket", "exodus", "frontier", "uniswapWallet", "rnbwWalletRouter", "enkrypt", "krakenWallet", "ctrl", "xfi"];
  const hooks = new Map(); // name -> our getter

  /** Makes sure that what the page finds under this name is checked. */
  function hook(name, always) {
    const d = Object.getOwnPropertyDescriptor(window, name);
    if (d ? d.get && d.get === hooks.get(name) : !always) return;
    if (d && !d.configurable) {
      const value = window[name];
      if (d.writable) window[name] = cover(value);
      else coverInPlace(value);
      return;
    }
    let current = d && d.value;
    const get = () => cover(d && d.get ? d.get.call(window) : current);
    const set = (v) => {
      if (d && d.set) d.set.call(window, v);
      else current = v;
    };
    // Nothing to cover (yet): leave other things with the same name alone.
    if (!always && cover(get()) === (d.get ? d.get.call(window) : current)) return;
    hooks.set(name, get);
    Object.defineProperty(window, name, { configurable: true, enumerable: d ? d.enumerable : true, get, set });
  }

  // --- The direct line to a wallet's extension ---

  /**
   * MetaMask Connect does not use the page's wallet object: it opens a port to
   * MetaMask itself and sends requests wrapped as { type, data }.
   */
  function coverPort(port) {
    if (!isObject(port) || ours.has(port)) return port;
    const listeners = new Set();
    const events = port.onMessage;
    const onMessage = standIn(events, {
      addListener(fn) {
        listeners.add(fn);
        return events.addListener(fn);
      },
      removeListener(fn) {
        listeners.delete(fn);
        return events.removeListener(fn);
      },
    });
    const proxy = standIn(port, {
      onMessage,
      postMessage(message) {
        const bodyOf = (m) => (isObject(m) && isObject(m.data) ? m.data : m);
        if (!needsCheck(bodyOf(message))) return port.postMessage(message);
        const copy = snapshot(message);
        const args = bodyOf(copy);
        guard(args, async () => ({})).then(
          () => port.postMessage(copy),
          (err) => {
            const answer = { id: args.id, jsonrpc: "2.0", error: { code: err.code || 4001, message: err.message } };
            for (const fn of listeners) fn(args === copy ? answer : { ...copy, data: answer }, proxy);
          },
        );
      },
    });
    return proxy;
  }

  /** The browser only offers this when an extension, such as MetaMask, accepts it. */
  function hookPorts() {
    const runtime = window.chrome && window.chrome.runtime;
    const original = runtime && runtime.connect;
    if (typeof original !== "function" || ours.has(original)) return;
    const connect = (...args) => coverPort(original.apply(runtime, args));
    ours.add(connect);
    if (!Reflect.set(runtime, "connect", connect)) warnOnce("could not watch the direct connection to wallets");
  }

  function hookAll() {
    for (const name of NAMES) {
      try {
        hook(name, name === "ethereum");
      } catch {
        warnOnce(`could not hook window.${name}`);
      }
    }
    try {
      hookPorts();
    } catch {
      // no such thing on this page
    }
  }

  hookAll();
  // Wallets arrive after this script, and some replace what is already there.
  // Observers run before the page's next script does, so the page never gets
  // to see a wallet that is not covered.
  const observer = new MutationObserver(hookAll);
  observer.observe(document, { childList: true, subtree: true });
  window.addEventListener("ethereum#initialized", hookAll, true);
  window.addEventListener("DOMContentLoaded", hookAll, true);
  window.addEventListener(
    "load",
    () => {
      hookAll();
      setTimeout(() => {
        hookAll();
        observer.disconnect();
      }, 3000);
    },
    true,
  );

  // EIP-6963: re-announce providers wrapped. Our capture listener runs
  // before the page's listeners because this script runs first.
  window.addEventListener(
    "eip6963:announceProvider",
    (ev) => {
      const d = ev.detail;
      if (!d || !d.provider || ours.has(d.provider)) return;
      ev.stopImmediatePropagation();
      const detail = Object.freeze(Object.assign({}, d, { provider: cover(d.provider) }));
      window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail }));
    },
    true,
  );
})();
