/*
 * TxShield extension: pure logic shared by the background worker, the
 * content script, the options page, the test harness, and the unit tests.
 * No DOM, no chrome.* APIs. Loaded as a classic script (sets
 * globalThis.TxShieldLib) or required as a CommonJS module in tests.
 */
(function (root, factory) {
  const lib = factory();
  if (typeof module === "object" && module.exports) module.exports = lib;
  else root.TxShieldLib = lib;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const DEFAULTS = Object.freeze({
    apiUrl: "http://127.0.0.1:18080",
    apiKey: "",
    dashboardUrl: "http://localhost:3000",
    threshold: 20, // warn at "moderate" (20+) and above
    // The wallet is waiting: a check that takes longer than this is reported
    // as "could not be checked" and the user decides.
    timeoutMs: 8000,
    // false in the packages for other people: they use one server, and the
    // settings page has no fields for another one.
    ownServer: true,
  });

  // What people agree to before anything is sent (src/options.html). Raise it
  // when more is sent, or to someone else: everyone is then asked again.
  const CONSENT = 1;
  const NOT_AGREED = "TxShield is not turned on yet: it needs your OK before it sends anything to be checked. Click the TxShield button in your browser's toolbar.";

  /** What is stored, with the value for a new install. Keys and the OK stay on this device. */
  const STORED = Object.freeze({
    sync: { apiUrl: DEFAULTS.apiUrl, dashboardUrl: DEFAULTS.dashboardUrl, threshold: DEFAULTS.threshold },
    local: { apiKey: "", consent: 0 },
  });

  /** The settings to use, from what is stored. */
  function settingsFrom(sync, local) {
    const { consent, ...rest } = { ...DEFAULTS, ...sync, ...local };
    const fixed = DEFAULTS.ownServer ? {} : { apiUrl: DEFAULTS.apiUrl, dashboardUrl: DEFAULTS.dashboardUrl, apiKey: "" };
    return { ...rest, ...fixed, agreed: consent === CONSENT };
  }

  const CHAIN_SYMBOL = { 1: "ETH", 10: "ETH", 8453: "ETH", 42161: "ETH", 17000: "ETH", 11155111: "ETH", 31337: "ETH", 56: "BNB", 137: "POL" };
  const CHAIN_NAME = { 1: "Ethereum", 10: "OP Mainnet", 56: "BNB Smart Chain", 137: "Polygon", 8453: "Base", 17000: "Holesky", 42161: "Arbitrum One", 11155111: "Sepolia", 31337: "Anvil (local)" };

  const chainName = (id) => CHAIN_NAME[id] || `chain ${id}`;

  const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
  const HEX_DATA = /^0x([0-9a-fA-F]{2})*$/;
  const QTY = /^(0x[0-9a-fA-F]+|[0-9]+)$/;

  /** Accepts http(s) URLs only and strips a trailing slash. */
  function normalizeApiUrl(raw) {
    let u;
    try {
      u = new URL(String(raw || "").trim());
    } catch {
      return null;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (u.username || u.password) return null; // credentials belong in the API key field
    return u.origin + u.pathname.replace(/\/+$/, "");
  }

  function parseChainId(hexOrNumber) {
    if (typeof hexOrNumber === "number" && Number.isSafeInteger(hexOrNumber) && hexOrNumber > 0) return hexOrNumber;
    if (typeof hexOrNumber === "string") {
      const n = QTY.test(hexOrNumber) ? Number(hexOrNumber) : 0;
      if (Number.isSafeInteger(n) && n > 0) return n;
    }
    return null;
  }

  // Wallets repair what a site writes before they sign it: numbers, addresses
  // and data without the "0x" in front, and data with a digit missing. These
  // read them the same way as MetaMask does. Reading them differently, or not
  // at all, would mean checking something else than what gets signed.

  const with0x = (v) => (/^0x/i.test(v) ? `0x${v.slice(2)}` : `0x${v}`);

  /** An address, or null. */
  function readAddress(v) {
    return typeof v === "string" && ADDRESS.test(with0x(v)) ? with0x(v) : null;
  }

  /** Data as 0x-hex with whole bytes ("0x" when there is none), or null. */
  function readData(v) {
    if (v == null) return "0x";
    if (typeof v !== "string") return null;
    const digits = with0x(v).slice(2);
    const data = `0x${digits.length % 2 ? "0" : ""}${digits}`;
    return HEX_DATA.test(data) ? data : null;
  }

  /** A number, or null. Text without "0x" is hexadecimal, as in MetaMask. */
  function readNumber(v) {
    if (typeof v === "number") return Number.isSafeInteger(v) && v >= 0 ? String(v) : null;
    if (typeof v !== "string") return null;
    if (/^0x$/i.test(v)) return "0x0";
    return QTY.test(with0x(v)) ? with0x(v) : null;
  }

  /**
   * Says so when wallets disagree about an amount: MetaMask reads "10" as
   * hexadecimal (16), others as decimal (10).
   */
  function twoReadings(value, chainId) {
    if (typeof value !== "string" || !/^[0-9]+$/.test(value) || BigInt(value) === BigInt(`0x${value}`)) return "";
    const amount = (n) => `${formatUnits(n, 18, 4)} ${CHAIN_SYMBOL[chainId] || "of the network's currency"}`;
    return `This site wrote the amount in a way that wallets read differently: it is ${amount(BigInt(value))} in some and ${amount(BigInt(`0x${value}`))} in others. TxShield checked the larger amount.`;
  }

  /**
   * Converts eth_sendTransaction params (EIP-1193 / JSON-RPC shape) into a
   * TxShield analyze request. Returns { ok, request } or { ok: false, error }.
   * With a note, the user has to be asked whatever the check says.
   */
  function toApiRequest(tx, chainIdRaw) {
    if (!tx || typeof tx !== "object") return { ok: false, error: "missing transaction" };
    const chainId = parseChainId(chainIdRaw ?? tx.chainId);
    if (!chainId) return { ok: false, error: "unknown chain" };
    const sender = readAddress(tx.from);
    if (!sender) return { ok: false, error: "missing or invalid sender" };
    // persist:false: extension checks are never kept in server history (a
    // server with install tokens enforces this regardless).
    const req = { chainId, from: sender, simulate: true, persist: false };
    if (tx.to != null && tx.to !== "" && tx.to !== "0x") {
      req.to = readAddress(tx.to);
      if (!req.to) return { ok: false, error: "invalid recipient" };
    }
    // The same thing under two names. Some wallets only look at one of them.
    const [data, input] = [readData(tx.data), readData(tx.input)];
    if (data === null || input === null) return { ok: false, error: "invalid calldata" };
    if (data !== "0x" && input !== "0x" && data.toLowerCase() !== input.toLowerCase()) {
      return { ok: false, error: 'it carries two different instructions ("data" and "input"), and wallets differ in which one they follow. Honest sites send one' };
    }
    if (data !== "0x" || input !== "0x") req.data = data !== "0x" ? data : input;
    for (const [from, to] of [["value", "value"], ["gas", "gas"], ["gasLimit", "gas"]]) {
      if (tx[from] == null || tx[from] === "" || req[to] !== undefined) continue;
      req[to] = readNumber(tx[from]);
      if (req[to] === null) return { ok: false, error: `invalid ${from}` };
    }
    if (!req.to && !req.data) return { ok: false, error: "transaction has neither recipient nor data" };
    // An absurd fee is one way to take money. Of the old gas price, wallets
    // give the part that the network does not need to the block producer, so
    // it counts as a tip. Fees that cannot be read or cannot be right are left
    // to the wallet, which refuses them or uses its own.
    let [max, tip, price] = [tx.maxFeePerGas, tx.maxPriorityFeePerGas, tx.gasPrice].map(readNumber);
    if (!max && !tip) max = tip = price;
    if (max && tip && BigInt(tip) <= BigInt(max)) Object.assign(req, { maxFeePerGas: max, maxPriorityFeePerGas: tip });
    if (Array.isArray(tx.authorizationList) && tx.authorizationList.length > 0) {
      const list = toAuthorizations(tx.authorizationList);
      if (!list || !req.to) return { ok: false, error: "it would let another contract's code run as your account (EIP-7702), in a form that TxShield does not know. Only wallets themselves should ask for this" };
      req.authorizationList = list;
    }
    const note = twoReadings(tx.value, chainId);
    return { ok: true, request: req, ...(note && { note }) };
  }

  /** EIP-7702 authorizations, or null when one of them is not readable. */
  function toAuthorizations(list) {
    const out = [];
    for (const a of list) {
      const address = a && readAddress(a.address ?? a.contractAddress);
      const chainId = a && (typeof a.chainId === "number" ? String(a.chainId) : a.chainId);
      if (!address) return null;
      if (chainId != null && (typeof chainId !== "string" || !QTY.test(chainId))) return null;
      out.push({ address, ...(chainId != null && { chainId }) });
    }
    return out;
  }

  const SIGN_METHODS = new Set(["personal_sign", "eth_sign", "eth_signTypedData", "eth_signTypedData_v1", "eth_signTypedData_v3", "eth_signTypedData_v4"]);

  /** Text of a personal_sign message, which wallets receive as text or as 0x-hex. */
  function messageText(message) {
    const data = readData(message); // wallets also take hex without the 0x for hex
    if (data === null || data === "0x") return message;
    const bytes = data.slice(2).match(/../g).map((b) => parseInt(b, 16));
    try {
      return new TextDecoder().decode(new Uint8Array(bytes));
    } catch {
      return "";
    }
  }

  // Words of the sign-in messages that sites write themselves.
  const LOGIN = /\b(sign(ing)?[- ]?in|log(ging)?[- ]?in|welcome to|authenticat\w*|verify|prove|terms of (service|use))\b/i;

  /** Typed data that only one application's own site should ask for. */
  function belongsToOneSite(content) {
    let data = content;
    if (typeof data === "string") {
      try {
        data = JSON.parse(data);
      } catch {
        return false;
      }
    }
    const type = data && data.primaryType;
    if (type === "Order") return String((data.domain && data.domain.name) || "") === "Blur Exchange"; // its listings do not show the price
    return typeof type === "string" && (type === "ClobAuth" || type.startsWith("HyperliquidTransaction:"));
  }

  /**
   * Converts a wallet signing request into a TxShield signature request.
   * The site's address is only included where the check needs it: for sign-in
   * messages, and for messages that only one application's own site should ask
   * for. Otherwise the API never learns which site is asking.
   */
  function toSignatureRequest(method, params, chainIdRaw, account, origin) {
    if (!Array.isArray(params)) return { ok: false, error: "missing parameters" };
    const chainId = parseChainId(chainIdRaw);
    if (!chainId) return { ok: false, error: "unknown chain" };
    // Address and content come in either order: personal_sign and the first
    // eth_signTypedData put the content first, the others the address. Like
    // wallets, take whichever parameter is an address.
    const isAddr = (v) => typeof v === "string" && ADDRESS.test(v);
    const contentFirst = method === "personal_sign" || method === "eth_signTypedData_v1" || (method === "eth_signTypedData" && !isAddr(params[0]));
    let [content, from] = contentFirst ? [params[0], params[1]] : [params[1], params[0]];
    if (!isAddr(from) && isAddr(content)) [content, from] = [from, content];
    if (!isAddr(from)) from = account;
    if (!isAddr(from)) return { ok: false, error: "missing or invalid account" };
    const req = { chainId, from, method: method === "eth_signTypedData_v1" ? "eth_signTypedData" : method };
    if (method === "personal_sign" || method === "eth_sign") {
      if (typeof content !== "string") return { ok: false, error: "the message is not text" };
      req.message = content;
      if (origin && LOGIN.test(messageText(content).replace(/\s+/g, " "))) req.origin = origin;
      return { ok: true, request: req };
    }
    if (content == null || (typeof content !== "string" && typeof content !== "object")) return { ok: false, error: "the message to sign is missing" };
    req.typedData = content;
    if (origin && belongsToOneSite(content)) req.origin = origin;
    return { ok: true, request: req };
  }

  /** Networks that every wallet already knows. */
  const BUILT_IN = new Map([[1, "Ethereum"], [11155111, "Sepolia"]]);

  /**
   * A site can offer its own server for a network that the wallet already
   * knows. Whoever runs that server decides what the wallet shows. New
   * networks are the wallet's business.
   */
  function toNetworkCheck(net) {
    const name = BUILT_IN.get(parseChainId(net && net.chainId));
    const urls = net && Array.isArray(net.rpcUrls) ? net.rpcUrls : [];
    if (!name || urls.length === 0) return { ok: true, kind: "network", skip: true };
    let host = "another server";
    try {
      host = new URL(urls[0]).host || host;
    } catch {
      // keep the general wording
    }
    return {
      ok: false,
      kind: "network",
      error: `This site wants your wallet to use ${cleanText(host, 80)} for ${name} instead of its own server. Whoever runs that server can show you wrong balances and hide what a transaction does. Reject this unless you came here to change your connection.`,
    };
  }

  /** Converts wallet_sendCalls (EIP-5792) into an analyze request. */
  function toBatchRequest(batch, chainIdRaw, account) {
    if (!batch || typeof batch !== "object" || !Array.isArray(batch.calls) || batch.calls.length === 0) return { ok: false, error: "the batch has no calls" };
    const chainId = parseChainId(batch.chainId ?? chainIdRaw);
    if (!chainId) return { ok: false, error: "unknown chain" };
    const from = readAddress(batch.from ?? account);
    if (!from) return { ok: false, error: "missing or invalid sender" };
    const calls = [];
    let note = "";
    for (const [i, c] of batch.calls.entries()) {
      const n = `call ${i + 1}`;
      if (!c || typeof c !== "object") return { ok: false, error: `${n} is not readable` };
      if (c.to == null || c.to === "") return { ok: false, error: `${n} creates a contract, which cannot be checked inside a batch` };
      const one = toApiRequest({ from, to: c.to, value: c.value, data: c.data, input: c.input }, chainId);
      if (!one.ok) return { ok: false, error: `${n}: ${one.error}` };
      note ||= one.note || "";
      const { to, value, data } = one.request;
      calls.push({ to, ...(value !== undefined && { value }), ...(data !== undefined && { data }) });
    }
    return { ok: true, request: { chainId, from, simulate: true, persist: false, calls }, ...(note && { note }) };
  }

  /**
   * Turns any intercepted wallet request ({method, params, chainId, account})
   * into { ok, kind: "transaction"|"signature", request }, or
   * { ok: false, kind, error } when TxShield cannot check it.
   */
  function toCheck(msg, origin) {
    const { method, params, chainId, account } = msg || {};
    if (SIGN_METHODS.has(method)) return { kind: "signature", ...toSignatureRequest(method, params, chainId, account, origin) };
    if (method === "wallet_grantPermissions" || method === "wallet_requestExecutionPermissions") {
      return { ok: false, kind: "permission", error: "This site asks for a standing permission to act for your account. TxShield cannot check what it would do with it." };
    }
    const first = Array.isArray(params) ? params[0] : null;
    if (method === "wallet_addEthereumChain") return toNetworkCheck(first);
    if (method === "wallet_sendCalls") return { kind: "transaction", ...toBatchRequest(first, chainId, account) };
    if (method !== "eth_sendTransaction" && method !== "eth_signTransaction") return { ok: false, kind: "transaction", error: "unknown request" };
    const tx = first && typeof first === "object" ? { ...first, from: first.from || account } : null;
    return { kind: "transaction", ...toApiRequest(tx, (tx && tx.chainId) || chainId) };
  }

  const API_PATH = { transaction: "/api/v1/analyze", signature: "/api/v1/signatures/analyze" };

  /** Longest request that still fits in a link to the dashboard. */
  const MAX_LINK = 60000;

  /**
   * A dashboard link that repeats the check with every detail. The request is
   * in the part after "#", which browsers never send to a server.
   */
  function reportLink(dashboardUrl, kind, request) {
    const base = normalizeApiUrl(dashboardUrl);
    if (!base || !request) return "";
    const bytes = new TextEncoder().encode(JSON.stringify(request));
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    const data = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    return data.length > MAX_LINK ? "" : `${base}/scan#${kind === "signature" ? "sig" : "tx"}=${data}`;
  }

  const INSTALL_PREFIX = "txsi_";

  async function readBody(res) {
    try {
      return await res.json();
    } catch {
      return null; // non-JSON error page
    }
  }

  const TOO_MANY = Symbol("too many install tokens");
  const ASKED_TOO_OFTEN = "The server got too many requests from your network and asks you to wait. Try again in about 15 minutes.";

  /**
   * Returns the bearer credential: the user's API key if set, otherwise an
   * anonymous install token (fetched once from POST /api/v1/install and kept
   * on this device). Returns "" when the server has install tokens disabled,
   * and TOO_MANY when it gave this network enough of them for now.
   */
  // Servers that are being asked for a token right now. A page can send many
  // requests at once, and one token is enough for all of them.
  const asking = new Map();

  /** Forgets a token that the server refused, unless there is a newer one. */
  async function dropToken(tokens, refused) {
    if ((await tokens.get()) === refused) await tokens.set("");
  }

  async function credential(base, settings, tokens, doFetch, signal) {
    if (settings.apiKey) return settings.apiKey;
    if (!tokens) return "";
    const saved = await tokens.get();
    if (saved && saved.startsWith(INSTALL_PREFIX)) return saved;
    const newToken = async () => {
      const res = await doFetch(`${base}/api/v1/install`, { method: "POST", signal, credentials: "omit" });
      if (res.status === 429) return TOO_MANY;
      if (!res.ok) return ""; // disabled (422): try without
      const body = await readBody(res);
      const tok = body && typeof body.token === "string" && body.token.startsWith(INSTALL_PREFIX) ? body.token : "";
      if (tok) await tokens.set(tok);
      return tok;
    };
    if (!asking.has(base)) asking.set(base, newToken().finally(() => asking.delete(base)));
    return asking.get(base);
  }

  /**
   * Asks the server what it is and which networks it has. Never throws.
   * Resolves to {ok, info} or {ok: false, status}; status 0 means no answer,
   * and 429 that this network has to wait before it gets a token. Contacts
   * nobody before the user agreed.
   */
  async function serverInfo(settings, fetchImpl, tokens) {
    if (!settings.agreed) return { ok: false, status: 0 };
    const base = normalizeApiUrl(settings.apiUrl);
    if (!base) return { ok: false, status: 0 };
    const doFetch = fetchImpl || fetch;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      let bearer = "";
      const get = async () => {
        bearer = await credential(base, settings, tokens, doFetch, ctrl.signal);
        if (bearer === TOO_MANY) return { ok: false, status: 429 };
        return doFetch(`${base}/api/v1/info`, { headers: bearer ? { Authorization: `Bearer ${bearer}` } : {}, signal: ctrl.signal, credentials: "omit" });
      };
      let res = await get();
      if (res.status === 401 && !settings.apiKey && tokens) {
        await dropToken(tokens, bearer); // the server restarted with a new secret
        res = await get();
      }
      const info = res.ok ? await readBody(res) : null;
      return info && info.version ? { ok: true, info } : { ok: false, status: res.ok ? 0 : res.status };
    } catch {
      return { ok: false, status: 0 };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Sends a check to the API. Never throws. tokens ({get, set}, optional)
   * stores the anonymous install token used when no API key is configured.
   * kind is "transaction" (default) or "signature". Sends nothing before the
   * user agreed.
   */
  async function analyze(settings, request, fetchImpl, tokens, kind) {
    if (!settings.agreed) return { ok: false, error: NOT_AGREED };
    const path = API_PATH[kind || "transaction"];
    if (!path) return { ok: false, error: "Unknown kind of check." };
    const base = normalizeApiUrl(settings.apiUrl);
    if (!base) return { ok: false, error: "The TxShield API URL in the extension settings is not a valid http(s) URL." };
    const doFetch = fetchImpl || fetch;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), settings.timeoutMs || DEFAULTS.timeoutMs);
    const started = Date.now();
    try {
      let res;
      let body;
      for (let attempt = 0; attempt < 2; attempt++) {
        const bearer = await credential(base, settings, tokens, doFetch, ctrl.signal);
        if (bearer === TOO_MANY) return { ok: false, error: ASKED_TOO_OFTEN, status: 429 };
        const headers = { "Content-Type": "application/json" };
        if (bearer) headers.Authorization = `Bearer ${bearer}`;
        res = await doFetch(`${base}${path}`, { method: "POST", headers, body: JSON.stringify(request), signal: ctrl.signal, credentials: "omit" });
        body = await readBody(res);
        const expired = res.status === 401 && bearer.startsWith(INSTALL_PREFIX) && body && body.error && body.error.code === "invalid_install_token";
        if (!expired || !tokens) break;
        await dropToken(tokens, bearer); // server restarted with a new secret: get a fresh token once
      }
      if (!res.ok) {
        if (res.status === 404 && kind === "signature") return { ok: false, error: "This TxShield API is too old to check signatures.", status: 404 };
        const msg = body && body.error && typeof body.error.message === "string" ? body.error.message : `HTTP ${res.status}`;
        const fields = body && body.error && Array.isArray(body.error.fields) ? body.error.fields.map((f) => `${f.field}: ${f.message}`).join("; ") : "";
        return { ok: false, error: `TxShield API error: ${msg}${fields ? ` (${fields})` : ""}`, status: res.status };
      }
      if (!body || !body.risk || typeof body.risk.score !== "number") return { ok: false, error: "TxShield API returned an unexpected response." };
      return { ok: true, report: body, elapsedMs: Date.now() - started };
    } catch (e) {
      const aborted = e && e.name === "AbortError";
      return { ok: false, error: aborted ? "The TxShield server did not answer in time." : `Could not reach the TxShield server.${DEFAULTS.ownServer ? " Check its address in the extension settings." : " Try again in a minute."}` };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * What the server could not see, as a sentence, or "" when it saw enough for
   * a low score to mean something. A score only counts what was found, so a
   * drainer on a network the server is not connected to scores low.
   */
  function blindSpot(report) {
    const sig = report.signature;
    if (sig && report.transaction) {
      // The transaction a multisig signature approves.
      return blindSpot({ ...report.transaction, warnings: [...(report.transaction.warnings || []), ...(report.warnings || [])] });
    }
    const warnings = report.warnings || [];
    const chainId = sig ? sig.chainId : report.transaction && report.transaction.chainId;
    const noNetwork = warnings.some((w) => /^no RPC endpoint is configured/.test(w)) ? `The TxShield server is not connected to ${chainName(chainId)}, so it` : "";
    if (!sig) {
      const sim = report.simulation;
      if (sim && sim.status === "reverted") return ""; // it is known to fail
      const saw = sim && sim.status === "success" && !(sim.incompleteReasons || []).some((r) => /no call trace, logs, or asset transfers/.test(r));
      if (!saw) return `${noNetwork || "The transaction could not be simulated, so TxShield"} could not see what would leave the wallet.`;
    }
    const givesAway = (report.approvals || []).some((a) => !a.revocation && a.approved !== false) || (report.outgoing || []).length > 0;
    if (givesAway && warnings.some((w) => /contract facts unavailable|contract facts .*not checked|contract checks failed/.test(w))) {
      return `${noNetwork || "The addresses could not be looked up, so TxShield"} could not check who would get the tokens.`;
    }
    return "";
  }

  /** "warn" shows the full warning; "allow" lets the request through with a short notice. */
  function decide(report, threshold) {
    const t = Number.isFinite(threshold) ? threshold : DEFAULTS.threshold;
    const sim = report.simulation || (report.transaction && report.transaction.simulation);
    if (sim && sim.status === "reverted") return "warn";
    if (blindSpot(report)) return "warn"; // whatever the score or the threshold
    return report.risk.score >= t ? "warn" : "allow";
  }

  const UNCHECKED = "This request could not be fully checked.";

  // --- formatting -----------------------------------------------------------

  function formatUnits(value, decimals, maxFraction) {
    const s = String(value);
    if (!/^-?\d+$/.test(s)) return s;
    const neg = s.startsWith("-");
    const n = BigInt(neg ? s.slice(1) : s);
    const d = decimals === undefined ? 18 : decimals;
    const mf = maxFraction === undefined ? 6 : maxFraction;
    const base = 10n ** BigInt(d);
    const whole = n / base;
    const frac = (n % base).toString().padStart(d, "0").slice(0, mf).replace(/0+$/, "");
    if (whole === 0n && frac === "" && n !== 0n) return `${neg ? "-" : ""}<0.${"0".repeat(mf - 1)}1`;
    return `${neg ? "-" : ""}${whole.toLocaleString("en-US")}${frac ? "." + frac : ""}`;
  }

  function groupDigits(v) {
    return /^-?\d+$/.test(v) ? v.replace(/\B(?=(\d{3})+(?!\d))/g, ",") : v;
  }

  /** Strips control, format (bidi, zero-width) characters and caps length. */
  function cleanText(s, max) {
    if (typeof s !== "string") return "";
    const out = s.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "");
    const m = max || 200;
    return out.length > m ? out.slice(0, m) + "…" : out;
  }

  function shortHex(v) {
    return typeof v === "string" && v.length > 12 ? `${v.slice(0, 6)}…${v.slice(-4)}` : String(v || "");
  }

  function sameAddr(a, b) {
    return typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
  }

  /** One asset movement as text: { label: "1,000 TUSD", unverified: true }. */
  function describeAsset(asset, amount, chainId) {
    const abs = String(amount).replace(/^-/, "");
    if (asset.kind === "native") return { label: `${formatUnits(abs)} ${CHAIN_SYMBOL[chainId] || "native"}`, unverified: false };
    const symbol = cleanText(asset.symbol, 16);
    if (asset.kind === "erc721") {
      const id = asset.tokenId ? ` #${cleanText(String(asset.tokenId), 40)}` : "";
      const name = symbol ? `${symbol}${id}` : `NFT${id}`;
      return { label: abs === "1" || !abs ? name : `${groupDigits(abs)} × ${name}`, unverified: Boolean(symbol), address: asset.address };
    }
    if (asset.kind === "erc20" && Number.isInteger(asset.decimals) && asset.decimals >= 0 && asset.decimals <= 77) {
      return { label: `${formatUnits(abs, asset.decimals)} ${symbol || "tokens"}`, unverified: true, address: asset.address };
    }
    return { label: `${groupDigits(abs)} ${symbol || (asset.kind === "erc1155" ? "ERC-1155 units" : "token base units")}`, unverified: Boolean(symbol), address: asset.address };
  }

  function joinList(items) {
    if (items.length <= 1) return items.join("");
    return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
  }

  const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const CATEGORY_LABEL = { low: "Low observed risk", moderate: "Moderate risk", elevated: "Elevated risk", high: "High risk", critical: "Critical risk" };

  /**
   * Describes what the transaction does with its target, claiming only what
   * the report shows: a plain transfer goes "to" an address; a function call
   * "calls" it (flagged when the address has no code, TXS-INTERACT-005).
   * The report does not say whether a transfer recipient is a contract.
   */
  function targetLabel(report) {
    const tx = report.transaction || {};
    if (tx.batchSize) return `${tx.batchSize} calls in one batch`;
    if (!tx.to || tx.kind === "contract_creation") return "creates a contract";
    const target = named(tx.toName, tx.to);
    if (tx.kind === "native_transfer") return `to ${target}`;
    const noCode = (report.findings || []).some((f) => f.ruleId === "TXS-INTERACT-005");
    return noCode ? `calls ${target} (an address with no code)` : `calls ${target}`;
  }

  /** "Uniswap (0x66a9…A8Af)". Names come from the server's own short list, never from the page. */
  function named(name, address) {
    const n = cleanText(name, 40);
    return n ? `${n} (${shortHex(address)})` : shortHex(address);
  }

  // More base units than any real token has.
  const PRACTICALLY_UNLIMITED = 10n ** 38n;
  const digits = (v) => /^\d+$/.test(String(v));

  /** Token permissions given away, in words. symbolOf(token) may return "". */
  function describePermissions(approvals, symbolOf, mine) {
    const out = [];
    for (const a of approvals || []) {
      if (!mine(a) || a.revocation || a.approved === false) continue;
      const sym = symbolOf(a.token) || cleanText(a.symbol, 16);
      const readable = digits(a.amount) && Number.isInteger(a.decimals) && a.decimals >= 0 && a.decimals <= 77;
      // At least 90 % of what the wallet holds counts, like in the server's rule.
      const everything = digits(a.amount) && digits(a.balance) && BigInt(a.balance) > 0n && BigInt(a.amount) * 10n >= BigInt(a.balance) * 9n;
      const at = shortHex(a.token || a.contract);
      const token = sym ? `${sym}*` : `tokens at ${at}`;
      let what;
      if (a.approved === true) what = `every NFT you own in collection ${at}`;
      else if (a.tokenId) what = `NFT #${cleanText(String(a.tokenId), 40)} of ${at}`;
      else if (a.unlimited) what = `an unlimited amount of your ${token}`;
      else if (digits(a.amount) && BigInt(a.amount) >= PRACTICALLY_UNLIMITED) what = `a practically unlimited amount of your ${token}`;
      else if (!a.amount) what = `an amount TxShield could not read of your ${token}`;
      else if (readable) what = `up to ${formatUnits(a.amount, a.decimals)} ${sym ? token : `of your ${token}`}`;
      else what = `up to ${groupDigits(String(a.amount))} base units of your ${token}`;
      if (everything && what.startsWith("up to")) what += BigInt(a.amount) > BigInt(a.balance) ? ", more than you have" : ", which is all you have";
      const showsSymbol = Boolean(sym) && a.approved !== true && !a.tokenId; // the lines about NFTs name the collection by address
      out.push({ spender: named(a.spenderName, a.spender), what, unverified: showsSymbol, unlimited: Boolean(a.unlimited || a.approved === true), signed: Boolean(a.signed) });
    }
    return out;
  }

  /** The most serious findings, one line per distinct title. */
  function topReasons(list) {
    const findings = [...(list || [])].sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0));
    const reasons = [];
    for (const f of findings) {
      if (f.severity === "info") continue;
      const title = cleanText(f.title, 120);
      const seen = reasons.find((r) => r.title === title);
      if (seen) seen.count += 1;
      else reasons.push({ severity: f.severity, title, count: 1 });
    }
    return reasons.slice(0, 3);
  }

  /**
   * What gives someone a say over the account itself. It moves nothing now and
   * names no token, so neither the assets nor the permissions show it.
   */
  function accountControl(report) {
    const from = report.transaction && report.transaction.from;
    const fails = Boolean(report.simulation && report.simulation.status === "reverted");
    return (report.findings || []).filter((f) => {
      if (f.ruleId === "TXS-APPROVAL-011") return true; // even when the transaction fails
      if (fails) return false;
      return f.ruleId === "TXS-APPROVAL-009" || (f.ruleId === "TXS-PATTERN-004" && sameAddr((f.subjects || [])[0], from));
    });
  }

  /** A finding's title as the rest of a sentence that starts with "It". */
  function asClause(title) {
    const t = cleanText(title, 120);
    return t.charAt(0).toLowerCase() + t.slice(1);
  }

  const DISCLAIMER = "TxShield checks are heuristics and not exhaustive. A low score is not a guarantee of safety.";

  const SIGNATURE_LABEL = {
    token_permission: "token permission",
    token_transfer: "signed token transfer",
    marketplace_order: "marketplace order",
    safe_transaction: "multisig transaction",
    account_permission: "permission to act for your account",
    relayed_transaction: "transaction that someone sends for you",
    sign_in: "sign-in message",
    text: "text message",
    unknown_typed_data: "unrecognized message",
    opaque_data: "unreadable message",
  };

  /** What the warning shows for a signature request. */
  function signatureViewModel(report, settings, request) {
    const sig = report.signature || {};
    const cat = report.risk.category;
    const severe = cat === "high" || cat === "critical";
    // A multisig (Safe) transaction carries a full report of what the multisig
    // would do. Called "multisig" because "Safe transaction" reads as a promise.
    const inner = report.transaction ? viewModel(report.transaction, settings) : null;
    const asset = (a) => describeAsset(a.asset, a.amount || "", sig.chainId);
    const symbols = new Map();
    for (const a of [...(report.outgoing || []), ...(report.incoming || [])]) if (a.asset.address && a.asset.symbol) symbols.set(a.asset.address.toLowerCase(), cleanText(a.asset.symbol, 16));
    const permissions = inner
      ? inner.permissions
      : describePermissions(report.approvals, (t) => symbols.get(String(t || "").toLowerCase()) || "", (a) => a.ownerIsSender !== false);
    const sends = inner ? inner.sends : (report.outgoing || []).map(asset);
    const receives = inner ? inner.receives : (report.incoming || []).map(asset);
    const oneWay = sends.length > 0 && receives.length === 0;
    const unchecked = blindSpot(report);

    const control = accountControl(report).find((f) => SEV_RANK[f.severity] >= SEV_RANK.high);
    let headline;
    if (severe && permissions.length) {
      const p = permissions[0];
      headline = `Don't sign this. It lets ${p.spender} take ${p.what}${permissions.length > 1 ? `, plus ${permissions.length - 1} more permission(s)` : ""}, without another confirmation.`;
    } else if (severe && oneWay) {
      headline = `Don't sign this. It gives away ${joinList(sends.slice(0, 3).map((s) => s.label + (s.unverified ? "*" : "")))}${sends.length > 3 ? " and more" : ""}, and you get nothing back.`;
    } else if (severe && sig.kind === "sign_in") {
      headline = `Don't sign this. It would log someone in to ${cleanText((sig.signIn && sig.signIn.domain) || "another site", 80)}, which is not the site you are on.`;
    } else if (severe && control) {
      headline = `Don't sign this. It ${asClause(control.title)}.`;
    } else if (severe) {
      headline = "Don't sign this unless you are certain. TxShield found serious risks.";
    } else if (sig.kind === "opaque_data") {
      headline = "TxShield cannot read what this signature approves.";
    } else if (sig.kind === "unknown_typed_data") {
      headline = "TxShield does not recognize this message. Read it carefully before signing.";
    } else if (unchecked) {
      headline = UNCHECKED;
    } else if (cat === "low") {
      headline = "No significant risks detected by enabled checks.";
    } else {
      headline = "Review this carefully before signing.";
    }
    return {
      kind: "signature",
      score: report.risk.score,
      category: cat,
      categoryLabel: CATEGORY_LABEL[cat] || cat,
      confidence: report.risk.confidence,
      headline,
      unchecked,
      sendsTitle: inner ? "The multisig sends" : "You give",
      receivesTitle: inner ? "The multisig receives" : "You get",
      sends,
      receives,
      receivesNothing: oneWay,
      permissions: permissions.slice(0, 4),
      recipients: inner ? inner.recipients : [...new Set((report.outgoing || []).map((a) => a.to).filter(Boolean).map(shortHex))].slice(0, 3),
      reasons: topReasons(report.findings),
      recommendation: cleanText((report.recommendations || [])[0] || "", 240),
      // Signatures are read, not simulated; only a Safe transaction is.
      simulated: inner ? inner.simulated : true,
      notSimulatedReason: inner ? inner.notSimulatedReason : "",
      anyUnverified: sends.concat(receives, permissions).some((s) => s.unverified),
      chainName: chainName(sig.chainId),
      targetLabel: SIGNATURE_LABEL[sig.kind] || "signature request",
      // The lists already say it when assets or permissions are involved.
      description: permissions.length || sends.length ? "" : cleanText(sig.description, 400),
      reportUrl: reportLink(settings && settings.dashboardUrl, "signature", request),
      disclaimer: DISCLAIMER,
    };
  }

  /** How much the check found, without ever sounding like an all-clear. */
  function judgement(report) {
    const { score, category } = report.risk;
    if (category === "low") return `Risk score ${score} of 100. TxShield does not catch everything, so compare this with your wallet.`;
    const why = topReasons(report.findings)[0];
    return `${CATEGORY_LABEL[category] || category} (${score} of 100), below your warning level${why ? `: ${why.title}` : ""}. Look closely before you confirm.`;
  }

  /**
   * The short notice for a request that needs no warning: what leaves the
   * wallet and who gets it, then how much the check found.
   */
  function notice(report, settings) {
    const sig = report.signature;
    if (sig && sig.kind === "unknown_typed_data") return "TxShield does not recognize this message, so it cannot say what signing it approves. Read it carefully in your wallet.";
    const vm = sig ? signatureViewModel(report, settings) : viewModel(report, settings);
    const list = (items) => joinList(items.slice(0, 3).map((a) => a.label + (a.unverified ? "*" : ""))) + (items.length > 3 ? " and more" : "");
    const says = [];
    const tx = report.transaction || {};
    if (sig && sig.kind === "sign_in") says.push(`This signs you in to ${cleanText((sig.signIn && sig.signIn.domain) || "a site", 80)}.`);
    else if (sig && report.transaction) says.push(`You approve a transaction of your multisig${vm.sends.length ? `, which sends ${list(vm.sends)}` : ""}.`);
    else if (vm.sends.length && vm.receives.length) says.push(`You ${sig ? "give" : "send"} ${list(vm.sends)} and get ${list(vm.receives)}.`);
    else if (vm.sends.length) {
      // A well-known application is a better answer than the contract behind it.
      const to = !sig && tx.toName ? cleanText(tx.toName, 40) : joinList(vm.recipients);
      says.push(`You ${sig ? "give" : "send"} ${list(vm.sends)}${to ? ` to ${to}` : ""}.`);
      const oneWay = (report.findings || []).find((f) => f.ruleId === "TXS-VALUE-003");
      // Low: a well-known bridge or lending application, where that is normal.
      if (oneWay) says.push(`Nothing comes back in this transaction.${oneWay.severity === "low" ? ` ${cleanText(oneWay.mitigation, 160)}` : ""}`);
    } else if (vm.receives.length) says.push(`You get ${list(vm.receives)}.`);
    if (vm.permissions.length) {
      const p = vm.permissions[0];
      says.push(`You let ${p.spender} take ${p.what}${vm.permissions.length > 1 ? `, plus ${vm.permissions.length - 1} more permission(s)` : ""}.`);
    }
    for (const f of accountControl(report).slice(0, 2)) says.push(cleanText(f.description, 400).replace(/0x[0-9a-fA-F]{40}/g, shortHex));
    const taken = (report.approvals || []).find((a) => a.revocation && a.ownerIsSender !== false);
    if (!says.length) {
      if (taken) says.push(`You take back the permission of ${named(taken.spenderName, taken.spender)} to use your ${cleanText(taken.symbol, 16) || "tokens"}.`);
      else if (sig) says.push(`This is a ${SIGNATURE_LABEL[sig.kind] || "signature request"}.`);
      else if (tx.kind === "contract_call" && !tx.method) says.push("Nothing leaves your wallet now, but TxShield does not know the function that is called, so it cannot say what it allows.");
      else says.push("Nothing leaves your wallet except the network fee.");
    }
    says.push(judgement(report));
    if (vm.sends.concat(vm.receives, vm.permissions).some((x) => x.unverified)) says.push("A name with * comes from the token itself and can be fake.");
    return says.join(" ");
  }

  /**
   * What the warning shows, derived only from the report. Plain language for
   * people who will never read calldata. Never says "safe".
   */
  function viewModel(report, settings, request) {
    const tx = report.transaction || {};
    const chainId = tx.chainId;
    const sender = tx.from;
    const sim = report.simulation;
    const simRan = Boolean(sim && (sim.status === "success" || sim.status === "reverted"));
    const changes = (report.balanceChanges || (sim && sim.balanceChanges) || []).filter((b) => !sender || sameAddr(b.owner, sender) || b.owner === "[redacted-sender]");
    const transfers = (sim && sim.assetTransfers) || [];

    // NFT balance changes carry no token IDs; take them from the transfers.
    const nftIds = (address, outgoing) =>
      transfers
        .filter((t) => t.asset.kind === "erc721" && sameAddr(t.asset.address, address) && (outgoing ? sameAddr(t.from, sender) : sameAddr(t.to, sender)))
        .map((t) => t.asset.tokenId)
        .filter(Boolean);

    const sends = [];
    const receives = [];
    for (const b of changes) {
      const out = String(b.delta).startsWith("-");
      const list = out ? sends : receives;
      if (b.asset.kind === "erc721") {
        const ids = nftIds(b.asset.address, out);
        if (ids.length) {
          for (const id of ids.slice(0, 5)) list.push(describeAsset({ ...b.asset, tokenId: id }, "1", chainId));
          continue;
        }
      }
      const whole = out && String(b.after) === "0" && b.asset.kind !== "native";
      // Less than 0.0001 ETH is not worth naming before the real danger.
      const dust = b.asset.kind === "native" && String(b.delta).replace("-", "").length <= 14;
      list.push({ ...describeAsset(b.asset, b.delta, chainId), entireBalance: whole, ...(dust && { dust }) });
    }

    // Every distinct address the sender's assets move to.
    const recipients = [];
    for (const t of transfers) {
      if (sameAddr(t.from, sender) && !sameAddr(t.to, sender) && !recipients.some((r) => sameAddr(r, t.to))) recipients.push(t.to);
    }

    // Token permissions the sender grants (approvals, operator approvals, permits).
    const symbolOf = (token) => {
      const hit = changes.concat(transfers.map((t) => ({ asset: t.asset }))).find((c) => sameAddr(c.asset.address, token) && c.asset.symbol);
      return hit ? cleanText(hit.asset.symbol, 16) : "";
    };
    const permissions = describePermissions(report.approvals, symbolOf, (a) => a.ownerIsSender);

    const cat = report.risk.category;
    const unchecked = blindSpot(report);
    const fails = Boolean(sim && sim.status === "reverted");
    const control = accountControl(report).find((f) => SEV_RANK[f.severity] >= SEV_RANK.high);
    const handOver = (report.findings || []).find((f) => f.ruleId === "TXS-APPROVAL-011" && SEV_RANK[f.severity] >= SEV_RANK.high);
    const lost = sends.filter((s) => !s.dust);
    let headline;
    if (handOver) {
      // Takes effect even when the transaction that carries it fails (EIP-7702).
      headline = `Don't sign this. It puts your whole account under the control of ${shortHex(cleanText((handOver.subjects || [])[0], 60)) || "a contract"}${fails ? ", even though the transaction itself would fail" : ""}.`;
    } else if (fails) {
      headline = "This transaction would fail. It reverts in simulation, and you would still pay gas.";
    } else if ((cat === "high" || cat === "critical") && lost.length && !receives.length) {
      headline = `Don't sign this. It sends ${joinList(lost.slice(0, 3).map((s) => s.label + (s.unverified ? "*" : "")))}${lost.length > 3 ? " and more" : ""} out of your wallet, and you receive nothing.${permissions.length ? ` It also lets ${permissions[0].spender} spend ${permissions[0].what}.` : ""}`;
    } else if ((cat === "high" || cat === "critical") && permissions.length) {
      const p = permissions[0];
      headline = `Don't sign this. It lets ${p.spender} spend ${p.what}${permissions.length > 1 ? `, plus ${permissions.length - 1} more permission(s)` : ""}.`;
    } else if ((cat === "high" || cat === "critical") && control) {
      headline = `Don't sign this. It ${asClause(control.title)}.`;
    } else if (cat === "high" || cat === "critical") {
      headline = "Don't sign this unless you are certain. TxShield found serious risks.";
    } else if (unchecked) {
      headline = UNCHECKED;
    } else if (cat === "low") {
      headline = "No significant risks detected by enabled checks.";
    } else {
      headline = "Review this carefully before signing.";
    }

    return {
      kind: "transaction",
      score: report.risk.score,
      category: cat,
      categoryLabel: CATEGORY_LABEL[cat] || cat,
      confidence: report.risk.confidence,
      headline,
      unchecked,
      sends,
      receives,
      receivesNothing: simRan && sends.length > 0 && receives.length === 0,
      permissions: permissions.slice(0, 4),
      recipients: recipients.slice(0, 3).map(shortHex),
      reasons: topReasons(report.findings),
      recommendation: cleanText((report.recommendations || [])[0] || "", 240),
      simulated: simRan,
      notSimulatedReason: simRan ? "" : cleanText((sim && sim.incompleteReasons && sim.incompleteReasons[0]) || "This transaction was not simulated, so wallet changes are unknown.", 200),
      anyUnverified: sends.concat(receives, permissions).some((s) => s.unverified),
      chainName: chainName(chainId),
      target: shortHex(tx.to || ""),
      targetLabel: targetLabel(report),
      reportUrl: reportLink(settings && settings.dashboardUrl, "transaction", request),
      disclaimer: DISCLAIMER,
    };
  }

  return { DEFAULTS, CONSENT, NOT_AGREED, STORED, settingsFrom, ASKED_TOO_OFTEN, normalizeApiUrl, parseChainId, toApiRequest, toSignatureRequest, toBatchRequest, toCheck, reportLink, analyze, serverInfo, chainName, blindSpot, decide, viewModel, signatureViewModel, notice, targetLabel, formatUnits, cleanText, shortHex, describeAsset };
});
