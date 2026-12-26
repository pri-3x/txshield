/* Demo dApp + mock wallet (local Anvil only). */
(function () {
  "use strict";
  // ?rpc=http://127.0.0.1:<port> for a chain on another port. Local only.
  const asked = new URLSearchParams(location.search).get("rpc") || "";
  const RPC = /^http:\/\/127\.0\.0\.1:\d+$/.test(asked) ? asked : "http://127.0.0.1:8545";
  const ACCOUNT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"; // Anvil test account #1
  const DRAINER = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9";
  const TUSD = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0";
  const FRIEND = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
  const log = (m) => {
    const el = document.getElementById("log");
    el.textContent = `${new Date().toLocaleTimeString()}  ${m}\n` + el.textContent;
  };

  if (!window.ethereum) {
    // Minimal EIP-1193 mock wallet. Assigned like a real wallet would, so the
    // TxShield interceptor wraps it the same way.
    let id = 0;
    window.ethereum = {
      isMockWallet: true,
      async request({ method, params }) {
        if (method === "eth_requestAccounts" || method === "eth_accounts") return [ACCOUNT];
        if (/^(personal_sign|eth_sign|eth_signTypedData)/.test(method)) {
          log(`mock wallet: ${method} approved (no real signature is made)`);
          return "0x" + "11".repeat(65);
        }
        if (method === "wallet_sendCalls") {
          log(`mock wallet: batch of ${params[0].calls.length} calls approved (not sent)`);
          return { id: "0x1" };
        }
        if (method === "wallet_addEthereumChain" || params?.[0]?.authorizationList) {
          log(`mock wallet: ${method} approved (nothing is changed)`);
          return method === "eth_sendTransaction" ? "0x" + "22".repeat(32) : null;
        }
        const res = await fetch(RPC, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params: params || [] }) });
        const body = await res.json();
        if (body.error) {
          const e = new Error(body.error.message);
          e.code = body.error.code;
          throw e;
        }
        if (method === "eth_sendTransaction") log("mock wallet: transaction sent to the local chain");
        return body.result;
      },
      on() {},
      removeListener() {},
    };
    log("No wallet extension found: using the mock wallet (local Anvil).");
  }

  async function send(label, tx) {
    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      log(`${label}: requesting signature…`);
      const hash = await window.ethereum.request({ method: "eth_sendTransaction", params: [{ from, ...tx }] });
      log(`${label}: sent, hash ${hash}`);
    } catch (e) {
      log(`${label}: rejected (code ${e.code}): ${e.message}`);
    }
  }

  async function ask(label, method, makeParams) {
    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      log(`${label}: requesting…`);
      await window.ethereum.request({ method, params: makeParams(from) });
      log(`${label}: approved`);
    } catch (e) {
      log(`${label}: rejected (code ${e.code}): ${e.message}`);
    }
  }

  const DEAD = "0x000000000000000000000000000000000000dEaD";
  const UINT256_MAX = (2n ** 256n - 1n).toString();
  const permit = (from) => ({
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }],
      Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }],
    },
    primaryType: "Permit",
    domain: { name: "Test USD", version: "1", chainId: 31337, verifyingContract: TUSD },
    message: { owner: from, spender: DEAD, value: UINT256_MAX, nonce: 0, deadline: "1999999999" },
  });
  const signIn = (from, host) => {
    const text = `${host} wants you to sign in with your Ethereum account:\n${from}\n\nWelcome back.\n\nURI: http://${host}\nVersion: 1\nChain ID: 31337\nNonce: 8f3k2l1m\nIssued At: 2026-12-22T10:00:00Z`;
    return "0x" + Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, "0")).join("");
  };
  const APPROVE_DEAD = "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
  const on = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", fn);
  };
  on("permit", () => ask("Permit", "eth_signTypedData_v4", (from) => [from, JSON.stringify(permit(from))]));
  on("login", () => ask("Sign in", "personal_sign", (from) => [signIn(from, location.host), from]));
  on("fakelogin", () => ask("Sign in", "personal_sign", (from) => [signIn(from, "app.example.org"), from]));
  on("batch", () =>
    ask("Batch", "wallet_sendCalls", (from) => [{ version: "2.0.0", chainId: "0x7a69", from, atomicRequired: true, calls: [{ to: FRIEND, value: "0x2386f26fc10000" }, { to: TUSD, data: APPROVE_DEAD }] }]),
  );

  on("delegate", () => ask("Upgrade", "eth_sendTransaction", (from) => [{ from, to: from, value: "0x0", data: "0x", authorizationList: [{ chainId: "0x7a69", address: DRAINER }] }]));
  on("network", () => ask("Connection", "wallet_addEthereumChain", () => [{ chainId: "0x1", chainName: "Ethereum", rpcUrls: ["https://rpc.example.org"], nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 } }]));

  document.getElementById("claim").addEventListener("click", () => send("Claim", { to: DRAINER, value: "0x2386f26fc10000", data: "0x4e71d92d" }));
  document.getElementById("send").addEventListener("click", () => send("Send", { to: FRIEND, value: "0x2386f26fc10000" }));
  document.getElementById("approve").addEventListener("click", () =>
    send("Approve", { to: TUSD, value: "0x0", data: APPROVE_DEAD }),
  );
})();
