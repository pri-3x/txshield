import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const require = createRequire(import.meta.url);
const lib = require("../src/lib.js");
// Fixtures are real /api/v1/analyze responses from the local Anvil demo chain.
const drainer = JSON.parse(readFileSync(new URL("./fixtures/drainer-report.json", import.meta.url)));
const send = JSON.parse(readFileSync(new URL("./fixtures/send-report.json", import.meta.url)));
const approve = JSON.parse(readFileSync(new URL("./fixtures/approve-report.json", import.meta.url)));
const batch = JSON.parse(readFileSync(new URL("./fixtures/batch-report.json", import.meta.url)));
// ... and real /api/v1/signatures/analyze responses.
const permit = JSON.parse(readFileSync(new URL("./fixtures/permit-report.json", import.meta.url)));
const signIn = JSON.parse(readFileSync(new URL("./fixtures/sign-in-report.json", import.meta.url)));
const wrongSite = JSON.parse(readFileSync(new URL("./fixtures/wrong-site-report.json", import.meta.url)));

const FROM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

describe("toApiRequest", () => {
  it("maps wallet params to an analyze request", () => {
    const r = lib.toApiRequest({ from: FROM, to: drainer.transaction.to, value: "0x2386f26fc10000", data: "0x4e71d92d", gas: "0x5208" }, "0x7a69");
    expect(r).toEqual({ ok: true, request: { chainId: 31337, from: FROM, to: drainer.transaction.to, value: "0x2386f26fc10000", data: "0x4e71d92d", gas: "0x5208", simulate: true, persist: false } });
  });

  it("accepts input/gasLimit aliases and contract creation", () => {
    const r = lib.toApiRequest({ from: FROM, input: "0x6080", gasLimit: 100000 }, 1);
    expect(r.ok && r.request).toMatchObject({ chainId: 1, data: "0x6080", gas: "100000" });
    expect(r.request.to).toBeUndefined();
  });

  it.each([
    [{ to: FROM }, "0x1", "missing or invalid sender"],
    [{ from: "0x123", to: FROM }, "0x1", "missing or invalid sender"],
    [{ from: FROM, to: "nope" }, "0x1", "invalid recipient"],
    [{ from: FROM, to: FROM, data: "0xzz" }, "0x1", "invalid calldata"],
    [{ from: FROM, to: FROM, value: "-1" }, "0x1", "invalid value"],
    [{ from: FROM, to: FROM }, undefined, "unknown chain"],
    [{ from: FROM }, "0x1", "transaction has neither recipient nor data"],
  ])("rejects %j", (tx, chain, error) => {
    expect(lib.toApiRequest(tx, chain)).toEqual({ ok: false, error });
  });
});

// Wallets repair what a site writes before they sign it. What is checked has to
// be what the wallet makes of it, so these follow MetaMask's own code
// (core: transaction-controller/src/utils/utils.ts and byte-utils' add0x).
describe("requests that are written oddly", () => {
  const TO = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
  const APPROVE = `095ea7b3${"e50a2dbc466d01a34c3e8b7e8e45fce4f7da39e6".padStart(64, "0")}${"f".repeat(64)}`;
  const read = (tx, chain = "0x1") => lib.toApiRequest({ from: FROM, to: TO, ...tx }, chain);

  it.each([
    ["a digit left out", { data: `0x${APPROVE.slice(1)}` }, { data: `0x${APPROVE}` }],
    ["one digit", { data: "0x1" }, { data: "0x01" }],
    ["data without 0x", { data: APPROVE }, { data: `0x${APPROVE}` }],
    ["data without 0x, a digit left out", { data: APPROVE.slice(1) }, { data: `0x${APPROVE}` }],
    ["data with 0X", { data: `0X${APPROVE}` }, { data: `0x${APPROVE}` }],
    ["data under its other name", { data: "0x", input: `0x${APPROVE}` }, { data: `0x${APPROVE}` }],
    ["the same data twice", { data: `0x${APPROVE}`, input: `0x${APPROVE.toUpperCase()}` }, { data: `0x${APPROVE}` }],
    ["amount without 0x", { value: "ffffffffffffff" }, { value: "0xffffffffffffff" }],
    ["amount with 0X", { value: "0XFF" }, { value: "0xFF" }],
    ["amount as a number", { value: 255 }, { value: "255" }],
    ["an empty amount", { value: "0x" }, { value: "0x0" }],
    ["gas without 0x", { gas: "5208" }, { gas: "0x5208" }],
    ["recipient without 0x", { to: TO.slice(2) }, { to: TO }],
    ["recipient with 0X", { to: `0X${TO.slice(2)}` }, { to: TO }],
    ["sender without 0x", { from: FROM.slice(2) }, { from: FROM }],
    ["the old gas price", { gasPrice: "0x10" }, { maxFeePerGas: "0x10", maxPriorityFeePerGas: "0x10" }],
    ["fees without 0x", { maxFeePerGas: "ff", maxPriorityFeePerGas: "a" }, { maxFeePerGas: "0xff", maxPriorityFeePerGas: "0xa" }],
  ])("reads %s like the wallet", (_, tx, want) => {
    const r = read(tx);
    expect(r).toMatchObject({ ok: true, request: want });
    expect(r).not.toHaveProperty("note");
  });

  it("creates a contract when the recipient is empty", () => {
    for (const to of ["0x", "", null, undefined]) expect(read({ to, data: "0x6080" }).request).not.toHaveProperty("to");
    expect(read({ to: "0x" })).toEqual({ ok: false, error: "transaction has neither recipient nor data" });
  });

  it("checks the larger amount and says so when wallets read it differently", () => {
    const r = read({ value: "1000000000000000000" });
    expect(r.request.value).toBe("0x1000000000000000000");
    expect(r.note).toBe("This site wrote the amount in a way that wallets read differently: it is 1 ETH in some and 4,722.3664 ETH in others. TxShield checked the larger amount.");
    expect(read({ value: "10" }, "0x38").note).toContain("BNB");
    expect(read({ value: "10" }, "0x1234").note).toContain("of the network's currency");
    for (const value of ["0", "7", "007", 10, "0x10", "ab", undefined]) expect(read({ value })).not.toHaveProperty("note");
    const batch = lib.toCheck({ method: "wallet_sendCalls", params: [{ calls: [{ to: TO }, { to: TO, value: "10" }] }], chainId: "0x1", account: FROM });
    expect(batch.note).toContain("wallets read differently");
    expect(batch.request.calls[1].value).toBe("0x10");
  });

  it("does not pick one of two different instructions", () => {
    expect(read({ data: "0x", input: "0x1234" }).ok).toBe(true);
    expect(read({ data: "0xd0e30db0", input: `0x${APPROVE}` })).toMatchObject({ ok: false, error: expect.stringContaining("two different instructions") });
    const batch = lib.toCheck({ method: "wallet_sendCalls", params: [{ calls: [{ to: TO, data: "0xd0e30db0", input: "0x1234" }] }], chainId: "0x1", account: FROM });
    expect(batch).toMatchObject({ ok: false, error: expect.stringContaining("call 1: it carries two different instructions") });
  });

  it.each([
    [{ data: "hello" }, "invalid calldata"],
    [{ data: "0x 12" }, "invalid calldata"],
    [{ data: ["0x12"] }, "invalid calldata"],
    [{ input: 5 }, "invalid calldata"],
    [{ value: "invalid" }, "invalid value"],
    [{ value: "1.5" }, "invalid value"],
    [{ value: "-0x1" }, "invalid value"],
    [{ value: " 1" }, "invalid value"],
    [{ value: 1.5 }, "invalid value"],
    [{ value: -1 }, "invalid value"],
    [{ value: 1e21 }, "invalid value"],
    [{ value: {} }, "invalid value"],
    [{ gas: "invalid" }, "invalid gas"],
    [{ gasLimit: "lots" }, "invalid gasLimit"],
    [{ to: "invalid" }, "invalid recipient"],
    [{ to: "vitalik.eth" }, "invalid recipient"],
    [{ to: `${TO}00` }, "invalid recipient"],
    [{ to: 5 }, "invalid recipient"],
    [{ from: "vitalik.eth" }, "missing or invalid sender"],
  ])("stops at %j", (tx, error) => {
    expect(read(tx)).toEqual({ ok: false, error });
  });

  it("takes only whole numbers for the network", () => {
    expect([1, "1", "0x1", "0xaa36a7"].map(lib.parseChainId)).toEqual([1, 1, 1, 11155111]);
    expect([0, -1, 1.5, "0x", "1abc", "0x1zz", "", " 1", null, {}, "0xffffffffffffffffff"].map(lib.parseChainId)).toEqual(Array(11).fill(null));
  });

  it("reads what MetaMask reads, or stops, for 20,000 mangled requests", () => {
    // MetaMask's own rules, in its words.
    const add0x = (h) => (h.startsWith("0x") ? h : h.startsWith("0X") ? `0x${h.substring(2)}` : `0x${h}`);
    const padHexToEvenLength = (h) => {
      const prefix = h.toLowerCase().startsWith("0x") ? h.slice(0, 2) : "";
      const data = prefix ? h.slice(2) : h;
      return prefix + (data.length % 2 === 0 ? data : `0${data}`);
    };
    let seed = 20261227;
    const rand = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    const digits = (n) => Array.from({ length: n }, () => "0123456789abcdefABCDEF"[rand(22)]).join("");
    const mangle = (d) => {
      const s = [`0x${d}`, d, `0X${d}`][rand(3)];
      if (rand(12) > 0) return s;
      const at = rand(s.length + 1);
      return s.slice(0, at) + ["", "x", " ", "-", ".", "g", "0x", "\n"][rand(8)] + s.slice(at + rand(2));
    };
    let agreed = 0;
    for (let i = 0; i < 20000; i++) {
      const tx = { from: FROM, to: mangle(digits(40)), value: mangle(digits(1 + rand(20))), data: mangle(digits(rand(140))) };
      const r = lib.toApiRequest(tx, "0x1");
      if (!r.ok) continue;
      agreed++;
      const says = JSON.stringify(tx);
      expect(BigInt(r.request.value), says).toBe(BigInt(add0x(tx.value) === "0x" ? 0 : add0x(tx.value)));
      expect(r.request.to, says).toBe(add0x(tx.to));
      expect(r.request.data ?? "0x", says).toBe(add0x(padHexToEvenLength(tx.data)));
    }
    expect(agreed).toBeGreaterThan(14000); // most are readable, so most were compared
  });
});

describe("normalizeApiUrl", () => {
  it("accepts http(s) and rejects other schemes or embedded credentials", () => {
    expect(lib.normalizeApiUrl("https://api.example.org/")).toBe("https://api.example.org");
    expect(lib.normalizeApiUrl("http://127.0.0.1:18080")).toBe("http://127.0.0.1:18080");
    expect(lib.normalizeApiUrl("javascript:alert(1)")).toBeNull();
    expect(lib.normalizeApiUrl("ftp://x")).toBeNull();
    expect(lib.normalizeApiUrl("https://user:pw@x.org")).toBeNull();
  });
});

describe("decide", () => {
  it("warns at or above the threshold and on reverts", () => {
    expect(lib.decide(drainer, 20)).toBe("warn");
    expect(lib.decide(send, 20)).toBe("allow");
    expect(lib.decide({ ...send, simulation: { ...send.simulation, status: "reverted" } }, 20)).toBe("warn");
  });
});

describe("requests the server could not fully check", () => {
  const offline = ["no RPC endpoint is configured for this chain: offline analysis only (no contract checks, no simulation)", "contract facts (code presence, proxies, token standards) were not checked: no chain access configured"];
  const unseen = (over = {}) => ({ ...send, transaction: { ...send.transaction, chainId: 1 }, simulation: { status: "not_run", incompleteReasons: ["no simulation backend configured"] }, balanceChanges: [], warnings: offline, ...over });

  it("stops a transaction that was not simulated, whatever the score and the threshold", () => {
    expect(send.risk.score).toBeLessThan(20);
    expect(lib.decide(unseen(), 20)).toBe("warn");
    expect(lib.decide(unseen(), 80)).toBe("warn");
    const vm = lib.viewModel(unseen(), {});
    expect(vm.headline).toBe("This request could not be fully checked.");
    expect(vm.unchecked).toBe("The TxShield server is not connected to Ethereum, so it could not see what would leave the wallet.");
  });

  it("stops when the simulation failed, is missing, or could not see transfers", () => {
    for (const simulation of [undefined, { status: "error", incompleteReasons: ["simulation backend failed"] }, { status: "success", incompleteReasons: ["provider does not support debug_traceCall: no call trace, logs, or asset transfers"] }]) {
      const r = { ...send, simulation, warnings: [] };
      expect(lib.decide(r, 20)).toBe("warn");
      expect(lib.viewModel(r, {}).unchecked).toBe("The transaction could not be simulated, so TxShield could not see what would leave the wallet.");
    }
  });

  it("does not stop a simulation that is only missing its call trace", () => {
    const r = { ...send, simulation: { ...send.simulation, incompleteReasons: ["no call trace (eth_simulateV1): trace-based checks did not run"] } };
    expect(lib.blindSpot(r)).toBe("");
    expect(lib.decide(r, 20)).toBe("allow");
  });

  it("keeps the stronger headline of a risky or failing transaction", () => {
    expect(lib.viewModel({ ...approve, simulation: undefined, warnings: offline }, {}).headline).toMatch(/^Don't sign this\. It lets/);
    expect(lib.viewModel({ ...send, simulation: { status: "reverted" } }, {}).headline).toMatch(/would fail/);
    // Handing over the account works even when the transaction fails.
    const handOver = (severity) => ({ ...send, simulation: { status: "reverted" }, findings: [{ ruleId: "TXS-APPROVAL-011", severity, title: "x", subjects: ["0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"] }] });
    expect(lib.viewModel(handOver("high"), {}).headline).toBe("Don't sign this. It puts your whole account under the control of 0xCf7E…0Fc9, even though the transaction itself would fail.");
    expect(lib.viewModel(handOver("low"), {}).headline).toMatch(/^This transaction would fail/);
  });

  it("stops a signed permission when nobody could look at who gets it", () => {
    const low = { ...permit, risk: { ...permit.risk, score: 11, category: "low" } };
    const r = { ...low, signature: { ...low.signature, chainId: 1 }, warnings: offline };
    expect(lib.decide(low, 20)).toBe("allow");
    expect(lib.decide(r, 20)).toBe("warn");
    expect(lib.signatureViewModel(r, {})).toMatchObject({
      headline: "This request could not be fully checked.",
      unchecked: "The TxShield server is not connected to Ethereum, so it could not check who would get the tokens.",
    });
    expect(lib.decide({ ...r, warnings: ["contract facts unavailable for 1 address(es); rules that need them were skipped"] }, 20)).toBe("warn");
  });

  it("lets a cancelled permission and a sign-in through: they give nothing away", () => {
    const revoke = { ...permit, risk: { ...permit.risk, score: 0, category: "low" }, approvals: permit.approvals.map((a) => ({ ...a, revocation: true })), warnings: offline };
    expect(lib.decide(revoke, 20)).toBe("allow");
    expect(lib.decide({ ...signIn, warnings: offline }, 20)).toBe("allow");
  });

  it("looks at the transaction a multisig signature approves", () => {
    const r = { ...permit, risk: { ...permit.risk, score: 4, category: "low" }, signature: { ...permit.signature, kind: "safe_transaction" }, approvals: [], warnings: offline, transaction: unseen({ warnings: [] }) };
    expect(lib.decide(r, 20)).toBe("warn");
    expect(lib.signatureViewModel(r, {}).unchecked).toMatch(/^The TxShield server is not connected to Ethereum/);
    expect(lib.decide({ ...r, transaction: send, warnings: [] }, 20)).toBe("allow");
  });
});

describe("viewModel", () => {
  it("explains a drainer in plain language", () => {
    const request = { chainId: 31337, from: FROM, to: drainer.transaction.to, data: "0x4e71d92d" };
    const vm = lib.viewModel(drainer, { dashboardUrl: "http://localhost:3000/" }, request);
    expect(vm.category).toBe("critical");
    expect(vm.headline).toBe("Don't sign this. It sends 0.01 ETH, 1,000 TUSD* and NFT #1 out of your wallet, and you receive nothing.");
    expect(vm.sends.map((s) => s.label)).toEqual(["0.01 ETH", "1,000 TUSD", "NFT #1"]);
    expect(vm.sends[1]).toMatchObject({ unverified: true, entireBalance: true });
    expect(vm.receivesNothing).toBe(true);
    expect(vm.recipients).toContain("0x3C44…93BC");
    expect(vm.reasons).toHaveLength(3);
    expect(vm.reasons[0]).toEqual({ severity: "high", title: "Unexpected asset leaves the wallet", count: 2 }); // one line per reason
    expect(new Set(vm.reasons.map((r) => r.title)).size).toBe(3);
    // Nothing is stored on the server, so the link carries the request itself.
    const [page, data] = vm.reportUrl.split("#tx=");
    expect(page).toBe("http://localhost:3000/scan");
    expect(JSON.parse(Buffer.from(data, "base64url").toString("utf8"))).toEqual(request);
    expect(vm.anyUnverified).toBe(true);
  });

  it("names the spender and the permission an approval grants", () => {
    const vm = lib.viewModel(approve, {});
    expect(vm.category).toBe("critical");
    expect(vm.headline).toBe("Don't sign this. It lets 0x0000…dEaD spend an unlimited amount of your tokens at 0x9fE4…a6e0.");
    expect(vm.permissions).toEqual([{ spender: "0x0000…dEaD", what: "an unlimited amount of your tokens at 0x9fE4…a6e0", unverified: false, unlimited: true, signed: false }]);
    expect(vm.reasons[0].severity).toBe("critical");
  });

  it("explains the * only where a name with one is shown", () => {
    const grant = { ...approve.approvals[0], symbol: "BAYC", ownerIsSender: true };
    const whole = lib.viewModel({ ...approve, approvals: [{ ...grant, unlimited: false, amount: undefined, approved: true }] }, {});
    expect(whole.permissions[0].what).toMatch(/^every NFT you own/);
    expect(whole.anyUnverified).toBe(false);
    const coins = lib.viewModel({ ...approve, approvals: [grant] }, {});
    expect(coins.permissions[0].what).toContain("BAYC*");
    expect(coins.anyUnverified).toBe(true);
  });

  it("never calls a transaction safe", () => {
    for (const r of [drainer, send, approve, batch, permit, signIn, wrongSite]) {
      const vm = (r.signature ? lib.signatureViewModel : lib.viewModel)(r, {});
      const text = (JSON.stringify(vm) + lib.notice(r)).replace("not a guarantee of safety", "");
      expect(text).not.toMatch(/\bsafe\b/i);
    }
    expect(lib.viewModel(send, {}).headline).toBe("No significant risks detected by enabled checks.");
  });

  it("strips hidden characters from token symbols and finding titles", () => {
    const evil = structuredClone(drainer);
    evil.balanceChanges[1].asset.symbol = "US‮DC​";
    evil.findings[0].title = "Totally\u0007 fine";
    const vm = lib.viewModel(evil, {});
    expect(vm.sends[1].label).toBe("1,000 USDC");
    expect(vm.reasons.map((r) => r.title).join(" ")).not.toMatch(/[\u0000-\u001f‮​]/);
  });

  it("says when nothing was simulated", () => {
    const r = { ...send, simulation: { status: "not_run", incompleteReasons: ["no RPC endpoint is configured for this chain"] }, balanceChanges: [] };
    const vm = lib.viewModel(r, {});
    expect(vm.simulated).toBe(false);
    expect(vm.notSimulatedReason).toMatch(/no RPC endpoint/);
  });
});

describe("tiny amounts of ETH", () => {
  const high = (delta) => ({
    ...approve,
    risk: { ...approve.risk, category: "high" },
    balanceChanges: [{ owner: approve.transaction.from, asset: { kind: "native", symbol: "ETH", decimals: 18 }, delta, after: "1" }],
  });
  it.each([["-1000000000", /^Don't sign this\. It lets/], ["-99999999999999", /^Don't sign this\. It lets/], ["-100000000000000", /^Don't sign this\. It sends 0\.0001 ETH/], ["-1000000000000000000", /It sends 1 ETH .* It also lets/]])("%s wei", (delta, headline) => {
    const vm = lib.viewModel(high(delta), {});
    expect(vm.headline).toMatch(headline);
    expect(vm.sends).toHaveLength(1); // the list still names it
  });
});

describe("notice", () => {
  const MODERATE = { score: 28, category: "moderate", confidence: "high", contributions: [] };
  const usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
  const grant = { kind: "erc20_allowance", contract: usdc, token: usdc, owner: FROM, spender: drainer.transaction.to, ownerIsSender: true, unlimited: false, revocation: false, amount: "5000000", symbol: "USDC", decimals: 6 };
  const call = (changes) => ({ ...structuredClone(send), balanceChanges: [], findings: [], approvals: [], ...changes, transaction: { ...send.transaction, kind: "contract_call", method: "approve", ...(changes.transaction || {}) }, simulation: { ...send.simulation, assetTransfers: [], balanceChanges: [] } });

  it("says what leaves the wallet and who gets it", () => {
    expect(lib.notice(send)).toBe("You send 0.01 ETH to 0xf39F…2266. Risk score 0 of 100. TxShield does not catch everything, so compare this with your wallet.");
  });

  it("names a permission in readable amounts", () => {
    expect(lib.notice(call({ approvals: [grant] }))).toMatch(/^You let 0x[\w…]+ take up to 5 USDC\*\. .*A name with \* comes from the token itself and can be fake\.$/);
    expect(lib.notice(call({ approvals: [{ ...grant, spenderName: "Uniswap" }] }))).toContain("You let Uniswap (0x");
    expect(lib.notice(call({ approvals: [{ ...grant, balance: "5000000" }] }))).toContain("up to 5 USDC*, which is all you have.");
    expect(lib.notice(call({ approvals: [{ ...grant, balance: "4000000" }] }))).toContain("up to 5 USDC*, more than you have.");
    expect(lib.notice(call({ approvals: [{ ...grant, balance: "500000000" }] }))).toContain("up to 5 USDC*. ");
    expect(lib.notice(call({ approvals: [{ ...grant, amount: String(2n ** 255n) }] }))).toContain("a practically unlimited amount of your USDC*");
    expect(lib.notice(call({ approvals: [{ ...grant, revocation: true }] }))).toContain("You take back the permission of 0x");
  });

  it("never sounds like an all-clear, least of all when the risk is only below the user's level", () => {
    const risky = call({ approvals: [grant], findings: [{ ruleId: "TXS-APPROVAL-008", severity: "medium", title: "Permission covers everything you hold of this token" }] });
    risky.risk = MODERATE;
    expect(lib.decide(risky, 40)).toBe("allow");
    expect(lib.notice(risky)).toContain("Moderate risk (28 of 100), below your warning level: Permission covers everything you hold of this token.");
    for (const r of [send, approve, drainer, batch, permit, signIn, wrongSite, risky]) expect(lib.notice(r)).not.toMatch(/no significant|\bsafe\b|no risk/i);
  });

  it("says who gets a say over the account, which no list of tokens shows", () => {
    const by = "0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B";
    const f = (ruleId, severity, title, subjects) => ({ ruleId, severity, title, subjects, description: `${title}: ${by}.` });
    const wallet = lib.notice(call({ findings: [f("TXS-APPROVAL-011", "low", "Runs the code of MetaMask", [by])] }));
    expect(wallet).toContain("Runs the code of MetaMask: 0x63c0…E32B.");
    expect(wallet).not.toContain("Nothing leaves your wallet");
    expect(lib.notice(call({ findings: [f("TXS-APPROVAL-009", "low", "Lets someone else act for your account", [usdc, by])] }))).not.toContain("Nothing leaves your wallet");
    // A new owner of some other contract is not control over this account.
    expect(lib.notice(call({ findings: [f("TXS-PATTERN-004", "medium", "Ownership change", [usdc])] }))).toContain("Nothing leaves your wallet");

    const high = (finding) => ({ ...call({ findings: [finding] }), risk: { score: 60, category: "high", confidence: "high", contributions: [] } });
    expect(lib.viewModel(high(f("TXS-APPROVAL-009", "high", "Lets someone else act for your account", [usdc, by])), {}).headline).toBe("Don't sign this. It lets someone else act for your account.");
    expect(lib.viewModel(high(f("TXS-PATTERN-004", "high", "Gives someone control of your smart account", [FROM, by])), {}).headline).toBe("Don't sign this. It gives someone control of your smart account.");
    const signed = structuredClone(signIn);
    Object.assign(signed, { risk: { score: 60, category: "high", confidence: "high", contributions: [] }, approvals: [], findings: [f("TXS-APPROVAL-009", "high", "Lets someone else act for your account", [usdc, by])] });
    signed.signature.kind = "account_permission";
    expect(lib.signatureViewModel(signed, {}).headline).toBe("Don't sign this. It lets someone else act for your account.");
  });

  it("does not claim to understand a function it could not read", () => {
    expect(lib.notice(call({}))).toContain("Nothing leaves your wallet except the network fee.");
    expect(lib.notice(call({ transaction: { method: "" } }))).toContain("TxShield does not know the function that is called");
  });

  it("explains a bridge, where nothing comes back", () => {
    const r = structuredClone(send);
    r.transaction = { ...r.transaction, kind: "contract_call", toName: "Relay" };
    r.findings = [{ ruleId: "TXS-VALUE-003", severity: "low", title: "Assets go to a bridge", mitigation: "Check on the bridge's own site." }];
    expect(lib.notice(r)).toContain("You send 0.01 ETH to Relay. Nothing comes back in this transaction. Check on the bridge's own site.");
  });

  it("drops characters that could reorder or break the text", () => {
    expect(lib.cleanText("a\u2028b\u2029c\u202ed\u200be", 20)).toBe("abcde");
  });
});

describe("analyze", () => {
  const settings = { ...lib.DEFAULTS, agreed: true, apiUrl: "https://api.example.org", apiKey: "k" };
  it("posts the request with the key and returns the report", async () => {
    let seen;
    const fetchImpl = async (url, init) => {
      seen = { url, init };
      return { ok: true, status: 200, json: async () => drainer };
    };
    const res = await lib.analyze(settings, { chainId: 1, from: FROM, to: FROM }, fetchImpl);
    expect(res.ok).toBe(true);
    expect(seen.url).toBe("https://api.example.org/api/v1/analyze");
    expect(seen.init.headers.Authorization).toBe("Bearer k");
    expect(seen.init.credentials).toBe("omit");
  });

  it("turns API errors and network failures into messages", async () => {
    const err = await lib.analyze(settings, {}, async () => ({ ok: false, status: 400, json: async () => ({ error: { message: "request validation failed", fields: [{ field: "from", message: "bad" }] } }) }));
    expect(err).toEqual({ ok: false, status: 400, error: "TxShield API error: request validation failed (from: bad)" });
    const down = await lib.analyze(settings, {}, async () => {
      throw new TypeError("fetch failed");
    });
    expect(down.ok).toBe(false);
    expect(down.error).toMatch(/Could not reach/);
    expect((await lib.analyze({ ...settings, apiUrl: "file:///x" }, {})).ok).toBe(false);
  });
});

describe("analyze with an install token", () => {
  const settings = { ...lib.DEFAULTS, agreed: true, apiUrl: "http://127.0.0.1:18080", apiKey: "" };
  const memTokens = (initial = "") => {
    let v = initial;
    return { get: async () => v, set: async (t) => { v = t; }, peek: () => v };
  };
  const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

  it("fetches a token once, stores it, and reuses it", async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push([url.replace(settings.apiUrl, ""), init.headers && init.headers.Authorization]);
      if (url.endsWith("/install")) return json(201, { token: "txsi_abc" });
      return json(200, drainer);
    };
    const tokens = memTokens();
    expect((await lib.analyze(settings, {}, fetchImpl, tokens)).ok).toBe(true);
    expect((await lib.analyze(settings, {}, fetchImpl, tokens)).ok).toBe(true);
    expect(tokens.peek()).toBe("txsi_abc");
    expect(calls).toEqual([
      ["/api/v1/install", undefined],
      ["/api/v1/analyze", "Bearer txsi_abc"],
      ["/api/v1/analyze", "Bearer txsi_abc"],
    ]);
  });

  it("replaces a token the server no longer accepts, once", async () => {
    let issued = 0;
    const fetchImpl = async (url, init) => {
      if (url.endsWith("/install")) return json(201, { token: `txsi_new${++issued}` });
      if (init.headers.Authorization === "Bearer txsi_old") return json(401, { error: { code: "invalid_install_token", message: "x" } });
      return json(200, drainer);
    };
    const tokens = memTokens("txsi_old");
    const res = await lib.analyze(settings, {}, fetchImpl, tokens);
    expect(res.ok).toBe(true);
    expect(tokens.peek()).toBe("txsi_new1");
    expect(issued).toBe(1);
  });

  // The server gives a network five tokens at first, then one every 12 minutes.
  it.each([["a new install", ""], ["a token the server no longer accepts", "txsi_old"]])("asks for one token when many requests come at once: %s", async (_, saved) => {
    let issued = 0;
    const slow = (r) => new Promise((ok) => setTimeout(ok, Math.random() * 8, r));
    const fetchImpl = async (url, init) => {
      if (url.endsWith("/install")) return slow(json(201, { token: `txsi_new${++issued}` }));
      if (init.headers.Authorization !== `Bearer txsi_new${issued}`) return slow(json(401, { error: { code: "invalid_install_token", message: "x" } }));
      return slow(url.endsWith("/info") ? json(200, { version: "1" }) : json(200, drainer));
    };
    const tokens = memTokens(saved);
    const ask = () => lib.analyze(settings, {}, fetchImpl, tokens);
    const all = await Promise.all([...Array.from({ length: 20 }, ask), lib.serverInfo(settings, fetchImpl, tokens)]);
    expect(all.every((r) => r.ok)).toBe(true);
    expect(issued).toBe(1);
    expect(tokens.peek()).toBe("txsi_new1");
    // A failed attempt does not stick.
    expect((await lib.analyze(settings, {}, async () => { throw new Error("offline"); }, memTokens())).ok).toBe(false);
    expect((await lib.analyze(settings, {}, fetchImpl, memTokens())).ok).toBe(true);
  });

  it("works without auth when the server has install tokens disabled", async () => {
    const fetchImpl = async (url, init) => {
      if (url.endsWith("/install")) return json(422, { error: { code: "install_tokens_disabled" } });
      expect(init.headers.Authorization).toBeUndefined();
      return json(200, drainer);
    };
    expect((await lib.analyze(settings, {}, fetchImpl, memTokens())).ok).toBe(true);
  });

  it("prefers a configured API key and never requests a token", async () => {
    const fetchImpl = async (url, init) => {
      expect(url).not.toMatch(/install/);
      expect(init.headers.Authorization).toBe("Bearer key");
      return json(200, drainer);
    };
    expect((await lib.analyze({ ...settings, apiKey: "key" }, {}, fetchImpl, memTokens())).ok).toBe(true);
  });

  it("times out as a whole", async () => {
    const fetchImpl = (url, init) =>
      new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }))));
    const res = await lib.analyze({ ...settings, timeoutMs: 30 }, {}, fetchImpl, memTokens("txsi_x"));
    expect(res).toEqual({ ok: false, error: "The TxShield server did not answer in time." });
  });
});

describe("targetLabel", () => {
  it("says 'to' for a plain transfer, never 'contract'", () => {
    expect(lib.targetLabel(send)).toBe(`to ${lib.shortHex(send.transaction.to)}`);
    expect(lib.viewModel(send, {}).targetLabel).not.toMatch(/contract/);
  });

  it("says 'calls' for function calls", () => {
    expect(lib.targetLabel(approve)).toBe(`calls ${lib.shortHex(approve.transaction.to)}`);
    expect(lib.targetLabel(drainer)).toBe(`calls ${lib.shortHex(drainer.transaction.to)}`);
  });

  it("flags a call to an address without code", () => {
    const r = { ...approve, findings: [...approve.findings, { ruleId: "TXS-INTERACT-005", severity: "medium", title: "x" }] };
    expect(lib.targetLabel(r)).toBe(`calls ${lib.shortHex(approve.transaction.to)} (an address with no code)`);
  });

  it("describes contract creation", () => {
    expect(lib.targetLabel({ transaction: { kind: "contract_creation" }, findings: [] })).toBe("creates a contract");
    expect(lib.targetLabel({ transaction: { kind: "contract_call" }, findings: [] })).toBe("creates a contract");
  });
});

describe("toCheck", () => {
  const TO = drainer.transaction.to;
  const ORIGIN = "https://shop.example";
  const typed = { primaryType: "Permit", types: {}, domain: {}, message: {} };
  const check = (method, params, extra) => lib.toCheck({ method, params, chainId: "0x1", account: FROM, ...extra }, ORIGIN);

  it("fills in the wallet's account and chain for a transaction", () => {
    expect(check("eth_sendTransaction", [{ to: TO, value: "0x1" }])).toEqual({ ok: true, kind: "transaction", request: { chainId: 1, from: FROM, to: TO, value: "0x1", simulate: true, persist: false } });
    expect(check("eth_signTransaction", [{ from: TO, to: TO, chainId: "0xa" }]).request).toMatchObject({ chainId: 10, from: TO });
  });

  it("reads typed data as text or as an object", () => {
    expect(check("eth_signTypedData_v4", [FROM, JSON.stringify(typed)]).request).toEqual({ chainId: 1, from: FROM, method: "eth_signTypedData_v4", typedData: JSON.stringify(typed) });
    expect(check("eth_signTypedData_v3", [FROM, typed]).request.typedData).toEqual(typed);
  });

  it("finds the message whichever way round the parameters are", () => {
    for (const params of [["hello", FROM], [FROM, "hello"]]) {
      expect(check("personal_sign", params).request).toEqual({ chainId: 1, from: FROM, method: "personal_sign", message: "hello" });
      expect(check("eth_sign", params).request).toEqual({ chainId: 1, from: FROM, method: "eth_sign", message: "hello" });
    }
    const legacy = [{ type: "string", name: "a", value: "b" }];
    expect(check("eth_signTypedData", [legacy, FROM]).request).toEqual({ chainId: 1, from: FROM, method: "eth_signTypedData", typedData: legacy });
    expect(check("eth_signTypedData_v1", [legacy, FROM]).request.method).toBe("eth_signTypedData");
  });

  it("names the site only for sign-in messages", () => {
    const text = "shop.example wants you to sign in with your Ethereum account:\n" + FROM;
    expect(check("personal_sign", [text, FROM]).request.origin).toBe(ORIGIN);
    expect(check("personal_sign", ["0x" + Buffer.from(text).toString("hex"), FROM]).request.origin).toBe(ORIGIN);
    expect(check("personal_sign", ["Vote for proposal 7", FROM]).request).not.toHaveProperty("origin");
    expect(check("eth_signTypedData_v4", [FROM, typed]).request).not.toHaveProperty("origin");
    // Sites that write their own sign-in text.
    expect(check("personal_sign", ["Welcome to OpenSea!\nClick to sign in", FROM]).request.origin).toBe(ORIGIN);
  });

  it("names the site for messages that only one site should ask for", () => {
    for (const primaryType of ["ClobAuth", "HyperliquidTransaction:Withdraw"]) {
      const own = { ...typed, primaryType };
      expect(check("eth_signTypedData_v4", [FROM, own]).request.origin).toBe(ORIGIN);
      expect(check("eth_signTypedData_v4", [FROM, JSON.stringify(own)]).request.origin).toBe(ORIGIN);
    }
    expect(check("eth_signTypedData_v4", [FROM, "{broken"]).request).not.toHaveProperty("origin");
  });

  it("finds a login however the site writes it", () => {
    const text = "evil.example wants you to sign in with your Ethereum account:\n0x1";
    const hex = Buffer.from(text).toString("hex");
    for (const message of [text, `0x${hex}`, hex, `0X${hex}`, `0x${hex.toUpperCase()}`]) expect(check("personal_sign", [message, FROM]).request).toMatchObject({ message, origin: ORIGIN });
    for (const message of ["123456", "0x00ff", "decade", ""]) expect(check("personal_sign", [message, FROM]).request).not.toHaveProperty("origin");
  });

  it("passes on who would control the account (EIP-7702)", () => {
    const list = [{ chainId: 0, contractAddress: TO, nonce: "0x1", yParity: "0x0" }, { chainId: "0x1", address: FROM }, { address: TO }];
    expect(check("eth_sendTransaction", [{ to: FROM, authorizationList: list }]).request.authorizationList).toEqual([{ address: TO, chainId: "0" }, { address: FROM, chainId: "0x1" }, { address: TO }]);
    expect(check("eth_sendTransaction", [{ to: FROM, authorizationList: [] }]).request).not.toHaveProperty("authorizationList");
  });

  it("passes on the fee when it is complete", () => {
    const fees = (tx) => {
      const { maxFeePerGas, maxPriorityFeePerGas } = check("eth_sendTransaction", [{ to: TO, ...tx }]).request;
      return [maxFeePerGas, maxPriorityFeePerGas];
    };
    expect(fees({ maxFeePerGas: "0x20", maxPriorityFeePerGas: "0x10" })).toEqual(["0x20", "0x10"]);
    // Anything odd is left out: the wallet replaces it, and the check must go on.
    for (const tx of [{ maxPriorityFeePerGas: "0x10" }, { maxFeePerGas: "0x20" }, { maxFeePerGas: "0x1", maxPriorityFeePerGas: "0x2" }, { maxFeePerGas: {}, maxPriorityFeePerGas: "0x2" }]) expect(fees(tx)).toEqual([undefined, undefined]);
  });

  it("lets a site add a network that the wallet does not know", () => {
    expect(check("wallet_addEthereumChain", [{ chainId: "0x2105", rpcUrls: ["https://mainnet.base.org"] }])).toMatchObject({ ok: true, skip: true });
    expect(check("wallet_addEthereumChain", [{ chainId: "0x1" }])).toMatchObject({ ok: true, skip: true });
    expect(check("wallet_addEthereumChain", undefined)).toMatchObject({ ok: true, skip: true });
  });

  it("turns a wallet batch into one analyze request", () => {
    const calls = [{ to: TO, value: "0x1" }, { to: FROM, data: "0x1234", capabilities: {} }];
    expect(check("wallet_sendCalls", [{ version: "2.0.0", chainId: "0xa", calls }])).toEqual({
      ok: true,
      kind: "transaction",
      request: { chainId: 10, from: FROM, simulate: true, persist: false, calls: [{ to: TO, value: "0x1" }, { to: FROM, data: "0x1234" }] },
    });
  });

  it.each([
    ["wallet_sendCalls", [{ calls: [] }], "transaction", /no calls/],
    ["wallet_sendCalls", [{ calls: [{ to: FROM }, { data: "0x6080" }] }], "transaction", /call 2 creates a contract/],
    ["wallet_sendCalls", [{ calls: [{ to: "nope" }] }], "transaction", /call 1: invalid recipient/],
    ["eth_sendTransaction", [{ to: FROM, authorizationList: [{}] }], "transaction", /EIP-7702/],
    ["eth_sendTransaction", [{ to: FROM, authorizationList: [{ address: TO, chainId: {} }] }], "transaction", /EIP-7702/],
    ["eth_sendTransaction", [{ data: "0x6080", authorizationList: [{ address: TO }] }], "transaction", /EIP-7702/],
    ["wallet_addEthereumChain", [{ chainId: "0x1", rpcUrls: ["https://rpc.evil.example/x"] }], "network", /use rpc\.evil\.example for Ethereum/],
    ["wallet_addEthereumChain", [{ chainId: "0xaa36a7", rpcUrls: ["nonsense"] }], "network", /use another server for Sepolia/],
    ["eth_sendTransaction", undefined, "transaction", /missing transaction/],
    ["eth_signTypedData_v4", undefined, "signature", /missing parameters/],
    ["eth_signTypedData_v4", [FROM], "signature", /message to sign is missing/],
    ["personal_sign", [7, FROM], "signature", /not text/],
    ["wallet_grantPermissions", [{}], "permission", /standing permission/],
  ])("says when %s %j cannot be checked", (method, params, kind, error) => {
    const r = check(method, params);
    expect(r).toMatchObject({ ok: false, kind });
    expect(r.error).toMatch(error);
  });
});

describe("signatureViewModel", () => {
  const settings = { dashboardUrl: "http://localhost:3000" };

  it("says what a permit gives away", () => {
    const vm = lib.signatureViewModel(permit, settings, { chainId: 31337 });
    expect(vm.category).toBe("critical");
    expect(vm.headline).toBe("Don't sign this. It lets 0x0000…dEaD take an unlimited amount of your tokens at 0x9fE4…a6e0, without another confirmation.");
    expect(vm.permissions).toHaveLength(1);
    expect(vm.targetLabel).toBe("token permission");
    expect(vm.reasons[0]).toEqual({ severity: "critical", title: "Approval to a flagged spender", count: 1 });
    expect(vm.reportUrl).toMatch(/^http:\/\/localhost:3000\/scan#sig=/);
    expect(lib.decide(permit, 20)).toBe("warn");
  });

  it("names the site a sign-in message is really for", () => {
    expect(lib.signatureViewModel(wrongSite, settings).headline).toBe("Don't sign this. It would log someone in to app.example.org, which is not the site you are on.");
    expect(lib.decide(wrongSite, 20)).toBe("warn");
  });

  it("lets an ordinary sign-in through with a notice", () => {
    expect(lib.decide(signIn, 20)).toBe("allow");
    expect(lib.notice(signIn)).toMatch(/^This signs you in to 127\.0\.0\.1:5180\. Risk score 0 of 100\. /);
  });

  it("lists what a signed order trades", () => {
    const order = structuredClone(permit);
    order.signature.kind = "marketplace_order";
    order.approvals = [];
    order.outgoing = [{ asset: { kind: "erc721", address: FROM, tokenId: "7" }, amount: "1", from: FROM, to: drainer.transaction.to }];
    order.incoming = [];
    const vm = lib.signatureViewModel(order, settings);
    expect(vm.headline).toBe("Don't sign this. It gives away NFT #7, and you get nothing back.");
    expect(vm.receivesNothing).toBe(true);
    order.incoming = [{ asset: { kind: "native" }, amount: "2000000000000000000" }];
    expect(lib.signatureViewModel(order, settings).receives[0].label).toBe("2 ETH");
  });

  it("warns when a multisig transaction would fail", () => {
    const r = structuredClone(signIn);
    r.signature.kind = "safe_transaction";
    r.transaction = { ...send, simulation: { ...send.simulation, status: "reverted" } };
    expect(lib.decide(r, 20)).toBe("warn");
    expect(lib.notice(r)).not.toMatch(/\bsafe\b/i);
    expect(lib.signatureViewModel(r, settings).sendsTitle).toBe("The multisig sends");
  });
});

describe("batches", () => {
  it("shows the approval hidden behind a small payment", () => {
    const vm = lib.viewModel(batch, {});
    expect(vm.targetLabel).toBe("2 calls in one batch");
    expect(vm.headline).toBe("Don't sign this. It sends 0.01 ETH out of your wallet, and you receive nothing. It also lets 0x0000…dEaD spend an unlimited amount of your tokens at 0x9fE4…a6e0.");
  });
});

describe("reportLink", () => {
  it("survives any text and refuses bad or oversized input", () => {
    const req = { chainId: 1, message: "héllo ✓ 👋" };
    const data = lib.reportLink("http://localhost:3000", "signature", req).split("#sig=")[1];
    expect(data).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(JSON.parse(Buffer.from(data, "base64url").toString("utf8"))).toEqual(req);
    expect(lib.reportLink("javascript:alert(1)", "signature", req)).toBe("");
    expect(lib.reportLink("http://localhost:3000", "transaction", { data: "0x" + "00".repeat(50000) })).toBe("");
  });
});

describe("analyze a signature", () => {
  const settings = { ...lib.DEFAULTS, agreed: true, apiKey: "k" };
  it("uses the signature endpoint and explains an old server", async () => {
    const urls = [];
    const ok = await lib.analyze(settings, {}, async (url) => (urls.push(url), { ok: true, status: 200, json: async () => permit }), undefined, "signature");
    expect(ok.ok).toBe(true);
    expect(urls).toEqual(["http://127.0.0.1:18080/api/v1/signatures/analyze"]);
    const old = await lib.analyze(settings, {}, async () => ({ ok: false, status: 404, json: async () => ({}) }), undefined, "signature");
    expect(old.error).toMatch(/too old/);
  });
});

describe("serverInfo", () => {
  const INFO = { version: "v1", chains: [{ chainId: 11155111, name: "sepolia" }] };
  const answer = (status, body) => ({ ok: status < 400, status, json: async () => body });
  const memory = (token = "") => ({ get: async () => token, set: async (t) => void (token = t) });
  const settings = { agreed: true, apiUrl: "http://127.0.0.1:18080", apiKey: "" };

  it("reads the server's networks with the API key", async () => {
    const calls = [];
    const doFetch = async (url, init) => (calls.push([url, init]), answer(200, INFO));
    expect(await lib.serverInfo({ ...settings, apiKey: "k" }, doFetch, memory())).toEqual({ ok: true, info: INFO });
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe("http://127.0.0.1:18080/api/v1/info");
    expect(calls[0][1]).toMatchObject({ headers: { Authorization: "Bearer k" }, credentials: "omit" });
  });

  it("replaces an anonymous token the server no longer knows, once", async () => {
    let installs = 0;
    const doFetch = async (url, init) => {
      if (url.endsWith("/install")) return installs++, answer(200, { token: "txsi_new" });
      return init.headers.Authorization === "Bearer txsi_new" ? answer(200, INFO) : answer(401, {});
    };
    const tokens = memory("txsi_old");
    expect((await lib.serverInfo(settings, doFetch, tokens)).ok).toBe(true);
    expect(await tokens.get()).toBe("txsi_new");
    expect(installs).toBe(1);
  });

  it("tells a refused key from a server that does not answer", async () => {
    expect(await lib.serverInfo({ ...settings, apiKey: "bad" }, async () => answer(401, {}), memory())).toEqual({ ok: false, status: 401 });
    expect(await lib.serverInfo(settings, async () => Promise.reject(new TypeError("Failed to fetch")), memory())).toEqual({ ok: false, status: 0 });
    expect(await lib.serverInfo({ agreed: true, apiUrl: "javascript:alert(1)" })).toEqual({ ok: false, status: 0 });
  });

  it("says to wait, not that a key is wrong, when the network got too many tokens", async () => {
    const asked = [];
    const doFetch = async (url) => (asked.push(url), url.endsWith("/install") ? answer(429, {}) : answer(401, {}));
    expect(await lib.serverInfo(settings, doFetch, memory())).toEqual({ ok: false, status: 429 });
    expect(await lib.analyze(settings, { chainId: 1 }, doFetch, memory())).toEqual({ ok: false, status: 429, error: lib.ASKED_TOO_OFTEN });
    expect(asked.every((url) => url.endsWith("/install"))).toBe(true);
    // A key of their own does not depend on it.
    expect(await lib.serverInfo({ ...settings, apiKey: "k" }, async () => answer(200, INFO), memory())).toEqual({ ok: true, info: INFO });
  });

  it("does not take another program's answer for a TxShield server", async () => {
    expect(await lib.serverInfo(settings, async () => answer(200, "<html>"), memory())).toEqual({ ok: false, status: 0 });
  });

  it("names networks", () => {
    expect([11155111, 999].map(lib.chainName)).toEqual(["Sepolia", "chain 999"]);
  });
});

describe("the warning's style", () => {
  const css = /const CSS = `([^`]*)`/.exec(readFileSync(new URL("../src/content.js", import.meta.url), "utf8"))[1];

  it("never uses a custom tag, which would hand the page the closed shadow root", () => {
    const source = readFileSync(new URL("../src/content.js", import.meta.url), "utf8");
    expect(source).toContain('const host = document.createElement("div");');
    expect(source).not.toMatch(/createElement\("[a-z]+-/);
  });

  it("keeps the page's own styles off", () => {
    expect(css).toContain(":host { all: initial !important; direction: ltr !important; unicode-bidi: isolate !important; }");
  });

  // A page can define a font named "Inter" with swapped letters, and the
  // warning would be drawn with it. Generic names cannot be taken over.
  it("uses only fonts a website cannot replace", () => {
    const families = [...css.matchAll(/font: [^;]*?px(?:\/[\d.]+)? ([^;]+);|font-family: ([^;]+);/g)].flatMap((m) => (m[1] || m[2]).split(",").map((f) => f.trim()));
    expect(families.length).toBeGreaterThan(3);
    expect(new Set(families)).toEqual(new Set(["system-ui", "sans-serif", "monospace"]));
    expect(css.match(/\bfont(-family)?:/g)).toHaveLength(css.match(/font: [^;]*system-ui, sans-serif;|font-family: monospace;/g).length);
  });
});

describe("consent", () => {
  const { sync, local } = lib.STORED;

  it("sends nothing before the user agreed", async () => {
    const calls = [];
    const doFetch = async (...a) => (calls.push(a), { ok: true, status: 200, json: async () => ({}) });
    const tokens = { get: async () => "txsi_x", set: async () => {} };
    const fresh = lib.settingsFrom(sync, local);
    expect(fresh.agreed).toBe(false);
    for (const settings of [fresh, { ...fresh, apiKey: "k" }, { apiUrl: "https://api.example.org" }]) {
      expect(await lib.analyze(settings, { chainId: 1 }, doFetch, tokens)).toEqual({ ok: false, error: lib.NOT_AGREED });
      expect(await lib.analyze(settings, {}, doFetch, tokens, "signature")).toEqual({ ok: false, error: lib.NOT_AGREED });
      expect(await lib.serverInfo(settings, doFetch, tokens)).toEqual({ ok: false, status: 0 });
    }
    expect(calls).toEqual([]);
  });

  it("counts only an OK to what is sent today", () => {
    expect(lib.settingsFrom(sync, { ...local, consent: lib.CONSENT }).agreed).toBe(true);
    for (const consent of [0, lib.CONSENT - 1, lib.CONSENT + 1, true, String(lib.CONSENT), undefined]) {
      expect(lib.settingsFrom(sync, { ...local, consent }).agreed, String(consent)).toBe(false);
    }
  });

  it("does not take a synced OK from another device", () => {
    expect(sync).not.toHaveProperty("consent");
    expect(local).toHaveProperty("consent", 0);
  });
});
