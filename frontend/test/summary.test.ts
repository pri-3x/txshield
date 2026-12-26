import { createRequire } from "node:module";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { RiskReport, SignatureReport } from "@txshield/sdk";
import { blindSpot, effects, headline, isUnseen, signatureEffects, signatureHeadline } from "@/lib/summary";
import { BATCH, PERMIT, SIGN_IN, WRONG_SITE } from "./fixtures";
import { timeAgo } from "@/lib/format";

const ME = "0x1111111111111111111111111111111111111111";
const THEM = "0x2222222222222222222222222222222222222222";
const TOKEN = "0x3333333333333333333333333333333333333333";
const MAX = ((1n << 256n) - 1n).toString();
const native = { kind: "native" };
const tusd = { kind: "erc20", address: TOKEN, symbol: "TUSD", decimals: 18 };
const eth = (n: number) => (BigInt(n) * 10n ** 18n).toString();

function report(over: object, simulation: object | null = {}): RiskReport {
  return {
    transaction: { chainId: 1, from: ME, to: THEM, value: "0" },
    risk: { score: 0, category: "low", confidence: "high", contributions: [] },
    findings: [],
    approvals: [],
    verdict: "No significant risks detected by enabled checks.",
    simulation: simulation ? { status: "success", completeness: "full", assetTransfers: [], balanceChanges: [], ...simulation } : undefined,
    ...over,
  } as unknown as RiskReport;
}
const grant = (over: object = {}) => ({ kind: "erc20_allowance", token: TOKEN, spender: THEM, owner: ME, ownerIsSender: true, amount: MAX, unlimited: true, revocation: false, signed: false, ...over });

describe("headline", () => {
  it("names what leaves, where it goes, and that nothing comes back", () => {
    const r = report(
      { findings: [{ ruleId: "TXS-INTERACT-001", severity: "critical", fingerprint: "a", subjects: [THEM] }, { ruleId: "TXS-VALUE-003", severity: "high", fingerprint: "b" }] },
      { assetTransfers: [{ asset: tusd, amount: eth(1000), from: ME, to: THEM }] },
    );
    expect(headline(r)).toBe("This sends 1,000 TUSD* to 0x2222…2222, a flagged address. Nothing comes back.");
  });

  it("describes a swap by both sides", () => {
    const r = report({}, { assetTransfers: [{ asset: native, amount: eth(1), from: ME, to: THEM }, { asset: tusd, amount: eth(2500), from: THEM, to: ME }] });
    expect(headline(r)).toBe("This sends 1 ETH and brings back 2,500 TUSD*.");
  });

  it("does not let a small payment hide a permission for a flagged address", () => {
    expect(headline(BATCH)).toBe("This sends 0.01 ETH to 0xf39F…2266. It also lets 0x0000…dEaD, a flagged address, take an unlimited amount of token 0x9fE4…a6e0.");
  });

  it("describes a permission as something that can be taken", () => {
    expect(headline(report({ approvals: [grant()] }))).toBe("This lets 0x2222…2222 take an unlimited amount of token 0x3333…3333.");
    expect(headline(report({ approvals: [grant({ revocation: true, unlimited: false, amount: "0" })] }))).toBe("This removes 0x2222…2222's access to token 0x3333…3333.");
  });

  it("puts failure first and never fills gaps with reassurance", () => {
    expect(headline(report({ approvals: [grant()] }, { status: "reverted" }))).toMatch(/would fail/);
    // Handing over the account (EIP-7702) works even then.
    const findings = [{ ruleId: "TXS-APPROVAL-011", severity: "high", title: "x", fingerprint: "x", subjects: ["0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"] }] as unknown as RiskReport["findings"];
    expect(headline(report({ findings }, { status: "reverted" }))).toBe("This puts the whole account under the control of 0xCf7E…0Fc9, even though the transaction itself would fail.");
    expect(headline(report({ findings }))).toBe("This puts the whole account under the control of 0xCf7E…0Fc9.");
    expect(headline(report({}, null))).toBe("This request could not be fully checked.");
    expect(headline(report({}))).toBe("This moves nothing in or out of the wallet.");
    for (const r of [report({}, null), report({}), report({ approvals: [grant()] })]) expect(headline(r)).not.toMatch(/\bsafe\b/i);
  });

  it("keeps disguised token names visible", () => {
    const r = report({}, { assetTransfers: [{ asset: { ...tusd, symbol: "US\u202eDT" }, amount: eth(1), from: ME, to: THEM }] });
    expect(headline(r)).toContain("US\\u202eDT");
  });
});

describe("requests the server could not fully check", () => {
  const OFFLINE = ["no RPC endpoint is configured for this chain: offline analysis only (no contract checks, no simulation)", "contract facts (code presence, proxies, token standards) were not checked: no chain access configured"];
  const NO_TRANSFERS = { incompleteReasons: ["provider does not support debug_traceCall: no call trace, logs, or asset transfers"] };
  const lowPermit = (over: object = {}) => ({ ...PERMIT, findings: [], risk: { ...PERMIT.risk, score: 11, category: "low" }, ...over }) as SignatureReport;
  const cases: Record<string, [RiskReport | SignatureReport, boolean]> = {
    "not simulated, no network": [report({ warnings: OFFLINE }, { status: "not_run" }), true],
    "simulation missing": [report({}, null), true],
    "simulation failed": [report({}, { status: "error" }), true],
    "simulation blind to transfers": [report({}, NO_TRANSFERS), true],
    "only the call trace is missing": [report({}, { incompleteReasons: ["no call trace (eth_simulateV1): trace-based checks did not run"] }), false],
    "fully simulated": [report({}), false],
    "known to fail": [report({ warnings: OFFLINE }, { status: "reverted" }), false],
    "permission, spender not looked up": [report({ approvals: [grant()], warnings: ["contract facts unavailable for 1 address(es); rules that need them were skipped"] }), true],
    "signed permission, no network": [lowPermit({ warnings: OFFLINE }), true],
    "signed permission": [lowPermit({ warnings: [] }), false],
    "cancelled permission, no network": [lowPermit({ warnings: OFFLINE, approvals: PERMIT.approvals.map((a) => ({ ...a, revocation: true })) }), false],
    "sign-in, no network": [{ ...SIGN_IN, warnings: OFFLINE }, false],
    "multisig, not simulated": [lowPermit({ approvals: [], warnings: OFFLINE, transaction: report({}, { status: "not_run" }) }), true],
  };

  // The extension's warning links to this report: both must judge alike.
  const extension = createRequire(import.meta.url)(resolve(process.cwd(), "../extension/src/lib.js")) as { blindSpot(r: unknown): string };
  it.each(Object.entries(cases))("%s", (_, [r, blind]) => {
    expect(blindSpot(r) !== "").toBe(blind);
    expect(blindSpot(r)).toBe(extension.blindSpot(r));
  });

  it("says so in the headline, unless there is something more useful to say", () => {
    const medium = { ruleId: "TXS-PATTERN-009", title: "Odd call", severity: "medium", fingerprint: "a" };
    expect(headline(report({ findings: [medium], warnings: OFFLINE }, { status: "not_run" }))).toBe("This request could not be fully checked.");
    expect(headline(report({ approvals: [grant()], warnings: OFFLINE }, { status: "not_run" }))).toMatch(/^This lets 0x2222…2222 take an unlimited amount/);
    expect(signatureHeadline(cases["multisig, not simulated"]![0] as SignatureReport)).toBe("This request could not be fully checked.");
  });

  it("does not call an empty list of transfers nothing when they could not be seen", () => {
    expect(effects(report({}, NO_TRANSFERS)).known).toBe(false);
    expect(effects(report({})).known).toBe(true);
  });

  it("recognizes them in the history", () => {
    expect(isUnseen({ category: "low", simulationCompleteness: "none" })).toBe(true);
    expect(isUnseen({ category: "low", simulationCompleteness: "partial" })).toBe(false);
    expect(isUnseen({ category: "critical", simulationCompleteness: "none" })).toBe(false);
  });
});

describe("effects", () => {
  it("sums repeated transfers and recognizes a redacted sender", () => {
    const t = { asset: tusd, amount: eth(5), from: "[redacted-sender]", to: THEM };
    const fx = effects(report({ transaction: { chainId: 1, from: "[redacted-sender]", to: THEM, value: "0" } }, { assetTransfers: [t, t] }));
    expect(fx.out).toMatchObject([{ label: "10 TUSD", counterparty: THEM, unverified: true }]);
    expect(fx.in).toEqual([]);
  });

  it("ignores permissions over other contracts' assets, and moves that were never simulated", () => {
    expect(effects(report({ approvals: [grant({ ownerIsSender: false })] })).permissions).toEqual([]);
    expect(effects(report({}, null)).known).toBe(false);
    expect(effects(report({ approvals: [grant()] }, { status: "reverted" })).permissions).toEqual([]);
    expect(effects(report({ approvals: [grant()] }, null)).permissions).toHaveLength(1);
  });

  it("does not call it nothing when someone gets a say over the account", () => {
    const f = (ruleId: string, title: string, subjects: string[]) => ({ ruleId, title, subjects, severity: "high", fingerprint: ruleId }) as unknown as RiskReport["findings"][number];
    const code = "0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B";
    const from = report({}).transaction.from;
    const findings = [f("TXS-APPROVAL-011", "x", [code]), f("TXS-APPROVAL-009", "Lets someone else act for your account", []), f("TXS-PATTERN-004", "Gives someone control of your smart account", [from]), f("TXS-PATTERN-004", "Ownership change", [code])];
    expect(effects(report({ findings })).control).toEqual([{ title: "The whole account", by: code }, { title: "Lets someone else act for your account" }, { title: "Gives someone control of your smart account" }]);
    // Of these, only the hand-over survives a transaction that fails.
    expect(effects(report({ findings }, { status: "reverted" })).control).toEqual([{ title: "The whole account", by: code }]);
  });
});

describe("timeAgo", () => {
  const now = Date.parse("2026-12-22T12:00:00Z");
  it.each([
    ["2026-12-22T11:59:40Z", "just now"],
    ["2026-12-22T11:55:00Z", "5 min ago"],
    ["2026-12-22T09:00:00Z", "3 h ago"],
    ["2026-12-21T09:00:00Z", "yesterday"],
    ["2026-12-01T09:00:00Z", "2026-12-01"],
    ["nonsense", "nonsense"],
  ])("%s -> %s", (iso, out) => expect(timeAgo(iso, now)).toBe(out));
});

describe("signatureHeadline", () => {
  const signature = (kind: string, over: object = {}) =>
    ({ ...SIGN_IN, signature: { ...SIGN_IN.signature, kind, signIn: undefined }, ...over }) as unknown as SignatureReport;

  it("says what real requests would do", () => {
    expect(signatureHeadline(PERMIT)).toBe("Signing this lets 0x0000…dEaD, a flagged address, take an unlimited amount of token 0x9fE4…a6e0.");
    expect(signatureHeadline(SIGN_IN)).toBe("This signs you in to 127.0.0.1:5180.");
    expect(signatureHeadline(WRONG_SITE)).toBe("This signs you in to app.example.org, not to the site that asks for it.");
  });

  it("shows both sides of an order", () => {
    const outgoing = [{ asset: { kind: "erc721", address: TOKEN, tokenId: "7" }, amount: "1", from: ME }];
    expect(signatureHeadline(signature("marketplace_order", { outgoing }))).toBe("Signing this gives away NFT #7. Nothing comes back.");
    const order = signature("marketplace_order", { outgoing, incoming: [{ asset: native, amount: eth(2), to: ME }] });
    expect(signatureHeadline(order)).toBe("Signing this gives away NFT #7 for 2 ETH.");
    expect(signatureEffects(order).out[0]!.counterparty).toBe("");
  });

  it("describes a multisig approval by its transaction, without calling it a safe one", () => {
    const transaction = report({}, { assetTransfers: [{ asset: native, amount: eth(1), from: ME, to: THEM }] });
    expect(signatureHeadline(signature("safe_transaction", { transaction }))).toBe("This multisig transaction sends 1 ETH to 0x2222…2222.");
    const failing = report({}, { status: "reverted" });
    expect(signatureHeadline(signature("safe_transaction", { transaction: failing }))).toBe("This multisig transaction would fail, and gas would still be spent.");
  });

  it("admits what it cannot tell, and never says safe", () => {
    const all = ["opaque_data", "unknown_typed_data", "text"].map((k) => signatureHeadline(signature(k)));
    expect(all[0]).toMatch(/cannot be read/);
    expect(all[1]).toMatch(/does not recognize/);
    for (const h of [...all, ...[PERMIT, SIGN_IN, WRONG_SITE].map(signatureHeadline), headline(BATCH)]) expect(h).not.toMatch(/\bsafe\b/i);
  });
});
