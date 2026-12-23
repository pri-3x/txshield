import { describe, expect, it } from "vitest";
import type { RiskReport, SignatureReport } from "@txshield/sdk";
import { effects, headline, signatureEffects, signatureHeadline } from "@/lib/summary";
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
    expect(headline(report({}, null))).toBe("No significant risks detected by enabled checks.");
    expect(headline(report({}))).toBe("This moves nothing in or out of the wallet.");
    for (const r of [report({}, null), report({}), report({ approvals: [grant()] })]) expect(headline(r)).not.toMatch(/\bsafe\b/i);
  });

  it("keeps disguised token names visible", () => {
    const r = report({}, { assetTransfers: [{ asset: { ...tusd, symbol: "US\u202eDT" }, amount: eth(1), from: ME, to: THEM }] });
    expect(headline(r)).toContain("US\\u202eDT");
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
