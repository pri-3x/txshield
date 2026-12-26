import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { RiskReport, SignatureReport } from "@txshield/sdk";
import { AREAS, SIGNATURE_AREA, checkResults, signatureCheckResults } from "@/lib/checks";
import { PERMIT, SIGN_IN } from "./fixtures";

const ALL = AREAS.flatMap((a) => a.checks.map((c) => c.id));

function report(over: Partial<RiskReport>): RiskReport {
  return { transaction: { chainId: 1 }, findings: [], enabledChecks: [...ALL, "reputation:local", "contract-facts"], warnings: [], ...over } as unknown as RiskReport;
}
const state = (r: RiskReport, id: string) => checkResults(r).flatMap((a) => a.results).find((c) => c.id === id)!;
const sim = (over: object) => ({ status: "success", completeness: "full", backend: "anvil", ...over }) as unknown as RiskReport["simulation"];

describe("check catalogue", () => {
  it("lists exactly the rules documented in docs/security-rules.md", () => {
    const doc = readFileSync(resolve(process.cwd(), "../docs/security-rules.md"), "utf8");
    const documented = [...doc.matchAll(/^\| (TXS-[A-Z]+-\d{3}) \|/gm)].map((m) => m[1]!);
    expect(documented.length).toBeGreaterThan(20);
    expect([...ALL, ...SIGNATURE_AREA.checks.map((c) => c.id)].sort()).toEqual([...new Set(documented)].sort());
  });
});

describe("checkResults", () => {
  it("reports a quiet check as clear only when its data was there", () => {
    const r = report({ simulation: sim({}) });
    expect(state(r, "TXS-VALUE-003").state).toBe("clear");
    expect(state(r, "TXS-APPROVAL-005").state).toBe("clear");
  });

  it("does not present simulation checks as passed when nothing was simulated", () => {
    const r = report({ simulation: undefined });
    expect(state(r, "TXS-VALUE-001")).toMatchObject({ state: "not_run", reason: "not simulated" });
    expect(state(r, "TXS-PATTERN-010").state).toBe("not_run");
    expect(state(r, "TXS-SIM-001").state).toBe("not_run");
    expect(state(r, "TXS-APPROVAL-001").state).toBe("clear");
  });

  it("explains a reverted simulation, a missing trace, and missing balances", () => {
    expect(state(report({ simulation: sim({ status: "reverted" }) }), "TXS-VALUE-001").reason).toMatch(/fails/);
    const v1 = report({ simulation: sim({ incompleteReasons: ["no call trace (eth_simulateV1): trace-based checks did not run"] }) });
    expect(state(v1, "TXS-PATTERN-006").state).toBe("not_run");
    expect(state(v1, "TXS-VALUE-003").state).toBe("clear");
    const trace = report({ simulation: sim({ incompleteReasons: ["balance diffs are not available without a fork (rpc-trace mode)"] }) });
    expect(state(trace, "TXS-VALUE-005").state).toBe("not_run");
    expect(state(trace, "TXS-VALUE-001").state).toBe("clear");
  });

  it("does not present the price check as passed where no prices are known", () => {
    const on = (chainId: number) => report({ simulation: sim({}), transaction: { chainId } as RiskReport["transaction"] });
    expect(state(on(1), "TXS-VALUE-006").state).toBe("clear");
    expect(state(on(11155111), "TXS-VALUE-006")).toMatchObject({ state: "not_run", reason: "market prices are only known on Ethereum" });
  });

  it("does not present the newer checks as passed without their data", () => {
    const on = (backend: string, chainId = 1) => report({ simulation: sim({ backend }), transaction: { chainId } as RiskReport["transaction"] });
    expect(state(on("rpc-simulate"), "TXS-VALUE-008").state).toBe("clear");
    expect(state(on("anvil"), "TXS-VALUE-008").reason).toMatch(/cannot try to sell/);
    expect(state(on("rpc-simulate"), "TXS-INTERACT-009").state).toBe("clear");
    expect(state(on("rpc-simulate", 11155111), "TXS-INTERACT-009").reason).toMatch(/only known on Ethereum/);
    expect(state(report({}), "TXS-INTERACT-007").state).toBe("clear");
    expect(state(report({ warnings: ["earlier payments could not be read, so the recipient was not compared with addresses that were paid before"] }), "TXS-INTERACT-007")).toMatchObject({ state: "not_run", reason: "your earlier payments could not be read" });
  });

  it("marks failed, disabled, and source-less checks as not run", () => {
    const r = report({ simulation: sim({}), warnings: ["rule TXS-APPROVAL-001 did not complete (timeout); its checks are missing from this report"] });
    expect(state(r, "TXS-APPROVAL-001").state).toBe("not_run");
    expect(state(r, "TXS-INTERACT-004").state).toBe("not_run");
    expect(state(report({ enabledChecks: ["TXS-APPROVAL-001"] }), "TXS-APPROVAL-002").reason).toMatch(/not enabled/);
    expect(state(report({ enabledChecks: ALL }), "TXS-INTERACT-001").reason).toMatch(/no reputation list/);
  });

  it("counts the source check only when a registry covers the network and answered", () => {
    const enabledChecks = [...ALL, "contract-facts", "source-code:sourcify"];
    expect(state(report({ enabledChecks }), "TXS-INTERACT-004").state).toBe("clear");
    expect(state(report({}), "TXS-INTERACT-004").reason).toMatch(/not set up for this network/);
    expect(state(report({ enabledChecks, warnings: ["source code of 1 contract(s) could not be looked up right now"] }), "TXS-INTERACT-004").reason).toMatch(/did not answer/);
  });

  it("does not call an address list check clear when a listed address gets a permission", () => {
    const flagged = (severity: string) => report({ findings: [{ ruleId: "TXS-APPROVAL-005", severity }] as unknown as RiskReport["findings"] });
    expect(state(flagged("critical"), "TXS-INTERACT-001")).toMatchObject({ state: "flagged", severity: "critical" });
    expect(state(flagged("critical"), "TXS-INTERACT-002").state).toBe("clear");
    expect(state(flagged("high"), "TXS-INTERACT-002")).toMatchObject({ state: "flagged", severity: "high" });
    expect(state(flagged("high"), "TXS-INTERACT-001").state).toBe("clear");
  });

  it("shows the worst severity when a rule fired more than once", () => {
    const f = (severity: string) => ({ ruleId: "TXS-APPROVAL-001", severity, fingerprint: severity });
    const r = report({ findings: [f("medium"), f("high")] as unknown as RiskReport["findings"] });
    expect(state(r, "TXS-APPROVAL-001")).toMatchObject({ state: "flagged", severity: "high" });
  });
});

describe("signatureCheckResults", () => {
  const all = (r: SignatureReport) => signatureCheckResults(r).flatMap((a) => a.results);
  const find = (r: SignatureReport, id: string) => all(r).find((c) => c.id === id)!;

  it("covers the message, permissions, and counterparties", () => {
    expect(signatureCheckResults(PERMIT).map((a) => a.area.id)).toEqual(["signature", "permissions", "counterparties"]);
    expect(all(PERMIT).every((c) => c.reason !== "not enabled on this server")).toBe(true);
    expect(find(PERMIT, "TXS-APPROVAL-005")).toMatchObject({ state: "flagged", severity: "critical" });
    expect(find(PERMIT, "TXS-SIGN-003").state).toBe("clear");
  });

  it("claims nothing about a message it could not understand", () => {
    const as = (kind: string) => ({ ...SIGN_IN, signature: { ...SIGN_IN.signature, kind } }) as SignatureReport;
    expect(find(as("opaque_data"), "TXS-APPROVAL-001").reason).toMatch(/cannot be read/);
    expect(find(as("opaque_data"), "TXS-SIGN-008").state).toBe("not_run");
    expect(find(as("unknown_typed_data"), "TXS-SIGN-001").reason).toMatch(/does not recognize/);
    expect(find(as("unknown_typed_data"), "TXS-SIGN-008").state).toBe("clear");
  });

  it("does not count the site check when the site is not known", () => {
    expect(find(SIGN_IN, "TXS-SIGN-006").state).toBe("clear");
    const r = { ...SIGN_IN, warnings: ["the site that asked is not known, so the domain in the sign-in message was not checked"] };
    expect(find(r, "TXS-SIGN-006").state).toBe("not_run");
  });
});
