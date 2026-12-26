import { cleanup, render, screen } from "@testing-library/react";
import axe from "axe-core";
import { afterEach, describe, expect, it } from "vitest";
import type { AnalysisPage, AnalysisStats, RiskReport } from "@txshield/sdk";
import { SecurityReport, SignatureSecurityReport } from "@/components/report";
import { AnalysesList, describe as describeRow } from "@/components/AnalysesList";
import { BarChart } from "@/components/BarChart";
import { RiskDistribution } from "@/components/RiskDistribution";
import type { SignatureReport } from "@txshield/sdk";
import { BATCH, PERMIT, SIGN_IN, WRONG_SITE } from "./fixtures";

afterEach(cleanup);

// TEST FIXTURE (synthetic): shaped like a real /analyze response.
const MAX = ((1n << 256n) - 1n).toString();
const fixture: RiskReport = {
  id: "6f1c0d4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
  requestId: "req-1",
  engineVersion: "test",
  analyzedAt: "2026-11-07T10:00:00Z",
  transaction: { chainId: 1, chainName: "Ethereum Mainnet", from: "0x1111111111111111111111111111111111111111", to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", value: "0", kind: "contract_call", method: "approve", description: "Call approve(address,uint256) [erc20|erc721] on 0xA0b8…", block: "latest" },
  decoded: {
    kind: "contract_call", callType: "call", target: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", selector: "0x095ea7b3", method: "approve",
    signature: "approve(address,uint256)", standard: "erc20|erc721", source: "builtin",
    params: [
      { name: "spender", type: "address", value: "0xdead000000000000000000000000000000000001" },
      { name: "amountOrTokenId", type: "uint256", value: MAX },
      { name: "note", type: "string", value: "<img src=x onerror=alert(1)>‮gnp.exe" },
    ],
  },
  risk: { score: 89, category: "critical", confidence: "medium", contributions: [{ fingerprint: "TXS-APPROVAL-005:x", ruleId: "TXS-APPROVAL-005", points: 85, reason: "critical severity (85) x high confidence (1.00) x fact source (1.00)" }] },
  verdict: "Critical risk: 2 finding(s) require review before signing.",
  findings: [
    {
      ruleId: "TXS-APPROVAL-005", title: "Approval to a flagged spender", description: "Spender is blocked according to [list:demo].", category: "approval",
      severity: "critical", confidence: "high", source: "fact", mitigation: "Do not sign.", falsePositiveNotes: "Lists can be stale.", fingerprint: "TXS-APPROVAL-005:x",
      evidence: [{ type: "reputation_record", detail: "list:demo: blocked (drainer)", source: "fact" }],
    },
    {
      ruleId: "TXS-APPROVAL-001", title: "Unlimited token allowance", description: "Unlimited allowance.", category: "approval",
      severity: "medium", confidence: "medium", source: "fact", mitigation: "Approve only what you need.", fingerprint: "TXS-APPROVAL-001:x",
    },
  ],
  approvals: [{ kind: "erc20_or_erc721_approval", contract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", owner: "0x1111111111111111111111111111111111111111", spender: "0xdead000000000000000000000000000000000001", ownerIsSender: true, amount: MAX, unlimited: true, revocation: false, signed: false, via: "root" }],
  simulation: { backend: "anvil", status: "reverted", completeness: "full", chainId: 1, blockNumber: 19000000, gasUsed: 21000, revertReason: "nope‮txet", durationMs: 30 },
  recommendations: ["Do not sign.", "Approve only what you need."],
  enabledChecks: ["TXS-APPROVAL-001", "TXS-APPROVAL-005"],
  warnings: ["contract facts were not checked"],
  disclaimer: "TxShield reports what its enabled checks observed.",
};

async function axeViolations(container: HTMLElement) {
  const res = await axe.run(container, { rules: { "color-contrast": { enabled: false } } }); // jsdom has no layout
  return res.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")} :: ${v.nodes[0]?.failureSummary ?? ""}`);
}

describe("SecurityReport", () => {
  it("renders the headline facts", () => {
    render(<SecurityReport report={fixture} />);
    expect(screen.getByText("89")).toBeTruthy();
    expect(screen.getAllByText(/Critical/).length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Why it scored 89" })).toBeTruthy();
    expect(screen.getByText("2 findings, most serious first")).toBeTruthy();
    expect(screen.getAllByText("Approval to a flagged spender").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Unlimited \(2²⁵⁶−1\)/).length).toBeGreaterThanOrEqual(2); // decoded param + permissions table
    expect(screen.getByText(/contract facts were not checked/)).toBeTruthy();
  });

  it("renders untrusted strings as inert, visible text", () => {
    const { container } = render(<SecurityReport report={fixture} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("<img src=x onerror=alert(1)>\\u202egnp.exe");
    expect(container.textContent).toContain("nope\\u202etxet");
    expect(container.textContent).not.toContain("‮");
  });

  it("shows an account that is handed over as something that can be taken later", () => {
    const by = "0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B";
    const finding = { ...fixture.findings[0]!, ruleId: "TXS-APPROVAL-011", title: "Hands your account to a contract", fingerprint: "TXS-APPROVAL-011:x", subjects: [by] };
    render(<SecurityReport report={{ ...fixture, findings: [finding], approvals: [] }} />);
    expect(screen.getByText("The whole account")).toBeTruthy();
    expect(screen.queryByText("Nothing new")).toBeNull();
  });

  it("never claims the transaction is safe", () => {
    const { container } = render(<SecurityReport report={{ ...fixture, findings: [], verdict: "No significant risks detected by enabled checks." }} />);
    const text = container.textContent ?? "";
    expect(text).toContain("No significant risks detected by enabled checks.");
    // The only allowed mentions of "safe" are explicit non-guarantees.
    const remaining = text
      .replace(fixture.disclaimer, "")
      .replace("This does not mean the transaction is safe", "");

    expect(remaining).not.toMatch(/\bsafe\b/i);
  });

  it("shows no score and no reassurance for a transaction nobody could simulate", async () => {
    const unseen = {
      ...fixture,
      findings: [],
      approvals: [],
      risk: { score: 0, category: "low", confidence: "medium", contributions: [] },
      verdict: "No significant risks detected by enabled checks.",
      simulation: { ...fixture.simulation, status: "not_run", completeness: "none", revertReason: undefined },
      warnings: ["no RPC endpoint is configured for this chain: offline analysis only (no contract checks, no simulation)"],
    } as unknown as RiskReport;
    const { container } = render(<SecurityReport report={unseen} />);
    expect(screen.getByRole("heading", { name: "This request could not be fully checked." })).toBeTruthy();
    expect(screen.getByText("The TxShield server is not connected to Ethereum, so it could not see what would leave the wallet.")).toBeTruthy();
    expect(screen.getByRole("img", { name: "No score" })).toBeTruthy();
    expect(screen.getByText("Not fully checked")).toBeTruthy();
    expect(screen.getAllByText("Unknown, it was not simulated")).toHaveLength(3);
    expect(container.textContent).not.toMatch(/No significant risks|Low risk|Nothing new/);
    expect(await axeViolations(container)).toEqual([]);
  });

  it("keeps the score of a risky transaction that was not simulated", () => {
    render(<SecurityReport report={{ ...fixture, simulation: undefined }} />);
    expect(screen.getByText("Critical risk")).toBeTruthy();
    expect(screen.getByText("The transaction could not be simulated, so TxShield could not see what would leave the wallet.")).toBeTruthy();
  });

  it("uses no inline styles, which the CSP would block", () => {
    const { container } = render(<SecurityReport report={fixture} stored />);
    expect(container.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = render(<SecurityReport report={fixture} />);
    expect(await axeViolations(container)).toEqual([]);
  });
});

describe("AnalysesList", () => {
  it("does not list an unseen transaction as low risk", () => {
    const row = { id: "a", chainId: 1, kind: "native_transfer", to: fixture.transaction.to, category: "low", confidence: "medium", score: 0, findingCount: 0, analyzedAt: "2026-11-07T10:00:00Z" };
    const page = (simulationCompleteness: string) => ({ items: [{ ...row, simulationCompleteness }], total: 1, limit: 1, offset: 0 }) as unknown as AnalysisPage;
    const { rerender } = render(<AnalysesList page={page("none")} empty="" />);
    expect(screen.getAllByText("Unchecked").length).toBeGreaterThan(0);
    expect(screen.queryByText("Low")).toBeNull();
    expect(screen.getByRole("img", { name: "No score" })).toBeTruthy();
    rerender(<AnalysesList page={page("full")} empty="" />);
    expect(screen.getAllByText("Low").length).toBeGreaterThan(0);
  });
});

describe("charts", () => {
  it("RiskDistribution names and counts every band, including empty ones", async () => {
    const stats = { total: 8, highRisk: 1, byCategory: { low: 7, critical: 1 }, byChain: { "1": 8 } } as unknown as AnalysisStats;
    const { container } = render(<RiskDistribution stats={stats} />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("Analyses by risk band: Low 7, Moderate 0, Elevated 0, High 0, Critical 1");
    expect(container.querySelectorAll("dl > div")).toHaveLength(5);
    expect(container.querySelectorAll("svg rect")).toHaveLength(2);
    expect(container.querySelectorAll("[style]")).toHaveLength(0); // CSP: no inline styles
    expect(await axeViolations(container)).toEqual([]);
  });

  it("BarChart is a table with a bar per row", async () => {
    const { container } = render(<BarChart title="Analyses by network" bars={[{ label: "Ethereum", value: 7 }, { label: "Base", value: 0 }]} />);
    expect(screen.getByRole("table", { name: "Analyses by network" })).toBeTruthy();
    expect(container.querySelectorAll("table tbody tr")).toHaveLength(2);
    expect(container.querySelectorAll("[style]")).toHaveLength(0); // CSP: no inline styles
    expect(await axeViolations(container)).toEqual([]);
  });
});

describe("SignatureSecurityReport", () => {
  it("shows a permit as something that can be taken later", () => {
    render(<SignatureSecurityReport report={PERMIT} />);
    expect(screen.getByRole("heading", { name: "What signing this allows" })).toBeTruthy();
    expect(screen.getByText("Unlimited", { selector: "p" })).toBeTruthy();
    expect(screen.getAllByText("Flagged").length).toBeGreaterThan(0);
    expect(screen.getByText("Everything you would sign")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "What you would sign" })).toBeNull();
  });

  it("shows the text of a message that moves nothing", () => {
    render(<SignatureSecurityReport report={WRONG_SITE} />);
    expect(screen.getByRole("heading", { name: "What you would sign" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Message text" }).textContent).toContain("app.example.org wants you to sign in");
    expect(screen.queryByRole("heading", { name: "What signing this allows" })).toBeNull();
  });

  it("escapes what the site wrote", () => {
    const evil = structuredClone(SIGN_IN) as SignatureReport;
    evil.signature.text = "<img src=x onerror=alert(1)>\u202egnp";
    const { container } = render(<SignatureSecurityReport report={evil} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("\\u202egnp");
  });

  it("includes the transaction behind a multisig approval", () => {
    const r = { ...structuredClone(SIGN_IN), transaction: BATCH } as SignatureReport;
    r.signature.kind = "safe_transaction";
    render(<SignatureSecurityReport report={r} />);
    expect(screen.getByRole("heading", { name: "What happens to the multisig" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "The transaction this approves" })).toBeTruthy();
  });

  it("has no detectable accessibility violations", async () => {
    for (const r of [PERMIT, SIGN_IN]) {
      const { container, unmount } = render(<SignatureSecurityReport report={r} />);
      expect(await axeViolations(container)).toEqual([]);
      unmount();
    }
  });
});

describe("a batch", () => {
  it("counts its calls instead of naming the wallet as the target", () => {
    render(<SecurityReport report={BATCH} />);
    expect(screen.getByText("2 in one batch")).toBeTruthy();
    expect(screen.queryByText("Function")).toBeNull();
    expect(screen.getByText("Sends").nextElementSibling?.textContent).toBe("0.01 ETH");
  });

  it("is not listed as a new contract, although history has no target for it", () => {
    const row = (over: object) => describeRow({ chainId: 1, kind: "contract_call", ...over }).what;
    expect(row({ method: "executeBatch((address,uint256,bytes)[])" })).toBe("Several calls in one batch");
    expect(row({ kind: "native_transfer" })).toBe("ETH transfer to itself");
    expect(row({ kind: "contract_creation" })).toBe("New contract");
  });
});
