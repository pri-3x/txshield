import type { Finding, RiskReport, Severity, SignatureReport } from "@txshield/sdk";
import { SEVERITY } from "./risk";

/**
 * What each rule looks at and which data it needs, mirroring
 * docs/security-rules.md (test/checks.test.ts fails when they drift). A rule
 * whose data was missing stays silent in the engine, so the report must show
 * it as "not run" rather than as passed.
 */
export type Needs =
  | "calldata"
  | "chain"
  | "reputation"
  | "simulation"
  | "balances"
  | "prices"
  | "history"
  | "resale"
  | "names"
  | "outcome"
  | "trace"
  | "source"
  // For signing requests: the message can be read at all, or its meaning is known.
  | "readable"
  | "recognized"
  | "origin";

export interface CheckDef {
  id: string;
  label: string;
  needs: Needs;
}

export type AreaId = "outcome" | "permissions" | "counterparties" | "money" | "behaviour" | "signature";

export interface Area {
  id: AreaId;
  title: string;
  question: string;
  checks: CheckDef[];
}

export const AREAS: Area[] = [
  {
    id: "outcome",
    title: "Outcome",
    question: "Would it succeed?",
    checks: [{ id: "TXS-SIM-001", label: "Transaction would fail", needs: "outcome" }],
  },
  {
    id: "permissions",
    title: "Permissions",
    question: "Does it let someone take tokens later?",
    checks: [
      { id: "TXS-APPROVAL-001", label: "Unlimited token allowance", needs: "calldata" },
      { id: "TXS-APPROVAL-002", label: "Very large allowance", needs: "calldata" },
      { id: "TXS-APPROVAL-003", label: "Control of a whole NFT collection", needs: "calldata" },
      { id: "TXS-APPROVAL-004", label: "Approval to a personal account", needs: "chain" },
      { id: "TXS-APPROVAL-005", label: "Approval to a flagged address", needs: "reputation" },
      { id: "TXS-APPROVAL-006", label: "Approval to an unknown address", needs: "reputation" },
      { id: "TXS-APPROVAL-007", label: "Permission that lasts for months", needs: "calldata" },
      { id: "TXS-APPROVAL-008", label: "Permission for everything you hold", needs: "chain" },
      { id: "TXS-APPROVAL-009", label: "Lets someone act for your account", needs: "calldata" },
      { id: "TXS-APPROVAL-010", label: "Permission that anyone can use", needs: "calldata" },
      { id: "TXS-APPROVAL-011", label: "Hands your account to a contract", needs: "calldata" },
    ],
  },
  {
    id: "counterparties",
    title: "Counterparties",
    question: "Who does it deal with?",
    checks: [
      { id: "TXS-INTERACT-001", label: "Blocklisted address", needs: "reputation" },
      { id: "TXS-INTERACT-002", label: "Suspicious address", needs: "reputation" },
      { id: "TXS-INTERACT-003", label: "Contract with no track record", needs: "reputation" },
      { id: "TXS-INTERACT-004", label: "Unverified source code", needs: "source" },
      { id: "TXS-INTERACT-005", label: "Function call to an empty address", needs: "chain" },
      { id: "TXS-INTERACT-006", label: "Contracts not named in the call", needs: "trace" },
      { id: "TXS-INTERACT-007", label: "Address that imitates another one", needs: "history" },
      { id: "TXS-INTERACT-008", label: "Account that passes money on", needs: "chain" },
      { id: "TXS-INTERACT-009", label: "Counterfeit token", needs: "names" },
    ],
  },
  {
    id: "money",
    title: "Money movement",
    question: "What leaves the wallet, and does anything come back?",
    checks: [
      { id: "TXS-VALUE-001", label: "Asset leaves unexpectedly", needs: "simulation" },
      { id: "TXS-VALUE-002", label: "Several assets leave at once", needs: "simulation" },
      { id: "TXS-VALUE-003", label: "Nothing comes back", needs: "simulation" },
      { id: "TXS-VALUE-004", label: "Coins sent to an odd function", needs: "calldata" },
      { id: "TXS-VALUE-005", label: "Whole balance leaves", needs: "balances" },
      { id: "TXS-VALUE-006", label: "Gives far more than it gets", needs: "prices" },
      { id: "TXS-VALUE-007", label: "Money that only comes back in a test", needs: "simulation" },
      { id: "TXS-VALUE-008", label: "Token that cannot be sold", needs: "resale" },
    ],
  },
  {
    id: "behaviour",
    title: "Contract behaviour",
    question: "Does the code do anything known to be dangerous?",
    checks: [
      { id: "TXS-PATTERN-001", label: "Runs another contract's code", needs: "calldata" },
      { id: "TXS-PATTERN-002", label: "Uses a signed permit", needs: "calldata" },
      { id: "TXS-PATTERN-003", label: "Several calls in one", needs: "calldata" },
      { id: "TXS-PATTERN-004", label: "Ownership change", needs: "calldata" },
      { id: "TXS-PATTERN-005", label: "Contract upgrade", needs: "calldata" },
      { id: "TXS-PATTERN-006", label: "Contract destroys itself", needs: "trace" },
      { id: "TXS-PATTERN-007", label: "Flash loan", needs: "calldata" },
      { id: "TXS-PATTERN-008", label: "Hidden token transfer", needs: "calldata" },
      { id: "TXS-PATTERN-009", label: "Extra data after the call", needs: "calldata" },
      { id: "TXS-PATTERN-010", label: "Re-entrant call", needs: "trace" },
      { id: "TXS-PATTERN-011", label: "Hidden order", needs: "calldata" },
      { id: "TXS-PATTERN-012", label: "Swap at any price", needs: "calldata" },
      { id: "TXS-PATTERN-013", label: "Absurd fee", needs: "simulation" },
    ],
  },
];

/** Checks that only make sense for a message to sign. */
export const SIGNATURE_AREA: Area = {
  id: "signature",
  title: "The message",
  question: "What would signing it allow?",
  checks: [
    { id: "TXS-SIGN-001", label: "Gives permission over tokens", needs: "recognized" },
    { id: "TXS-SIGN-002", label: "Moves tokens directly", needs: "recognized" },
    { id: "TXS-SIGN-003", label: "Gives assets away for nothing", needs: "recognized" },
    { id: "TXS-SIGN-004", label: "Blind signature", needs: "calldata" },
    { id: "TXS-SIGN-005", label: "Message nobody can read", needs: "calldata" },
    { id: "TXS-SIGN-006", label: "Sign-in for a different site", needs: "origin" },
    { id: "TXS-SIGN-007", label: "Made for another network", needs: "readable" },
    { id: "TXS-SIGN-008", label: "Shown differently than signed", needs: "readable" },
    { id: "TXS-SIGN-009", label: "Unknown message that may move assets", needs: "readable" },
    { id: "TXS-SIGN-010", label: "Pays far less than it should", needs: "recognized" },
    { id: "TXS-SIGN-011", label: "Moves money at an exchange", needs: "recognized" },
  ],
};

export interface CheckResult extends CheckDef {
  state: "flagged" | "clear" | "not_run";
  severity?: Severity;
  /** Why the check did not run. */
  reason?: string;
}

type Missing = (n: Needs) => string | undefined;

const NO_NAMES = "counterfeits are only known on Ethereum";

/** Which data the server had, read from what both kinds of report share. */
function sharedData(report: { enabledChecks: string[]; warnings?: string[] }) {
  const warnings = report.warnings ?? [];
  const has = (prefix: string) => report.enabledChecks.some((c) => c.startsWith(prefix));
  return {
    chain: has("contract-facts") && !warnings.some((w) => /contract facts unavailable|contract checks failed/.test(w)) ? undefined : "no on-chain data for every address",
    reputation: has("reputation:") ? undefined : "no reputation list is set up",
    source: !has("source-code:")
      ? "source code lookup is not set up for this network"
      : warnings.some((w) => /^source code of .* could not be looked up/.test(w))
        ? "the source code service did not answer for every contract"
        : undefined,
  };
}

function runAreas(areas: Area[], report: { findings: Finding[]; enabledChecks: string[]; warnings?: string[] }, missing: Missing): AreaResult[] {
  const flagged = new Map<string, Severity>();
  const flag = (id: string, severity: Severity) => {
    const cur = flagged.get(id);
    if (!cur || SEVERITY[severity].rank > SEVERITY[cur].rank) flagged.set(id, severity);
  };
  for (const f of report.findings) {
    flag(f.ruleId, f.severity);
    // The engine reports a listed address that only gets a permission once, as
    // a flagged spender (critical: blocklisted, high: suspicious). The address
    // checks must not say "nothing found" about it.
    if (f.ruleId === "TXS-APPROVAL-005") flag(f.severity === "critical" ? "TXS-INTERACT-001" : "TXS-INTERACT-002", f.severity);
  }
  const enabled = new Set(report.enabledChecks);
  const failed = new Set((report.warnings ?? []).map((w) => /^rule (\S+) did not complete/.exec(w)?.[1]).filter((x): x is string => Boolean(x)));
  return areas.map((area) => ({
    area,
    results: area.checks.map((c): CheckResult => {
      const severity = flagged.get(c.id);
      if (severity) return { ...c, state: "flagged", severity };
      if (!enabled.has(c.id)) return { ...c, state: "not_run", reason: "not enabled on this server" };
      if (failed.has(c.id)) return { ...c, state: "not_run", reason: "the check stopped with an error" };
      const reason = missing(c.needs);
      return reason ? { ...c, state: "not_run", reason } : { ...c, state: "clear" };
    }),
  }));
}

export interface AreaResult {
  area: Area;
  results: CheckResult[];
}

/** Works out, per check, whether it fired, stayed quiet, or had nothing to work with. */
export function checkResults(report: RiskReport): AreaResult[] {
  const sim = report.simulation;
  const success = sim?.status === "success";
  const reverted = sim?.status === "reverted";
  const noTrace = (sim?.incompleteReasons ?? []).some((r) => /no call trace|call trace unavailable/.test(r));
  const noTransfers = (sim?.incompleteReasons ?? []).some((r) => /asset transfers/.test(r));
  const noBalances = (sim?.incompleteReasons ?? []).some((r) => /balance diffs are not available/.test(r));
  const shared = sharedData(report);

  const missing: Missing = (n) => {
    switch (n) {
      case "chain":
      case "reputation":
      case "source":
        return shared[n];
      case "outcome":
        return success || reverted ? undefined : "not simulated";
      case "simulation":
        return reverted ? "the transaction fails, so nothing moves" : !success ? "not simulated" : noTransfers ? "the network endpoint reports no transfers" : undefined;
      case "balances":
        return missing("simulation") ?? (noBalances ? "this simulator does not track balances" : undefined);
      case "prices":
        return missing("balances") ?? (report.transaction.chainId === 1 ? undefined : "market prices are only known on Ethereum");
      case "names":
        return missing("simulation") ?? (report.transaction.chainId === 1 ? undefined : NO_NAMES);
      case "resale":
        // Only eth_simulateV1 can try a sale after the purchase.
        return missing("simulation") ?? (sim?.backend === "rpc-simulate" ? undefined : "this simulator cannot try to sell what was bought");
      case "history":
        return (report.warnings ?? []).some((w) => /^earlier payments could not be read/.test(w)) ? "your earlier payments could not be read" : undefined;
      case "trace":
        return !(success || reverted) ? "not simulated" : noTrace ? "no call trace from this simulator" : undefined;
      default:
        return undefined;
    }
  };
  return runAreas(AREAS, report, missing);
}

/** The checks behind a signing request. A Safe signature also has all the checks of the transaction it approves. */
export function signatureCheckResults(report: SignatureReport): AreaResult[] {
  const { kind } = report.signature;
  const shared = sharedData(report);
  const unread = kind === "opaque_data" ? "the message cannot be read" : undefined;
  const unknown = unread ?? (kind === "unknown_typed_data" ? "TxShield does not recognize this message" : undefined);
  const missing: Missing = (n) => {
    switch (n) {
      case "readable":
        return unread;
      case "recognized":
        return unknown;
      case "origin":
        return unread ?? ((report.warnings ?? []).some((w) => /site that asked is not known/.test(w)) ? "the site that asks is not known" : undefined);
      case "names":
        return unknown ?? (report.signature.chainId === 1 ? undefined : NO_NAMES);
      case "chain":
      case "reputation":
      case "source":
        return unread ?? shared[n];
      default:
        return undefined;
    }
  };
  if (report.transaction) return [...runAreas([SIGNATURE_AREA], report, missing), ...checkResults(report.transaction)];
  const permissions = AREAS.find((a) => a.id === "permissions")!;
  const parties = AREAS.find((a) => a.id === "counterparties")!;
  return [
    ...runAreas([SIGNATURE_AREA], report, missing),
    // The permission checks read a permission; without a known one they have nothing to read.
    ...runAreas([permissions], report, (n) => unknown ?? missing(n)),
    ...runAreas([{ ...parties, checks: parties.checks.filter((c) => ["TXS-INTERACT-001", "TXS-INTERACT-002", "TXS-INTERACT-004", "TXS-INTERACT-007", "TXS-INTERACT-009"].includes(c.id)) }], report, missing),
  ];
}
