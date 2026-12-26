import type { AnalysisSummary, ApprovalGrant, AssetRef, Finding, RiskReport, SignatureReport, SignedAsset } from "@txshield/sdk";
import { assetDisplay, chainName, describeAmount, shortHex, visible } from "./format";
import { SEVERITY } from "./risk";

/**
 * Plain-language facts about a report: what leaves the wallet, what comes
 * back, and which permissions are handed out. Everything is derived from the
 * report; token names are untrusted, escaped with visible(), and marked "*".
 */

const REDACTED = "[redacted-sender]";
const FLAGGED_ADDRESS_RULES = new Set(["TXS-INTERACT-001", "TXS-INTERACT-002", "TXS-APPROVAL-005"]);

export interface Move {
  /** "0.01 ETH", "1,000 TUSD", "NFT #1" */
  label: string;
  unverified: boolean;
  /** Empty when a signed message does not name one. */
  counterparty: string;
  tokenAddress?: string;
}

export interface Permission {
  spender: string;
  token: string;
  /** "an unlimited amount of token 0xA0b8…eB48" */
  what: string;
  /** "Unlimited", "Whole collection", "#12" or an amount */
  amount: string;
  signed: boolean;
}

export interface Control {
  title: string;
  /** Who gets it, when the report names one. */
  by?: string;
}

export interface Effects {
  /** The simulation saw what moved, so an empty list means nothing did. */
  known: boolean;
  out: Move[];
  in: Move[];
  permissions: Permission[];
  revocations: ApprovalGrant[];
  /** Someone gets a say over the account itself: moves nothing now and names no token. */
  control: Control[];
  /** Lowercase addresses that a reputation rule flagged. */
  flagged: Set<string>;
}

/** The simulation ran and could see what moved. */
function sawMovements(report: RiskReport): boolean {
  const sim = report.simulation;
  return sim?.status === "success" && !(sim.incompleteReasons ?? []).some((r) => /no call trace, logs, or asset transfers/.test(r));
}

/**
 * What the server could not see, as a sentence, or "" when it saw enough for a
 * low score to mean something. The extension decides the same way (blindSpot
 * in extension/src/lib.js), so both say the same about a request.
 */
export function blindSpot(report: RiskReport | SignatureReport): string {
  const sig = "signature" in report ? report.signature : undefined;
  const warnings = report.warnings ?? [];
  if (sig && report.transaction) {
    // The transaction a multisig signature approves.
    const inner = report.transaction as RiskReport;
    return blindSpot({ ...inner, warnings: [...(inner.warnings ?? []), ...warnings] });
  }
  const chainId = sig ? sig.chainId : (report as RiskReport).transaction.chainId;
  const noNetwork = warnings.some((w) => /^no RPC endpoint is configured/.test(w)) ? `The TxShield server is not connected to ${chainName(chainId)}, so it` : "";
  if (!sig) {
    const r = report as RiskReport;
    if (r.simulation?.status === "reverted") return ""; // it is known to fail
    if (!sawMovements(r)) return `${noNetwork || "The transaction could not be simulated, so TxShield"} could not see what would leave the wallet.`;
  }
  const givesAway = report.approvals.some((a) => !a.revocation && a.approved !== false) || (sig !== undefined && (report as SignatureReport).outgoing.length > 0);
  if (givesAway && warnings.some((w) => /contract facts unavailable|contract facts .*not checked|contract checks failed/.test(w))) {
    return `${noNetwork || "The addresses could not be looked up, so TxShield"} could not check who would get the tokens.`;
  }
  return "";
}

/** Whether a low score in the history only means that little could be seen: a row knows how complete the simulation was, not why. */
export const isUnseen = (a: Pick<AnalysisSummary, "category" | "simulationCompleteness">) => a.category === "low" && a.simulationCompleteness === "none";

export function isSender(addr: string | undefined, sender: string): boolean {
  return addr !== undefined && (addr === REDACTED || addr.toLowerCase() === sender.toLowerCase());
}

/** "1,000 TUSD" / "NFT #1" / raw units named by token address when the token reports no decimals. */
export function assetLabel(asset: AssetRef, amount: string, chainId: number): { label: string; unverified: boolean } {
  const d = assetDisplay(asset, amount.replace(/^-/, ""), chainId);
  if (asset.kind === "erc721") return { label: d.amount === "1" ? d.name : `${d.amount} × ${d.name}`, unverified: d.unverified };
  if (d.raw) return { label: `${d.amount} base units of ${asset.symbol ? d.name : shortHex(asset.address ?? "token")}`, unverified: d.unverified };
  return { label: `${d.amount} ${d.name}`, unverified: d.unverified };
}

function sumMoves(report: RiskReport, direction: "out" | "in"): Move[] {
  const sender = report.transaction.from;
  const groups = new Map<string, { asset: AssetRef; amount: bigint; counterparty: string }>();
  for (const t of report.simulation?.assetTransfers ?? []) {
    const from = isSender(t.from, sender);
    const to = isSender(t.to, sender);
    if (from === to || (direction === "out" ? !from : !to) || !/^\d+$/.test(t.amount)) continue;
    const counterparty = direction === "out" ? t.to : t.from;
    const key = [t.asset.kind, t.asset.address, t.asset.tokenId, counterparty].join("|").toLowerCase();
    const g = groups.get(key);
    if (g) g.amount += BigInt(t.amount);
    else groups.set(key, { asset: t.asset, amount: BigInt(t.amount), counterparty });
  }
  return [...groups.values()]
    .filter((g) => g.amount > 0n)
    .map((g) => ({ ...assetLabel(g.asset, g.amount.toString(), report.transaction.chainId), counterparty: g.counterparty, tokenAddress: g.asset.address }));
}

export function effects(report: RiskReport): Effects {
  const known = sawMovements(report);
  // A transaction that fails grants and revokes nothing.
  const own = report.simulation?.status === "reverted" ? [] : report.approvals.filter((a) => a.ownerIsSender);
  const revoked = (a: ApprovalGrant) => a.revocation || a.approved === false;
  return {
    known,
    out: known ? sumMoves(report, "out") : [],
    in: known ? sumMoves(report, "in") : [],
    permissions: own.filter((a) => !revoked(a)).map(describePermission),
    revocations: own.filter(revoked),
    control: accountControl(report.findings, report.transaction.from, report.simulation?.status === "reverted"),
    flagged: flaggedAddresses(report.findings),
  };
}

/** The extension names the same ones (accountControl in extension/src/lib.js). */
function accountControl(findings: Finding[], from: string, fails = false): Control[] {
  const out: Control[] = [];
  for (const f of findings) {
    // Takes effect even when the transaction that carries it fails.
    if (f.ruleId === "TXS-APPROVAL-011") out.push({ title: "The whole account", by: f.subjects?.[0] });
    else if (!fails && (f.ruleId === "TXS-APPROVAL-009" || (f.ruleId === "TXS-PATTERN-004" && isSender(f.subjects?.[0], from)))) out.push({ title: visible(f.title, 120) });
  }
  return out;
}

function flaggedAddresses(findings: Finding[]): Set<string> {
  const flagged = new Set<string>();
  for (const f of findings) if (FLAGGED_ADDRESS_RULES.has(f.ruleId)) for (const s of f.subjects ?? []) flagged.add(s.toLowerCase());
  return flagged;
}

/** What using the signature would do. A Safe signature does what its transaction does. */
export function signatureEffects(report: SignatureReport): Effects {
  if (report.transaction) return effects(report.transaction);
  const move = (counterparty: "from" | "to") => (a: SignedAsset): Move => ({
    ...assetLabel(a.asset, a.amount, report.signature.chainId),
    counterparty: a[counterparty] ?? "",
    tokenAddress: a.asset.address,
  });
  const own = report.approvals.filter((a) => a.ownerIsSender);
  const revoked = (a: ApprovalGrant) => a.revocation || a.approved === false;
  return {
    known: true,
    out: report.outgoing.map(move("to")),
    in: report.incoming.map(move("from")),
    permissions: own.filter((a) => !revoked(a)).map(describePermission),
    revocations: own.filter(revoked),
    control: accountControl(report.findings, report.signature.from),
    flagged: flaggedAddresses(report.findings),
  };
}

function describePermission(a: ApprovalGrant): Permission {
  const token = shortHex(a.token);
  const base = { spender: a.spender, token: a.token, signed: Boolean(a.signed) };
  if (a.approved === true) return { ...base, what: `every NFT in collection ${token}`, amount: "Whole collection" };
  if (a.tokenId) return { ...base, what: `NFT #${visible(a.tokenId, 40)} of ${token}`, amount: `NFT #${visible(a.tokenId, 40)}` };
  if (a.unlimited) return { ...base, what: `an unlimited amount of token ${token}`, amount: "Unlimited" };
  return { ...base, what: `up to ${describeAmount(a.amount)} base units of token ${token}`, amount: describeAmount(a.amount) };
}

export function pointsByFinding(report: Pick<RiskReport, "risk">): Record<string, number> {
  const points: Record<string, number> = {};
  for (const c of report.risk.contributions) points[c.fingerprint] = (points[c.fingerprint] ?? 0) + c.points;
  return points;
}

/** Most severe first, then by how much each moved the score. */
export function rankFindings(findings: Finding[], points: Record<string, number>): Finding[] {
  return [...findings].sort((a, b) => SEVERITY[b.severity].rank - SEVERITY[a.severity].rank || (points[b.fingerprint] ?? 0) - (points[a.fingerprint] ?? 0));
}

function list(items: string[], max = 3): string {
  const shown = items.slice(0, max);
  const rest = items.length - shown.length;
  if (rest > 0) return `${shown.join(", ")} and ${rest} more`;
  return shown.length < 2 ? shown.join("") : `${shown.slice(0, -1).join(", ")} and ${shown.at(-1)}`;
}

const unique = (xs: string[]) => [...new Set(xs)];

const UNCHECKED = "This request could not be fully checked.";

/** One sentence that says what the transaction does. Never says "safe". */
export function headline(report: RiskReport): string {
  const fails = report.simulation?.status === "reverted";
  // An EIP-7702 hand-over takes effect even when the transaction that carries it fails.
  const handOver = report.findings.find((f) => f.ruleId === "TXS-APPROVAL-011" && SEVERITY[f.severity].rank >= SEVERITY.high.rank);
  if (handOver) return `This puts the whole account under the control of ${shortHex(visible(handOver.subjects?.[0] ?? "a contract", 60))}${fails ? ", even though the transaction itself would fail" : ""}.`;
  if (fails) return "This transaction would fail, and gas would still be spent.";
  const fx = effects(report);
  const name = (m: Move) => m.label + (m.unverified ? "*" : "");
  const who = (a: string) => `${shortHex(a)}${fx.flagged.has(a.toLowerCase()) ? ", a flagged address" : ""}`;
  const sends = unique(fx.out.map(name));
  const gets = unique(fx.in.map(name));
  const nothingBack = report.findings.some((f) => f.ruleId === "TXS-VALUE-003");

  // A payment must not hide a permission that a flagged address gets with it.
  const hidden = fx.permissions.find((x) => fx.flagged.has(x.spender.toLowerCase()));
  const also = hidden ? ` It also lets ${who(hidden.spender)}, take ${hidden.what}.` : "";
  if (sends.length && gets.length) return `This sends ${list(sends)} and brings back ${list(gets)}.${also}`;
  if (sends.length) {
    const to = unique(fx.out.map((m) => m.counterparty.toLowerCase()));
    const where = to.length === 1 ? `to ${who(fx.out[0]!.counterparty)}` : "out of the wallet";
    return `This sends ${list(sends)} ${where}.${also || (nothingBack ? " Nothing comes back." : "")}`;
  }
  const p = fx.permissions[0];
  if (p) return `This lets ${who(p.spender)}${fx.flagged.has(p.spender.toLowerCase()) ? "," : ""} take ${p.what}${fx.permissions.length > 1 ? `, and grants ${fx.permissions.length - 1} more permission${fx.permissions.length > 2 ? "s" : ""}` : ""}.`;

  if (blindSpot(report)) return UNCHECKED;
  const top = rankFindings(report.findings, pointsByFinding(report))[0];
  if (top && SEVERITY[top.severity].rank >= SEVERITY.medium.rank) return `${top.title}.`;
  if (gets.length) return `This brings in ${list(gets)}.`;
  if (fx.revocations.length) return `This removes ${shortHex(fx.revocations[0]!.spender)}'s access to token ${shortHex(fx.revocations[0]!.token)}.`;
  if (fx.known && report.simulation?.completeness === "full" && !report.simulation.balanceChanges?.length) return "This moves nothing in or out of the wallet.";
  return visible(report.verdict);
}

/** One sentence that says what the signature would do. Never says "safe". */
export function signatureHeadline(report: SignatureReport): string {
  const { kind, signIn } = report.signature;
  // Not "This Safe transaction": that reads as a promise.
  if (report.transaction && headline(report.transaction) === UNCHECKED) return UNCHECKED;
  if (report.transaction) return headline(report.transaction).replace(/^This (transaction )?/, "This multisig transaction ");
  if (kind === "opaque_data") return "This message cannot be read, so nobody can tell what it approves.";
  if (kind === "sign_in" && signIn) {
    const elsewhere = report.findings.some((f) => f.ruleId === "TXS-SIGN-006");
    return `This signs you in to ${visible(signIn.domain, 100)}${elsewhere ? ", not to the site that asks for it" : ""}.`;
  }
  const fx = signatureEffects(report);
  const name = (m: Move) => m.label + (m.unverified ? "*" : "");
  const who = (a: string) => `${shortHex(a)}${fx.flagged.has(a.toLowerCase()) ? ", a flagged address," : ""}`;
  const p = fx.permissions[0];
  if (p) return `Signing this lets ${who(p.spender)} take ${p.what}${fx.permissions.length > 1 ? `, and grants ${fx.permissions.length - 1} more permission${fx.permissions.length > 2 ? "s" : ""}` : ""}.`;
  const gives = unique(fx.out.map(name));
  const gets = unique(fx.in.map(name));
  if (gives.length) return `Signing this gives away ${list(gives)}${gets.length ? ` for ${list(gets)}` : ". Nothing comes back"}.`;
  if (gets.length) return `Signing this asks for ${list(gets)}.`;
  if (fx.revocations.length) return `Signing this removes ${shortHex(fx.revocations[0]!.spender)}'s access to token ${shortHex(fx.revocations[0]!.token)}.`;
  const top = rankFindings(report.findings, pointsByFinding(report))[0];
  if (top && SEVERITY[top.severity].rank >= SEVERITY.medium.rank) return `${top.title}.`;
  if (kind === "unknown_typed_data") return "TxShield does not recognize this message. Read it carefully before signing.";
  if (kind === "text") return "This signs the text below.";
  return visible(report.verdict);
}
