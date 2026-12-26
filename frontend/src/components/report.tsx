import type { ReactNode } from "react";
import type { RiskReport, SignatureReport } from "@txshield/sdk";
import { CATEGORY, CONFIDENCE_LABEL, SEVERITY, TONE } from "@/lib/risk";
import { chainName, formatDateTime, formatUnits, nativeSymbol, shortHex, visible } from "@/lib/format";
import { checkResults, signatureCheckResults, type AreaResult, type CheckResult } from "@/lib/checks";
import { blindSpot, effects, headline, pointsByFinding, signatureEffects, signatureHeadline, type Effects, type Move } from "@/lib/summary";
import { FindingsList } from "./FindingsList";
import { IconTile, type IconName } from "./icons";
import { ReportActions } from "./ReportActions";
import { ScoreRing } from "./ScoreRing";
import { SignedMessage } from "./SignedMessage";
import { SignatureDetails, TechnicalDetails } from "./TechnicalDetails";
import { Corners, Hex, Section, Sheet, Tag, Wrap } from "./ui";

/**
 * The security report, in the order a signer needs it: what it does and how
 * risky that is, what happens to the wallet, why it scored that way, what
 * was and was not checked, and last the raw detail.
 */
export function SecurityReport({ report, stored = false }: { report: RiskReport; stored?: boolean }) {
  const { transaction: tx, decoded, simulation: sim } = report;
  const method = decoded?.signature ? decoded.signature.split("(")[0] : undefined;
  const reverted = sim?.status === "reverted";
  return (
    <div>
      <Verdict
        report={report}
        stored={stored}
        title={headline(report)}
        facts={[
          ["From", isRedacted(tx.from) ? "Not stored" : <Hex key="f" value={tx.from} />],
          tx.batchSize ? ["Calls", `${tx.batchSize} in one batch`] : ["To", !tx.to ? "New contract" : isRedacted(tx.to) ? "Itself" : <Hex key="t" value={tx.to} />],
          ["Sends", `${formatUnits(tx.value)} ${nativeSymbol(tx.chainId)}`],
          ...(tx.batchSize
            ? []
            : ([["Function", method ? visible(method, 60) : decoded?.kind === "native_transfer" ? "None, plain transfer" : decoded?.selector ? `Unknown (${decoded.selector})` : "None"]] as Fact[])),
          ["Network", tx.chainName || chainName(tx.chainId)],
        ]}
      >
        {reverted && (
          <p className="mt-5 max-w-[60ch] break-words text-[17px] text-ink-2">
            The contract&apos;s reason: <span className="font-mono text-[16px]">{sim.revertReason ? visible(sim.revertReason) : "none given"}</span>
          </p>
        )}
      </Verdict>
      <Wrap className="space-y-20 pt-16">
        <WalletEffects title="What happens to the wallet" fx={effects(report)} unknown={reverted ? "Nothing, because it fails" : sim?.status === "success" ? "Unknown, the simulation could not see it" : "Unknown, it was not simulated"} />
        <WhyAndWhatToDo report={report} />
        <Checks areas={checkResults(report)} warnings={report.warnings} />
        <Section title="Technical details" id="details">
          <TechnicalDetails report={report} stored={stored} />
          <Disclaimer>{report.disclaimer}</Disclaimer>
        </Section>
      </Wrap>
    </div>
  );
}

/** The report for a message to sign. Same order; what it would allow takes the place of what a simulation saw. */
export function SignatureSecurityReport({ report }: { report: SignatureReport }) {
  const { signature: sig, transaction: inner } = report;
  const fx = signatureEffects(report);
  const reverted = inner?.simulation?.status === "reverted";
  const movesAssets = Boolean(inner) || fx.out.length + fx.in.length + fx.permissions.length + fx.revocations.length > 0;
  const until = sig.validUntil;
  return (
    <div>
      <Verdict
        report={report}
        stored={false}
        title={signatureHeadline(report)}
        facts={[
          ["Signs with", <Hex key="f" value={sig.from} />],
          ["Kind", SIGNATURE_KIND[sig.kind]],
          ...(sig.domain?.verifyingContract ? ([["Used by", <Hex key="c" value={sig.domain.verifyingContract} />]] as Fact[]) : []),
          ...(until !== undefined ? ([["Usable until", until > 32503680000 ? "No real end date" : formatDateTime(new Date(until * 1000).toISOString())]] as Fact[]) : []),
          ["Network", sig.chainName || chainName(sig.chainId)],
        ]}
      />
      <Wrap className="space-y-20 pt-16">
        {movesAssets && (
          <WalletEffects
            title={inner ? "What happens to the multisig" : "What signing this allows"}
            fx={fx}
            unknown={reverted ? "Nothing, because it fails" : "Unknown, it could not be simulated"}
          />
        )}
        {!movesAssets && (
          <Section title="What you would sign" id="message" lead="Written by the site that asks, so read it critically.">
            <Sheet className="p-5 sm:p-8">
              <SignedMessage signature={sig} />
            </Sheet>
          </Section>
        )}
        <WhyAndWhatToDo report={report} />
        <Checks areas={signatureCheckResults(report)} warnings={report.warnings} />
        <Section title="Technical details" id="details">
          <SignatureDetails report={report} showMessage={movesAssets} />
          <Disclaimer>{report.disclaimer}</Disclaimer>
        </Section>
      </Wrap>
    </div>
  );
}

const SIGNATURE_KIND: Record<SignatureReport["signature"]["kind"], string> = {
  token_permission: "Token permission",
  token_transfer: "Token transfer",
  marketplace_order: "Marketplace order",
  safe_transaction: "Multisig approval",
  account_permission: "Account permission",
  relayed_transaction: "Transaction sent for you",
  sign_in: "Sign-in",
  text: "Text message",
  unknown_typed_data: "Not recognized",
  opaque_data: "Unreadable data",
};

function Disclaimer({ children }: { children: string }) {
  return <p className="mt-4 max-w-[80ch] text-[14px] text-ink-3">{children}</p>;
}

function WhyAndWhatToDo({ report }: { report: RiskReport | SignatureReport }) {
  const n = report.findings.length;
  const unseen = blindSpot(report);
  return (
    <div className="grid grid-cols-1 gap-x-8 gap-y-16 lg:grid-cols-[minmax(0,1fr)_21rem]">
      <Section title={n === 0 || hidesScore(report) ? "Findings" : `Why it scored ${report.risk.score}`} id="findings" lead={n === 0 ? undefined : n === 1 ? "1 finding" : `${n} findings, most serious first`}>
        <FindingsList findings={report.findings} points={pointsByFinding(report)} verdict={unseen ? "Nothing found in the part that could be checked." : report.verdict} />
      </Section>
      {report.recommendations.length > 0 && (
        <Section title="What to do" id="recs">
          <ol className="space-y-2.5 text-[15px] leading-relaxed text-ink-2">
            {report.recommendations.map((r, i) => (
              <li key={i} className="glass-thin flex gap-3.5 rounded-2xl px-4 py-3.5">
                <span aria-hidden="true" className="w-4 shrink-0 text-center font-serif text-[1.5rem] leading-6 text-ink">
                  {i + 1}
                </span>
                <span className="min-w-0 break-words">{r}</span>
              </li>
            ))}
          </ol>
        </Section>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Verdict

type Fact = [string, ReactNode];

/** A low score says nothing about a request that was not fully checked. */
const hidesScore = (report: RiskReport | SignatureReport) => report.risk.category === "low" && blindSpot(report) !== "";

function Verdict({ report, stored, title, facts, children }: { report: RiskReport | SignatureReport; stored: boolean; title: string; facts: Fact[]; children?: ReactNode }) {
  const { risk } = report;
  const tone = TONE[risk.category];
  const unseen = blindSpot(report);
  const noScore = hidesScore(report);
  const Title = stored ? "h1" : "h2";
  return (
    <Wrap className={stored ? "pt-10 sm:pt-14" : ""}>
      <section aria-labelledby="verdict-title" className={`verdict rounded-[26px] ${tone.scope}`}>
        <Corners />
        <div className="grid grid-cols-1 items-center gap-x-12 gap-y-9 p-6 sm:p-10 lg:grid-cols-[minmax(0,1fr)_auto] lg:p-12">
          <div className="min-w-0">
            <Title id="verdict-title" className="max-w-[23ch] text-balance break-words font-serif text-verdict text-ink">
              {title}
            </Title>
            {unseen && <p className="mt-5 max-w-[60ch] break-words text-[17px] text-ink-2">{unseen}</p>}
            {children}
          </div>
          <div className="flex min-w-0 flex-wrap items-center gap-x-6 gap-y-4 lg:flex-col lg:text-center">
            <ScoreRing score={noScore ? null : risk.score} category={risk.category} size="lg" />
            <p className="leading-snug">
              <span className={`block text-[20px] font-semibold ${tone.ink}`}>{noScore ? "Not fully checked" : `${CATEGORY[risk.category].label} risk`}</span>
              <span className="text-[15px] text-ink-2">{noScore ? "Too little could be seen to score it" : `${CONFIDENCE_LABEL[risk.confidence]} in the analysis`}</span>
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-6 border-t border-line px-6 py-6 sm:px-10 lg:px-12">
          <dl className="grid min-w-0 grid-cols-2 gap-x-8 gap-y-4 text-[15px] sm:flex sm:flex-wrap sm:gap-x-10">
            {facts.map(([k, v]) => (
              <div key={k} className="min-w-0">
                <dt className="text-[14px] text-ink-2">{k}</dt>
                <dd className="flex min-h-7 items-center break-words font-semibold text-ink">{v}</dd>
              </div>
            ))}
          </dl>
          <ReportActions report={report} stored={stored} />
        </div>
      </section>
    </Wrap>
  );
}

const isRedacted = (a: string) => a === "[redacted-sender]";

// ---------------------------------------------------------------------------
// What happens to the wallet

/** unknown: what to say about movements nobody could observe. */
function WalletEffects({ title, fx, unknown }: { title: string; fx: Effects; unknown: string }) {
  const unverified = [...fx.out, ...fx.in].some((m) => m.unverified);
  return (
    <Section title={title} id="effects">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3 md:gap-4">
        <Effect title="Leaves" icon="out" empty={fx.known ? "Nothing" : unknown} moves={fx.out} word="to" flagged={fx.flagged} />
        <Effect title="Comes back" icon="in" empty={fx.known ? "Nothing" : unknown} moves={fx.in} word="from" flagged={fx.flagged} />
        <EffectPane title="Can be taken later" icon="later">
          {fx.control.map((c, i) => (
            <div key={i} className="mb-4">
              <p className={`break-words font-serif leading-[1.1] text-ink ${c.by ? "text-[2rem]" : "text-[1.6rem]"}`}>{c.title}</p>
              {c.by && (
                <p className="mt-1.5 flex flex-wrap items-center gap-x-1.5 text-[15px] text-ink-2">
                  by the contract <Hex value={c.by} />
                </p>
              )}
            </div>
          ))}
          {fx.permissions.length === 0 ? (
            fx.control.length === 0 && <p className="font-serif text-[2rem] leading-[1.1] text-ink">{fx.known ? "Nothing new" : unknown}</p>
          ) : (
            <ul className="space-y-4">
              {fx.permissions.slice(0, 4).map((p, i) => (
                <li key={i}>
                  <p className="break-words font-serif text-[2rem] leading-[1.1] text-ink">{p.amount.replace(/ \(.*\)$/, "")}</p>
                  <p className="mt-1.5 flex flex-wrap items-center gap-x-1.5 text-[15px] text-ink-2">
                    of token <Hex value={p.token} />
                  </p>
                  <p className="flex flex-wrap items-center gap-x-1.5 text-[15px] text-ink-2">
                    by <Hex value={p.spender} /> {fx.flagged.has(p.spender.toLowerCase()) && <Tag tone="critical">Flagged</Tag>}
                  </p>
                </li>
              ))}
            </ul>
          )}
          {fx.permissions.length > 4 && <p className="mt-3 text-[15px] text-ink-3">And {fx.permissions.length - 4} more, in the technical details.</p>}
          {fx.revocations.length > 0 && (
            <p className="mt-3 text-[15px] text-ink-2">Removes access for {fx.revocations.length === 1 ? shortHex(fx.revocations[0]!.spender) : `${fx.revocations.length} addresses`}.</p>
          )}
        </EffectPane>
      </div>
      {unverified && <p className="mt-6 text-[14px] text-ink-3">* Name and decimals come from the token itself and are not verified.</p>}
    </Section>
  );
}

function EffectPane({ title, icon, children }: { title: string; icon: IconName; children: ReactNode }) {
  return (
    <div className="glass min-w-0 rounded-[22px] p-5 sm:p-6">
      <div className="mb-5 flex items-center gap-3">
        <IconTile name={icon} plain />
        <h3 className="text-[16px] font-semibold text-ink">{title}</h3>
      </div>
      {children}
    </div>
  );
}

function Effect({ title, icon, empty, moves, word, flagged }: { title: string; icon: IconName; empty: string; moves: Move[]; word: string; flagged: Set<string> }) {
  return (
    <EffectPane title={title} icon={icon}>
      {moves.length === 0 ? (
        <p className="font-serif text-[2rem] leading-[1.1] text-ink">{empty}</p>
      ) : (
        <ul className="space-y-4">
          {moves.slice(0, 6).map((m, i) => (
            <li key={i}>
              <p className="break-words font-serif text-[2rem] leading-[1.1] text-ink">
                {m.label}
                {m.unverified && <span className="text-ink-3">*</span>}
              </p>
              {m.counterparty && (
                <p className="mt-1.5 flex flex-wrap items-center gap-x-1.5 text-[15px] text-ink-2">
                  {word} <Hex value={m.counterparty} /> {flagged.has(m.counterparty.toLowerCase()) && <Tag tone="critical">Flagged</Tag>}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
      {moves.length > 6 && <p className="mt-3 text-[15px] text-ink-3">And {moves.length - 6} more, in the technical details.</p>}
    </EffectPane>
  );
}

// ---------------------------------------------------------------------------
// What was checked

function Checks({ areas, warnings = [] }: { areas: AreaResult[]; warnings?: string[] }) {
  const all = areas.flatMap((a) => a.results);
  const count = (s: CheckResult["state"]) => all.filter((c) => c.state === s).length;
  const notRun = count("not_run");
  return (
    <Section
      title="What was checked"
      id="checks"
      lead={`${all.length} checks: ${count("flagged")} flagged something, ${count("clear")} found nothing${notRun ? `, ${notRun} could not run` : ""}. Finding nothing is not proof that nothing is wrong.`}
    >
      {warnings.length > 0 && (
        <div className="glass-thin mb-4 rounded-2xl px-5 py-4 text-[15px] text-ink-2 sm:px-6">
          <p className="font-semibold text-ink">Limits of this analysis</p>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {warnings.map((w, i) => (
              <li key={i} className="break-words">
                {visible(w)}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="gap-x-4 sm:columns-2 lg:columns-3">
        {areas.map(({ area, results }) => (
          <div key={area.id} className="glass mb-4 break-inside-avoid rounded-[22px] p-5 sm:p-6">
            <div className="flex gap-3.5">
              <IconTile name={area.id} plain />
              <div className="min-w-0">
                <h3 className="font-semibold leading-snug text-ink">{area.title}</h3>
                <p className="text-[14px] text-ink-3">{area.question}</p>
              </div>
            </div>
            <ul className="mt-4 text-[15px]">
              {results.map((c) => (
                <CheckRow key={c.id} check={c} />
              ))}
            </ul>
            <NotRunReasons results={results} />
          </div>
        ))}
      </div>
    </Section>
  );
}

function CheckRow({ check }: { check: CheckResult }) {
  if (check.state === "flagged") {
    return (
      <li className="flex items-center justify-between gap-3 border-t border-line py-2">
        <span className="font-semibold text-ink">{check.label}</span>
        <Tag tone={SEVERITY[check.severity!].tone}>{SEVERITY[check.severity!].label}</Tag>
      </li>
    );
  }
  const clear = check.state === "clear";
  return (
    <li className="flex items-baseline justify-between gap-3 border-t border-line py-2" title={check.reason && `Did not run: ${check.reason}`}>
      <span className={clear ? "text-ink-2" : "text-ink-3"}>{check.label}</span>
      <span className="shrink-0 text-[14px] text-ink-3">{clear ? "Nothing found" : "Did not run"}</span>
    </li>
  );
}

/** Says once per reason why checks could not run, instead of repeating it on every row. */
function NotRunReasons({ results }: { results: CheckResult[] }) {
  const reasons = [...new Set(results.map((r) => r.reason).filter((r): r is string => Boolean(r)))];
  if (reasons.length === 0) return null;
  return <p className="mt-2 text-[14px] text-ink-3">Did not run: {reasons.join("; ")}.</p>;
}
