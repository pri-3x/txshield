import type { ApprovalGrant, ApprovalWithState, AssetTransfer, BalanceChange, CallFrame, DecodedCall, Finding, RiskReport, SignatureReport, SimulationResult } from "@txshield/sdk";
import { SEVERITY, TONE } from "@/lib/risk";
import { KNOWN_SELECTORS, assetDisplay, chainName, describeAmount, formatDateTime, formatUnits, shortHex, visible } from "@/lib/format";
import { assetLabel, isSender } from "@/lib/summary";
import { ParamList } from "./ParamList";
import { SignedMessage } from "./SignedMessage";
import { Disclosure, Facts, Hex, TableWrap, Tag, td, th } from "./ui";

/** Everything behind the verdict, collapsed: most readers never need it, reviewers always do. */
export function TechnicalDetails({ report, stored }: { report: RiskReport; stored: boolean }) {
  const sim = report.simulation;
  const transfers = sim?.assetTransfers ?? [];
  const balances = sim?.status === "success" ? (sim.balanceChanges ?? []) : [];
  const method = report.decoded?.signature?.split("(")[0] ?? report.decoded?.selector;
  return (
    <div className="space-y-2.5">
      {report.decoded && (
        <Disclosure title="Decoded call" meta={method && <span className="font-mono text-[14px]">{visible(method, 60)}</span>}>
          <DecodedCallTree call={report.decoded} />
        </Disclosure>
      )}
      {report.approvals.length > 0 && (
        <Disclosure title="Token permissions" meta={report.approvals.length}>
          <ApprovalsTable approvals={report.approvals} />
        </Disclosure>
      )}
      {balances.length > 0 && (
        <Disclosure title="Balance changes" meta={balances.length}>
          <BalanceChangesTable changes={balances} chainId={report.transaction.chainId} />
        </Disclosure>
      )}
      {transfers.length > 0 && (
        <Disclosure title="Every transfer, in order" meta={transfers.length}>
          <TransfersList transfers={transfers} chainId={report.transaction.chainId} sender={report.transaction.from} />
        </Disclosure>
      )}
      {sim && (
        <Disclosure title="Call trace" meta={sim.trace ? `${countFrames(sim.trace)} calls` : "Not available"}>
          <Trace sim={sim} stored={stored} />
        </Disclosure>
      )}
      <Disclosure title="Score breakdown" meta={`${report.risk.score} of 100`}>
        <ScoreBreakdown report={report} />
      </Disclosure>
      <Disclosure title="About this analysis" meta={<span className="max-sm:hidden">{formatDateTime(report.analyzedAt)}</span>}>
        <RunFacts report={report} />
      </Disclosure>
    </div>
  );
}

/** The same for a signing request. A multisig approval also has the details of the transaction it approves. */
export function SignatureDetails({ report, showMessage }: { report: SignatureReport; showMessage: boolean }) {
  return (
    <div className="space-y-8">
      <div className="space-y-2.5">
        {showMessage && (
          <Disclosure title="Everything you would sign" meta={report.signature.primaryType && <span className="font-mono text-[14px]">{visible(report.signature.primaryType, 60)}</span>}>
            <SignedMessage signature={report.signature} />
          </Disclosure>
        )}
        {report.approvals.length > 0 && (
          <Disclosure title="Token permissions" meta={report.approvals.length}>
            <ApprovalsTable approvals={report.approvals} />
          </Disclosure>
        )}
        <Disclosure title="Score breakdown" meta={`${report.risk.score} of 100`}>
          <ScoreBreakdown report={report} />
        </Disclosure>
        <Disclosure title="About this analysis" meta={<span className="max-sm:hidden">{formatDateTime(report.analyzedAt)}</span>}>
          <div className="max-w-[46rem]">
            <Facts
              items={[
                [
                  "Asked with",
                  <span key="m" className="font-mono text-[14px]">
                    {report.signature.method}
                  </span>,
                ],
                ["Network", `${report.signature.chainName || chainName(report.signature.chainId)} (${report.signature.chainId})`],
                ["Analyzed", formatDateTime(report.analyzedAt)],
                ["Report ID", <Hex key="id" value={report.id} short={false} />],
                ["Engine", report.engineVersion],
              ]}
            />
            <p className="mt-5 break-words font-mono text-[13px] leading-relaxed text-ink-3">{report.enabledChecks.join(", ")}</p>
          </div>
        </Disclosure>
      </div>
      {report.transaction && (
        <div>
          <h3 className="mb-4 font-serif text-[1.75rem] leading-tight text-ink">The transaction this approves</h3>
          <TechnicalDetails report={report.transaction} stored={false} />
        </div>
      )}
    </div>
  );
}

function ScoreBreakdown({ report }: { report: Pick<RiskReport, "risk" | "findings"> }) {
  const byRule = new Map<string, Finding>();
  for (const f of report.findings) {
    const cur = byRule.get(f.ruleId);
    if (!cur || SEVERITY[f.severity].rank > SEVERITY[cur.severity].rank) byRule.set(f.ruleId, f);
  }
  const groups = new Map<string, { points: number; n: number }>();
  for (const c of report.risk.contributions) {
    const key = c.ruleId || c.fingerprint;
    const g = groups.get(key) ?? { points: 0, n: 0 };
    g.points += c.points;
    g.n += 1;
    groups.set(key, g);
  }
  const rows = [...groups.entries()].filter(([, g]) => g.points > 0).sort((a, b) => b[1].points - a[1].points);
  return (
    <div className="max-w-[46rem]">
      {rows.length === 0 ? (
        <p className="text-[15px] text-ink-2">No finding added to the score.</p>
      ) : (
        <ul className="space-y-4">
          {rows.map(([rule, g]) => {
            const f = byRule.get(rule);
            const w = Math.min(100, Math.max(1.5, g.points));
            return (
              <li key={rule}>
                <div className="flex items-baseline justify-between gap-4 text-[15px]">
                  <span className="text-ink">
                    {f?.title ?? rule}
                    {g.n > 1 && <span className="text-ink-3"> ×{g.n}</span>}
                  </span>
                  <span className="tabular-nums text-ink">{g.points.toFixed(1)}</span>
                </div>
                <svg viewBox="0 0 100 2" preserveAspectRatio="none" className="mt-1.5 h-2 w-full rounded-sm" aria-hidden="true">
                  <rect width="100" height="2" className="fill-ink" fillOpacity="0.12" />
                  <rect width={w} height="2" className={f ? TONE[SEVERITY[f.severity].tone].fill : "fill-ink-3"} />
                </svg>
              </li>
            );
          })}
        </ul>
      )}
      <p className="mt-5 text-[15px] leading-relaxed text-ink-3">
        Points are combined, not added: 100 × (1 − Π(1 − p)), with repeats of the same rule halved each time. A certain critical finding puts the score at 80 or more, a certain high one at 60 or more.
        Confidence says how complete the analysis was, not how harmless the transaction is.
      </p>
    </div>
  );
}

function RunFacts({ report }: { report: RiskReport }) {
  const sim = report.simulation;
  const simulation = !sim
    ? "Not requested"
    : sim.status === "success"
      ? `Succeeded, ${sim.completeness} detail (${sim.backend})`
      : sim.status === "reverted"
        ? `Failed on chain rules (${sim.backend})`
        : sim.status === "not_run"
          ? "Did not run"
          : "Could not run";
  const items: [React.ReactNode, React.ReactNode][] = [
    ["Simulation", simulation],
    ...(sim?.gasUsed ? ([["Gas used", sim.gasUsed.toLocaleString("en-US")]] as [string, string][]) : []),
    ...(sim?.durationMs ? ([["Simulation time", `${sim.durationMs.toLocaleString("en-US")} ms`]] as [string, string][]) : []),
    ["Network", `${report.transaction.chainName || chainName(report.transaction.chainId)} (${report.transaction.chainId})`],
    ["Block", sim?.blockNumber ? sim.blockNumber.toLocaleString("en-US") : report.transaction.block],
    ["Analyzed", formatDateTime(report.analyzedAt)],
    ["Report ID", <Hex key="id" value={report.id} short={false} />],
    ...(report.requestId
      ? ([
          [
            "Request ID",
            <code key="r" className="break-all font-mono text-[14px]">
              {visible(report.requestId, 200)}
            </code>,
          ],
        ] as [string, React.ReactNode][])
      : []),
    ["Engine", report.engineVersion],
  ];
  return (
    <div className="max-w-[46rem]">
      <Facts items={items} />
      <p className="mt-5 break-words font-mono text-[13px] leading-relaxed text-ink-3">{report.enabledChecks.join(", ")}</p>
    </div>
  );
}

function UnverifiedMark() {
  return (
    <span className="text-ink-3" title="Name and decimals reported by the token itself, unverified">
      *
    </span>
  );
}

function BalanceChangesTable({ changes, chainId }: { changes: BalanceChange[]; chainId: number }) {
  return (
    <TableWrap label="Balance changes">
      <table className="w-full border-collapse">
        <thead>
          <tr>
            <th scope="col" className={th}>
              Asset
            </th>
            <th scope="col" className={`${th} text-right`}>
              Before
            </th>
            <th scope="col" className={`${th} text-right`}>
              Change
            </th>
          </tr>
        </thead>
        <tbody>
          {changes.map((b, i) => {
            const d = assetDisplay(b.asset, b.delta, chainId);
            const before = assetDisplay(b.asset, b.before, chainId);
            const neg = b.delta.startsWith("-");
            return (
              <tr key={i}>
                <td className={td}>
                  <span className="text-ink">
                    {d.name}
                    {d.unverified && <UnverifiedMark />}
                  </span>
                  <span className="ml-2 font-mono text-[13px] text-ink-3">{b.asset.address ? shortHex(b.asset.address) : ""}</span>
                </td>
                <td className={`${td} text-right tabular-nums text-ink-2`}>{before.amount}</td>
                <td className={`${td} whitespace-nowrap text-right font-semibold tabular-nums text-ink`}>
                  {neg ? "−" : "+"}
                  {d.amount.replace(/^-/, "")}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </TableWrap>
  );
}

function TransfersList({ transfers, chainId, sender }: { transfers: AssetTransfer[]; chainId: number; sender: string }) {
  // Stored reports may redact the sender; either way, name it instead of showing hex.
  const who = (a: string) =>
    isSender(a, sender) ? (
      <span className="text-ink">this wallet</span>
    ) : (
      <span className="font-mono text-[14px]" title={a}>
        {shortHex(a)}
      </span>
    );
  return (
    <>
      <ol className="divide-y divide-line">
        {transfers.slice(0, 50).map((t, i) => {
          const d = assetLabel(t.asset, t.amount, chainId);
          return (
            <li key={i} className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-0.5 py-2.5 text-[15px]">
              <span className="text-ink-2">
                {who(t.from)} <span aria-label="to">→</span> {who(t.to)}
              </span>
              <span className="break-words tabular-nums text-ink">
                {d.label}
                {d.unverified && <UnverifiedMark />}
              </span>
            </li>
          );
        })}
      </ol>
      {transfers.length > 50 && <p className="pt-3 text-[14px] text-ink-3">Showing 50 of {transfers.length} transfers.</p>}
    </>
  );
}

function countFrames(f: CallFrame): number {
  return 1 + (f.calls ?? []).reduce((n, c) => n + countFrames(c), 0);
}

function Trace({ sim, stored }: { sim: SimulationResult; stored: boolean }) {
  return (
    <>
      {sim.trace ? (
        <div role="region" aria-label="Call trace (scrollable)" tabIndex={0} className="overflow-x-auto rounded-lg">
          <ul className="font-mono text-[14px] leading-7 text-ink-2">
            <TraceNode f={sim.trace} depth={0} last />
          </ul>
        </div>
      ) : (
        <p className="text-[15px] text-ink-2">
          {sim.status === "not_run" || sim.status === "error"
            ? `The simulation ${sim.status === "error" ? "could not run" : "did not run"}, so there is no trace.`
            : stored
              ? "Stored reports leave the trace out for privacy. Run the check again to see it."
              : "This simulator does not provide a trace."}
        </p>
      )}
      {(sim.incompleteReasons?.length || sim.notes?.length) && (
        <ul className="mt-4 space-y-1 text-[15px] text-ink-3">
          {sim.incompleteReasons?.map((r, i) => (
            <li key={`i${i}`}>Incomplete: {visible(r)}</li>
          ))}
          {sim.notes?.map((n, i) => (
            <li key={`n${i}`}>{visible(n)}</li>
          ))}
        </ul>
      )}
    </>
  );
}

function TraceNode({ f, depth, last }: { f: CallFrame; depth: number; last: boolean }) {
  const sel = f.input && f.input.length >= 10 ? f.input.slice(0, 10).toLowerCase() : "";
  const name = sel ? KNOWN_SELECTORS[sel] : undefined;
  const moves = f.value && f.value !== "0" && f.value !== "0x0";
  return (
    <li>
      <div className="flex items-baseline gap-x-2.5 whitespace-pre">
        {depth > 0 && (
          <span aria-hidden="true" className="text-ink-3">
            {"   ".repeat(depth - 1)}
            {last ? "└─" : "├─"}
          </span>
        )}
        <span className={f.type === "DELEGATECALL" ? "font-semibold text-ink" : "text-ink-3"}>{f.type.toLowerCase()}</span>
        {f.to && <span title={f.to}>{shortHex(f.to)}</span>}
        {name ? <span className="font-medium text-ink">{name}</span> : sel ? <span>{sel}</span> : null}
        {moves && <span className="text-ink">{formatUnits(f.value!)} native</span>}
        {f.error && <span className="font-sans font-medium text-high-ink">failed: {visible(f.revertReason || f.error, 120)}</span>}
      </div>
      {f.calls && f.calls.length > 0 && depth < 12 && (
        <ul>
          {f.calls.map((c, i) => (
            <TraceNode key={i} f={c} depth={depth + 1} last={i === f.calls!.length - 1} />
          ))}
        </ul>
      )}
    </li>
  );
}

export function DecodedCallTree({ call, depth = 0 }: { call: DecodedCall; depth?: number }) {
  const heading =
    call.kind === "native_transfer"
      ? "Plain transfer"
      : call.kind === "contract_creation"
        ? "Contract creation"
        : call.signature || (call.selector ? `Unrecognized function ${call.selector}` : "Unrecognized call");
  return (
    <div className={depth > 0 ? "border-l border-line-strong pl-4" : ""}>
      <div className="flex flex-wrap items-center gap-2 text-[15px]">
        {call.label && <span className="text-ink-3">{visible(call.label, 120)}</span>}
        <span className="break-all font-mono font-medium text-ink">{visible(heading, 300)}</span>
        {call.standard && <Tag>{call.standard.toUpperCase().replaceAll("|", " or ")}</Tag>}
        {call.callType !== "call" && <Tag tone="elevated">{call.callType}</Tag>}
      </div>
      <div className="mt-3 space-y-3 text-[15px]">
        {(call.target || call.value) && (
          <p className="flex flex-wrap items-center gap-x-6 text-ink-3">
            {call.target && (
              <span>
                Target <Hex value={call.target} className="text-ink" />
              </span>
            )}
            {call.value && <span>Value {formatUnits(call.value)} (native)</span>}
          </p>
        )}
        {call.params && call.params.length > 0 && <ParamList params={call.params} />}
        {call.candidates && call.candidates.length > 0 && <p className="text-ink-3">Other functions with this selector: {call.candidates.map((c) => visible(c, 200)).join(", ")}</p>}
        {call.warnings?.map((w, i) => (
          <p key={i} className="font-medium text-ink">
            Note: {visible(w)}
          </p>
        ))}
        {call.rawData && (
          <details>
            <summary className="w-fit text-ink-3 hover:text-ink">Raw calldata ({((call.rawData.length - 2) / 2).toLocaleString("en-US")} bytes)</summary>
            <p className="mt-2 break-all font-mono text-[13px] text-ink-3">{call.rawData}</p>
          </details>
        )}
        {call.children && call.children.length > 0 && (
          <div className="space-y-5 pt-2">
            {call.children.map((c, i) => (
              <DecodedCallTree key={i} call={c} depth={depth + 1} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function granted(a: ApprovalGrant | ApprovalWithState): string {
  if (a.revocation || a.approved === false) return "Access removed";
  if (a.approved) return "Whole collection";
  if (a.tokenId) return `NFT #${visible(a.tokenId, 40)}`;
  return describeAmount(a.amount);
}

function inForce(cur: ApprovalWithState["current"]): string {
  if (!cur) return "–";
  if (cur.error) return visible(cur.error, 200);
  if (cur.approvedForAll !== undefined) return cur.approvedForAll ? "Whole collection" : "None";
  if (cur.tokenApproved !== undefined) return cur.tokenApproved ? "Approved" : "None";
  return describeAmount(cur.amount);
}

function ApprovalsTable({ approvals }: { approvals: (ApprovalGrant | ApprovalWithState)[] }) {
  const hasCurrent = approvals.some((a) => "current" in a && a.current);
  return (
    <TableWrap label="Token permissions">
      <table className="w-full min-w-[38rem] border-collapse">
        <thead>
          <tr>
            <th scope="col" className={th}>
              Kind
            </th>
            <th scope="col" className={th}>
              Token
            </th>
            <th scope="col" className={th}>
              Who can use it
            </th>
            <th scope="col" className={th}>
              Amount
            </th>
            {hasCurrent && (
              <th scope="col" className={th}>
                In force now
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {approvals.map((a, i) => (
            <tr key={i}>
              <td className={td}>
                <span className="text-ink">{a.kind.replaceAll("_", " ")}</span>
                <span className="block text-[14px] text-ink-3">
                  {a.ownerIsSender ? "this wallet's assets" : "another contract's assets"}
                  {a.signed ? ", by signature" : ""}
                </span>
              </td>
              <td className={td}>
                <Hex value={a.token} />
              </td>
              <td className={td}>
                <Hex value={a.spender} />
              </td>
              <td className={`${td} tabular-nums ${a.unlimited ? "font-semibold text-ink" : "text-ink-2"}`}>{granted(a)}</td>
              {hasCurrent && <td className={`${td} tabular-nums text-ink-2`}>{inForce("current" in a ? a.current : undefined)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}
