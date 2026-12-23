import type { Finding } from "@txshield/sdk";
import { CONFIDENCE_LABEL } from "@/lib/risk";
import { shortHex, visible } from "@/lib/format";
import { rankFindings } from "@/lib/summary";
import { EmptyState, Fold, SeverityTag, Sheet } from "./ui";

const SOURCE: Record<Finding["source"], string> = {
  fact: "Seen directly in the data",
  heuristic: "Inferred from a pattern",
  external: "Reported by an outside list",
};

/** Findings as an accordion, most severe first; the first one starts open. */
export function FindingsList({ findings, points, verdict }: { findings: Finding[]; points: Record<string, number>; verdict: string }) {
  const rows = rankFindings(findings, points);
  if (rows.length === 0) {
    return (
      <Sheet>
        <EmptyState title={visible(verdict)}>This does not mean the transaction is safe. See below which checks ran and which could not.</EmptyState>
      </Sheet>
    );
  }
  return (
    <ul className="space-y-2.5">
      {rows.map((f, i) => {
        const pts = points[f.fingerprint] ?? 0;
        // The same rule can fire for several tokens or contracts: say which.
        const subject = rows.some((o) => o !== f && o.title === f.title) ? f.subjects?.[0] : undefined;
        return (
          <li key={f.fingerprint}>
            <details open={i === 0} className="glass group/fold rounded-2xl">
              <summary className="flex list-none items-start gap-x-4 rounded-2xl px-5 py-4 sm:px-6 [&::-webkit-details-marker]:hidden">
                <span className="w-[4.75rem] shrink-0">
                  <SeverityTag severity={f.severity} />
                </span>
                <span className="min-w-0 flex-1 text-[17px] font-semibold leading-6 text-ink">
                  {f.title}
                  {subject && <span className="ml-2 whitespace-nowrap font-mono text-[14px] font-normal text-ink-3">{shortHex(visible(subject, 66))}</span>}
                </span>
                {pts > 0 && (
                  <span className="shrink-0 text-[15px] leading-6 tabular-nums text-ink-3 max-sm:hidden" title="How much this finding adds before findings are combined">
                    {pts.toFixed(0)} pts
                  </span>
                )}
                <Fold className="mt-1" />
              </summary>
              <div className="space-y-4 px-5 pb-6 text-[15px] leading-relaxed sm:pl-[7.25rem] sm:pr-12">
                <p className="break-words text-ink-2">{visible(f.description, 2000)}</p>
                <p>
                  <span className="font-semibold text-ink">What to do: </span>
                  <span className="text-ink-2">{f.mitigation}</span>
                </p>
                {f.falsePositiveNotes && (
                  <p>
                    <span className="font-semibold text-ink">When it can be harmless: </span>
                    <span className="text-ink-2">{f.falsePositiveNotes}</span>
                  </p>
                )}
                {f.evidence && f.evidence.length > 0 && (
                  <div>
                    <p className="font-semibold text-ink">Evidence</p>
                    <ul className="mt-1 space-y-1">
                      {f.evidence.map((e, j) => (
                        <li key={j} className="break-words font-mono text-[13px] text-ink-2">
                          {visible(e.detail, 1000)}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                <p className="text-[14px] text-ink-3">
                  {SOURCE[f.source]} · {CONFIDENCE_LABEL[f.confidence].toLowerCase()} · rule <span className="font-mono text-[13px]">{f.ruleId}</span>
                </p>
              </div>
            </details>
          </li>
        );
      })}
    </ul>
  );
}
