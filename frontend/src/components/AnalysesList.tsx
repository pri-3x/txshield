import Link from "next/link";
import type { AnalysisPage, AnalysisSummary } from "@txshield/sdk";
import { chainName, formatDateTime, nativeSymbol, shortHex, timeAgo, visible } from "@/lib/format";
import { CATEGORY, TONE } from "@/lib/risk";
import { isUnseen } from "@/lib/summary";
import { ScoreRing } from "./ScoreRing";
import { EmptyState, Tag } from "./ui";

/** What the transaction was, in a few words: "approve on 0x9fE4…a6e0". */
export function describe(a: Pick<AnalysisSummary, "kind" | "to" | "method" | "chainId">): { what: string; target?: string } {
  if (a.kind === "contract_creation") return { what: "New contract" };
  // Batches, and transactions a wallet sends to itself, have no target here:
  // it would be the sender, which is not stored.
  if (a.method?.startsWith("executeBatch(")) return { what: "Several calls in one batch" };
  if (!a.to) return { what: a.kind === "native_transfer" ? `${nativeSymbol(a.chainId)} transfer to itself` : "Call to its own address" };
  if (a.kind === "native_transfer") return { what: `${nativeSymbol(a.chainId)} transfer to`, target: a.to };
  return { what: a.method ? `${visible(a.method.split("(")[0], 40)} on` : "Unknown call to", target: a.to };
}

/** Stored analyses as rows; the whole row opens the report. */
export function AnalysesList({ page, empty, compact = false, hint }: { page: AnalysisPage; empty: string; hint?: string; compact?: boolean }) {
  if (page.items.length === 0) return <EmptyState title={empty}>{hint}</EmptyState>;
  return (
    <ul className="divide-y divide-line">
      {page.items.map((a) => {
        const d = describe(a);
        const label = isUnseen(a) ? "Unchecked" : CATEGORY[a.category].label;
        const findings = a.findingCount === 0 ? "No findings" : a.findingCount === 1 ? "1 finding" : `${a.findingCount} findings`;
        return (
          <li key={a.id} className="relative flex items-center gap-x-4 px-4 py-3.5 transition-colors hover:bg-ink/5 sm:gap-x-5 sm:px-6">
            <ScoreRing score={isUnseen(a) ? null : a.score} category={a.category} />
            <span className="min-w-0 flex-1">
              <Link href={`/analyses/${a.id}`} className="block break-words text-[16px] font-semibold text-ink after:absolute after:inset-0" title={a.method ? visible(a.method, 200) : undefined}>
                {d.what} {d.target && <span className="whitespace-nowrap font-mono text-[15px] font-normal">{shortHex(d.target)}</span>}
              </Link>
              <span className={`mt-0.5 block text-[14px] text-ink-3 ${compact ? "" : "md:hidden"}`}>
                <span className={`font-semibold ${TONE[a.category].ink} ${compact ? "" : "sm:hidden"}`}>{label}</span>
                <span className={compact ? "" : "sm:hidden"}> · </span>
                {chainName(a.chainId)} · <span className="whitespace-nowrap">{findings}</span> · <span className="whitespace-nowrap">{timeAgo(a.analyzedAt)}</span>
              </span>
            </span>
            {!compact && (
              <span className="w-24 shrink-0 max-sm:hidden">
                <Tag tone={a.category}>{label}</Tag>
              </span>
            )}
            {!compact && (
              <span className="flex shrink-0 gap-x-8 text-[15px] text-ink-3 max-md:hidden">
                <span className="w-32 truncate">{chainName(a.chainId)}</span>
                <span className="w-24">{findings}</span>
                <time dateTime={a.analyzedAt} title={formatDateTime(a.analyzedAt)} className="w-24 text-right">
                  {timeAgo(a.analyzedAt)}
                </time>
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
