import type { Metadata } from "next";
import Link from "next/link";
import { isTxShieldError, type AnalysisPage } from "@txshield/sdk";
import { AnalysesList } from "@/components/AnalysesList";
import { Notice, PageHeader, Sheet, Wrap, linkClass } from "@/components/ui";
import { visible } from "@/lib/format";
import { txshield } from "@/lib/txshield";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "History" };

const PAGE = 25;
const FILTERS = [
  { label: "All", minScore: undefined },
  { label: "Moderate and up", minScore: 20 },
  { label: "Elevated and up", minScore: 40 },
  { label: "High and critical", minScore: 60 },
  { label: "Critical", minScore: 80 },
];

export default async function HistoryPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const offset = typeof sp.offset === "string" && /^\d+$/.test(sp.offset) ? Math.min(Number(sp.offset), 10_000) : 0;
  const minScore = typeof sp.minScore === "string" && /^\d+$/.test(sp.minScore) ? Math.min(Number(sp.minScore), 100) : undefined;

  let page: AnalysisPage | null = null;
  let error: string | null = null;
  let disabled = false;
  try {
    page = await txshield().listAnalyses({ limit: PAGE, offset, minScore });
  } catch (e) {
    disabled = isTxShieldError(e) && e.code === "persistence_disabled";
    error = isTxShieldError(e) ? visible(e.message) : "Unexpected error";
  }
  const href = (o: number, m = minScore) => {
    const q = new URLSearchParams();
    if (o > 0) q.set("offset", String(o));
    if (m !== undefined) q.set("minScore", String(m));
    return `/analyses${q.size ? `?${q}` : ""}`;
  };

  return (
    <Wrap>
      <PageHeader title="Every check," rest="newest first." lead="Transactions checked on this server. Signatures and requests from the browser extension are never kept." />
      {error &&
        (disabled ? (
          <Notice title="History is disabled on this server">Past reports need a database. Set TXSHIELD_DATABASE_URL on the API to keep them.</Notice>
        ) : (
          <Notice tone="high" title="Could not load history">
            {error}
          </Notice>
        ))}
      {page && (
        <>
          <nav aria-label="Filter by risk" className="-mx-4 mb-5 overflow-x-auto px-4 [scrollbar-width:none] sm:mx-0 sm:px-0">
            <ul className="glass-thin inline-flex gap-1 whitespace-nowrap rounded-full p-1 text-[15px]">
              {FILTERS.map((f) => {
                const active = f.minScore === minScore;
                return (
                  <li key={f.label}>
                    <Link
                      href={f.minScore === undefined ? "/analyses" : `/analyses?minScore=${f.minScore}`}
                      aria-current={active ? "true" : undefined}
                      className={`flex h-10 items-center rounded-full px-4 font-semibold ${active ? "btn-primary" : "text-ink-3 hover:text-ink"}`}
                    >
                      {f.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </nav>
          <Sheet className="overflow-hidden">
            <AnalysesList
              page={page}
              empty={offset > 0 ? "No more reports" : minScore === undefined ? "Nothing has been checked yet" : "No report scored that high"}
              hint={offset === 0 && minScore === undefined ? "Reports appear here as transactions are checked." : undefined}
            />
          </Sheet>
          {page.total > 0 && (
            <nav aria-label="Pages" className="mt-4 flex items-center justify-between gap-4 text-[15px] text-ink-3">
              <span>
                {page.items.length ? `${(offset + 1).toLocaleString("en-US")}–${(offset + page.items.length).toLocaleString("en-US")} of ` : ""}
                {page.total.toLocaleString("en-US")}
              </span>
              <span className="flex gap-6">
                {offset > 0 && (
                  <Link className={linkClass} href={href(Math.max(0, offset - PAGE))}>
                    Newer
                  </Link>
                )}
                {offset + page.items.length < page.total && page.items.length > 0 && (
                  <Link className={linkClass} href={href(offset + PAGE)}>
                    Older
                  </Link>
                )}
              </span>
            </nav>
          )}
        </>
      )}
    </Wrap>
  );
}
