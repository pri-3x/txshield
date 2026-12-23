import type { AnalysisStats } from "@txshield/sdk";
import { CATEGORY, CATEGORY_ORDER, TONE } from "@/lib/risk";

/**
 * Share of analyses per risk band: one full-width bar in band order, with
 * every band named and counted underneath (so colour is never the only cue,
 * and the counts double as the table view).
 */
export function RiskDistribution({ stats }: { stats: AnalysisStats }) {
  const rows = CATEGORY_ORDER.map((c) => ({ c, n: stats.byCategory[c] ?? 0 }));
  const shown = rows.filter((r) => r.n > 0);
  const total = Math.max(
    1,
    shown.reduce((s, r) => s + r.n, 0),
  );
  const pct = (n: number) => `${Math.round((n / total) * 100)}%`;
  // Gap between fills, and a floor so a rare band stays visible.
  const gap = 0.35;
  const room = 100 - gap * (shown.length - 1);
  const raw = shown.map((r) => Math.max(1.2, (r.n / total) * room));
  const scale = room / raw.reduce((s, w) => s + w, 0);
  const segments = shown.map((r, i) => ({
    ...r,
    w: raw[i]! * scale,
    x: raw.slice(0, i).reduce((s, w) => s + w * scale + gap, 0),
  }));
  return (
    <figure>
      <svg
        viewBox="0 0 100 10"
        preserveAspectRatio="none"
        className="h-12 w-full rounded-xl sm:h-14"
        role="img"
        aria-label={`Analyses by risk band: ${rows.map((r) => `${CATEGORY[r.c].label} ${r.n}`).join(", ")}`}
      >
        {segments.map((s) => (
          <rect key={s.c} x={s.x} width={s.w} height="10" className={`${TONE[s.c].fill} transition-opacity hover:opacity-80`}>
            <title>{`${CATEGORY[s.c].label} (score ${CATEGORY[s.c].range}): ${s.n.toLocaleString("en-US")}, ${pct(s.n)}`}</title>
          </rect>
        ))}
      </svg>
      <figcaption>
        <dl className="mt-6 grid grid-cols-1 gap-x-6 sm:grid-cols-5">
          {rows.map(({ c, n }) => (
            <div key={c} className="flex items-center gap-x-3 border-b border-line py-2 last:border-b-0 sm:flex-wrap sm:border-b-0 sm:py-0">
              <dt className="flex flex-1 items-center gap-2 text-[15px] text-ink-2 sm:flex-none sm:basis-full">
                <span aria-hidden="true" className={`size-2.5 shrink-0 rounded-full ${TONE[c].mark}`} />
                {CATEGORY[c].label}
                <span className="text-ink-3">{CATEGORY[c].range}</span>
              </dt>
              <dd className="flex items-baseline gap-2 tabular-nums">
                <span className={`font-serif text-[2.25rem] leading-[1.2] ${n ? "text-ink" : "text-ink-3"}`}>{n.toLocaleString("en-US")}</span>
                <span className="w-10 text-right text-[15px] text-ink-3 sm:text-left">{pct(n)}</span>
              </dd>
            </div>
          ))}
        </dl>
      </figcaption>
    </figure>
  );
}
