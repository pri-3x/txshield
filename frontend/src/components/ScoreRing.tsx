import type { RiskCategory } from "@txshield/sdk";
import { CATEGORY, CATEGORY_ORDER, TONE } from "@/lib/risk";

const GAP = 1.6;

/**
 * 0 to 100 as a ring in five arcs, one per risk band, filled up to the score.
 * The number inside is text, so it scales and can be read out. Without a score
 * (null) the ring stays empty around a question mark.
 */
export function ScoreRing({ score, category, size = "sm" }: { score: number | null; category: RiskCategory; size?: "sm" | "md" | "lg" }) {
  const width = size === "sm" ? 9 : 7;
  const r = 50 - width / 2;
  const arc = (from: number, length: number) => ({ pathLength: 100, strokeDasharray: `${length} 100`, strokeDashoffset: -from });
  return (
    <span className={`relative inline-grid shrink-0 place-items-center ${size === "lg" ? "size-28 sm:size-48" : size === "md" ? "size-36" : "size-12"}`}>
      <svg viewBox="0 0 100 100" fill="none" className="absolute inset-0 size-full -rotate-90" role="img" aria-label={score === null ? "No score" : `Score ${score} on a scale from 0 to 100`}>
        {CATEGORY_ORDER.map((c, i) => {
          const from = i * 20 + GAP / 2;
          const length = 20 - GAP;
          const filled = Math.min(length, Math.max(0, (score ?? 0) - from));
          return (
            <g key={c}>
              <title>{`${CATEGORY[c].label}: ${CATEGORY[c].range}`}</title>
              <circle cx="50" cy="50" r={r} strokeWidth={width} className="stroke-ink" strokeOpacity="0.16" {...arc(from, length)} />
              {filled > 0 && <circle cx="50" cy="50" r={r} strokeWidth={width} className={TONE[category].stroke} {...arc(from, filled)} />}
            </g>
          );
        })}
      </svg>
      {size === "sm" ? (
        <span className="text-[15px] font-semibold tabular-nums text-ink">{score ?? "?"}</span>
      ) : (
        <span className="flex flex-col items-center text-ink">
          <span className={`font-serif leading-[0.85] tracking-[-0.02em] ${size === "lg" ? "text-[3.25rem] sm:text-[5.25rem]" : "text-[4rem]"}`}>{score ?? "?"}</span>
          {score !== null && <span className="mt-1 text-[13px] text-ink-2 sm:mt-1.5 sm:text-[14px]">of 100</span>}
        </span>
      )}
    </span>
  );
}
