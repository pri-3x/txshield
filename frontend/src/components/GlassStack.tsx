import Link from "next/link";
import type { AnalysisSummary } from "@txshield/sdk";
import { AREAS } from "@/lib/checks";
import { chainName, shortHex, timeAgo } from "@/lib/format";
import { CATEGORY, TONE } from "@/lib/risk";
import { isUnseen } from "@/lib/summary";
import { describe } from "./AnalysesList";
import { Icon, Logo } from "./icons";
import { ScoreRing } from "./ScoreRing";

const PLACE = ["card3d-3", "card3d-2", "card3d-1"];

/**
 * The overview's picture: the riskiest recent reports as a fan of glass
 * cards, the first one in full with its score on a disc in front. Everything on it is real
 * and repeated in the lists below, so it is hidden from assistive tech.
 */
export function GlassStack({ items }: { items: AnalysisSummary[] }) {
  const first = items[0];
  if (!first) return <QuestionStack />;
  // Drawn back to front.
  const cards = items
    .slice(0, 3)
    .map((a, i) => ({ a, place: PLACE[i]! }))
    .reverse();
  return (
    <div aria-hidden="true" className="stack">
      {cards.map(({ a, place }) => {
        const d = describe(a);
        return (
          <Link key={a.id} href={`/analyses/${a.id}`} tabIndex={-1} className={`card3d ${place}`}>
            <span className="flex items-center gap-3 text-[13px] text-ink-2">
              <Logo />
              <span className="flex-1 font-semibold text-ink">
                {isUnseen(a) ? "Unchecked" : `${CATEGORY[a.category].label} ${a.score}`}
              </span>
              {timeAgo(a.analyzedAt)}
            </span>
            {a === first && (
              <>
                <span className="mt-6 block font-serif text-[1.875rem] leading-[1.05] text-ink">
                  {d.what} {d.target && <span className="block font-mono text-[1.0625rem] leading-8">{shortHex(d.target)}</span>}
                </span>
                <span className="mt-3 block text-[14px] text-ink-2">
                  {a.findingCount === 1 ? "1 finding" : `${a.findingCount} findings`}
                  <span className="block text-ink-3">{chainName(a.chainId)}</span>
                </span>
              </>
            )}
          </Link>
        );
      })}
      <span className={`disc float ${TONE[first.category].scope}`}>
        <ScoreRing score={isUnseen(first) ? null : first.score} category={first.category} size="md" />
      </span>
    </div>
  );
}

/** Before there is any report: the questions a check answers. */
function QuestionStack() {
  const cards = AREAS.filter((a) => a.id === "money" || a.id === "permissions" || a.id === "counterparties");
  return (
    <div aria-hidden="true" className="stack">
      {cards.map((area, i) => (
        <span key={area.id} className={`card3d ${PLACE[2 - i]}`}>
          <span className="flex items-center justify-between text-[14px] font-semibold text-ink">
            {area.title}
            <Icon name={area.id} />
          </span>
          {i === cards.length - 1 && <span className="mt-7 block font-serif text-[1.875rem] leading-[1.08] text-ink">{area.question}</span>}
        </span>
      ))}
    </div>
  );
}
