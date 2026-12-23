import type { ReactNode } from "react";
import type { Severity } from "@txshield/sdk";
import { SEVERITY, TONE, type Tone } from "@/lib/risk";
import { shortHex } from "@/lib/format";
import { CopyButton } from "./CopyButton";

/** Page gutter and measure. */
export function Wrap({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-[1200px] px-4 sm:px-10 ${className}`}>{children}</div>;
}

/** A page section: a serif heading, an optional lead-in, and its content. */
export function Section({ title, id, lead, actions, children, className = "" }: { title: ReactNode; id: string; lead?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section aria-labelledby={`${id}-title`} className={`min-w-0 ${className}`}>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
        <div className="min-w-0">
          <h2 id={`${id}-title`} className="font-serif text-title text-ink">
            {title}
          </h2>
          {lead && <p className="mt-2 max-w-[65ch] text-[16px] text-ink-3">{lead}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** A pane of glass for tables, lists and forms. `corners` adds the drafting marks. */
export function Sheet({ children, className = "", corners = false }: { children: ReactNode; className?: string; corners?: boolean }) {
  const pane = <div className={`glass min-w-0 rounded-[22px] ${className}`}>{children}</div>;
  if (!corners) return pane;
  return (
    <div className="relative">
      <Corners />
      {pane}
    </div>
  );
}

export function Corners() {
  return (
    <>
      <span aria-hidden="true" className="corner corner-tl max-sm:hidden" />
      <span aria-hidden="true" className="corner corner-br max-sm:hidden" />
    </>
  );
}

/** The page's headline in two tones: what matters in white, the rest of the sentence in grey. */
export function PageHeader({ title, rest, lead, actions }: { title: ReactNode; rest?: ReactNode; lead?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="pb-10 pt-14 sm:pb-12 sm:pt-20">
      <h1 className="max-w-[18ch] text-balance font-serif text-display text-ink">
        {title}
        {rest && <span className="text-ink-3"> {rest}</span>}
      </h1>
      {lead && <p className="mt-5 max-w-[58ch] text-[17px] leading-relaxed text-ink-2">{lead}</p>}
      {actions && <div className="mt-8 flex flex-wrap items-center gap-3">{actions}</div>}
    </div>
  );
}

/** A pen stroke under the one word a headline turns on. */
export function Underlined({ children }: { children: ReactNode }) {
  return (
    <span className="relative inline-block whitespace-nowrap">
      {children}
      <svg viewBox="0 0 200 12" preserveAspectRatio="none" fill="none" aria-hidden="true" className="pen absolute inset-x-0 -bottom-[0.08em] h-[0.16em] w-full overflow-visible">
        <path d="M2 7.5C38 3.5 70 9.5 104 6.5S170 3.5 198 6" strokeWidth="3" strokeLinecap="round" vectorEffect="non-scaling-stroke" className="stroke-accent" />
      </svg>
    </span>
  );
}

/** A small label. The meaning is always in the words, never in the colour alone. */
export function Tag({ tone, children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={`inline-flex h-6 items-center whitespace-nowrap rounded-full px-2.5 text-[13px] font-semibold ${tone ? TONE[tone].tag : "border border-line-strong text-ink-2"}`}>
      {children}
    </span>
  );
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return <Tag tone={SEVERITY[severity].tone}>{SEVERITY[severity].label}</Tag>;
}

/** An address or hash: monospace, shortened, full value in the tooltip, copyable. */
export function Hex({ value, short = true, copy = true, className = "" }: { value: string; short?: boolean; copy?: boolean; className?: string }) {
  if (!value) return <span className="text-ink-3">–</span>;
  return (
    <span className={`inline-flex max-w-full items-center gap-0.5 align-middle ${className}`}>
      <code className={`font-mono text-[0.92em] ${short ? "whitespace-nowrap" : "break-all"}`} title={value}>
        {short ? shortHex(value) : value}
      </code>
      {copy && <CopyButton value={value} />}
    </span>
  );
}

export function Facts({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="divide-y divide-line text-[15px]">
      {items.map(([k, v], i) => (
        <div key={i} className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-0.5 py-2.5 first:pt-0 last:pb-0">
          <dt className="text-ink-3">{k}</dt>
          <dd className="min-w-0 break-words text-ink sm:text-right">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Plain-spoken message. Only `tone` tints it, and only for risk or failure. */
export function Notice({ tone, title, children, alert = false }: { tone?: Tone; title: string; children?: ReactNode; alert?: boolean }) {
  return (
    <div role={alert ? "alert" : "status"} className={`rounded-2xl px-5 py-4 text-[15px] ${tone ? TONE[tone].tag : "glass-thin text-ink-2"}`}>
      <p className={`font-semibold ${tone ? "" : "text-ink"}`}>{title}</p>
      {children && <div className="mt-1 max-w-[75ch] leading-relaxed">{children}</div>}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-5 py-10 text-[15px]">
      <p className="font-semibold text-ink">{title}</p>
      {children && <div className="mt-1 max-w-[60ch] text-ink-3">{children}</div>}
    </div>
  );
}

export function TableWrap({ children, label }: { children: ReactNode; label: string }) {
  return (
    // "(scrollable table)" keeps the region's name distinct from its section's heading.
    <div role="region" aria-label={`${label} (scrollable table)`} tabIndex={0} className="overflow-x-auto rounded-xl">
      {children}
    </div>
  );
}

const btn = "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-full font-semibold";
export const btnPrimary = `btn-primary ${btn} h-12 px-5 text-[15px] disabled:opacity-60 sm:px-6 sm:text-[16px]`;
export const btnPrimarySmall = `btn-primary ${btn} h-10 px-4 text-[14px]`;
export const btnSecondary = `btn-glass ${btn} h-12 px-5 text-[15px] sm:px-6 sm:text-[16px]`;
export const btnSecondarySmall = `btn-glass ${btn} h-10 px-4 text-[14px]`;
export const inputClass =
  "well h-12 w-full rounded-xl border border-line-strong px-3.5 text-[16px] text-ink placeholder:text-ink-3 hover:border-ink-3 focus:border-accent aria-[invalid=true]:border-high-mark";
export const linkClass = "text-ink underline decoration-accent/60 decoration-1 underline-offset-4 hover:decoration-accent";

export const th = "whitespace-nowrap border-b border-line px-4 pb-2 text-left text-[14px] font-medium text-ink-3 first:pl-0 last:pr-0";
export const td = "border-b border-line px-4 py-3 align-middle text-[15px] first:pl-0 last:pr-0 [tr:last-child>&]:border-b-0";

export function Chevron({ className = "" }: { className?: string }) {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={`shrink-0 text-accent transition-transform ${className}`}
    >
      <path d="m6 3.5 4.5 4.5L6 12.5" />
    </svg>
  );
}

/** Plus that turns into a minus: the row can be opened. Needs a `group/fold` parent. */
export function Fold({ className = "" }: { className?: string }) {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" aria-hidden="true" className={`shrink-0 text-accent ${className}`}>
      <path d="M3 8h10" />
      <path d="M8 3v10" className="group-open/fold:hidden" />
    </svg>
  );
}

/** One collapsible pane, for detail most readers can skip. */
export function Disclosure({ title, meta, children, open }: { title: string; meta?: ReactNode; children: ReactNode; open?: boolean }) {
  return (
    <details open={open} className="glass group/fold rounded-2xl">
      <summary className="flex list-none items-center gap-4 rounded-2xl px-5 py-4 sm:px-6 [&::-webkit-details-marker]:hidden">
        <span className="min-w-0 flex-1 text-[16px] font-semibold text-ink">{title}</span>
        {meta && <span className="text-right text-[15px] text-ink-3">{meta}</span>}
        <Fold />
      </summary>
      <div className="px-5 pb-6 pt-1 sm:px-6">{children}</div>
    </details>
  );
}
