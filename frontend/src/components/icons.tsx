import type { ReactNode } from "react";

/** Line icons on a 20px grid. Always decorative: the words next to them carry the meaning. */
const PATHS = {
  outcome: <path d="M3 10h3.2l2.1-5.5 3.6 11 2.1-5.5H17" />,
  permissions: (
    <>
      <circle cx="6.75" cy="13.25" r="3.25" />
      <path d="m9.1 10.9 7-7M13.6 6.4l2.2 2.2M11.4 8.6l1.5 1.5" />
    </>
  ),
  counterparties: (
    <>
      <circle cx="7.5" cy="7" r="2.75" />
      <path d="M2.5 16.25c.3-2.9 2.2-4.5 5-4.5s4.7 1.6 5 4.5M13 4.5a2.75 2.75 0 0 1 0 5M14.5 12.1c1.8.5 2.8 1.9 3 4.15" />
    </>
  ),
  money: <path d="M3.5 7.25h11.75M12.25 4.25l3 3-3 3M16.5 12.75H4.75M7.75 9.75l-3 3 3 3" />,
  behaviour: <path d="m6.75 6.5-3.75 3.5 3.75 3.5M13.25 6.5l3.75 3.5-3.75 3.5M11.25 4.5l-2.5 11" />,
  signature: <path d="M3 16.5h14M4.5 13.5l.6-2.7 7.7-7.7a1.5 1.5 0 0 1 2.1 2.1l-7.7 7.7-2.7.6Z" />,
  out: <path d="M6 14 14 6M7.5 6H14v6.5" />,
  in: <path d="M14 6 6 14M12.5 14H6V7.5" />,
  later: (
    <>
      <circle cx="10" cy="10" r="6.75" />
      <path d="M10 6.25V10l2.5 1.75" />
    </>
  ),
  search: (
    <>
      <circle cx="9" cy="9" r="5.25" />
      <path d="m13 13 3.75 3.75" />
    </>
  ),
  arrow: <path d="M4 10h12M11.5 5.5 16 10l-4.5 4.5" />,
  database: (
    <>
      <ellipse cx="10" cy="5.5" rx="6" ry="2.5" />
      <path d="M4 5.5v9c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5v-9M4 10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5" />
    </>
  ),
  warning: <path d="M10 7.75v3.5M10 13.75v.01M8.7 3.9 2.6 14.3a1.5 1.5 0 0 0 1.3 2.2h12.2a1.5 1.5 0 0 0 1.3-2.2L11.3 3.9a1.5 1.5 0 0 0-2.6 0Z" />,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 18, className = "" }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      {PATHS[name]}
    </svg>
  );
}

/** An icon in a tile: teal beside explanations, plain in reports. */
export function IconTile({ name, plain = false }: { name: IconName; plain?: boolean }) {
  return (
    <span aria-hidden="true" className={`icon-tile ${plain ? "plain" : ""}`}>
      <Icon name={name} />
    </span>
  );
}

export function Logo() {
  return (
    <svg width="24" height="27" viewBox="0 0 24 27" aria-hidden="true" className="shrink-0">
      <path d="M12 .75 1.25 4.6v8.4c0 6.3 4.3 10.9 10.75 13.2 6.45-2.3 10.75-6.9 10.75-13.2V4.6L12 .75Z" className="fill-ink" />
      <path d="M6.25 10.5h11.5" stroke="#07090c" strokeWidth="2.4" />
      <path d="M6.25 15.25h6.5" stroke="#2f9c8d" strokeWidth="2.4" />
    </svg>
  );
}
