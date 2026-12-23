"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV = [
  { href: "/", label: "Overview", match: (p: string) => p === "/" },
  { href: "/scan", label: "Scanner", match: (p: string) => p.startsWith("/scan") },
  { href: "/analyses", label: "History", match: (p: string) => p.startsWith("/analyses") },
  { href: "/address", label: "Addresses", match: (p: string) => p.startsWith("/address") },
];

export function NavLinks() {
  const path = usePathname() ?? "/";
  return (
    <ul className="flex gap-3 text-[14px] font-semibold min-[390px]:gap-4 sm:gap-6 sm:text-[15px]">
      {NAV.map((n) => {
        const active = n.match(path);
        return (
          <li key={n.href}>
            <Link
              href={n.href}
              aria-current={active ? "page" : undefined}
              className={`relative flex h-16 items-center transition-colors after:absolute after:inset-x-0 after:bottom-0 after:h-0.5 after:rounded-full ${active ? "text-ink after:bg-accent" : "text-ink-3 hover:text-ink"}`}
            >
              {n.label}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
