import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import Link from "next/link";
import type { ReactNode } from "react";
import { Icon, Logo } from "@/components/icons";
import { NavLinks } from "@/components/NavLinks";
import { Wrap, btnPrimarySmall } from "@/components/ui";
import "./globals.css";

// Self-hosted (the CSP allows fonts from this origin only). Geist and
// Instrument Serif, both SIL OFL 1.1.
const geist = localFont({ src: "./fonts/geist-latin.woff2", variable: "--font-geist", weight: "100 900", display: "swap" });
const geistMono = localFont({ src: "./fonts/geist-mono-latin.woff2", variable: "--font-geist-mono", weight: "100 900", display: "swap", preload: false });
const instrument = localFont({ src: "./fonts/instrument-serif-latin.woff2", variable: "--font-instrument", weight: "400", display: "swap" });

export const metadata: Metadata = {
  title: { default: "TxShield", template: "%s · TxShield" },
  description: "Check what an EVM transaction does before it is signed",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = { colorScheme: "dark", themeColor: "#07090c" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${geist.variable} ${geistMono.variable} ${instrument.variable}`}>
      <body className="relative flex flex-col font-sans text-[15px] leading-normal antialiased">
        <div aria-hidden="true" className="hero-lines" />
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-3 focus:z-30 focus:rounded-full focus:bg-ink focus:px-4 focus:py-2 focus:text-page">
          Skip to content
        </a>
        <header className="z-20 px-3 pt-3 sm:px-5 md:sticky md:top-0">
          <div className="glass-bar mx-auto flex max-w-[1260px] flex-wrap items-center gap-x-4 rounded-[18px] px-4 sm:gap-x-7 sm:px-5 lg:gap-x-9">
            <Link href="/" className="flex h-16 items-center gap-2.5 text-[16px] uppercase tracking-[0.09em] text-ink">
              <Logo />
              <span className="max-sm:sr-only">
                <span className="font-bold">Tx</span>
                <span className="font-light">Shield</span>
              </span>
            </Link>
            <nav aria-label="Main" className="max-sm:ml-auto">
              <NavLinks />
            </nav>
            <form action="/go" method="get" role="search" className="relative w-full pb-3.5 md:ml-auto md:w-48 md:pb-0 lg:w-72">
              <label htmlFor="global-search" className="sr-only">
                Search by transaction hash, address, or report ID
              </label>
              <Icon name="search" size={17} className="pointer-events-none absolute left-3.5 top-[11px] text-ink-3" />
              <input
                id="global-search"
                name="q"
                type="search"
                placeholder="Hash, address or report ID"
                autoComplete="off"
                spellCheck={false}
                className="well h-10 w-full rounded-full border border-line pl-10 pr-4 text-[15px] text-ink placeholder:text-ink-3 hover:border-line-strong"
              />
            </form>
            <Link href="/scan" className={`${btnPrimarySmall} max-xl:hidden`}>
              Check a transaction
            </Link>
          </div>
        </header>
        <main id="main" className="flex-1 overflow-x-clip pb-24">
          {children}
        </main>
        <footer className="border-t border-line">
          <Wrap className="py-6 text-[14px] text-ink-3">
            <p className="max-w-[80ch]">TxShield never signs or broadcasts transactions. Results describe what the enabled checks observed and are not a guarantee of safety.</p>
          </Wrap>
        </footer>
      </body>
    </html>
  );
}
