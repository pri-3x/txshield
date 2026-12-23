import Link from "next/link";
import type { ReactNode } from "react";
import { isTxShieldError, type AnalysisPage, type AnalysisStats, type AnalysisSummary, type InfoResponse } from "@txshield/sdk";
import { AnalysesList } from "@/components/AnalysesList";
import { BarChart } from "@/components/BarChart";
import { GlassStack } from "@/components/GlassStack";
import { Icon, IconTile } from "@/components/icons";
import { RiskDistribution } from "@/components/RiskDistribution";
import { Notice, PageHeader, Section, Sheet, Underlined, Wrap, btnPrimary, btnSecondary, btnSecondarySmall } from "@/components/ui";
import { AREAS } from "@/lib/checks";
import { chainName, visible } from "@/lib/format";
import { apiLocation, txshield } from "@/lib/txshield";

export const dynamic = "force-dynamic";

async function load() {
  const api = txshield();
  const info = await api.info();
  if (!info.persistence) return { info, stats: null, recent: null, highRisk: null };
  const [stats, recent, highRisk] = await Promise.all([api.stats(), api.listAnalyses({ limit: 6 }), api.listAnalyses({ limit: 6, minScore: 60 })]);
  return { info, stats, recent, highRisk };
}

/** Headline on the left, the card stack on the right (from tablet width up). */
function Hero({ title, rest, lead, items, history = false }: { title: ReactNode; rest: ReactNode; lead?: ReactNode; items: AnalysisSummary[]; history?: boolean }) {
  return (
    <div className="grid grid-cols-1 items-center gap-x-10 lg:grid-cols-[minmax(0,1fr)_29rem] xl:grid-cols-[minmax(0,1fr)_31rem]">
      <PageHeader
        title={title}
        rest={rest}
        lead={lead}
        actions={
          <>
            <Link href="/scan" className={btnPrimary}>
              Check a transaction <Icon name="arrow" />
            </Link>
            {history && (
              <Link href="/analyses" className={btnSecondary}>
                Full history
              </Link>
            )}
          </>
        }
      />
      <div className="pb-10 pt-16 max-lg:hidden">
        <GlassStack items={items} />
      </div>
    </div>
  );
}

function summarize({ total, highRisk }: AnalysisStats): [string, ReactNode] {
  if (total === 0) return ["Nothing has been", <Underlined key="u">checked yet.</Underlined>];
  const all = `${total.toLocaleString("en-US")} transaction${total === 1 ? "" : "s"}`;
  return [
    `${highRisk === 0 ? "None" : highRisk.toLocaleString("en-US")} of ${all}`,
    <>
      scored <Underlined>high or critical.</Underlined>
    </>,
  ];
}

export default async function DashboardPage() {
  let data: { info: InfoResponse; stats: AnalysisStats | null; recent: AnalysisPage | null; highRisk: AnalysisPage | null };
  try {
    data = await load();
  } catch (e) {
    return (
      <Wrap>
        <PageHeader title="The TxShield API" rest="is not reachable." lead="The dashboard is running, but the service that does the checking did not answer." />
        <Notice tone="high" title={`Tried ${apiLocation()}`}>
          {isTxShieldError(e) ? `${e.kind}: ${visible(e.message)}.` : "Unexpected error."} Check that <code className="font-mono">txshield serve</code> is running, and that TXSHIELD_API_URL (and
          TXSHIELD_API_KEY, if the API needs a key) are set for the dashboard.
        </Notice>
      </Wrap>
    );
  }
  const { info, stats, recent, highRisk } = data;

  if (!stats || !recent || !highRisk) {
    return (
      <Wrap>
        <Hero
          title="See what it does,"
          rest={
            <>
              before you <Underlined>sign it.</Underlined>
            </>
          }
          lead="Paste in a transaction or a message. TxShield tells you what would leave the wallet, and what someone could take later."
          items={[]}
        />
        <div className="space-y-20">
          <Notice title="History is disabled on this server">Past reports and statistics need a database. Set TXSHIELD_DATABASE_URL on the API to keep them.</Notice>
          <WhatIsChecked />
          <Server info={info} />
        </div>
      </Wrap>
    );
  }

  const chains = Object.entries(stats.byChain)
    .map(([id, n]) => ({ label: chainName(Number(id)), value: n }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 8);

  const [title, rest] = summarize(stats);
  return (
    <Wrap>
      <Hero
        title={title}
        rest={rest}
        lead={
          stats.total === 0
            ? "Reports appear here as transactions are checked."
            : "TxShield runs a transaction on a private copy of the chain and tells you what would leave the wallet, before you sign."
        }
        items={highRisk.items.length ? highRisk.items : recent.items}
        history={stats.total > 0}
      />
      <div className="space-y-20">
        {stats.total > 0 && (
          <>
            <Section title="Risk distribution" id="dist">
              <Sheet corners className="p-5 sm:p-8">
                <RiskDistribution stats={stats} />
              </Sheet>
            </Section>

            <div className="grid grid-cols-1 gap-x-8 gap-y-16 lg:grid-cols-2">
              <Section
                title="High or critical"
                id="high-risk"
                actions={
                  highRisk.total > highRisk.items.length && (
                    <Link href="/analyses?minScore=60" className={btnSecondarySmall}>
                      All {highRisk.total.toLocaleString("en-US")}
                    </Link>
                  )
                }
              >
                <Sheet className="overflow-hidden">
                  <AnalysesList page={highRisk} compact empty="No report scored 60 or more" />
                </Sheet>
              </Section>
              <Section
                title="Latest"
                id="recent"
                actions={
                  <Link href="/analyses" className={btnSecondarySmall}>
                    Full history
                  </Link>
                }
              >
                <Sheet className="overflow-hidden">
                  <AnalysesList page={recent} compact empty="No reports yet" />
                </Sheet>
              </Section>
            </div>

            {chains.length > 1 && (
              <Section title="By network" id="by-network">
                <Sheet className="p-5 sm:p-8">
                  <BarChart title="Analyses by network" bars={chains} />
                </Sheet>
              </Section>
            )}
          </>
        )}
        {stats.total === 0 && <WhatIsChecked />}
        <Server info={info} />
      </div>
    </Wrap>
  );
}

/** First-run explanation: the questions every check answers. */
function WhatIsChecked() {
  return (
    <Section title="What gets checked" id="what">
      <Sheet corners className="p-3 sm:p-6">
        <ul className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {AREAS.map((a) => (
            <li key={a.id} className="glass-thin flex gap-3.5 rounded-2xl p-4">
              <IconTile name={a.id} />
              <div className="min-w-0">
                <h3 className="font-semibold text-ink">{a.title}</h3>
                <p className="text-[14px] text-ink-3">{a.question}</p>
              </div>
            </li>
          ))}
        </ul>
      </Sheet>
    </Section>
  );
}

function Server({ info }: { info: InfoResponse }) {
  const networks = info.chains.map((c) => chainName(c.chainId));
  return (
    <p className="border-t border-line pt-5 text-[15px] text-ink-3">
      {networks.length ? `Simulating on ${networks.join(", ")} with ${info.simulator}.` : "No network is connected, so transactions are read but not simulated."} {info.rules} checks, engine{" "}
      {info.version}.
    </p>
  );
}
