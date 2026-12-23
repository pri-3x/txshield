import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { isTxShieldError, type AddressReport } from "@txshield/sdk";
import { AnalysesList } from "@/components/AnalysesList";
import { Facts, Hex, Notice, PageHeader, Section, Sheet, Tag, Wrap, btnPrimary, inputClass, linkClass } from "@/components/ui";
import { KNOWN_CHAINS, chainName, formatDateTime, visible } from "@/lib/format";
import { TONE, type Tone } from "@/lib/risk";
import { txshield } from "@/lib/txshield";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Address inspector" };

type Status = AddressReport["reputation"]["status"];
const STATUS: Record<Status, { label: string; tone?: Tone; text: string }> = {
  blocked: { label: "Blocked", tone: "critical", text: "A reputation source lists this address as malicious. Do not send to it or approve it." },
  suspicious: { label: "Suspicious", tone: "high", text: "A reputation source has warned about this address." },
  allowed: { label: "Allowed", text: "A reputation source lists this address as known." },
  unknown: { label: "No record", text: "No reputation source mentions this address. That says nothing either way, so confirm it through official channels." },
};

export default async function AddressPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const address = typeof sp.address === "string" ? sp.address.trim() : "";
  const offset = typeof sp.offset === "string" && /^\d+$/.test(sp.offset) ? Number(sp.offset) : 0;

  // Default to a network this server can actually read.
  let configured: number[] = [];
  try {
    configured = (await txshield().info()).chains.map((c) => c.chainId);
  } catch {
    // API unreachable: the lookup below reports it.
  }
  const chainId = typeof sp.chainId === "string" ? sp.chainId : String(configured[0] ?? 1);
  const chains = [...KNOWN_CHAINS].sort((a, b) => Number(configured.includes(b.id)) - Number(configured.includes(a.id)));

  let report: AddressReport | null = null;
  let error: string | null = null;
  if (address) {
    try {
      report = await txshield().inspectAddress(address, { chainId: /^\d+$/.test(chainId) ? BigInt(chainId) : 0, limit: 20, offset });
    } catch (e) {
      error = isTxShieldError(e) ? (e.fields.length ? e.fields.map((f) => `${f.field}: ${f.message}`).join("; ") : e.message) : "Unexpected error";
    }
  }
  const pageHref = (o: number) => `/address?${new URLSearchParams({ address, chainId, offset: String(o) })}`;

  return (
    <Wrap>
      <PageHeader title="Know who" rest="is on the other side." lead="Look up an address: what it is on chain, whether anyone has flagged it, and which checked transactions touched it." />
      <Sheet corners className="p-5 sm:p-7">
        <form method="get" className="grid grid-cols-1 gap-4 sm:grid-cols-[minmax(0,1fr)_14rem_auto] sm:items-end">
          <div>
            <label htmlFor="address" className="mb-2 block text-[15px] font-semibold text-ink">
              Address
            </label>
            <input id="address" name="address" defaultValue={address} placeholder="0x…" required spellCheck={false} autoComplete="off" className={`${inputClass} font-mono`} />
          </div>
          <div>
            <label htmlFor="chainId" className="mb-2 block text-[15px] font-semibold text-ink">
              Network
            </label>
            <select id="chainId" name="chainId" defaultValue={chainId} className={`${inputClass} select`}>
              {chains.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                  {configured.includes(c.id) ? "" : " (not connected)"}
                </option>
              ))}
            </select>
          </div>
          <button type="submit" className={btnPrimary}>
            Look up
          </button>
        </form>
      </Sheet>

      {error && (
        <div className="mt-8">
          <Notice tone="high" title="Could not look up this address" alert>
            {visible(error)}
          </Notice>
        </div>
      )}
      {report && <AddressDetails report={report} offset={offset} pageHref={pageHref} />}
    </Wrap>
  );
}

function AddressDetails({ report, offset, pageHref }: { report: AddressReport; offset: number; pageHref: (o: number) => string }) {
  const status = STATUS[report.reputation.status];
  const c = report.contract;
  const kind = !c ? "Unknown, this network is not connected" : c.isContract ? "Contract" : c.standards?.includes("eip7702-delegated") ? "Account with EIP-7702 delegation" : "Account (no code)";
  const facts: [ReactNode, ReactNode][] = [
    ["Type", kind],
    ["Network", chainName(report.chainId)],
    ...(c?.isContract ? ([["Code size", `${c.codeSize.toLocaleString("en-US")} bytes`]] as [string, string][]) : []),
    ...(c?.isProxy ? ([["Forwards to", <Hex key="i" value={c.implementation ?? ""} />]] as [string, ReactNode][]) : []),
    ...(c?.standards?.length ? ([["Standards", c.standards.map((s) => visible(s, 40)).join(", ")]] as [string, string][]) : []),
    ...(c?.isContract ? ([["Verified source", c.verified === undefined ? "Not checked" : c.verified ? "Yes" : "No"]] as [string, string][]) : []),
  ];
  return (
    <div className="mt-14 space-y-16">
      <section aria-labelledby="who-title" className={`grid grid-cols-1 gap-x-16 gap-y-8 rounded-[26px] p-6 sm:p-9 lg:grid-cols-2 ${status.tone ? `verdict ${TONE[status.tone].scope}` : "glass"}`}>
        <div className="min-w-0">
          <h2 id="who-title" className="text-[17px] font-semibold leading-snug text-ink">
            <Hex value={report.address} short={false} />
          </h2>
          <p className="mt-4">
            <Tag tone={status.tone}>{status.label}</Tag>
          </p>
          <p className="mt-2 max-w-[52ch] text-[15px] text-ink-2">{status.text}</p>
          {report.reputation.records.length > 0 && (
            <ul className="mt-5 space-y-3 text-[15px]">
              {report.reputation.records.map((r, i) => (
                <li key={i} className="border-t border-line pt-3">
                  <p className="break-words text-ink">{visible(r.reason, 300) || STATUS[r.status].label}</p>
                  <p className="text-[14px] text-ink-3">
                    {STATUS[r.status].label} by {visible(r.source, 80)} ({r.sourceKind}){r.updatedAt && !r.updatedAt.startsWith("0001") ? `, ${formatDateTime(r.updatedAt)}` : ""}
                  </p>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-5 text-[14px] text-ink-3">
            {report.reputation.sources.length ? `Sources asked: ${report.reputation.sources.map((s) => visible(s, 80)).join(", ")}` : "No reputation source is set up on this server."}
          </p>
        </div>
        <Facts items={facts} />
      </section>

      {report.warnings?.length ? (
        <Notice title="Some information is missing">
          <ul className="list-disc pl-5">
            {report.warnings.map((w, i) => (
              <li key={i}>{visible(w)}</li>
            ))}
          </ul>
        </Notice>
      ) : null}

      <Section title="Checked transactions with this address" id="history">
        <Sheet className="overflow-hidden">
          {report.history ? (
            <AnalysesList page={report.history} empty="None so far" hint="This server has not checked a transaction that involves this address." />
          ) : (
            <p className="px-5 py-6 text-[15px] text-ink-3">History is disabled on this server.</p>
          )}
        </Sheet>
        {report.history && (offset > 0 || report.history.total > offset + report.history.items.length) && (
          <nav aria-label="Pages" className="mt-4 flex justify-end gap-6 text-[15px]">
            {offset > 0 && (
              <Link className={linkClass} href={pageHref(Math.max(0, offset - 20))}>
                Newer
              </Link>
            )}
            {report.history.total > offset + report.history.items.length && (
              <Link className={linkClass} href={pageHref(offset + 20)}>
                Older
              </Link>
            )}
          </nav>
        )}
        <p className="mt-4 max-w-[75ch] text-[14px] text-ink-3">
          Only transactions checked here are listed. To read the permissions in force right now for a token and spender, run <code className="font-mono text-[13px]">txshield approval-check</code>.
        </p>
      </Section>
    </div>
  );
}
