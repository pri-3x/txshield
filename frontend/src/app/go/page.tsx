import type { Metadata } from "next";
import Link from "next/link";
import { redirect } from "next/navigation";
import { PageHeader, Wrap, linkClass } from "@/components/ui";
import { searchTarget } from "@/lib/search";
import { txshield } from "@/lib/txshield";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Search" };

export default async function GoPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const q = typeof sp.q === "string" ? sp.q.slice(0, 200) : "";
  let chain = 1;
  try {
    chain = (await txshield().info()).chains[0]?.chainId ?? 1;
  } catch {
    // API unreachable: fall back to Ethereum; the target page reports the error.
  }
  const target = q ? searchTarget(q, chain) : null;
  if (target) redirect(target);
  return (
    <Wrap>
      <PageHeader
        title={q ? "That is not something we can look up" : "Nothing to search for"}
        lead={
          <>
            Search takes a transaction hash (0x and 64 characters), an address (0x and 40 characters) or a report ID. To check raw calldata, use the{" "}
            <Link href="/scan" className={linkClass}>
              scanner
            </Link>
            .
          </>
        }
      />
    </Wrap>
  );
}
