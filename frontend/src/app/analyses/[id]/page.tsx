import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { isTxShieldError, type RiskReport } from "@txshield/sdk";
import { SecurityReport } from "@/components/report";
import { Notice, PageHeader, Wrap } from "@/components/ui";
import { visible } from "@/lib/format";
import { txshield } from "@/lib/txshield";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Security report" };

export default async function AnalysisPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let report: RiskReport;
  try {
    report = await txshield().getAnalysis(id);
  } catch (e) {
    if (isTxShieldError(e) && (e.kind === "not_found" || e.code === "client_validation")) notFound();
    return (
      <Wrap>
        <PageHeader title="This report" rest="could not be loaded." />
        <Notice tone="high" title={isTxShieldError(e) ? `${e.kind}: ${visible(e.message)}` : "Unexpected error"} />
      </Wrap>
    );
  }
  return <SecurityReport report={report} stored />;
}
