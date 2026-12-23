import Link from "next/link";
import { connection } from "next/server";
import { PageHeader, Wrap, btnPrimary, btnSecondary } from "@/components/ui";

export default async function NotFound() {
  // Render per request: a prebuilt page has no CSP nonce, so its scripts would be blocked.
  await connection();
  return (
    <Wrap>
      <PageHeader title="There is" rest="nothing here." lead="The page or report does not exist, or the report has expired under this server's retention policy." />
      <div className="flex flex-wrap gap-2">
        <Link href="/analyses" className={btnPrimary}>
          See history
        </Link>
        <Link href="/scan" className={btnSecondary}>
          Check a transaction
        </Link>
      </div>
    </Wrap>
  );
}
