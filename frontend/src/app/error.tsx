"use client";

import { PageHeader, Wrap, btnPrimary } from "@/components/ui";

export default function ErrorPage({ reset }: { error: Error; reset: () => void }) {
  return (
    <Wrap>
      <div role="alert">
        <PageHeader title="This page" rest="could not be shown." lead="Something went wrong while rendering it. No transaction was signed or sent." />
      </div>
      <button type="button" onClick={reset} className={btnPrimary}>
        Try again
      </button>
    </Wrap>
  );
}
