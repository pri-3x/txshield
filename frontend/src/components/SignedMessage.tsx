import type { SignatureSummary } from "@txshield/sdk";
import { chainName, visible } from "@/lib/format";
import { ParamList } from "./ParamList";
import { Facts, Hex } from "./ui";

/** The content of a signing request. All of it is chosen by the site that asks. */
export function SignedMessage({ signature: s }: { signature: SignatureSummary }) {
  const d = s.domain;
  return (
    <div className="space-y-8 text-[15px]">
      {s.signIn && (
        <div className="max-w-[46rem]">
          <Facts
            items={[
              ["Signs in to", visible(s.signIn.domain, 300)],
              ["As", <Hex key="a" value={s.signIn.address} />],
              ...(s.signIn.uri ? [["Address of the service", visible(s.signIn.uri, 500)] as [string, string]] : []),
              ...(s.signIn.expirationTime ? [["Expires", visible(s.signIn.expirationTime, 60)] as [string, string]] : []),
            ]}
          />
        </div>
      )}
      {s.text && (
        <div
          role="region"
          aria-label="Message text"
          tabIndex={0}
          className="max-h-96 max-w-[80ch] overflow-auto whitespace-pre-wrap break-words well rounded-xl border border-line px-4 py-3 text-[15px] leading-relaxed text-ink"
        >
          {visible(s.text, 20_000)}
        </div>
      )}
      {d && (
        <div className="max-w-[46rem]">
          <Facts
            items={[
              ["Calls itself", `${visible(d.name, 100) || "Nothing"}${d.version ? `, version ${visible(d.version, 40)}` : ""}`],
              ...(d.verifyingContract ? [["Used by contract", <Hex key="c" value={d.verifyingContract} short={false} />] as [string, React.ReactNode]] : []),
              ...(d.chainId ? [["For network", /^\d{1,15}$/.test(d.chainId) ? `${chainName(Number(d.chainId))} (${d.chainId})` : visible(d.chainId, 80)] as [string, string]] : []),
              ...(s.primaryType
                ? [
                    [
                      "Message type",
                      <span key="t" className="font-mono text-[14px]">
                        {visible(s.primaryType, 100)}
                      </span>,
                    ] as [string, React.ReactNode],
                  ]
                : []),
            ]}
          />
        </div>
      )}
      {s.message && s.message.length > 0 && <ParamList params={s.message} />}
      {!s.text && !d && !s.message?.length && <p className="text-ink-2">{visible(s.description, 500)}</p>}
      {s.typeString && (
        <details>
          <summary className="w-fit text-ink-3 hover:text-ink">Exact type that is signed</summary>
          <p className="mt-2 break-all font-mono text-[13px] text-ink-3">{visible(s.typeString, 8000)}</p>
        </details>
      )}
    </div>
  );
}
