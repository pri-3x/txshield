import type { DecodedParam } from "@txshield/sdk";
import { describeAmount, visible } from "@/lib/format";
import { Hex } from "./ui";

function paramValue(p: DecodedParam): React.ReactNode {
  const v = p.value as unknown;
  if (typeof v === "string") {
    if (p.type.startsWith("address")) return <Hex value={v} />;
    if (/^u?int/.test(p.type)) return <span className="break-all tabular-nums">{describeAmount(v)}</span>;
    return <span className="break-all font-mono text-[14px]">{visible(v, 300)}</span>;
  }
  if (typeof v === "boolean") return <span className="font-mono text-[14px]">{String(v)}</span>;
  if (Array.isArray(v)) {
    if (v.length === 0) return <span className="text-ink-3">empty list</span>;
    const isTuple = typeof v[0] === "object" && v[0] !== null && "name" in (v[0] as object) && "type" in (v[0] as object);
    if (isTuple) return <ParamList params={v as DecodedParam[]} />;
    return (
      <ol className="list-decimal pl-5">
        {v.map((item, i) => (
          <li key={i}>{paramValue({ name: `[${i}]`, type: p.type.replace(/\[\d*\]$/, ""), value: item })}</li>
        ))}
      </ol>
    );
  }
  return <span className="text-ink-3">–</span>;
}

export function ParamList({ params }: { params: DecodedParam[] }) {
  return (
    <dl className="space-y-2 sm:space-y-1">
      {params.map((p, i) => (
        <div key={i} className="grid grid-cols-1 items-baseline gap-x-6 sm:grid-cols-[minmax(11rem,max-content)_1fr]">
          <dt className="text-ink-3">
            {visible(p.name, 80)} <span className="font-mono text-[13px]">{visible(p.type, 80)}</span>
          </dt>
          <dd className="min-w-0 text-ink">{paramValue(p)}</dd>
        </div>
      ))}
    </dl>
  );
}
