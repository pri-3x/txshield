/**
 * Horizontal single-series bars. Labels and values are HTML so they stay
 * readable at any width; only the bar is SVG, because the strict CSP allows
 * no style attributes to size it with.
 */
export interface Bar {
  label: string;
  value: number;
}

export function BarChart({ title, bars }: { title: string; bars: Bar[] }) {
  const max = Math.max(1, ...bars.map((b) => b.value));
  return (
    <table className="w-full max-w-[46rem] border-collapse text-[15px]">
      <caption className="sr-only">{title}</caption>
      <thead className="sr-only">
        <tr>
          <th scope="col">Name</th>
          <th scope="col">Share of the largest</th>
          <th scope="col">Count</th>
        </tr>
      </thead>
      <tbody>
        {bars.map((b) => (
          <tr key={b.label} title={`${b.label}: ${b.value.toLocaleString("en-US")}`} className="group">
            <th scope="row" className="w-px whitespace-nowrap py-1.5 pr-5 text-left font-normal text-ink-2">
              {b.label}
            </th>
            <td className="py-1.5">
              <svg viewBox="0 0 100 4" preserveAspectRatio="none" className="block h-4 w-full" role="img" aria-label={`${Math.round((b.value / max) * 100)}%`}>
                {b.value > 0 && <rect width={Math.max(0.6, (b.value / max) * 100)} height="4" rx="1" className="fill-ink-3 transition-colors group-hover:fill-ink" />}
              </svg>
            </td>
            <td className="w-px py-1.5 pl-5 text-right font-medium tabular-nums text-ink">{b.value.toLocaleString("en-US")}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
