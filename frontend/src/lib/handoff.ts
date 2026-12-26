/**
 * Requests handed over by the browser extension's "Full report" link:
 * /scan#tx=<base64url JSON> or /scan#sig=<base64url JSON>. The part after
 * "#" never reaches a server. Anyone can write such a link, so only known
 * fields of the right type are taken from it; everything is then validated
 * again like typed input.
 */
export interface HandoffCall {
  to: string;
  value?: string;
  data?: string;
}

/** A contract whose code the account would run from now on (EIP-7702). */
export interface HandoffAuthorization {
  address: string;
  chainId?: string;
}

export type Handoff =
  | { kind: "tx"; chainId: string; from: string; to: string; value: string; data: string; gas: string; calls?: HandoffCall[]; authorizationList?: HandoffAuthorization[] }
  | { kind: "sig"; chainId: string; from: string; method: string; content: string; origin: string };

const MAX = 80_000;

/** A quantity as people read it: decimal, or the original text when it is not a number. */
function decimal(v: unknown): string {
  if (typeof v === "number") return String(v);
  if (typeof v !== "string") return "";
  return /^0x[0-9a-fA-F]{1,64}$/.test(v) ? BigInt(v).toString() : v;
}

const text = (v: unknown): string => (typeof v === "string" ? v : "");

export function parseHandoff(hash: string): Handoff | null {
  const m = /^#(tx|sig)=([A-Za-z0-9_-]+)$/.exec(hash);
  if (!m || m[2]!.length > MAX) return null;
  let raw: unknown;
  try {
    const bin = atob(m[2]!.replace(/-/g, "+").replace(/_/g, "/"));
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const common = { chainId: decimal(r.chainId), from: text(r.from) };
  if (m[1] === "sig") {
    const typed = r.typedData;
    const content = typeof typed === "string" ? typed : typeof typed === "object" && typed !== null ? JSON.stringify(typed) : text(r.message);
    return { kind: "sig", ...common, method: text(r.method), content, origin: text(r.origin) };
  }
  const calls = Array.isArray(r.calls)
    ? r.calls.slice(0, 100).map((c: unknown): HandoffCall => {
        const o = (typeof c === "object" && c !== null ? c : {}) as Record<string, unknown>;
        return { to: text(o.to), ...(o.value !== undefined && { value: decimal(o.value) }), ...(o.data !== undefined && { data: text(o.data) }) };
      })
    : undefined;
  const authorizationList = Array.isArray(r.authorizationList)
    ? r.authorizationList.slice(0, 16).map((a: unknown): HandoffAuthorization => {
        const o = (typeof a === "object" && a !== null ? a : {}) as Record<string, unknown>;
        return { address: text(o.address), ...(o.chainId !== undefined && { chainId: decimal(o.chainId) }) };
      })
    : undefined;
  return {
    kind: "tx",
    ...common,
    to: text(r.to),
    value: decimal(r.value) || "0",
    data: text(r.data),
    gas: decimal(r.gas),
    ...(calls && calls.length > 0 && { calls }),
    ...(authorizationList && authorizationList.length > 0 && { authorizationList }),
  };
}
