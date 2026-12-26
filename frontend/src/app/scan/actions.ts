"use server";

import { isTxShieldError, type AnalysisResult, type AnalyzeInput, type AuthorizationInput, type CallInput, type DecodedCall, type FieldError, type SignatureInput, type SignatureResult, type TransactionLookup } from "@txshield/sdk";
import { txshield } from "@/lib/txshield";

export interface ActionError {
  message: string;
  code: string;
  fields: FieldError[];
  requestId?: string;
}

export type Result<T> = { ok: true; data: T } | { ok: false; error: ActionError };

function fail(e: unknown): { ok: false; error: ActionError } {
  if (isTxShieldError(e)) {
    return { ok: false, error: { message: e.message, code: e.code, fields: e.fields, requestId: e.requestId } };
  }
  // Never leak internal errors (paths, URLs) to the browser.
  console.error("scanner action failed", e);
  return { ok: false, error: { message: "Unexpected error while contacting the TxShield API", code: "unexpected", fields: [] } };
}

const str = (fd: FormData, k: string) => {
  const v = fd.get(k);
  return typeof v === "string" ? v.trim() : "";
};

const chainOf = (fd: FormData) => {
  const v = str(fd, "chainId");
  return /^\d+$/.test(v) ? BigInt(v) : 0;
};

/** Analyze a transaction, or a batch of calls, from the scanner form. */
export async function analyzeAction(fd: FormData): Promise<Result<AnalysisResult>> {
  let calls: CallInput[] | undefined;
  if (str(fd, "calls")) {
    try {
      calls = JSON.parse(str(fd, "calls"));
    } catch {
      return { ok: false, error: { message: "request validation failed", code: "client_validation", fields: [{ field: "calls", message: "are not valid JSON" }] } };
    }
  }
  let authorizationList: AuthorizationInput[] | undefined;
  if (str(fd, "authorizationList")) {
    try {
      authorizationList = JSON.parse(str(fd, "authorizationList"));
    } catch {
      return { ok: false, error: { message: "request validation failed", code: "client_validation", fields: [{ field: "authorizationList", message: "is not valid JSON" }] } };
    }
  }
  const input: AnalyzeInput = {
    chainId: chainOf(fd),
    from: str(fd, "from"),
    ...(authorizationList && { authorizationList }),
    ...(calls ? { calls } : { to: str(fd, "to") || undefined, value: str(fd, "value") || undefined, data: str(fd, "data") || undefined }),
    gas: str(fd, "gas") || undefined,
    block: str(fd, "block") || undefined,
    simulate: fd.get("simulate") === "on",
    abi: str(fd, "abi") || undefined,
    // Checks opened from the extension stay out of the history.
    ...(fd.get("private") === "on" && { persist: false }),
  };
  try {
    return { ok: true, data: await txshield().analyze(input) };
  } catch (e) {
    return fail(e);
  }
}

/** Check a message a site asks the wallet to sign. Never stored. */
export async function signatureAction(fd: FormData): Promise<Result<SignatureResult>> {
  const method = str(fd, "method") as SignatureInput["method"];
  // The exact text matters here (it is what gets signed), so it is not trimmed.
  const raw = fd.get("content");
  const content = typeof raw === "string" ? raw : "";
  const input: SignatureInput = {
    chainId: chainOf(fd),
    from: str(fd, "from"),
    method,
    ...(method.startsWith("eth_signTypedData") ? { typedData: content.trim() || undefined } : { message: content }),
    origin: str(fd, "origin") || undefined,
  };
  try {
    return { ok: true, data: await txshield().analyzeSignature(input) };
  } catch (e) {
    return fail(e);
  }
}

/** Look up a transaction by hash and return it as analyzer input. */
export async function lookupAction(fd: FormData): Promise<Result<TransactionLookup>> {
  try {
    return { ok: true, data: await txshield().getTransaction(str(fd, "hash"), { chainId: chainOf(fd) }) };
  } catch (e) {
    return fail(e);
  }
}

/** Decode calldata only (no sender, no simulation). */
export async function decodeAction(fd: FormData): Promise<Result<DecodedCall>> {
  try {
    return { ok: true, data: await txshield().decode({ data: str(fd, "data"), to: str(fd, "to") || undefined, abi: str(fd, "abi") || undefined }) };
  } catch (e) {
    return fail(e);
  }
}
