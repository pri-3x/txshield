"use client";

import { useEffect, useRef, useState, useTransition, type KeyboardEvent, type ReactNode } from "react";
import type { AnalysisResult, DecodedCall, SignatureResult, TransactionLookup } from "@txshield/sdk";
import { SecurityReport, SignatureSecurityReport } from "@/components/report";
import { DecodedCallTree } from "@/components/TechnicalDetails";
import { Icon } from "@/components/icons";
import { Chevron, Hex, Notice, Section, Sheet, Wrap, btnPrimary, inputClass, linkClass } from "@/components/ui";
import { formatUnits, nativeSymbol, visible } from "@/lib/format";
import { parseHandoff, type HandoffAuthorization, type HandoffCall } from "@/lib/handoff";
import { analyzeAction, decodeAction, lookupAction, signatureAction, type ActionError } from "./actions";

type Mode = "params" | "signature" | "hash" | "calldata";
const MODES: { id: Mode; label: string }[] = [
  { id: "params", label: "Transaction" },
  { id: "signature", label: "Signature" },
  { id: "hash", label: "By hash" },
  { id: "calldata", label: "Calldata only" },
];

interface ChainOption {
  id: number;
  name: string;
  rpc: boolean;
}

type ScanResult = { kind: "transaction"; report: AnalysisResult } | { kind: "signature"; report: SignatureResult } | { kind: "decoded"; call: DecodedCall };

interface TxFields {
  chainId: string;
  from: string;
  to: string;
  value: string;
  data: string;
  gas: string;
  block: string;
}

const EMPTY: TxFields = { chainId: "", from: "", to: "", value: "0", data: "", gas: "", block: "" };

// Demo INPUTS only: they pre-fill the form so you can see the analysis of a
// typical shape. The analysis itself always runs against the real API.
const EXAMPLES: { label: string; fields: Partial<TxFields> }[] = [
  {
    label: "Unlimited token approval",
    fields: {
      to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      data: "0x095ea7b30000000000000000000000002222222222222222222222222222222222222222ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      value: "0",
    },
  },
  {
    label: "Control of a whole NFT collection",
    fields: {
      to: "0x57f1887a8BF19b14fC0dF6Fd9B2acc9Af147eA85",
      data: "0xa22cb46500000000000000000000000022222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000001",
      value: "0",
    },
  },
  { label: "Plain ETH transfer", fields: { to: "0x2222222222222222222222222222222222222222", data: "", value: "1000000000000000000" } },
];
const EXAMPLE_SENDER = "0x1111111111111111111111111111111111111111";

interface SigFields {
  method: string;
  content: string;
  origin: string;
}

const SIG_METHODS = [
  { id: "eth_signTypedData_v4", label: "Structured data (eth_signTypedData)" },
  { id: "personal_sign", label: "Text (personal_sign)" },
  { id: "eth_sign", label: "Raw data (eth_sign)" },
];

const SIG_EXAMPLES: { label: string; fields: (chainId: string, from: string) => SigFields }[] = [
  {
    label: "Token permit, no limit",
    fields: (chainId, from) => ({
      method: "eth_signTypedData_v4",
      origin: "",
      content: JSON.stringify(
        {
          types: {
            EIP712Domain: ["name:string", "version:string", "chainId:uint256", "verifyingContract:address"].map(typeField),
            Permit: ["owner:address", "spender:address", "value:uint256", "nonce:uint256", "deadline:uint256"].map(typeField),
          },
          primaryType: "Permit",
          domain: { name: "USD Coin", version: "2", chainId: Number(chainId) || 1, verifyingContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" },
          message: { owner: from, spender: "0x2222222222222222222222222222222222222222", value: ((1n << 256n) - 1n).toString(), nonce: 0, deadline: "1893456000" },
        },
        null,
        2,
      ),
    }),
  },
  {
    label: "Sign-in for a different site",
    fields: (chainId, from) => ({
      method: "personal_sign",
      origin: "https://free-airdrop.example",
      content: `app.example.org wants you to sign in with your Ethereum account:\n${from}\n\nWelcome back.\n\nURI: https://app.example.org\nVersion: 1\nChain ID: ${chainId || 1}\nNonce: k3x9q2m7\nIssued At: 2026-01-01T00:00:00Z`,
    }),
  },
  { label: "Raw data nobody can read", fields: () => ({ method: "eth_sign", origin: "", content: "0x5f16f4c7f149ac4f9510d9cf8cf384038ad348b3bcdc01915f95de12df9d1b02" }) },
];

function typeField(s: string) {
  const [name, type] = s.split(":");
  return { name, type };
}

export function Scanner({ chains, initialHash, initialChain }: { chains: ChainOption[]; initialHash?: string; initialChain?: number }) {
  const defaultChain = String(initialChain && chains.some((c) => c.id === initialChain) ? initialChain : (chains[0]?.id ?? 1));
  const [mode, setMode] = useState<Mode>(initialHash ? "hash" : "params");
  const [fields, setFields] = useState<TxFields>({ ...EMPTY, chainId: defaultChain });
  const [simulate, setSimulate] = useState(true);
  const [sig, setSig] = useState<SigFields>({ method: "eth_signTypedData_v4", content: "", origin: "" });
  const [batch, setBatch] = useState<HandoffCall[] | null>(null);
  const [delegates, setDelegates] = useState<HandoffAuthorization[] | null>(null);
  const [handedOver, setHandedOver] = useState(false);
  const [brokenLink, setBrokenLink] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [lookup, setLookup] = useState<TransactionLookup | null>(null);
  const [error, setError] = useState<ActionError | null>(null);
  const [pending, startTransition] = useTransition();
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const resultRef = useRef<HTMLDivElement>(null);

  const set = (k: keyof TxFields) => (e: { target: { value: string } }) => setFields((f) => ({ ...f, [k]: e.target.value }));
  const fieldError = (name: string) => error?.fields.find((f) => f.field === name)?.message;

  function run<T>(action: (fd: FormData) => Promise<{ ok: true; data: T } | { ok: false; error: ActionError }>, fd: FormData, onOk: (d: T) => void) {
    setError(null);
    setBrokenLink(false);
    startTransition(async () => {
      const res = await action(fd);
      if (res.ok) {
        onOk(res.data);
        requestAnimationFrame(() => {
          resultRef.current?.focus({ preventScroll: true });
          resultRef.current?.scrollIntoView({ block: "start" });
        });
      } else {
        // An old verdict next to new, rejected input would mislead.
        setResult(null);
        setError(res.error);
      }
    });
  }

  const analyze = (fd: FormData) => run(analyzeAction, fd, (report) => setResult({ kind: "transaction", report }));
  const checkSignature = (fd: FormData) => run(signatureAction, fd, (report) => setResult({ kind: "signature", report }));

  // A request handed over by the extension: fill in the form and check it
  // once. It is taken out of the address bar so that it does not linger in
  // the browser history.
  const opened = useRef(false);
  useEffect(() => {
    const { hash, pathname, search } = window.location;
    if (opened.current || !/^#(tx|sig)=/.test(hash)) return;
    opened.current = true;
    window.history.replaceState(window.history.state, "", pathname + search);
    const h = parseHandoff(hash);
    if (!h) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- the address bar can only be read in the browser
      setBrokenLink(true);
      return;
    }
    const fd = new FormData();
    const fill = (values: Record<string, string>) => Object.entries(values).forEach(([k, v]) => fd.set(k, v));
    setHandedOver(true);
    if (h.kind === "sig") {
      const { chainId, from, method, content, origin } = h;
      fill({ chainId, from, method, content, origin });
      setMode("signature");
      setFields((f) => ({ ...f, chainId, from }));
      setSig({ method, content, origin });
      checkSignature(fd);
    } else {
      const { chainId, from, to, value, data, gas, calls, authorizationList } = h;
      fill({ chainId, from, to, value, data, gas, simulate: "on", private: "on", ...(calls && { calls: JSON.stringify(calls) }), ...(authorizationList && { authorizationList: JSON.stringify(authorizationList) }) });
      setMode("params");
      setFields({ ...EMPTY, chainId, from, to, value, data, gas });
      setBatch(calls ?? null);
      setDelegates(authorizationList ?? null);
      analyze(fd);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs once, for the link that opened the page
  }, []);

  function onTabKey(e: KeyboardEvent, i: number) {
    const dir = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!dir) return;
    e.preventDefault();
    const next = (i + dir + MODES.length) % MODES.length;
    setMode(MODES[next]!.id);
    tabRefs.current[next]?.focus();
  }

  function pickExample(i: number) {
    const ex = EXAMPLES[i];
    if (!ex) return;
    setFields((f) => ({ ...f, ...EMPTY, chainId: f.chainId, from: f.from || EXAMPLE_SENDER, ...ex.fields }));
    setLookup(null);
    setBatch(null);
    setDelegates(null);
  }

  function pickSigExample(i: number) {
    const ex = SIG_EXAMPLES[i];
    if (!ex) return;
    const from = fields.from || EXAMPLE_SENDER;
    setFields((f) => ({ ...f, from }));
    setSig(ex.fields(fields.chainId, from));
  }

  return (
    <>
      <Wrap>
        <div role="tablist" aria-label="Input type" className="glass-thin grid max-w-full grid-cols-2 gap-1 rounded-[26px] p-1 sm:inline-flex sm:rounded-full">
          {MODES.map((m, i) => (
            <button
              key={m.id}
              ref={(el) => {
                tabRefs.current[i] = el;
              }}
              id={`tab-${m.id}`}
              role="tab"
              type="button"
              aria-selected={mode === m.id}
              aria-controls={`panel-${m.id}`}
              tabIndex={mode === m.id ? 0 : -1}
              onClick={() => setMode(m.id)}
              onKeyDown={(e) => onTabKey(e, i)}
              className={`h-10 whitespace-nowrap rounded-full px-5 text-[15px] font-semibold ${mode === m.id ? "btn-primary" : "border border-transparent text-ink-3 hover:text-ink"}`}
            >
              {m.label}
            </button>
          ))}
        </div>

        <div className="mt-6">
          <Sheet corners>
            {brokenLink && (
              <div className="px-5 pt-5 sm:px-8 sm:pt-8">
                <Notice tone="high" title="This link could not be read" alert>
                  It may have been cut off when it was copied. Nothing was checked. Open it again from the extension, or enter the request below.
                </Notice>
              </div>
            )}
            {error && (
              <div className="px-5 pt-5 sm:px-8 sm:pt-8">
                <Notice tone="high" title={error.fields.length > 0 ? (error.fields.length === 1 ? "One field needs fixing" : "Some fields need fixing") : visible(error.message)} alert>
                  {error.fields.length > 0 && (
                    <ul>
                      {error.fields.map((f, i) => (
                        <li key={i}>
                          {FIELD_NAMES[f.field] ?? f.field}: {visible(f.message)}
                        </li>
                      ))}
                    </ul>
                  )}
                  {error.requestId && <p className="mt-1 text-[14px]">Request ID {visible(error.requestId, 200)}</p>}
                </Notice>
              </div>
            )}

            {handedOver && (mode === "params" || mode === "signature") && (
              <p className="border-b border-line px-5 py-3 text-[15px] text-ink-2 sm:px-8">Filled in from the link you opened. Checks of this request are not saved.</p>
            )}

            {mode === "params" && (
              <div id="panel-params" role="tabpanel" aria-labelledby="tab-params" className="p-5 sm:p-8">
                {lookup && (
                  <div className="mb-6">
                    <Notice title={`Loaded transaction ${lookup.hash.slice(0, 10)}…, ready to check`}>
                      <ul>
                        {lookup.notes.map((n, i) => (
                          <li key={i}>{visible(n)}</li>
                        ))}
                      </ul>
                    </Notice>
                  </div>
                )}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    analyze(new FormData(e.currentTarget));
                  }}
                  className="space-y-6"
                  noValidate
                >
                  {handedOver && <input type="hidden" name="private" value="on" />}
                  {batch ? (
                    <>
                      <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                        <Field label="From" name="from" value={fields.from} onChange={set("from")} placeholder="0x…" hint="The wallet that would sign" mono required error={fieldError("from")} />
                        <ChainSelect chains={chains} value={fields.chainId} onChange={set("chainId")} error={fieldError("chainId")} />
                      </div>
                      <BatchCalls calls={batch} chainId={Number(fields.chainId)} onClear={() => setBatch(null)} />
                    </>
                  ) : (
                    <>
                      <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                        <Field label="From" name="from" value={fields.from} onChange={set("from")} placeholder="0x…" hint="The wallet that would sign" mono required error={fieldError("from")} />
                        <Field label="To" name="to" value={fields.to} onChange={set("to")} placeholder="0x…" hint="Leave empty to create a contract" mono error={fieldError("to")} />
                      </div>
                      <TextArea
                        label="Data"
                        hint="The calldata your wallet shows, starting with 0x. Leave empty for a plain transfer."
                        name="data"
                        value={fields.data}
                        onChange={set("data")}
                        error={fieldError("data")}
                      />
                      <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                        <Field label="Value in wei" name="value" value={fields.value} onChange={set("value")} hint="1 ETH is 1 followed by 18 zeros" mono error={fieldError("value")} />
                        <ChainSelect chains={chains} value={fields.chainId} onChange={set("chainId")} error={fieldError("chainId")} />
                      </div>
                    </>
                  )}
                  {delegates && <Delegates list={delegates} onClear={() => setDelegates(null)} />}
                  <details className="group/more" open={Boolean(fieldError("gas") || fieldError("block") || fieldError("abi")) || undefined}>
                    <summary className="flex w-fit list-none items-center gap-1.5 text-[15px] font-semibold text-ink [&::-webkit-details-marker]:hidden">
                      <Chevron className="group-open/more:rotate-90" />
                      More options
                    </summary>
                    <div className="mt-5 space-y-5">
                      <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                        <Field
                          label="Block"
                          name="block"
                          value={fields.block}
                          onChange={set("block")}
                          placeholder="latest"
                          hint="latest, safe, finalized, a number or a hash"
                          error={fieldError("block")}
                        />
                        <Field label="Gas limit" name="gas" value={fields.gas} onChange={set("gas")} placeholder="automatic" mono error={fieldError("gas")} />
                      </div>
                      <TextArea label="Contract ABI" hint="JSON. Helps name functions TxShield does not know." name="abi" error={fieldError("abi")} />
                      <label className="flex items-start gap-3 text-[15px] text-ink">
                        <input type="checkbox" name="simulate" checked={simulate} onChange={(e) => setSimulate(e.target.checked)} className="mt-0.5 size-[18px] accent-accent" />
                        <span>
                          Simulate it
                          <span className="block text-ink-3">Without this, TxShield only reads the calldata and cannot see what would move.</span>
                        </span>
                      </label>
                    </div>
                  </details>
                  <div className="flex flex-wrap items-center gap-x-6 gap-y-4 border-t border-line pt-6">
                    <SubmitButton pending={pending}>Analyze</SubmitButton>
                    <ExampleSelect labels={EXAMPLES.map((e) => e.label)} onPick={pickExample} />
                  </div>
                </form>
              </div>
            )}

            {mode === "signature" && (
              <div id="panel-signature" role="tabpanel" aria-labelledby="tab-signature" className="p-5 sm:p-8">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    checkSignature(new FormData(e.currentTarget));
                  }}
                  className="space-y-6"
                  noValidate
                >
                  <p className="max-w-[65ch] text-[15px] text-ink-2">
                    Some requests only ask for a signature, cost no gas and still hand over tokens. Paste the message your wallet shows. Never paste a signature or a recovery phrase.
                  </p>
                  <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                    <Field label="Signs with" name="from" value={fields.from} onChange={set("from")} placeholder="0x…" hint="The wallet that would sign" mono required error={fieldError("from")} />
                    <FieldShell id="f-method" label="Type of request" error={fieldError("method")}>
                      <select
                        id="f-method"
                        name="method"
                        value={sig.method}
                        onChange={(e) => setSig((s) => ({ ...s, method: e.target.value }))}
                        aria-invalid={fieldError("method") ? true : undefined}
                        aria-describedby={describedBy("f-method", { error: fieldError("method") })}
                        className={`${inputClass} select`}
                      >
                        {(SIG_METHODS.some((m) => m.id === sig.method) ? SIG_METHODS : [...SIG_METHODS, { id: sig.method, label: visible(sig.method, 40) }]).map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.label}
                          </option>
                        ))}
                      </select>
                    </FieldShell>
                  </div>
                  <TextArea
                    label="Message"
                    name="content"
                    rows={8}
                    value={sig.content}
                    onChange={(e) => setSig((s) => ({ ...s, content: e.target.value }))}
                    hint={sig.method.startsWith("eth_signTypedData") ? "The JSON with types, domain and message" : "The text, or data starting with 0x"}
                    required
                    error={fieldError("typedData") ?? fieldError("message")}
                  />
                  <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-2">
                    <Field
                      label="Website that asks"
                      name="origin"
                      value={sig.origin}
                      onChange={(e) => setSig((s) => ({ ...s, origin: e.target.value }))}
                      placeholder="https://…"
                      hint="Optional. Compared with the site named in a sign-in message"
                      error={fieldError("origin")}
                    />
                    <ChainSelect chains={chains} value={fields.chainId} onChange={set("chainId")} error={fieldError("chainId")} purpose="signature" />
                  </div>
                  <div className="flex flex-wrap items-center gap-x-6 gap-y-4 border-t border-line pt-6">
                    <SubmitButton pending={pending}>Check message</SubmitButton>
                    <ExampleSelect labels={SIG_EXAMPLES.map((e) => e.label)} onPick={pickSigExample} />
                  </div>
                </form>
              </div>
            )}

            {mode === "hash" && (
              <div id="panel-hash" role="tabpanel" aria-labelledby="tab-hash" className="p-5 sm:p-8">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    run(lookupAction, new FormData(e.currentTarget), (lk) => {
                      const t = lk.transaction;
                      setLookup(lk);
                      setBatch(null);
                      setDelegates(t.authorizationList?.length ? t.authorizationList : null);
                      setFields({ chainId: String(t.chainId), from: t.from, to: t.to ?? "", value: t.value ?? "0", data: t.data ?? "", gas: t.gas ?? "", block: t.block ?? "" });
                      setMode("params");
                    });
                  }}
                  className="space-y-6"
                  noValidate
                >
                  <p className="max-w-[65ch] text-[15px] text-ink-2">
                    Loads a transaction from the network and fills in its details for you. One that was already mined is replayed from the block before it.
                  </p>
                  <div className="grid grid-cols-1 gap-x-6 gap-y-5 md:grid-cols-[minmax(0,1fr)_16rem]">
                    <Field label="Transaction hash" name="hash" placeholder="0x…" mono required error={fieldError("hash")} defaultValue={initialHash} />
                    <ChainSelect chains={chains.filter((c) => c.rpc)} value={fields.chainId} onChange={set("chainId")} error={fieldError("chainId")} requireRpc />
                  </div>
                  <div className="border-t border-line pt-6">
                    <SubmitButton pending={pending}>Load transaction</SubmitButton>
                  </div>
                </form>
              </div>
            )}

            {mode === "calldata" && (
              <div id="panel-calldata" role="tabpanel" aria-labelledby="tab-calldata" className="p-5 sm:p-8">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    run(decodeAction, new FormData(e.currentTarget), (call) => setResult({ kind: "decoded", call }));
                  }}
                  className="space-y-6"
                  noValidate
                >
                  <p className="max-w-[65ch] text-[15px] text-ink-2">Translates calldata into a function and its arguments. It does not score anything: check the full transaction before signing.</p>
                  <TextArea label="Calldata" name="data" required error={fieldError("data")} />
                  <Field label="Target contract" name="to" placeholder="0x…" hint="Optional" mono error={fieldError("to")} />
                  <TextArea label="Contract ABI" hint="Optional JSON. Helps name functions TxShield does not know." name="abi" error={fieldError("abi")} />
                  <div className="border-t border-line pt-6">
                    <SubmitButton pending={pending}>Decode</SubmitButton>
                  </div>
                </form>
              </div>
            )}
          </Sheet>
        </div>
      </Wrap>

      <div ref={resultRef} tabIndex={-1} aria-live="polite" aria-busy={pending} className="mt-16 scroll-mt-28 outline-none empty:hidden">
        {pending && (
          <Wrap>
            <p className="glass rounded-[22px] px-6 py-6 text-[17px] text-ink-2 sm:px-10">
              {mode === "signature" ? "Reading the message and checking who it deals with." : "Running the transaction on a private copy of the chain. This can take a few seconds."}
            </p>
          </Wrap>
        )}
        {!pending && result?.kind === "transaction" && <SecurityReport key={result.report.id} report={result.report} />}
        {!pending && result?.kind === "signature" && <SignatureSecurityReport key={result.report.id} report={result.report} />}
        {!pending && result?.kind === "decoded" && (
          <Wrap>
            <Section title="Decoded call" id="decoded">
              <Sheet className="p-5 sm:p-8">
                <DecodedCallTree call={result.call} />
              </Sheet>
            </Section>
          </Wrap>
        )}
      </div>
    </>
  );
}

const FIELD_NAMES: Record<string, string> = {
  from: "From",
  to: "To",
  value: "Value",
  data: "Data",
  gas: "Gas limit",
  block: "Block",
  chainId: "Network",
  hash: "Transaction hash",
  abi: "Contract ABI",
  method: "Type of request",
  typedData: "Message",
  message: "Message",
  origin: "Website that asks",
  calls: "Calls",
};

interface FieldProps {
  label: string;
  name: string;
  value?: string;
  defaultValue?: string;
  onChange?: (e: { target: { value: string } }) => void;
  placeholder?: string;
  hint?: string;
  mono?: boolean;
  required?: boolean;
  error?: string;
  rows?: number;
}

/** Label above, one line below: the error when there is one, otherwise the hint. */
function FieldShell({ id, label, required, hint, error, children }: { id: string; label: string; required?: boolean; hint?: string; error?: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="mb-2 block text-[15px] font-semibold text-ink">
        {label}
        {required && <span className="font-normal text-ink-3"> (required)</span>}
      </label>
      {children}
      {error ? (
        <p id={`${id}-err`} className="mt-1.5 text-[14px] font-semibold text-high-ink">
          {error}
        </p>
      ) : (
        hint && (
          <p id={`${id}-hint`} className="mt-1.5 text-[14px] text-ink-3">
            {hint}
          </p>
        )
      )}
    </div>
  );
}

const describedBy = (id: string, p: { error?: string; hint?: string }) => (p.error ? `${id}-err` : p.hint ? `${id}-hint` : undefined);

function Field(props: FieldProps) {
  const id = `f-${props.name}`;
  return (
    <FieldShell id={id} {...props}>
      <input
        id={id}
        name={props.name}
        {...(props.onChange ? { value: props.value ?? "", onChange: props.onChange } : { defaultValue: props.defaultValue })}
        placeholder={props.placeholder}
        required={props.required}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={props.error ? true : undefined}
        aria-describedby={describedBy(id, props)}
        className={`${inputClass} ${props.mono ? "font-mono" : ""}`}
      />
    </FieldShell>
  );
}

function TextArea(props: FieldProps) {
  const id = `f-${props.name}`;
  return (
    <FieldShell id={id} {...props}>
      <textarea
        id={id}
        name={props.name}
        rows={props.rows ?? 4}
        {...(props.onChange ? { value: props.value ?? "", onChange: props.onChange } : {})}
        required={props.required}
        spellCheck={false}
        aria-invalid={props.error ? true : undefined}
        aria-describedby={describedBy(id, props)}
        className={`${inputClass} h-auto break-all py-3 font-mono`}
      />
    </FieldShell>
  );
}

function ChainSelect({
  chains,
  value,
  onChange,
  error,
  requireRpc,
  purpose = "transaction",
}: {
  chains: ChainOption[];
  value: string;
  onChange: (e: { target: { value: string } }) => void;
  error?: string;
  requireRpc?: boolean;
  purpose?: "transaction" | "signature";
}) {
  const current = chains.find((c) => String(c.id) === value);
  const hint = current && !current.rpc ? (purpose === "signature" ? "Not connected, so contracts are not looked up" : "Not connected, so the transaction is read but not simulated") : undefined;
  return (
    <FieldShell id="f-chainId" label="Network" hint={hint} error={error}>
      <select
        id="f-chainId"
        name="chainId"
        value={value}
        onChange={onChange}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy("f-chainId", { error, hint })}
        className={`${inputClass} select`}
      >
        {/* A link can name a network this list does not have. */}
        {!current && value !== "" && <option value={value}>Chain {visible(value, 20)}</option>}
        {chains.length === 0 && <option value="">{requireRpc ? "No network is connected" : "No networks"}</option>}
        {chains.map((c) => (
          <option key={c.id} value={c.id}>
            {c.name}
            {c.rpc ? "" : " (not connected)"}
          </option>
        ))}
      </select>
    </FieldShell>
  );
}

function ExampleSelect({ labels, onPick }: { labels: string[]; onPick: (i: number) => void }) {
  return (
    <label className="flex min-w-0 max-w-full items-center gap-2.5 text-[15px] text-ink-3">
      <span className="shrink-0">Example input</span>
      <select className="well select h-10 min-w-0 rounded-full border border-line-strong px-4 text-[15px] text-ink" value="" onChange={(e) => onPick(Number(e.target.value || -1))}>
        <option value="">Choose…</option>
        {labels.map((l, i) => (
          <option key={l} value={i}>
            {l}
          </option>
        ))}
      </select>
    </label>
  );
}

/** The part of an EIP-7702 transaction that no other field shows. */
function Delegates({ list, onClear }: { list: HandoffAuthorization[]; onClear: () => void }) {
  return (
    <div>
      <input type="hidden" name="authorizationList" value={JSON.stringify(list)} />
      <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <p className="text-[15px] font-semibold text-ink">Also hands the account to a contract (EIP-7702)</p>
        <button type="button" onClick={onClear} className={`text-[15px] ${linkClass}`}>
          Check without it
        </button>
      </div>
      <ul className="well divide-y divide-line rounded-xl border border-line text-[15px]">
        {list.map((a, i) => (
          <li key={i} className="px-4 py-3">
            <Hex value={visible(a.address, 60)} />
            {(!a.chainId || a.chainId === "0") && <span className="text-ink-3"> on every network</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A batch from the extension: shown, not edited, because the wallet would send exactly this. */
function BatchCalls({ calls, chainId, onClear }: { calls: HandoffCall[]; chainId: number; onClear: () => void }) {
  const amount = (v: string | undefined) => (v && /^\d+$/.test(v) && v !== "0" ? `${formatUnits(v)} ${nativeSymbol(chainId)}` : "Nothing");
  return (
    <div>
      <input type="hidden" name="calls" value={JSON.stringify(calls)} />
      <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <p className="text-[15px] font-semibold text-ink">{calls.length === 1 ? "1 call" : `${calls.length} calls, sent as one`}</p>
        <button type="button" onClick={onClear} className={`text-[15px] ${linkClass}`}>
          Enter a single transaction instead
        </button>
      </div>
      <ol className="well divide-y divide-line rounded-xl border border-line text-[15px]">
        {calls.map((c, i) => (
          <li key={i} className="grid grid-cols-1 gap-x-6 gap-y-0.5 px-4 py-3 sm:grid-cols-[2rem_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)] sm:items-baseline">
            <span className="tabular-nums text-ink-3">{i + 1}</span>
            <span>
              <span className="text-ink-3">To </span>
              <Hex value={visible(c.to, 60)} />
            </span>
            <span>
              <span className="text-ink-3">Sends </span>
              {amount(c.value)}
            </span>
            <span className="min-w-0 truncate" title={visible(c.data, 200)}>
              <span className="text-ink-3">Data </span>
              <span className="font-mono text-[14px]">{c.data && c.data !== "0x" ? visible(c.data, 24) : "none"}</span>
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}

function SubmitButton({ pending, children }: { pending: boolean; children: ReactNode }) {
  return (
    <button type="submit" disabled={pending} aria-disabled={pending} className={btnPrimary}>
      {pending ? "Working…" : children}
      {!pending && <Icon name="arrow" />}
    </button>
  );
}
