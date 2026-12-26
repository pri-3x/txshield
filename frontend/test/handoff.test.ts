import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { parseHandoff } from "@/lib/handoff";

// The extension writes these links, so read what it really produces.
const { reportLink } = createRequire(import.meta.url)("../../extension/src/lib.js") as { reportLink: (base: string, kind: string, req: object) => string };
const hashOf = (kind: string, req: object) => new URL(reportLink("http://localhost:3000", kind, req)).hash;
const raw = (kind: string, s: string) => `#${kind}=${Buffer.from(s).toString("base64url")}`;

describe("parseHandoff", () => {
  it("reads a transaction and shows amounts in decimal", () => {
    expect(parseHandoff(hashOf("transaction", { chainId: 1, from: "0xa", to: "0xb", value: "0x10", gas: "0x5208", data: "0x" }))).toEqual({ kind: "tx", chainId: "1", from: "0xa", to: "0xb", value: "16", data: "0x", gas: "21000" });
  });

  it("reads a batch", () => {
    expect(parseHandoff(hashOf("transaction", { chainId: 1, from: "0xa", to: "0xb", authorizationList: [{ address: "0xc", chainId: "0x0" }, { address: 7 }] }))).toMatchObject({ authorizationList: [{ address: "0xc", chainId: "0" }, { address: "" }] });
    expect(parseHandoff(hashOf("transaction", { chainId: 1, from: "0xa", to: "0xb" }))).not.toHaveProperty("authorizationList");
    expect(parseHandoff(hashOf("transaction", { chainId: 1, from: "0xa", calls: [{ to: "0xb", value: "0x1" }, { to: "0xc", data: "0x12" }] }))).toMatchObject({ calls: [{ to: "0xb", value: "1" }, { to: "0xc", data: "0x12" }] });
  });

  it("reads messages in any script, and typed data as text or object", () => {
    expect(parseHandoff(hashOf("signature", { chainId: 1, from: "0xa", method: "personal_sign", message: "héllo ✓ 👋", origin: "https://a.example" }))).toEqual({ kind: "sig", chainId: "1", from: "0xa", method: "personal_sign", content: "héllo ✓ 👋", origin: "https://a.example" });
    expect(parseHandoff(hashOf("signature", { method: "eth_signTypedData_v4", typedData: { a: 1 } }))).toMatchObject({ content: '{"a":1}' });
    expect(parseHandoff(hashOf("signature", { method: "eth_signTypedData_v4", typedData: '{"a":1}' }))).toMatchObject({ content: '{"a":1}' });
  });

  it("drops unknown fields and wrong types", () => {
    const h = parseHandoff(raw("tx", JSON.stringify({ chainId: {}, from: 5, to: ["x"], value: null, rpcUrl: "https://evil.example", persist: true, calls: "x" })));
    expect(h).toEqual({ kind: "tx", chainId: "", from: "", to: "", value: "0", data: "", gas: "" });
  });

  it.each(["", "#", "#findings", "#tx=", "#tx=%7B", raw("tx", "nope"), raw("tx", "[1]"), raw("tx", "null"), "#tx=_w", `#tx=${"A".repeat(80_001)}`])("ignores %s", (hash) => {
    expect(parseHandoff(hash)).toBeNull();
  });
});
