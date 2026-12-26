import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/app/scan/actions", () => ({
  analyzeAction: vi.fn(async () => ({ ok: false, error: { message: "request validation failed", code: "validation_failed", fields: [{ field: "from", message: "invalid EIP-55 checksum" }], requestId: "r-1" } })),
  lookupAction: vi.fn(),
  decodeAction: vi.fn(),
  signatureAction: vi.fn(async () => ({ ok: true, data: PERMIT })),
}));

import { analyzeAction, signatureAction } from "@/app/scan/actions";
import { Scanner } from "@/app/scan/Scanner";
import { PERMIT } from "./fixtures";

Element.prototype.scrollIntoView = vi.fn(); // jsdom has no layout
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  window.history.replaceState(null, "", "/scan");
});
const link = (kind: string, req: object) => `/scan#${kind}=${Buffer.from(JSON.stringify(req)).toString("base64url")}`;
const sent = (action: unknown) => Object.fromEntries((action as ReturnType<typeof vi.fn>).mock.calls[0]![0] as FormData);
const chains = [
  { id: 31337, name: "Anvil (local)", rpc: true },
  { id: 1, name: "Ethereum", rpc: false },
];

describe("Scanner", () => {
  it("has accessible tabs with keyboard navigation", async () => {
    render(<Scanner chains={chains} />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((t) => t.getAttribute("aria-selected"))).toEqual(["true", "false", "false", "false"]);
    fireEvent.keyDown(tabs[0]!, { key: "ArrowRight" });
    expect(screen.getByRole("textbox", { name: /Message/ })).toBeTruthy();
    fireEvent.keyDown(tabs[1]!, { key: "ArrowRight" });
    expect(screen.getAllByRole("tab")[2]!.getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("textbox", { name: /Transaction hash/ })).toBeTruthy();
  });

  it("example inputs fill the form but do not submit", () => {
    render(<Scanner chains={chains} />);
    fireEvent.change(screen.getByLabelText(/Example input/), { target: { value: "0" } });
    expect((screen.getByLabelText(/^Data/) as HTMLTextAreaElement).value).toMatch(/^0x095ea7b3/);
    expect((screen.getByLabelText(/From/) as HTMLInputElement).value).toBe("0x1111111111111111111111111111111111111111");
  });

  it("maps server field errors onto inputs", async () => {
    render(<Scanner chains={chains} />);
    fireEvent.submit(screen.getByRole("button", { name: "Analyze" }).closest("form")!);
    const msg = await screen.findAllByText(/invalid EIP-55 checksum/);
    expect(msg.length).toBeGreaterThanOrEqual(2); // summary + inline
    expect(screen.getByLabelText(/From/).getAttribute("aria-invalid")).toBe("true");
  });

  it("checks a pasted message and shows what it allows", async () => {
    render(<Scanner chains={chains} />);
    fireEvent.click(screen.getByRole("tab", { name: "Signature" }));
    fireEvent.change(screen.getByLabelText(/Example input/), { target: { value: "0" } });
    expect(JSON.parse((screen.getByLabelText(/^Message/) as HTMLTextAreaElement).value)).toMatchObject({ primaryType: "Permit", domain: { chainId: 31337 } });
    fireEvent.submit(screen.getByRole("button", { name: "Check message" }).closest("form")!);
    expect(await screen.findByRole("heading", { name: /^Signing this lets/ })).toBeTruthy();
    expect(sent(signatureAction)).toMatchObject({ method: "eth_signTypedData_v4", chainId: "31337", origin: "" });
  });

  it("checks a request handed over by the extension once and clears the address bar", async () => {
    const from = "0x1111111111111111111111111111111111111111";
    window.history.replaceState(null, "", link("tx", { chainId: 31337, from, to: from, value: "0x10", rpcUrl: "https://evil.example", persist: true }));
    render(<Scanner chains={chains} />);
    await screen.findAllByText(/invalid EIP-55 checksum/); // the mock's answer
    expect(window.location.hash).toBe("");
    expect(analyzeAction).toHaveBeenCalledTimes(1);
    expect(sent(analyzeAction)).toEqual({ chainId: "31337", from, to: from, value: "16", data: "", gas: "", simulate: "on", private: "on" });
    expect((screen.getByLabelText(/From/) as HTMLInputElement).value).toBe(from);
    expect(screen.getByText(/Checks of this request are not saved/)).toBeTruthy();
  });

  it("shows every call of a handed-over batch", async () => {
    const from = "0x1111111111111111111111111111111111111111";
    const calls = [{ to: "0x2222222222222222222222222222222222222222", value: "1000000000000000000" }, { to: "0x3333333333333333333333333333333333333333", data: "0x095ea7b3" }];
    window.history.replaceState(null, "", link("tx", { chainId: 31337, from, calls }));
    render(<Scanner chains={chains} />);
    expect(await screen.findByText("2 calls, sent as one")).toBeTruthy();
    expect(screen.getByText("1 ETH")).toBeTruthy();
    expect(JSON.parse(String(sent(analyzeAction).calls))).toEqual(calls);
    fireEvent.click(screen.getByRole("button", { name: /single transaction/ }));
    expect(screen.getByLabelText(/^Data/)).toBeTruthy();
  });

  it("shows which contract would control the account (EIP-7702)", async () => {
    const from = "0x1111111111111111111111111111111111111111";
    const authorizationList = [{ address: "0x4444444444444444444444444444444444444444", chainId: "0" }];
    window.history.replaceState(null, "", link("tx", { chainId: 31337, from, to: from, authorizationList }));
    render(<Scanner chains={chains} />);
    expect(await screen.findByText(/hands the account to a contract/)).toBeTruthy();
    expect(screen.getByText(/on every network/)).toBeTruthy();
    expect(JSON.parse(String(sent(analyzeAction).authorizationList))).toEqual(authorizationList);
    fireEvent.click(screen.getByRole("button", { name: "Check without it" }));
    expect(screen.queryByText(/hands the account to a contract/)).toBeNull();
  });

  it("says so when a link is damaged, and checks nothing", async () => {
    window.history.replaceState(null, "", "/scan#tx=eyJjaGFpbklkIjo");
    render(<Scanner chains={chains} />);
    expect((await screen.findByRole("alert")).textContent).toMatch(/could not be read/);
    expect(analyzeAction).not.toHaveBeenCalled();
    expect(window.location.hash).toBe("");
  });

  it("opens a handed-over message on the signature tab", async () => {
    window.history.replaceState(null, "", link("sig", { chainId: 999, from: "0x1", method: "eth_signTypedData_v3", typedData: { a: 1 } }));
    render(<Scanner chains={chains} />);
    expect(await screen.findByRole("heading", { name: /^Signing this lets/ })).toBeTruthy();
    expect(sent(signatureAction)).toEqual({ chainId: "999", from: "0x1", method: "eth_signTypedData_v3", content: '{"a":1}', origin: "" });
    expect((screen.getByLabelText(/Network/) as HTMLSelectElement).value).toBe("999");
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = render(<Scanner chains={chains} />);
    const violations = async () => (await axe.run(container, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id);
    expect(await violations()).toEqual([]);
    fireEvent.click(screen.getByRole("tab", { name: "Signature" }));
    expect(await violations()).toEqual([]);
  });
});
