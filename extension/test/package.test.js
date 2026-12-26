import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const script = fileURLToPath(new URL("../scripts/package.mjs", import.meta.url));
// Not in dist/, so a test never replaces a zip that is about to be published.
const dir = mkdtempSync(join(tmpdir(), "txshield-package-test-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let made = 0;
const pack = (...args) => {
  const r = spawnSync(process.execPath, [script, "--out", join(dir, `${++made}.zip`), ...args], { encoding: "utf8" });
  return { ...r, zip: r.stdout.match(/wrote (.+)/)?.[1] };
};
const read = (zip, file) => execFileSync("unzip", ["-p", zip, file], { encoding: "utf8" });

describe("package", () => {
  it("builds a download for one server that needs no setup", () => {
    const { zip } = pack("--server", "https://api.example.test");
    const lib = read(zip, "src/lib.js");
    expect(lib).toContain('apiUrl: "https://api.example.test"');
    expect(lib).toContain('dashboardUrl: ""');
    expect(lib).not.toContain("127.0.0.1:18080");
    const manifest = JSON.parse(read(zip, "manifest.json"));
    expect(manifest.host_permissions).toEqual(["https://api.example.test/*"]);
    expect(manifest).not.toHaveProperty("optional_host_permissions");
  });

  it("ignores another server that an earlier version stored", () => {
    const { zip } = pack("--server", "https://api.example.test");
    const file = join(dir, "lib.cjs");
    writeFileSync(file, read(zip, "src/lib.js"));
    const lib = createRequire(import.meta.url)(file);
    const settings = lib.settingsFrom({ apiUrl: "http://other.example", dashboardUrl: "http://other.example", threshold: 40 }, { apiKey: "k", consent: lib.CONSENT });
    expect(settings).toMatchObject({ apiUrl: "https://api.example.test", dashboardUrl: "", apiKey: "", threshold: 40, agreed: true });
  });

  it("keeps the development build on this computer's server", () => {
    const { zip } = pack();
    expect(read(zip, "src/lib.js")).toContain('apiUrl: "http://127.0.0.1:18080"');
  });

  it("refuses an address that is not secure, or not only an address", () => {
    for (const bad of ["http://api.example.test", "https://api.example.test/path", "https://user:pw@api.example.test", "api.example.test"]) {
      const r = pack("--server", bad);
      expect(r.status, bad).not.toBe(0);
      expect(r.zip, bad).toBeUndefined();
    }
  });
});
