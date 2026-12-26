// Packs the extension (runtime files only) into dist/.
//
//   npm run package                                   for development: a server on this computer
//   npm run package -- --server https://api.example   for other people: that server, nothing to set up
//
// --out <file> writes the zip somewhere else.
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const root = fileURLToPath(new URL("..", import.meta.url));
const { server, out: to } = parseArgs({ options: { server: { type: "string" }, out: { type: "string" } } }).values;
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));
const out = to ? resolve(to) : resolve(root, "dist", server ? "txshield-extension.zip" : `txshield-extension-${manifest.version}.zip`);
const build = mkdtempSync(join(tmpdir(), "txshield-package-"));

/** Replaces text that must be there exactly once, so a change in the source cannot go unnoticed. */
function swap(source, from, to) {
  if (source.split(from).length !== 2) throw new Error(`expected exactly one ${from}`);
  return source.replace(from, () => to);
}

try {
  cpSync(join(root, "src"), join(build, "src"), { recursive: true });
  if (server) {
    const url = new URL(server);
    const local = ["localhost", "127.0.0.1"].includes(url.hostname);
    if (url.protocol !== "https:" && !(local && url.protocol === "http:")) throw new Error("--server must be an https:// address");
    if (url.origin !== server.replace(/\/$/, "")) throw new Error("--server must be only an address, like https://api.example");
    // This server is the only one it may ever contact.
    manifest.host_permissions = [`${url.protocol}//${url.hostname}/*`];
    delete manifest.optional_host_permissions;
    const lib = join(build, "src", "lib.js");
    let source = readFileSync(lib, "utf8");
    source = swap(source, 'apiUrl: "http://127.0.0.1:18080"', `apiUrl: ${JSON.stringify(url.origin)}`);
    source = swap(source, "ownServer: true", "ownServer: false");
    // The dashboard needs a password that other people do not have.
    source = swap(source, 'dashboardUrl: "http://localhost:3000"', 'dashboardUrl: ""');
    writeFileSync(lib, source);
  }
  writeFileSync(join(build, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  mkdirSync(dirname(out), { recursive: true });
  rmSync(out, { force: true });
  execFileSync("zip", ["-q", "-r", "-X", out, "manifest.json", "src", "-x", "*.DS_Store"], { cwd: build, stdio: "inherit" });
  console.log(`wrote ${out}`);
} finally {
  rmSync(build, { recursive: true, force: true });
}
