import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { RiskReport, SignatureReport } from "@txshield/sdk";

// Real API responses from the local demo chain, shared with the extension's tests.
const load = (name: string) => JSON.parse(readFileSync(resolve(process.cwd(), `../extension/test/fixtures/${name}-report.json`), "utf8"));
export const PERMIT = load("permit") as SignatureReport;
export const SIGN_IN = load("sign-in") as SignatureReport;
export const WRONG_SITE = load("wrong-site") as SignatureReport;
export const BATCH = load("batch") as RiskReport;
