/**
 * The one yes before anything leaves the machine (plan 3.2, his D3 "ask once"; C8 "ask again when the Brain Terms
 * version changes"). Stored in <xwatch home>/consent.json (mode 0600, 0700 directory, outside every repo), written
 * only by `xwatch brain allow` / `xwatch brain off` on a human's terminal, or by an MCP elicitation answered by the
 * human in the coding tool. No tool argument, flag or environment variable can grant it.
 */
import { open } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { join } from "node:path";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";
import { assertOutsideRepos } from "./sent-log.ts";

/** The Brain API Terms version the yes is for. PLACEHOLDER for XWatch 0.3.0 (report links, legal B7/R5): REL-1 sets
 *  it to the "Last updated" date of the Brain Terms page when that page is published. Any change makes every stored
 *  yes stale, so XWatch asks again before its next brain call (0.2.x yeses were for "2026-12-01"). */
export const BRAIN_TERMS_VERSION = "2026-12-16";

/** Part B of legal/BRAIN-API-TERMS.md plus the 0.3.0 F6 line, word for word (the `>` quote marks and `**` bold markers are layout only). */
export const CONSENT_TITLE = "Use the free Xtarwall brain?";
export const CONSENT_LINES = [
  "XWatch will send a coded summary of this app: no code, no file names, no route names. It also sends a random install id and a repository tag that cannot identify the repository. We keep a fingerprint of the summary for 7 days to stop abuse. The brain uses no AI model.",
  // legal F6 (approved 16 Dec 2026), word for word: new in 0.3.0
  "New in this version: the brain keeps each check's results for 7 days behind a private report link, so that you can get the full report by email if you ask. Anyone with the link can open it. A normal check still sends only the coded summary. Real route names leave your machine only if you ask for the full report by email, and only for that report. Brain Terms: xtarwall.com/brain-terms/",
  "See exactly what would be sent: `xwatch check --show-payload`. Take it back at any time: `xwatch brain off`.",
  "By allowing it, you agree to the Brain API Terms (xtarwall.com/brain-terms/) and you have read section 3.2A of the Privacy Policy (xtarwall.com/privacy/).",
] as const;
export const CONSENT_ALLOW = "[Allow]";
export const CONSENT_NOT_NOW = "[Not now: offline checks only]";
/** Shown at the end of the report when XWatch cannot ask in the coding tool. */
export const CONSENT_FALLBACK =
  "To use the free Xtarwall brain, run `xwatch brain allow` once. See exactly what is sent with `xwatch check --show-payload`. Until then, offline checks ran.";

export function consentText(): string {
  return [CONSENT_TITLE, ...CONSENT_LINES, `${CONSENT_ALLOW}  ${CONSENT_NOT_NOW}`].join("\n");
}

export type ConsentState = "allowed" | "off" | "not_now";
export interface ConsentRecord { v: 1; state: ConsentState; terms: string; at: string }
/** What the stored record means today. `stale` = a yes (or not-now) given for older Brain Terms: ask again. */
export type ConsentStatus = "allowed" | "off" | "not_now" | "not_asked" | "stale";

export class ConsentError extends Error {}

const FILE = "consent.json";

export async function readConsent(home: string): Promise<ConsentRecord | null> {
  let fh;
  try {
    fh = await open(join(home, FILE), FS.O_RDONLY | FS.O_NOFOLLOW);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return null;
    if (code === "ELOOP") throw new ConsentError("consent.json is a link; refusing to read it");
    throw e;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size > 1024) throw new ConsentError("consent.json is malformed");
    if ((st.mode & 0o077) !== 0) throw new ConsentError("consent.json is readable by other users; run: chmod 600 on it");
    let o: Record<string, unknown>;
    try { o = JSON.parse(await fh.readFile("utf8")); } catch { throw new ConsentError("consent.json is malformed"); }
    if (!o || o.v !== 1 || !["allowed", "off", "not_now"].includes(o.state as string) || typeof o.terms !== "string" || typeof o.at !== "string") {
      throw new ConsentError("consent.json is malformed");
    }
    return o as unknown as ConsentRecord;
  } finally {
    await fh.close();
  }
}

export function consentStatus(rec: ConsentRecord | null, terms = BRAIN_TERMS_VERSION): ConsentStatus {
  if (!rec) return "not_asked";
  if (rec.state === "off") return "off"; // an explicit off holds across terms versions
  if (rec.terms !== terms) return "stale";
  return rec.state;
}

export async function writeConsent(home: string, state: ConsentState, now = new Date(), terms = BRAIN_TERMS_VERSION): Promise<string> {
  await assertOutsideRepos(home);
  await ensurePrivateDir(home);
  const file = join(home, FILE);
  const rec: ConsentRecord = { v: 1, state, terms, at: now.toISOString() };
  await writeFileAtomic(file, JSON.stringify(rec) + "\n", 0o600);
  return file;
}
