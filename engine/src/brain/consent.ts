/**
 * The one yes before anything leaves the machine (plan 3.2, his D3 "ask once"; C8 "ask again when the Brain Terms
 * version changes"). Stored in <xwatch home>/consent.json (mode 0600, 0700 directory, outside every repo), written
 * only by `xwatch brain allow` / `xwatch brain off` on a human's terminal, or by an MCP elicitation answered by the
 * human in the coding tool. No tool argument, flag or environment variable can grant it.
 */
import { join } from "node:path";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";
import { openNoFollow, privateModeProblem, type PlatformSeam } from "../util/private-file.ts";
import { assertOutsideRepos } from "./sent-log.ts";

/** The Brain API Terms version the yes is for. PLACEHOLDER until the page is published: set it to the page's
 *  "Last updated" date. Any change makes every stored yes stale, so XWatch asks again before its next brain call. */
export const BRAIN_TERMS_VERSION = "2026-12-01";

/** Part B of legal/BRAIN-API-TERMS.md, word for word (the `>` quote marks and `**` bold markers are layout only). */
export const CONSENT_TITLE = "Use the free Xtarwall brain?";
export const CONSENT_LINES = [
  "XWatch will send a coded summary of this app: no code, no file names, no route names. It also sends a random install id and a repository tag that cannot identify the repository. We keep a fingerprint of the summary for 7 days to stop abuse. The brain uses no AI model.",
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
/** The shared threat brain (G2): its OWN yes, separate from the brain yes above (Brain API Terms section 8A). */
export interface ShareRecord { on: boolean; version: string; at: string }
export interface ConsentRecord { v: 1; state: ConsentState; terms: string; at: string; share?: ShareRecord }

/** The shared threat brain wording version the share yes is for. Any change makes every stored share yes stale: XWatch
 *  then adds nothing to the pool until the person says yes again (Brain API Terms section 12.2). */
export const SHARE_VERSION = "g2-2026-12-24";
/** Brain API Terms section 8A, word for word (shown before the share yes). */
export const SHARE_TITLE = "Switch on the shared threat brain?";
export const SHARE_LINES = [
  "8A.1 The shared threat brain is off unless you switch it on with `xwatch brain share on`, or by answering yes when XWatch asks. Your yes to the brain (section 1.3) does not switch it on. Your coding agent cannot switch it on for you.",
  "8A.2 When it is on, the brain adds counts of the attack types it found to a pool shared with other users, as section 3.9 of our Privacy Policy describes. The counts never include your code, routes, identifiers or addresses.",
  "8A.3 In return, the brain's advice to you takes account of attack types that are rising across the pool. Rising signals are suspected trends, not proof, and section 10 applies to them.",
  "8A.4 You may switch it off at any time with `xwatch brain share off`.",
  "8A.5 Section 4 applies to the pool: you must not send made-up or repeated summaries to steer it, and you must not try to identify any contributor from the shared counts.",
  "Brain API Terms: xtarwall.com/brain-terms/ (section 8A). Privacy Policy: xtarwall.com/privacy/ (section 3.9).",
] as const;
/** Said on `share off`. Fixed text (never the server's words): closed weeks cannot be removed. */
export const SHARE_OFF_NOTE = "Counts from weeks already closed cannot be removed: that week's key was destroyed, so nobody, including Xtarwall, can tell which counts were yours.";

export function shareText(): string {
  return [SHARE_TITLE, ...SHARE_LINES].join("\n");
}
/** What the stored record means today. `stale` = a yes (or not-now) given for older Brain Terms: ask again. */
export type ConsentStatus = "allowed" | "off" | "not_now" | "not_asked" | "stale";

export class ConsentError extends Error {}

const FILE = "consent.json";

export async function readConsent(home: string, seam?: PlatformSeam): Promise<ConsentRecord | null> {
  let fh;
  try {
    fh = await openNoFollow(join(home, FILE), seam);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return null;
    if (code === "ELOOP") throw new ConsentError("consent.json is a link; refusing to read it");
    throw e;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size > 1024) throw new ConsentError("consent.json is malformed");
    const why = privateModeProblem(st.mode, join(home, FILE), seam);
    if (why) throw new ConsentError(`consent.json ${why}`);
    let o: Record<string, unknown>;
    try { o = JSON.parse(await fh.readFile("utf8")); } catch { throw new ConsentError("consent.json is malformed"); }
    if (!o || o.v !== 1 || !["allowed", "off", "not_now"].includes(o.state as string) || typeof o.terms !== "string" || typeof o.at !== "string") {
      throw new ConsentError("consent.json is malformed");
    }
    const keys = Object.keys(o).sort().join(",");
    if (keys !== "at,state,terms,v" && keys !== "at,share,state,terms,v") throw new ConsentError("consent.json is malformed");
    if ("share" in o) {
      const sh = o.share as Record<string, unknown> | null;
      if (!sh || typeof sh !== "object" || Array.isArray(sh) || Object.keys(sh).sort().join(",") !== "at,on,version"
        || typeof sh.on !== "boolean" || typeof sh.version !== "string" || typeof sh.at !== "string") {
        throw new ConsentError("consent.json is malformed");
      }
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

/** Shared threat brain status. `on` only when the brain yes is in force AND the share yes is on AND for today's wording;
 *  `stale` = a share yes given for older wording (adds nothing until asked again); `off` otherwise (the default). */
export type ShareStatus = "on" | "off" | "stale" | "needs_brain";
export function shareStatus(rec: ConsentRecord | null, terms = BRAIN_TERMS_VERSION, version = SHARE_VERSION): ShareStatus {
  if (!rec?.share?.on) return "off";
  if (rec.share.version !== version) return "stale";
  if (consentStatus(rec, terms) !== "allowed") return "needs_brain";
  return "on";
}
/** The ONE place that decides whether a summary carries the share flag (the check, --show-payload and the sent log). */
export const sharing = (rec: ConsentRecord | null): boolean => shareStatus(rec) === "on";

/** Said when a change to the brain yes also switched the shared threat brain off (fixed client text). */
export const SHARE_CLEARED_NOTE = "The shared threat brain is off too. It stays off until you switch it on again yourself with `xwatch brain share on`.";
/** Writes the brain yes. Read-modify-write: the separate share yes is KEPT only when the brain yes was already in force
 *  for today's Brain Terms and stays "allowed" (e.g. the MCP re-ask of an unchanged yes); `brain allow` never sets it.
 *  Every other change switches sharing off (fix round, auto 26 + L6): `off`, `not_now`, and a fresh `allow` after the
 *  brain yes was off, not now or stale (a Brain Terms change). Sharing never resumes without a fresh `share on`.
 *  `shareCleared` = it was on and this write switched it off (the caller tells the person). */
export async function writeConsentNoting(home: string, state: ConsentState, now = new Date(), terms = BRAIN_TERMS_VERSION): Promise<{ file: string; shareCleared: boolean }> {
  await assertOutsideRepos(home);
  await ensurePrivateDir(home);
  const file = join(home, FILE);
  const prev = await readConsent(home).catch(() => null);
  const rec: ConsentRecord = { v: 1, state, terms, at: now.toISOString() };
  const keep = state === "allowed" && consentStatus(prev, terms) === "allowed";
  let shareCleared = false;
  if (prev?.share) {
    if (keep || !prev.share.on) rec.share = prev.share;
    else { rec.share = { on: false, version: prev.share.version, at: now.toISOString() }; shareCleared = true; }
  }
  await writeFileAtomic(file, JSON.stringify(rec) + "\n", 0o600);
  return { file, shareCleared };
}
export async function writeConsent(home: string, state: ConsentState, now = new Date(), terms = BRAIN_TERMS_VERSION): Promise<string> {
  return (await writeConsentNoting(home, state, now, terms)).file;
}
/** fix round L7: a marker that this install has EVER sent a summary with the share flag. Its own file (consent.json can be
 *  reset or lost, which is exactly when `share off` must still ask the brain to remove counts). Written BEFORE the first
 *  share:1 send (no marker = no flag); never cleared. */
const SHARED_FILE = "g2-shared";
export async function markEverShared(home: string): Promise<void> {
  await assertOutsideRepos(home);
  await ensurePrivateDir(home);
  if ((await everShared(home)) === true) return;
  await writeFileAtomic(join(home, SHARED_FILE), '{"v":1}\n', 0o600);
}
/** true = marked; false = no marker; null = it cannot be read (treated as "maybe": `share off` still sends the leave) */
export async function everShared(home: string, seam?: PlatformSeam): Promise<boolean | null> {
  let fh;
  try { fh = await openNoFollow(join(home, SHARED_FILE), seam); } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === "ENOENT" || code === "ENOTDIR" ? false : null;
  }
  try { return (await fh.readFile("utf8")).trim() === '{"v":1}' ? true : null; } catch { return null; } finally { await fh.close(); }
}

/** Auto #36: `share off` found consent.json present but unreadable (mode, link, malformed). It is atomically replaced
 *  (temp file + rename; a link is replaced, never followed) with a fail-closed record: the brain yes OFF and the share
 *  yes OFF, so a later fix of the old file can never make sharing read as "on" again. Throws when the write fails. */
export async function writeFailClosedConsent(home: string, now = new Date()): Promise<string> {
  await assertOutsideRepos(home);
  await ensurePrivateDir(home);
  const file = join(home, FILE); const at = now.toISOString();
  const rec: ConsentRecord = { v: 1, state: "off", terms: BRAIN_TERMS_VERSION, at, share: { on: false, version: SHARE_VERSION, at } };
  await writeFileAtomic(file, JSON.stringify(rec) + "\n", 0o600);
  return file;
}

/** Writes the share yes (on) or takes it back (off). Needs an existing brain record; the brain yes is kept unchanged. */
export async function writeShare(home: string, on: boolean, now = new Date(), version = SHARE_VERSION): Promise<string> {
  await assertOutsideRepos(home);
  await ensurePrivateDir(home);
  const file = join(home, FILE);
  const prev = await readConsent(home);
  if (!prev) {
    if (on) throw new ConsentError("say yes to the free Xtarwall brain first: `xwatch brain allow`");
    return file; // nothing stored, nothing shared: off already
  }
  const rec: ConsentRecord = { v: 1, state: prev.state, terms: prev.terms, at: prev.at, share: { on, version, at: now.toISOString() } };
  await writeFileAtomic(file, JSON.stringify(rec) + "\n", 0o600);
  return file;
}
