/**
 * The brain part of status, shared by `xwatch brain status` and the MCP tool xtarwall_status. Read only: it never
 * creates the install key, the consent file or the sent log, and never calls the brain.
 */
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { SENT_NAME_RE, xwatchHome } from "./sent-log.ts";
import { peekInstallId } from "./identity.ts";
import { BRAIN_TERMS_VERSION, consentStatus, readConsent, type ConsentStatus } from "./consent.ts";
import { brainEndpoint } from "./client.ts";

/** The free limits (D6, plan 11; brain/README.md "Limits"). Counted by the brain; shown here so nobody is surprised. */
export const FREE_LIMITS = { checksPerRepoPerDay: 20, reposPerInstallPerDay: 3 } as const;

export interface BrainStatus {
  consent: ConsentStatus;
  /** When the stored yes / off / not-now was given, and for which Brain Terms version (null when never asked). */
  consentGiven: { at: string; terms: string } | null;
  termsVersion: string;
  /** null until the first `xwatch check` creates the install key. */
  installId: string | null;
  brain: "available" | "not_available_yet" | "bad_url";
  today: { day: string; brainChecksSent: number; limits: { checksPerRepoPerDay: number; reposPerInstallPerDay: number } };
  sentLog: string;
}

export async function todaySentCount(home: string, now: Date): Promise<number> {
  const day = now.toISOString().slice(0, 10);
  try { return (await readdir(join(home, "sent"))).filter((n) => SENT_NAME_RE.test(n) && n.startsWith(day)).length; } catch { return 0; }
}

export async function brainStatus(env: { [k: string]: string | undefined }, seams: { homedir?: () => string; now?: () => Date } = {}): Promise<BrainStatus> {
  const home = xwatchHome(env, seams.homedir);
  const now = seams.now?.() ?? new Date();
  const rec = await readConsent(home).catch(() => null);
  const ep = brainEndpoint(env);
  return {
    consent: consentStatus(rec),
    consentGiven: rec ? { at: rec.at, terms: rec.terms } : null,
    termsVersion: BRAIN_TERMS_VERSION,
    installId: await peekInstallId(home),
    brain: typeof ep === "string" ? (ep === "unavailable" ? "not_available_yet" : "bad_url") : "available",
    today: { day: now.toISOString().slice(0, 10), brainChecksSent: await todaySentCount(home, now), limits: { ...FREE_LIMITS } },
    sentLog: join(home, "sent"),
  };
}
