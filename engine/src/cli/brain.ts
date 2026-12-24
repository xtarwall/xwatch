/**
 * `xwatch brain allow | off | status`: the human's switch for the free Xtarwall brain (plan 3.2; Brain Terms Part B).
 *
 *   allow   shows the Part B words and asks on an interactive terminal; only a typed "y" / "yes" stores the yes.
 *           Not a terminal (a script or a coding agent's shell): refuses and says to run it yourself. There is no
 *           flag and no environment variable that grants the yes.
 *   off     takes the yes back (offline checks only from the next run).
 *   status  install id, the yes and the Brain Terms version it is for, today's brain checks from this machine, limits.
 *   share on | off | status
 *           The shared threat brain (Brain API Terms section 8A): its OWN yes, separate from `allow` (which never sets
 *           it). `on` shows section 8A and asks on an interactive terminal only, like `allow`; it needs the brain yes
 *           first. `off` switches it off on this machine first, then asks the brain to remove this week's counts.
 *
 * Exit codes: 0 done · 1 not allowed (declined / not a terminal) · 2 error or bad arguments.
 */
import { join } from "node:path";
import { xwatchHome } from "../brain/sent-log.ts";
import { FREE_LIMITS, todaySentCount } from "../brain/status.ts";
import { loadOrCreateInstall } from "../brain/identity.ts";
import { BRAIN_TERMS_VERSION, SHARE_CLEARED_NOTE, SHARE_OFF_NOTE, SHARE_VERSION, consentStatus, consentText, everShared, readConsent, shareStatus, shareText, writeConsent, writeConsentNoting, writeFailClosedConsent, writeShare } from "../brain/consent.ts";
import { BrainClient, NO_ANSWER_TEXT, brainEndpoint, type FetchLike } from "../brain/client.ts";

export const BRAIN_USAGE = "usage: xwatch brain allow | off | status | share on | share off | share status";

export interface BrainIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  /** True only when stdin AND stdout are an interactive terminal. */
  isTTY: boolean;
  /** Ask one line on the terminal; null when no answer can be read. */
  prompt?: (q: string) => Promise<string | null>;
}

const STATUS_WORDS = {
  allowed: "allowed", off: "off (you turned it off)", not_now: "not now (offline checks only)", not_asked: "not asked yet (offline checks only)",
  stale: "asked again: the Brain Terms changed since your yes (offline checks only until you allow again)",
} as const;

const SHARE_WORDS = {
  on: "on (counts of the attack types the brain finds are added to the shared pool)",
  off: "off (nothing is added to the shared pool)",
  stale: "off until you say yes again: the shared threat brain wording changed since your yes (`xwatch brain share on`)",
  needs_brain: "off while the brain itself is not allowed. It stays off after `xwatch brain allow` too: sharing resumes only after a fresh yes with `xwatch brain share on`",
} as const;

type Seams = { homedir?: () => string; now?: () => Date; fetch?: FetchLike };

async function runShare(sub: string, env: { [k: string]: string | undefined }, io: BrainIo, home: string, now: Date, seams: Seams): Promise<number> {
  if (sub === "status") {
    const rec = await readConsent(home);
    io.stdout(`Shared threat brain: ${SHARE_WORDS[shareStatus(rec)]}${rec?.share ? ` (last changed ${rec.share.at.slice(0, 10)}, wording ${rec.share.version})` : ""}\n`);
    return 0;
  }
  if (sub === "on") {
    if (consentStatus(await readConsent(home)) !== "allowed") {
      io.stderr("xwatch brain share on: the shared threat brain needs your yes to the free Xtarwall brain first: run `xwatch brain allow`. Nothing was stored.\n");
      return 1;
    }
    io.stdout(shareText() + "\n");
    if (!io.isTTY || !io.prompt) {
      io.stderr("xwatch brain share on: this needs you at an interactive terminal; nothing was stored. Run it yourself in a terminal.\n");
      return 1;
    }
    const a = ((await io.prompt("Switch on the shared threat brain? Type y for yes, anything else for no: ")) ?? "").trim().toLowerCase();
    if (a !== "y" && a !== "yes") { io.stdout("Not switched on. Nothing is added to the shared pool.\n"); return 1; }
    await writeShare(home, true, now, SHARE_VERSION);
    io.stdout("The shared threat brain is on from your next `xwatch check`. Checks run before now add nothing. `xwatch brain share off` switches it off.\n");
    return 0;
  }
  // off: stop first (nothing more is added from the next check), then ask the brain to remove this week's counts.
  // Fix round L7: the leave is ALWAYS attempted when the install is registered or this install ever sent the flag (the
  // g2-shared marker; unreadable = maybe), even when consent.json was reset or lost. An unreadable consent.json shares
  // nothing (no flag), so there is nothing to switch off there.
  // Auto #36: only a MISSING consent.json is "already off". Any other read failure (mode, link, malformed) = it is
  // atomically replaced with a fail-closed record (brain off, share off), so it can never read as "on" again once fixed.
  // If even that write fails: the leave is still sent, the person is told the local switch-off failed, exit 1.
  let unreadable = false; let localFailed = false;
  const rec = await readConsent(home).catch(() => { unreadable = true; return undefined; });
  if (rec) {
    try { await writeShare(home, false, now, rec.share?.version ?? SHARE_VERSION); } catch { localFailed = true; }
  } else if (unreadable) {
    try { await writeFailClosedConsent(home, now); } catch { localFailed = true; }
  }
  if (localFailed) io.stdout("Switching off on this machine FAILED: consent.json could not be written. Fix it (`xwatch brain status` says why), then run `xwatch brain share off` again.\n");
  else if (unreadable) io.stdout("consent.json could not be read, so it was replaced with a record that keeps the brain and the shared threat brain off on this machine: nothing more is added to the shared pool. `xwatch brain allow` turns the brain back on.\n");
  else io.stdout("The shared threat brain is off on this machine: nothing more is added to the shared pool.\n");
  const marked = await everShared(home);
  const unconfirmed = (why: string) => { io.stdout(`Removal unconfirmed: this week's counts could not be removed yet: ${why}. Run \`xwatch brain share off\` again to remove them.\n${SHARE_OFF_NOTE}\n`); return 1; };
  const ep = brainEndpoint(env);
  if (typeof ep === "string") {
    if (marked === false && !(await BrainClient.isRegistered(home))) { io.stdout(`${SHARE_OFF_NOTE}\n`); return localFailed ? 1 : 0; } // never sent: nothing of this install is in the pool
    return unconfirmed(NO_ANSWER_TEXT[ep]);
  }
  const install = await loadOrCreateInstall(home);
  const res = await new BrainClient({ home, endpoint: ep, install, fetch: seams.fetch, now: seams.now ? () => seams.now!().getTime() : undefined }).leave({ force: marked !== false });
  if (res.ok) io.stdout(`This week's counts from this install were removed (${res.removed}).\n${SHARE_OFF_NOTE}\n`);
  else if (res.why === "not_registered") io.stdout(`This install never reached the brain, so nothing of it is in the pool.\n${SHARE_OFF_NOTE}\n`);
  else return unconfirmed(NO_ANSWER_TEXT[res.why]);
  return localFailed ? 1 : 0;
}


export async function runBrain(argv: readonly string[], env: { [k: string]: string | undefined }, io: BrainIo, seams: Seams = {}): Promise<number> {
  const sub = argv[0];
  const isShare = sub === "share" && argv.length === 2 && ["on", "off", "status"].includes(argv[1] ?? "");
  if (!isShare && (argv.length !== 1 || !["allow", "off", "status"].includes(sub ?? ""))) { io.stderr(`${BRAIN_USAGE}\n`); return 2; }
  try {
    const home = xwatchHome(env, seams.homedir);
    const now = seams.now?.() ?? new Date();
    if (isShare) return await runShare(argv[1]!, env, io, home, now, seams);
    if (sub === "off") {
      const { shareCleared } = await writeConsentNoting(home, "off", now);
      io.stdout("The free Xtarwall brain is off. XWatch runs its offline checks only. `xwatch brain allow` turns it back on.\n");
      if (shareCleared) io.stdout("The shared threat brain is off too (`xwatch brain allow` never switches it back on). To remove this week's counts as well, run `xwatch brain share off`.\n");
      return 0;
    }
    if (sub === "allow") {
      io.stdout(consentText() + "\n");
      if (!io.isTTY || !io.prompt) {
        io.stderr("xwatch brain allow: this needs you at an interactive terminal; nothing was stored. Run it yourself in a terminal.\n");
        return 1;
      }
      const a = ((await io.prompt("Allow? Type y for [Allow], anything else for [Not now]: ")) ?? "").trim().toLowerCase();
      if (a === "y" || a === "yes") {
        const { shareCleared } = await writeConsentNoting(home, "allowed", now);
        io.stdout("Allowed. XWatch will use the free Xtarwall brain from the next `xwatch check`. `xwatch brain off` takes it back.\n");
        if (shareCleared) io.stdout(SHARE_CLEARED_NOTE + "\n");
        return 0;
      }
      const { shareCleared } = await writeConsentNoting(home, "not_now", now);
      io.stdout("Not now: offline checks only.\n");
      if (shareCleared) io.stdout(SHARE_CLEARED_NOTE + "\n");
      return 1;
    }
    const install = await loadOrCreateInstall(home);
    const rec = await readConsent(home);
    const ep = brainEndpoint(env);
    io.stdout([
      "XWatch brain status",
      `  install id:      ${install.id}`,
      `  your yes:        ${STATUS_WORDS[consentStatus(rec)]}${rec ? ` (given ${rec.at.slice(0, 10)} for Brain Terms ${rec.terms})` : ""}`,
      `  Brain Terms:     ${BRAIN_TERMS_VERSION} (xtarwall.com/brain-terms/)`,
      `  shared threat brain: ${SHARE_WORDS[shareStatus(rec)]}`,
      `  brain:           ${typeof ep === "string" ? (ep === "unavailable" ? "not available yet (offline checks only)" : "XWATCH_BRAIN_URL is not a valid https address") : ep.url}`,
      `  today (UTC):     ${await todaySentCount(home, now)} brain check(s) sent from this machine`,
      `  free limits:     ${FREE_LIMITS.checksPerRepoPerDay} brain checks a day for each repository; ${FREE_LIMITS.reposPerInstallPerDay} repositories a day (per install key)`,
      `  sent log:        ${join(home, "sent")} (last 20 kept; \`xwatch sent --last\` prints the newest)`,
      "",
    ].join("\n"));
    return 0;
  } catch (e) {
    io.stderr(`xwatch brain: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
