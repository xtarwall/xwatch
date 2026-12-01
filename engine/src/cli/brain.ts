/**
 * `xwatch brain allow | off | status`: the human's switch for the free Xtarwall brain (plan 3.2; Brain Terms Part B).
 *
 *   allow   shows the Part B words and asks on an interactive terminal; only a typed "y" / "yes" stores the yes.
 *           Not a terminal (a script or a coding agent's shell): refuses and says to run it yourself. There is no
 *           flag and no environment variable that grants the yes.
 *   off     takes the yes back (offline checks only from the next run).
 *   status  install id, the yes and the Brain Terms version it is for, today's brain checks from this machine, limits.
 *
 * Exit codes: 0 done · 1 not allowed (declined / not a terminal) · 2 error or bad arguments.
 */
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { xwatchHome, SENT_NAME_RE } from "../brain/sent-log.ts";
import { loadOrCreateInstall } from "../brain/identity.ts";
import { BRAIN_TERMS_VERSION, consentStatus, consentText, readConsent, writeConsent } from "../brain/consent.ts";
import { brainEndpoint } from "../brain/client.ts";

export const BRAIN_USAGE = "usage: xwatch brain allow | off | status";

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

async function todayCount(home: string, now: Date): Promise<number> {
  const day = now.toISOString().slice(0, 10);
  try { return (await readdir(join(home, "sent"))).filter((n) => SENT_NAME_RE.test(n) && n.startsWith(day)).length; } catch { return 0; }
}

export async function runBrain(argv: readonly string[], env: { [k: string]: string | undefined }, io: BrainIo, seams: { homedir?: () => string; now?: () => Date } = {}): Promise<number> {
  const sub = argv[0];
  if (argv.length !== 1 || !["allow", "off", "status"].includes(sub ?? "")) { io.stderr(`${BRAIN_USAGE}\n`); return 2; }
  try {
    const home = xwatchHome(env, seams.homedir);
    const now = seams.now?.() ?? new Date();
    if (sub === "off") {
      await writeConsent(home, "off", now);
      io.stdout("The free Xtarwall brain is off. XWatch runs its offline checks only. `xwatch brain allow` turns it back on.\n");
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
        await writeConsent(home, "allowed", now);
        io.stdout("Allowed. XWatch will use the free Xtarwall brain from the next `xwatch check`. `xwatch brain off` takes it back.\n");
        return 0;
      }
      await writeConsent(home, "not_now", now);
      io.stdout("Not now: offline checks only.\n");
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
      `  brain:           ${typeof ep === "string" ? (ep === "unavailable" ? "not available yet (offline checks only)" : "XWATCH_BRAIN_URL is not a valid https address") : ep.url}`,
      `  today (UTC):     ${await todayCount(home, now)} brain check(s) sent from this machine`,
      "  free limits:     20 brain checks a day for each repository; 3 repositories a day (per install key)",
      `  sent log:        ${join(home, "sent")} (last 20 kept)`,
      "",
    ].join("\n"));
    return 0;
  } catch (e) {
    io.stderr(`xwatch brain: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
