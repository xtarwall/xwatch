/**
 * `xwatch report send <id> <token>` (BUILD-PLAN K1b, legal R3, F1, B4 8A.2): the ONE way real route names leave this
 * machine, and only for one report, after the person's y/N yes on the machine that ran the check.
 *
 *   1. Refuse, with one plain line, and contact NO server (the one-time token stays usable from the person's own
 *      terminal; REVIEW-XW1 finding 5, "16 Dec 2026 XW-1 fix round") when: this is a CI run (ci.ts isCi, fail closed),
 *      a coding agent's shell variable is set (ci.ts codingAgentVar; an agent can fake a terminal), stdin or stdout is
 *      not a terminal, there is no local record for <id> (not the machine that ran the check), the record is past its
 *      7-day expiry (the record is then deleted), or the check behind it ran in CI. These cases never call `info`,
 *      never ask, never send. With no answer the email goes out with coded labels after 30 minutes (Q-C).
 *   2. Otherwise ask the leads Worker (`POST /api/lead/report/routes/info`) for the destination address and the coded
 *      labels with a weak spot; build the upload from the local record (those labels only, the path only, never the
 *      method, file or line); print it byte for byte; ask "Send the real route names for this report to <to>? (y/N)".
 *   3. y / yes: write the exact bytes to <xwatch home>/sent/<UTC time>-<id>-routes.json (0600), sign them with the
 *      install key that ran the check (Ed25519 over "xwatch-report-upload-v1\n" + id + "\n" + ts + "\n" +
 *      sha256hex(bytes)), and POST the same bytes. Any other answer (Enter alone is the default N): POST
 *      {decision:"no", reason:"declined"}, the only "no" ever sent. End of input (no answer at all) sends nothing.
 *
 * Never retried, never sent on a later check, no polling. No coding-agent tool can run this: the y/N is the person's.
 */
import { createHash } from "node:crypto";
import { join } from "node:path";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";
import { assertOutsideRepos, xwatchHome } from "../brain/sent-log.ts";
import { readInstall, signWithInstall, type InstallIdentity } from "../brain/identity.ts";
import { REPORT_ID_RE } from "../brain/schema-v1.ts";
import type { FetchLike } from "../brain/client.ts";
import { LABEL_RE, deleteReportRecord, isPlainPath, pruneReportRecords, readReportRecord } from "./link.ts";
import { codingAgentVar, isCi } from "./ci.ts";

export const REPORT_USAGE = "usage: xwatch report send <report id> <token>";
/** The leads Worker on xtarwall.com (K1b). Fixed: no environment variable can point the upload elsewhere. */
export const LEADS_ORIGIN = "https://xtarwall.com";
export const INFO_PATH = "/api/lead/report/routes/info";
export const ROUTES_PATH = "/api/lead/report/routes";
export const TOKEN_RE = /^[A-Za-z0-9_-]{22}$/;
export const UPLOAD_SIG_LABEL = "xwatch-report-upload-v1";
export const uploadSigMessage = (reportId: string, ts: string, bodySha256: string) => `${UPLOAD_SIG_LABEL}\n${reportId}\n${ts}\n${bodySha256}`;
export const sha256Hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const TIMEOUT_MS = 15_000;
const MAX_ANSWER = 64 * 1024;
const MAX_LABELS = 500;
/** An address to show in the prompt: printable ASCII, one @, a dot in the domain, at most 254 characters. */
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

/** K1b's reasons. Since the "16 Dec 2026 XW-1 fix round" only "declined" is ever sent: every other refusal is local. */
export type NoReason = "declined";

export interface ReportIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  /** stdin AND stdout are terminals */
  isTTY: boolean;
  /** asks one question on the terminal; null on end of input */
  prompt?: (q: string) => Promise<string | null>;
}
export interface ReportSeams {
  homedir?: () => string;
  fetch?: FetchLike;
  now?: () => number;
  /** test seam only: the leads origin (production is LEADS_ORIGIN) */
  leadsOrigin?: string;
}

/** The exact upload bytes. Keys in the K1b order; labels in the order `info` returned them. */
export function uploadBody(reportId: string, token: string, routes: Record<string, string>): string {
  return JSON.stringify({ reportId, token, decision: "yes", routes });
}

/** The two signing headers for one upload (K1b "16 Dec 2026 fix round"). */
export function signUpload(install: Pick<InstallIdentity, "key">, reportId: string, body: string, tsMs: number): { "x-xw-ts": string; "x-xw-sig": string } {
  const ts = String(tsMs);
  return { "x-xw-ts": ts, "x-xw-sig": signWithInstall(install as InstallIdentity, uploadSigMessage(reportId, ts, sha256Hex(body))) };
}

async function post(o: { fetch: FetchLike; origin: string }, path: string, body: string, headers: Record<string, string> = {}): Promise<{ status: number; text: string } | null> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const res = await o.fetch(o.origin + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body, signal: ctl.signal });
    const t = await res.text();
    return { status: res.status, text: t.length > MAX_ANSWER ? "" : t };
  } catch { return null; } finally { clearTimeout(timer); }
}

export async function runReport(argv: readonly string[], env: { [k: string]: string | undefined }, io: ReportIo, seams: ReportSeams = {}): Promise<number> {
  if (argv.length !== 3 || argv[0] !== "send" || !REPORT_ID_RE.test(argv[1] ?? "") || !TOKEN_RE.test(argv[2] ?? "")) {
    io.stderr(`${REPORT_USAGE}\n(copy the command from the report page exactly)\n`);
    return 2;
  }
  const id = argv[1]!, token = argv[2]!;
  const now = seams.now ?? Date.now;
  const net = { fetch: seams.fetch ?? (globalThis.fetch as unknown as FetchLike), origin: seams.leadsOrigin ?? LEADS_ORIGIN };
  const say = (s: string) => io.stderr(`xwatch report: ${s}\n`);

  let home: string;
  try { home = xwatchHome(env, seams.homedir); } catch (e) { say(String(e instanceof Error ? e.message : e)); return 2; }

  /** decision "no" after the person's own N: tells the leads Worker to send the email with coded labels now. */
  const sendNo = async (reason: NoReason): Promise<void> => {
    const r = await post(net, ROUTES_PATH, JSON.stringify({ reportId: id, token, decision: "no", reason }));
    if (!r) say("could not reach xtarwall.com; the email will still go out with coded labels.");
    else if (r.status !== 200) say("xtarwall.com did not accept this (the token may be used or expired); the email goes out with coded labels.");
  };
  /** A refusal: nothing is sent anywhere, so the token still works from the person's own terminal. */
  const refuse = (line: string, retry = true): number => {
    say(line);
    say(retry
      ? "Nothing was sent. To send the route names, run the same command yourself in your own terminal on the machine that ran the check, within 30 minutes of asking for the email; otherwise the email goes out with coded labels, such as r17."
      : "Nothing was sent. The email goes out with coded labels, such as r17.");
    return 1;
  };

  if (isCi(env)) return refuse("refused: this runs in CI. Route names are sent only from a person's own terminal.", false);
  const agent = codingAgentVar(env);
  if (agent) return refuse("refused: this looks like a coding agent's shell. Only you may answer the yes or no, in your own terminal."); // the variable is not named: that would tell an agent what to unset
  if (!io.isTTY || !io.prompt) return refuse("refused: this needs you at an interactive terminal, to answer yes or no yourself.");

  const rec = await readReportRecord(home, id);
  await pruneReportRecords(home, now()).catch(() => 0); // the other records past their expiry (this one is judged below)
  if (!rec) return refuse("refused: this machine has no record of that report.");
  if (rec.expires * 1000 <= now()) {
    await deleteReportRecord(home, id);
    return refuse("refused: that report is past its 7 days and was deleted here.", false);
  }
  if (rec.ci) return refuse("refused: the check behind that report ran in CI.", false);

  let install: InstallIdentity;
  try {
    const have = await readInstall(join(home, "install.json"));
    if (!have?.pub || !have.key) { say("refused: the install key that ran the check is gone from this machine; nothing was sent."); return 1; }
    install = have as InstallIdentity;
  } catch (e) { say(`refused: ${String(e instanceof Error ? e.message : e).split("\n")[0]}`); return 2; }

  // the destination address and the labels with a weak spot
  const infoRes = await post(net, INFO_PATH, JSON.stringify({ reportId: id, token }));
  if (!infoRes) { say("could not reach xtarwall.com; nothing was sent. Try again."); return 2; }
  if (infoRes.status !== 200) { say("xtarwall.com does not know this report and token (wrong, already used, or expired); nothing was sent."); return 1; }
  let info: { to: string; labels: string[] };
  try {
    const o = JSON.parse(infoRes.text) as Record<string, unknown>;
    const labels = o.labels;
    if (typeof o.to !== "string" || o.to.length > 254 || !EMAIL_RE.test(o.to) || !Array.isArray(labels) || labels.length > MAX_LABELS
      || !labels.every((l) => typeof l === "string" && LABEL_RE.test(l))) throw new Error("shape");
    info = { to: o.to, labels: [...new Set(labels as string[])] };
  } catch { say("xtarwall.com sent an answer XWatch could not use; nothing was sent."); return 2; }

  const routes: Record<string, string> = {};
  const left: string[] = [];
  for (const l of info.labels) {
    const p = Object.prototype.hasOwnProperty.call(rec.routes, l) ? rec.routes[l] : undefined;
    if (p !== undefined && isPlainPath(p)) routes[l] = p; else left.push(l);
  }
  if (Object.keys(routes).length === 0) {
    say("none of this report's routes can be sent as a plain path, so nothing was sent. Your email shows coded labels.");
    return 1;
  }
  const body = uploadBody(id, token, routes);
  io.stdout(`This is exactly what XWatch would send to ${net.origin}${ROUTES_PATH} (${Buffer.byteLength(body, "utf8")} bytes):\n${body}\n`);
  if (left.length) io.stdout(`Left out (shown as coded labels in the email): ${left.join(", ")}\n`);
  const raw = await io.prompt(`Send the real route names for this report to ${info.to}? (y/N) `);
  if (raw === null) return refuse("no answer was read (end of input).");
  const a = raw.trim().toLowerCase();
  if (a !== "y" && a !== "yes") {
    await sendNo("declined");
    say("not sent. Your email shows coded labels.");
    return 1;
  }

  // keep a copy of the exact bytes first, then sign and send the same bytes
  let copy: string;
  try {
    await assertOutsideRepos(home);
    const dir = join(home, "sent");
    await ensurePrivateDir(home);
    await ensurePrivateDir(dir);
    copy = join(dir, `${new Date(now()).toISOString().replace(/[:.]/g, "-")}-${id}-routes.json`);
    await writeFileAtomic(copy, body, 0o600);
  } catch (e) { say(`nothing was sent: could not keep a copy (${String(e instanceof Error ? e.message : e).split("\n")[0]})`); return 2; }
  const r = await post(net, ROUTES_PATH, body, signUpload(install, id, body, now()));
  if (!r) { say(`could not reach xtarwall.com; the upload may not have arrived. A copy is in ${copy}. It is not retried.`); return 2; }
  if (r.status !== 200) { say(`xtarwall.com refused the upload (HTTP ${r.status}); your email shows coded labels. A copy is in ${copy}.`); return 1; }
  io.stdout(`Sent to xtarwall.com for the email to ${info.to}. A copy of exactly what was sent: ${copy}\n`);
  return 0;
}
