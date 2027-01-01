/**
 * `xwatch save`: keep the result of a check in the free Xtarwall console, or show it to a teammate. Only this command sends anything.
 *
 *   1. Runs the same check as `xwatch check` and prints the same complete report. Nothing is held back for the console.
 *   2. Prints everything it would send and asks: the result, and the SHA-256 of a save key that it just made for this terminal (never the key).
 *      A terminal that was allowed before sends its save key itself, as a header: that is said too. No, no answer or no terminal = nothing
 *      goes to the console (exit 1). The check before it follows its own consent for the free brain, exactly as `xwatch check` does.
 *   3. Terminal: POST <console>/api/free/link; prints a one-time link (24 hours). The secret is behind "#", so a browser sends it to no
 *      server. No finding, path or host name is in the link. Opening it needs an account; who does not open it has sent nothing for good.
 *   4. CI: with XWATCH_SAVE_KEY (a key made in the console, kept as a secret): POST <console>/api/free/send. No question, no link.
 *
 * The body: kind, route, file, line and title of each weak spot, the app name, the number of routes, our version, a random run id. Never
 * code, a fix, a host name, a user name, an email or the install id of the brain.
 *
 * The terminal's own save key is made here, kept in the xwatch home (0600) as "<console address> <key>" and sent to that address only: with
 * another XWATCH_CONSOLE_URL, or without an address in the file, it counts as unknown and a link with a new key is made. It is worth nothing until the person ticks "Let this terminal save"
 * on the page behind the link. It can only send results.
 *
 * Exit codes: 0 saved or link made · 1 nothing sent · 2 error. In CI a failed save never changes the verdict of a check: this command has none.
 */
import { randomBytes, randomUUID, createHash } from "node:crypto";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { renderReport, runAppCheck, shownFindings, PLAIN, type AppCheckDeps, type AppCheckResult } from "../app/check-app.ts";
import { assertOutsideRepos, xwatchHome } from "../brain/sent-log.ts";
import { RepoRefusal, resolveRepo, within } from "../mcp/repo.ts";
import { PACKAGE_VERSION } from "../version.ts";
import { clean, consoleOrigin } from "./login.ts";

export const SAVE_USAGE = "usage: xwatch save [--repo <dir>] [--app <name>]   (runs the check, shows what would be sent, asks, then gives you a one-time link; in CI set XWATCH_SAVE_KEY)";
export const SAVE_HINT = "Keep this result or share it with your team: xwatch save";
const MAX_FINDINGS = 200, TIMEOUT_MS = 15_000, KEY = /^xws_[A-Za-z0-9_-]{43}$/, DAY = 86_400_000;
/** Is the free console open to everybody? NOT YET: until it is, `xwatch check` does not name it and `xwatch save` says so, checks nothing and
 *  sends nothing. Set to true in the release that comes after the console was switched on. An own XWATCH_CONSOLE_URL works before that. */
export const CONSOLE_OPEN: boolean = false;
export const NOT_YET = "The free console is not available yet. Nothing was sent to it. xwatch check shows your complete result without it.";
type Env = { [k: string]: string | undefined };
export interface SaveIo { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string; /** unset = no terminal: nobody can say yes */ ask?: (q: string) => Promise<string | null> }
export interface SaveSeams { check?: (top: string, deps: AppCheckDeps) => Promise<AppCheckResult>; fetch?: typeof fetch; homedir?: () => string; now?: () => number; open?: boolean }

/** exactly what is sent: see the list above. */
export function resultBody(r: AppCheckResult, app: string, runId: string) {
  const all = [
    ...shownFindings(r).map((f) => ({ state: "suspected", ...(/^cwe-\d+$/i.test(f.cwe) ? { class: f.cwe.toLowerCase() } : {}), route: clean(`${f.method} ${f.path}`), file: clean(f.file), line: f.line, summary: clean(f.title, 300) })),
    ...r.notAssessed.map((f) => ({ state: "not_assessed", route: clean(`${f.method} ${f.path}`), file: clean(f.file), line: f.line, summary: clean(f.reason, 300) || "Not checked" })),
  ];
  return { runId, product: "xwatch", app: clean(app, 100) || "app", toolVersion: PACKAGE_VERSION, routes: r.picture.routes, complete: all.length <= MAX_FINDINGS && r.checked === (r.routesSent ?? r.checked), findings: all.slice(0, MAX_FINDINGS) };
}

async function post(doFetch: typeof fetch, url: string, body: unknown, key?: string): Promise<{ status: number; json: Record<string, unknown> }> {
  const r = await doFetch(url, { method: "POST", redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS), headers: { "content-type": "application/json", accept: "application/json", "user-agent": "xtarwall-save/1", ...(key ? { authorization: `Bearer ${key}` } : {}) }, body: JSON.stringify(body) });
  let json: unknown = null;
  try { json = JSON.parse((await r.text()).slice(0, 65_536)); } catch { /* said by the caller */ }
  return { status: r.status, json: json && typeof json === "object" && !Array.isArray(json) ? json as Record<string, unknown> : {} };
}

export async function runSave(argv: readonly string[], env: Env, io: SaveIo, seams: SaveSeams = {}): Promise<number> {
  let repoArg: string | undefined, app: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const v = argv[i + 1];
    if (argv[i] === "--help" || argv[i] === "-h") { io.stdout(SAVE_USAGE + "\n"); return 0; }
    if ((argv[i] !== "--repo" && argv[i] !== "--app") || v === undefined) { io.stderr(`xwatch save: ${SAVE_USAGE}\n`); return 2; }
    if (argv[i] === "--repo") repoArg = v; else app = v;
    i++;
  }
  const origin = consoleOrigin(env), ci = env.XWATCH_SAVE_KEY;
  if (!origin) { io.stderr("xwatch save: XWATCH_CONSOLE_URL must be an https:// URL. Nothing was sent to the console.\n"); return 2; }
  if (ci !== undefined && !KEY.test(ci)) { io.stderr("xwatch save: XWATCH_SAVE_KEY is not a save key (xws_...). Nothing was sent to the console.\n"); return 2; }
  if (!(seams.open ?? CONSOLE_OPEN) && !env.XWATCH_CONSOLE_URL) { io.stderr(`xwatch save: ${NOT_YET}\n`); return 1; }
  const doFetch = seams.fetch ?? fetch;
  let sent = false;
  try {
    const repo = await resolveRepo(repoArg ?? resolve(io.cwd)), home = xwatchHome(env, seams.homedir);
    if (within(repo.top, resolve(home))) throw new RepoRefusal("bad_output", "the xwatch home must be outside the scanned repo (set XWATCH_HOME)");
    await assertOutsideRepos(home, repo.top);
    const r = await (seams.check ?? runAppCheck)(repo.top, { env, homedir: seams.homedir } as AppCheckDeps);
    io.stdout(renderReport(r, PLAIN));
    const body = resultBody(r, app ?? basename(repo.top), `xw-${randomUUID()}`);
    const failed = (x: { status: number; json: Record<string, unknown> }) => {
      io.stderr(x.status === 404 || x.status === 405 || (x.status === 401 && !ci) ? `xwatch save: the free console is not open yet on ${origin}. Your result above is complete.\n` : `xwatch save: not saved. ${clean(x.json.error, 300) || `The console answered HTTP ${x.status}.`} Your result above is complete.\n`);
      return 2;
    };
    if (ci !== undefined) {
      const x = await post(doFetch, `${origin}/api/free/send`, body, ci);
      if (x.status !== 200 && x.status !== 201) return failed(x);
      io.stdout(`\nSaved in your workspace: ${origin}/free\n`); return 0;
    }
    const at = join(home, "save-key"), parts = (await readFile(at, "utf8").catch(() => "")).trim().split(" ");
    const old = parts.length === 2 && parts[0] === origin && KEY.test(parts[1]) ? parts[1] : null;   // a key belongs to the address it was made for
    const key = `xws_${randomBytes(32).toString("base64url")}`, keySha256 = createHash("sha256").update(key).digest("hex");
    io.stdout(`\nThis would be sent to ${origin}:\n${JSON.stringify(body, null, 2)}\n\n${old ? "Sent with it: the save key of this terminal, made for this address last time. If the console does not know it, the result goes again with" : "Sent with it:"} "keySha256": "${keySha256}"\n`
      + "That is a fingerprint (SHA-256) of a new save key made for this terminal just now. The key itself stays here. It does nothing until you tick \"Let this terminal save\" on the page behind the link; then this terminal can send results, and nothing more.\n");
    const yes = io.ask ? await io.ask("Send it? [y/N] ") : null;
    if (yes === null || !/^y(es)?$/i.test(yes.trim())) { io.stdout(io.ask ? "Nothing was sent to the console.\n" : "Nothing was sent to the console: there is no terminal to ask in. In CI set XWATCH_SAVE_KEY.\n"); return 1; }
    sent = true;
    if (old) {
      const x = await post(doFetch, `${origin}/api/free/send`, body, old);
      if (x.status === 200 || x.status === 201) { io.stdout(`Saved in your workspace: ${origin}/free\n`); return 0; }
      if (x.status !== 401) return failed(x);   // 401 = never allowed, or removed: a link again, with a new key
    }
    const x = await post(doFetch, `${origin}/api/free/link`, { result: body, keySha256 });
    const link = x.json.link;
    if (x.status !== 201) return failed(x);
    // the link must be the console's own page and nothing else: an answer can not send the person anywhere
    if (typeof link !== "string" || !link.startsWith(`${origin}/free#`) || !/^xwl_[A-Za-z0-9_-]{43}$/.test(link.slice(`${origin}/free#`.length))) { io.stderr("xwatch save: the console gave an answer this version does not understand.\n"); return 2; }
    await mkdir(home, { recursive: true, mode: 0o700 }); await writeFile(at, `${origin} ${key}\n`, { mode: 0o600 }); await chmod(at, 0o600);
    io.stdout(`Open this link to keep the result. It works once, for 24 hours. Whoever has it can read the result, so share it with care.\n${link}\n`);
    return 0;
  } catch (e) {
    if (e instanceof RepoRefusal) io.stderr(`xwatch save: ${e.code}: ${e.message}\n`);
    else io.stderr(sent || ci !== undefined ? `xwatch save: could not reach ${origin}. Your result above is complete.\n` : `xwatch save: failed: ${clean(e instanceof Error ? e.message : String(e))}. Nothing was sent to the console.\n`);
    return 2;
  }
}

/** The one line below a complete report: only when the console is open, for a person at a terminal, at most once a day, off with XWATCH_NO_SAVE_HINT=1 (or
 *  XWATCH_NO_TIPS). It sends nothing and never fails. */
export async function saveHint(env: Env, tty: boolean, home: string, now = Date.now(), open = CONSOLE_OPEN): Promise<string | null> {
  if (!(open || env.XWATCH_CONSOLE_URL) || !tty || env.CI || env.XWATCH_NO_SAVE_HINT || env.XWATCH_NO_TIPS) return null;
  try {
    const at = join(home, "save-hint"), last = Number((await readFile(at, "utf8").catch(() => "0")).trim());
    if (Number.isFinite(last) && now - last < DAY && now >= last) return null;
    await mkdir(home, { recursive: true, mode: 0o700 }); await writeFile(at, `${now}\n`, { mode: 0o600 });
    return SAVE_HINT;
  } catch { return null; }   // not remembered = not shown: never twice a day
}
