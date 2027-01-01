/**
 * `xwatch check --show-payload`: print exactly the bytes XWatch would send to the free Xtarwall brain for this repo,
 * and send nothing. No network call is made by this module or anything it imports.
 *
 *   xwatch check --show-payload [--repo <dir>]
 *
 * stdout carries the payload body only (canonical JSON, no trailing newline), so `xwatch check --show-payload > f`
 * holds the exact bytes. Everything else (the install-id header that would travel with it, counts) goes to stderr.
 *
 *   xwatch check [--repo <dir>]
 *
 * The zero-config app check (engine/src/app/check-app.ts, the same code path as the MCP tool `xtarwall_check_app`):
 * maps the app, calls the free Xtarwall brain only after the human's yes (`xwatch brain allow`), else runs the
 * offline public checks, and prints the report. The network lives in brain/client.ts only.
 *
 * Exit codes: 0 report printed (findings are Suspected, never a failure) · 2 error or bad arguments.
 */
import { resolve } from "node:path";
import { RepoRefusal, resolveRepo, within } from "../mcp/repo.ts";
import { buildSummary, type AppMapper } from "../brain/payload.ts";
import { createAppMapper } from "../mapper/adapter.ts";
import { runAppCheck, renderReport, shownFindings, onlySignIn, PLAIN, type AppCheckDeps, type NotAssessed } from "../app/check-app.ts";
import type { BrainEndpoint, FetchLike } from "../brain/client.ts";
import { loadOrCreateInstall, repoTagFor, rootCommit } from "../brain/identity.ts";
import { xwatchHome, assertOutsideRepos } from "../brain/sent-log.ts";
import { readConsent, sharing } from "../brain/consent.ts";
import { refuseOutputsInside } from "../util/outside-repo.ts";
import { closeScope } from "../export/close-scope.ts";
import { exportArgsFrom, ExportArgsError, EXPORT_USAGE, EXPORT_VALUE_FLAGS, EXPORT_BOOL_FLAGS, fromCheck, writeExports, exportRepoId, uploadExports, describeUpload, fromLocal, type ExportArgs } from "../export/index.ts";
import { aiSurfaceFindings, type AiSurfaceReport } from "../aisurface/index.ts";
import type { UploadDeps } from "../export/upload.ts";
import { PACKAGE_VERSION } from "../version.ts";

export const CHECK_USAGE = "usage: xwatch check [--show-payload] [--repo <dir>] " + EXPORT_USAGE;
/** The header that carries the install id (brain-l3 core.ts). */
export const INSTALL_HEADER = "x-xw-install";

export class CheckUsageError extends Error {}

export interface CheckCliArgs {
  repo: string;
  showPayload: boolean;
  /** --format/--out: the export files (engine/src/export); every finding the terminal printed, nothing more. */
  export?: ExportArgs;
}

const EXP_VALUES = new Set<string>(EXPORT_VALUE_FLAGS);
const EXP_BOOLS = new Set<string>(EXPORT_BOOL_FLAGS);

export function parseCheckArgs(argv: readonly string[], cwd: string, env: { [k: string]: string | undefined } = {}): CheckCliArgs {
  let repo: string | undefined;
  let showPayload = false;
  const seen = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]!;
    const eq = raw.startsWith("--") ? raw.indexOf("=") : -1;
    const flag = eq > 0 ? raw.slice(0, eq) : raw;
    if (raw === "--show-payload") {
      if (showPayload) throw new CheckUsageError("--show-payload given twice");
      showPayload = true;
    } else if (raw === "--repo" || raw.startsWith("--repo=")) {
      if (repo !== undefined) throw new CheckUsageError("--repo given twice");
      const v = raw === "--repo" ? argv[++i] : raw.slice("--repo=".length);
      if (v === undefined || v === "" || v.startsWith("--") || v.includes("\0")) throw new CheckUsageError("--repo needs a value");
      repo = resolve(cwd, v);
    } else if (EXP_BOOLS.has(flag)) {
      if (eq > 0) throw new CheckUsageError(`${flag} takes no value`);
      if (seen.has(flag)) throw new CheckUsageError(`${flag} given twice`);
      seen.set(flag, true);
    } else if (EXP_VALUES.has(flag)) {
      if (seen.has(flag)) throw new CheckUsageError(`${flag} given twice`);
      const v = eq > 0 ? raw.slice(eq + 1) : argv[++i];
      if (v === undefined || v === "" || v.startsWith("--") || v.includes("\0")) throw new CheckUsageError(`${flag} needs a value`);
      seen.set(flag, v);
    } else {
      throw new CheckUsageError(`unknown argument: ${String(raw).slice(0, 40).replace(/[^\x20-\x7e]/g, "?")}`);
    }
  }
  let exp: ExportArgs | undefined;
  try { exp = exportArgsFrom(seen, cwd, env); } catch (e) { if (e instanceof ExportArgsError) throw new CheckUsageError(e.message); throw e; }
  if (exp && showPayload) throw new CheckUsageError("--show-payload sends nothing and finds nothing: it cannot be combined with --format");
  return { repo: repo ?? resolve(cwd), showPayload, ...(exp ? { export: exp } : {}) };
}

export interface CheckIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
}

/** Files with a route whose sign-in is not known: an open finding about sign-in there is not called fixed. */
const signInFiles = (r: { notAssessed: NotAssessed[] }): Set<string> => new Set(r.notAssessed.filter((n) => n.signIn && n.file).map((n) => n.file));
/** Files whose open cloud findings must stay open: Not assessed routes and files the AI reader could not read. */
function closeKeepFiles(r: { notAssessed: NotAssessed[]; ai?: AiSurfaceReport | null }): Set<string> {
  const out = new Set<string>();
  for (const n of r.notAssessed) if (n.file && !onlySignIn(n)) out.add(n.file);
  for (const n of r.ai?.notUnderstood ?? []) out.add(n.file);
  return out;
}
const AI_STOPPED = new Set(["reader_failed", "file_cap", "total_cap", "entry_cap"]);
/** The AI reader did not read the whole repo (failed, skipped, or stopped at a cap): close nothing. */
function aiIncomplete(ai: AiSurfaceReport | null | undefined): string | undefined {
  if (!ai) return "the AI surface was not read";
  const stop = ai.notUnderstood.find((n) => AI_STOPPED.has(n.reason));
  return stop ? `the AI surface reader stopped early (${stop.reason})` : undefined;
}

export interface CheckSeams {
  mapper?: AppMapper;
  homedir?: () => string;
  fetch?: FetchLike;
  endpoint?: BrainEndpoint;
  now?: () => number;
  powBits?: number;
  /** tests only: the upload's fetch and a local mock's endpoints. */
  upload?: Pick<UploadDeps, "fetch" | "endpoints" | "googleTokenUrl">;
  /** tests only: the AI surface reader (engine/src/aisurface). */
  aiSurface?: AppCheckDeps["aiSurface"];
}

export async function runCheck(argv: readonly string[], env: { [k: string]: string | undefined }, io: CheckIo, seams: CheckSeams = {}): Promise<number> {
  let args: CheckCliArgs;
  try {
    args = parseCheckArgs(argv, io.cwd, env);
  } catch (e) {
    io.stderr(`xwatch check: ${e instanceof Error ? e.message : String(e)}\n${CHECK_USAGE}\n`);
    return 2;
  }
  try {
    const repo = await resolveRepo(args.repo);
    const home = xwatchHome(env, seams.homedir);
    if (within(repo.top, resolve(home))) throw new RepoRefusal("bad_output", "the xwatch home must be outside the scanned repo (set XWATCH_HOME)");
    await assertOutsideRepos(home, repo.top); // before anything is created there
    if (args.export) await refuseOutputsInside(repo.top, [args.export.out]); // before the app is mapped or anything sent
    if (!args.showPayload) {
      const deps: AppCheckDeps = { env, homedir: seams.homedir, mapper: seams.mapper as AppCheckDeps["mapper"], fetch: seams.fetch, endpoint: seams.endpoint, now: seams.now, powBits: seams.powBits, ...(seams.aiSurface !== undefined ? { aiSurface: seams.aiSurface } : {}), onNotice: (l: string) => io.stderr(`xwatch check: ${l}\n`) };
      const r = await runAppCheck(repo.top, deps); // the CLI cannot ask in a coding tool: the report says how to allow
      io.stdout(renderReport(r, PLAIN));
      if (args.export) {
        const repoId = await exportRepoId(args.export, repo.top, env, (l) => io.stderr(`xwatch check: note: ${l}\n`));
        // the AI attack surface goes in too: the terminal printed it (section 6), from the same function
        const list = [...fromCheck(shownFindings(r), { repoId }), ...fromLocal(aiSurfaceFindings(r.ai), { repoId })];
        const now = seams.now ? new Date(seams.now()) : new Date();
        const written = await writeExports(list, args.export, { repoTop: repo.top, repoId, toolVersion: PACKAGE_VERSION, sarifCategory: "xwatch-check/", now, run: "check", notAssessed: { routes: r.notAssessed.length, signInUnknown: r.signInUnknown ?? 0, list: r.notAssessed } });
        io.stderr(`xwatch check: wrote ${written.length} export file(s): ${written.join(", ") || "none (no findings for ASFF)"}\n`);
        if (args.export.upload) {
          // opt-in only: without --upload no cloud call is made. Closing fixed findings fails closed (export/upload.ts).
          // closing happens only on the default branch (or with --close-fixed), never on a pull-request run
          const scope = await closeScope(env, args.export.closeFixed === true, repo.top);
          const close = args.export.onlyProven
            ? { enabled: false, why: "--only-proven sends proven findings only, so nothing was closed" }
            : !scope.ok ? { enabled: false, why: scope.why }
            : { enabled: true, notAssessedFiles: closeKeepFiles(r), signInUnknownFiles: signInFiles(r), offline: r.mode === "offline", checked: r.checked, sent: r.routesSent, incomplete: aiIncomplete(r.ai) };
          const rs = await uploadExports(list, args.export, { repoId, run: "check", now, toolVersion: PACKAGE_VERSION, close }, { env, homedir: seams.homedir, ...seams.upload });
          if (!describeUpload(rs, (l) => io.stderr(`xwatch check: ${l}\n`))) return 2;
        }
      }
      return 0;
    }
    const install = await loadOrCreateInstall(home);
    const tag = repoTagFor(install.secret, await rootCommit(repo.top));
    const facts = await (seams.mapper ?? createAppMapper()).map(repo.top);
    const built = buildSummary(facts, { repoTag: tag, share: sharing(await readConsent(home).catch(() => null)) });
    io.stdout(built.body);
    io.stderr(
      `\nxwatch check: nothing was sent. Above: the exact body (${new TextEncoder().encode(built.body).length} bytes), ` +
        `sent with header ${INSTALL_HEADER}: ${install.id}. ` +
        `${built.summary.routes.length} route(s) in it, ${built.notAssessed.length} left out (Not assessed).\n`,
    );
    return 0;
  } catch (e) {
    if (e instanceof RepoRefusal) io.stderr(`xwatch check: ${e.code}: ${e.message}\n`);
    else io.stderr(`xwatch check: failed: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
