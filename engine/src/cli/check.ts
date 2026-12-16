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
import { runAppCheck, renderReport, PLAIN, type AppCheckDeps } from "../app/check-app.ts";
import type { BrainEndpoint, FetchLike } from "../brain/client.ts";
import { loadOrCreateInstall, repoTagFor, rootCommit } from "../brain/identity.ts";
import { xwatchHome, assertOutsideRepos } from "../brain/sent-log.ts";
import { reportLinkDecision } from "../report/link.ts";

export const CHECK_USAGE = "usage: xwatch check [--show-payload] [--repo <dir>]";
/** The header that carries the install id (brain-l3 core.ts). */
export const INSTALL_HEADER = "x-xw-install";

export class CheckUsageError extends Error {}

export interface CheckCliArgs {
  repo: string;
  showPayload: boolean;
}

export function parseCheckArgs(argv: readonly string[], cwd: string): CheckCliArgs {
  let repo: string | undefined;
  let showPayload = false;
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]!;
    if (raw === "--show-payload") {
      if (showPayload) throw new CheckUsageError("--show-payload given twice");
      showPayload = true;
    } else if (raw === "--repo" || raw.startsWith("--repo=")) {
      if (repo !== undefined) throw new CheckUsageError("--repo given twice");
      const v = raw === "--repo" ? argv[++i] : raw.slice("--repo=".length);
      if (v === undefined || v === "" || v.startsWith("--") || v.includes("\0")) throw new CheckUsageError("--repo needs a value");
      repo = resolve(cwd, v);
    } else {
      throw new CheckUsageError(`unknown argument: ${String(raw).slice(0, 40).replace(/[^\x20-\x7e]/g, "?")}`);
    }
  }
  return { repo: repo ?? resolve(cwd), showPayload };
}

export interface CheckIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
  /** whether stdout is a terminal; absent counts as not (no report link unless XWATCH_REPORT_LINK=1) */
  isTTY?: boolean;
}

export interface CheckSeams {
  mapper?: AppMapper;
  homedir?: () => string;
  fetch?: FetchLike;
  endpoint?: BrainEndpoint;
  now?: () => number;
  powBits?: number;
}

export async function runCheck(argv: readonly string[], env: { [k: string]: string | undefined }, io: CheckIo, seams: CheckSeams = {}): Promise<number> {
  let args: CheckCliArgs;
  try {
    args = parseCheckArgs(argv, io.cwd);
  } catch (e) {
    io.stderr(`xwatch check: ${e instanceof Error ? e.message : String(e)}\n${CHECK_USAGE}\n`);
    return 2;
  }
  try {
    const repo = await resolveRepo(args.repo);
    const home = xwatchHome(env, seams.homedir);
    if (within(repo.top, resolve(home))) throw new RepoRefusal("bad_output", "the xwatch home must be outside the scanned repo (set XWATCH_HOME)");
    await assertOutsideRepos(home, repo.top); // before anything is created there
    if (!args.showPayload) {
      const deps: AppCheckDeps = { env, homedir: seams.homedir, mapper: seams.mapper as AppCheckDeps["mapper"], fetch: seams.fetch, endpoint: seams.endpoint, now: seams.now, powBits: seams.powBits, onNotice: (l: string) => io.stderr(`xwatch check: ${l}\n`), cliStdoutIsTTY: io.isTTY === true };
      const r = await runAppCheck(repo.top, deps); // the CLI cannot ask in a coding tool: the report says how to allow
      io.stdout(renderReport(r, PLAIN));
      return 0;
    }
    const install = await loadOrCreateInstall(home);
    const tag = repoTagFor(install.secret, await rootCommit(repo.top));
    const facts = await (seams.mapper ?? createAppMapper()).map(repo.top);
    const link = await reportLinkDecision(env, { cliStdoutIsTTY: io.isTTY === true }); // the same K7 value `xwatch check` would send here
    const built = buildSummary(facts, { repoTag: tag, report: link.report });
    io.stdout(built.body);
    if (link.why) io.stderr(`\nxwatch check: ${link.why}`);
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
