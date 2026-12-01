/**
 * `xwatch check --show-payload`: print exactly the bytes XWatch would send to the free Xtarwall brain for this repo,
 * and send nothing. No network call is made by this module or anything it imports.
 *
 *   xwatch check --show-payload [--repo <dir>]
 *
 * stdout carries the payload body only (canonical JSON, no trailing newline), so `xwatch check --show-payload > f`
 * holds the exact bytes. Everything else (the install-id header that would travel with it, counts) goes to stderr.
 * The real `xwatch check` (consent, the brain call, the report) is lane L5; without --show-payload this refuses.
 *
 * Exit codes: 0 printed · 2 error or bad arguments.
 */
import { resolve } from "node:path";
import { RepoRefusal, resolveRepo, within } from "../mcp/repo.ts";
import { buildSummary, stubMapper, type AppMapper } from "../brain/payload.ts";
import { loadOrCreateInstall, repoTagFor, rootCommit } from "../brain/identity.ts";
import { xwatchHome, assertOutsideRepos } from "../brain/sent-log.ts";

export const CHECK_USAGE = "usage: xwatch check --show-payload [--repo <dir>]";
export const INSTALL_HEADER = "x-xwatch-install";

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
  if (!showPayload) throw new CheckUsageError("only --show-payload is available yet: the brain call arrives in a later release");
  return { repo: repo ?? resolve(cwd), showPayload };
}

export interface CheckIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
}

export interface CheckSeams {
  mapper?: AppMapper;
  homedir?: () => string;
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
    const install = await loadOrCreateInstall(home);
    const tag = repoTagFor(install.secret, await rootCommit(repo.top));
    const facts = await (seams.mapper ?? stubMapper).map(repo.top);
    const built = buildSummary(facts, { repoTag: tag });
    io.stdout(built.body);
    io.stderr(
      `\nxwatch check: nothing was sent. Above: the exact body (${new TextEncoder().encode(built.body).length} bytes), ` +
        `sent with header ${INSTALL_HEADER}: ${install.id}. ` +
        `${built.summary.routes.length} route(s) in it, ${built.notAssessed.length} left out (Not assessed).` +
        `${seams.mapper ? "" : " App mapping is not built yet, so the app shows as unknown."}\n`,
    );
    return 0;
  } catch (e) {
    if (e instanceof RepoRefusal) io.stderr(`xwatch check: ${e.code}: ${e.message}\n`);
    else io.stderr(`xwatch check: failed: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
