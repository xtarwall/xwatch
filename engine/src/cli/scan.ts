/**
 * `xwatch scan`: the MCP `xtarwall_scan_changes` tool from the command line (and the GitHub Action).
 *
 * One code path for findings: this builds the SAME config from the env (loadWatchConfig) and runs the SAME
 * XtarwallWatch.scan, so every gate holds unchanged: passive by default, active only with `--active` AND the env's
 * per-target consent AND a live active grant; no paid model call without the user's key and DH_RUN_BUDGET_CENTS;
 * the repo checks, ref validation and git hardening of repo.ts. This module only parses arguments and writes files.
 *
 *   xwatch scan [--repo <dir>] [--base <ref>] [--sarif <file>] [--comment <file>] [--json]
 *               [--fail-on confirmed|never] [--active]
 *
 * Exit codes: 0 ok · 1 a Confirmed finding and --fail-on confirmed (the default) · 2 error or bad arguments.
 *
 * Output safety: SARIF (full proof, for access-controlled code scanning) and the PR comment (proof always redacted,
 * every finding field escaped by md-escape.ts) go only to the files named. --json prints the redacted MCP result.
 * The human summary prints counts only, never repo-controlled text (a file name could be a CI log command).
 */
import { open, rename, unlink, realpath } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { randomBytes } from "node:crypto";
import { resolve, dirname, basename, join } from "node:path";
import { loadWatchConfig, WatchConfigError, XtarwallWatch, WATCH_VERSION, type WatchEnv } from "../mcp/watch.ts";
import { RepoRefusal, validateRef, within, resolveRepo, git } from "../mcp/repo.ts";
import { toSarifString } from "../report/sarif.ts";
import { renderPrComment, COMMENT_MARKER } from "../report/pr-comment.ts";
import { mdInlineCode } from "../report/md-escape.ts";
import { PRODUCT_NAME } from "../brand.ts";

export const SCAN_USAGE =
  "usage: xwatch scan [--repo <dir>] [--base <ref>|auto] [--sarif <file>] [--comment <file>] [--json] [--fail-on confirmed|never] [--active]";

export class ScanUsageError extends Error {}

export interface ScanCliArgs {
  repo: string;
  base?: string;
  sarif?: string;
  comment?: string;
  json: boolean;
  failOn: "confirmed" | "never";
  active: boolean;
}

const VALUE_FLAGS = new Set(["--repo", "--base", "--sarif", "--comment", "--fail-on"]);
const BOOL_FLAGS = new Set(["--json", "--active"]);

/** Parse `scan`'s arguments (argv after the word `scan`). Throws ScanUsageError; never touches the disk or git. */
export function parseScanArgs(argv: readonly string[], cwd: string): ScanCliArgs {
  const seen = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]!;
    const eq = raw.startsWith("--") ? raw.indexOf("=") : -1;
    const flag = eq > 0 ? raw.slice(0, eq) : raw;
    if (seen.has(flag)) throw new ScanUsageError(`${flag} given twice`);
    if (BOOL_FLAGS.has(flag)) {
      if (eq > 0) throw new ScanUsageError(`${flag} takes no value`);
      seen.set(flag, true);
    } else if (VALUE_FLAGS.has(flag)) {
      let v: string | undefined;
      if (eq > 0) v = raw.slice(eq + 1);
      else { v = argv[i + 1]; i++; }
      if (v === undefined || v === "" || v.startsWith("--")) throw new ScanUsageError(`${flag} needs a value`);
      if (v.includes("\0")) throw new ScanUsageError(`${flag}: bad value`);
      seen.set(flag, v);
    } else {
      throw new ScanUsageError(`unknown argument: ${String(raw).slice(0, 40)}`);
    }
  }
  const failOn = (seen.get("--fail-on") as string | undefined) ?? "confirmed";
  if (failOn !== "confirmed" && failOn !== "never") throw new ScanUsageError("--fail-on must be confirmed or never");
  const base = seen.get("--base") as string | undefined;
  if (base !== undefined && base !== "auto") {
    try { validateRef(base); } catch (e) { throw new ScanUsageError(e instanceof Error ? e.message.replace(/^baseRef/, "--base") : "bad --base"); }
  }
  const path = (k: string) => { const v = seen.get(k) as string | undefined; return v === undefined ? undefined : resolve(cwd, v); };
  return {
    repo: path("--repo") ?? resolve(cwd),
    base,
    sarif: path("--sarif"),
    comment: path("--comment"),
    json: seen.has("--json"),
    failOn,
    active: seen.has("--active"),
  };
}

export interface ScanIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
}

/** Test seams, passed straight to loadWatchConfig (the same seams the MCP tests use). */
export type ScanSeams = Parameters<typeof loadWatchConfig>[1];

/** Atomic, no-follow output write: a fresh temp file is created with O_EXCL|O_NOFOLLOW in the target's directory and
 *  renamed over the target, so a symlink planted at the output path is replaced, never followed, and the check and
 *  the write act on the same file (no lstat-then-write race). */
async function writeOut(file: string, body: string): Promise<void> {
  const tmp = join(dirname(file), `.${basename(file)}.${randomBytes(8).toString("hex")}.tmp`);
  const fh = await open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o644);
  try {
    await fh.writeFile(body);
  } finally {
    await fh.close();
  }
  try {
    await rename(tmp, file);
  } catch (e) {
    await unlink(tmp).catch(() => {});
    throw e;
  }
}

/** PR runs scan an attacker-controlled checkout: code, keys, scope grants and the ledger must never come from (or be
 *  written into) it. Every path-valued DH_* variable is refused when it resolves inside the scanned repo's WORK TREE
 *  (repo.top, so a --repo subfolder does not open the rest of the tree), and so are the output files. A path that does
 *  not exist yet is judged by its nearest existing parent. */
const REPO_PATH_VARS = ["DH_CANDIDATES", "DH_GRANTS", "DH_KEY_DIR", "DH_MCP_LEDGER_DIR"] as const;
async function refuseInsideRepo(top: string, env: WatchEnv, outputs: (string | undefined)[]): Promise<void> {
  const resolveNearest = async (p: string): Promise<string | null> => {
    let cur = resolve(p);
    const tail: string[] = [];
    for (;;) {
      try { return join(await realpath(cur), ...tail.reverse()); } catch {
        const parent = dirname(cur);
        if (parent === cur) return null;
        tail.push(basename(cur)); cur = parent;
      }
    }
  };
  for (const k of REPO_PATH_VARS) {
    const v = (env as Record<string, unknown>)[k];
    if (typeof v !== "string" || v === "") continue;
    const r = await resolveNearest(v);
    if (r && within(top, r)) {
      throw new WatchConfigError(`${k} is inside the scanned repo; in CI the code under review must not supply its own candidates, grants, keys or ledger. Keep it outside the checkout`);
    }
  }
  for (const o of outputs) {
    if (!o) continue;
    const r = await resolveNearest(o);
    if (r && within(top, r)) throw new RepoRefusal("bad_output", "output files must be written outside the scanned repo (for example under $RUNNER_TEMP)");
  }
}

const HINTS: Record<string, string> = {
  repo_config_refused: " (in GitHub Actions, check out with actions/checkout `persist-credentials: false`)",
  bad_ref: " (in GitHub Actions, check out with actions/checkout `fetch-depth: 0` so the base commit exists)",
};

/** Run one scan. Returns the exit code; never calls process.exit. */
export async function runScan(argv: readonly string[], env: WatchEnv, io: ScanIo, seams: ScanSeams = {}): Promise<number> {
  let args: ScanCliArgs;
  try {
    args = parseScanArgs(argv, io.cwd);
  } catch (e) {
    io.stderr(`xwatch scan: ${e instanceof Error ? e.message : String(e)}\n${SCAN_USAGE}\n`);
    return 2;
  }
  try {
    const resolved = await resolveRepo(args.repo); // before loadWatchConfig: nothing from env is loaded yet
    await refuseInsideRepo(resolved.top, env, [args.sarif, args.comment]);
    const cfg = await loadWatchConfig(env, seams);
    let baseRef = args.base;
    if (baseRef === "auto") {
      // "auto": the last commit when it exists, else uncommitted changes only. Git runs through the hardened wrapper,
      // after resolveRepo's repo-config checks.
      baseRef = (await git(resolved.top, ["rev-parse", "--verify", "--quiet", "HEAD~1^{commit}"]).then(() => true, () => false)) ? "HEAD~1" : undefined;
      io.stderr(`xwatch scan: note: --base auto = ${baseRef ?? "uncommitted changes only"}\n`);
    }
    for (const w of cfg.warnings) io.stderr(`xwatch scan: note: ${w}\n`);
    const watch = new XtarwallWatch(cfg);
    const r = await watch.scan({ repoPath: args.repo, baseRef, active: args.active || undefined });
    const raw = watch.rawFindings();
    const confirmed = r.counts.confirmed;

    if (args.sarif) await writeOut(args.sarif, toSarifString(raw, { toolVersion: WATCH_VERSION, category: "xwatch/" }) + "\n");
    if (args.comment) {
      // public PR comments are world-readable: the proof is ALWAYS redacted here; the full proof is only in SARIF.
      let md: string;
      if (r.mode === "static") {
        // nothing was assessed: no green "no exploit" line, which would read as a pass. Same marker, so it is upserted.
        md = [
          COMMENT_MARKER,
          `### ${PRODUCT_NAME} — change scan`,
          `${mdInlineCode(r.against)} · ${Number(r.changed.count) | 0} path(s) changed`,
          "",
          "ℹ️ **Change summary only.** No candidates are configured (`DH_CANDIDATES`), so nothing was assessed and nothing is claimed either way.",
        ].join("\n");
      } else {
        md = renderPrComment(raw, { changeRef: r.against, changedPaths: r.changed.count, redactProof: true });
      }
      if (r.mode === "passive" && r.affectedCandidates > 0) {
        md += "\n\n_Passive run: no proof of concept was executed, so nothing here could be Confirmed._";
      }
      await writeOut(args.comment, md + "\n");
    }

    const code = confirmed > 0 && args.failOn === "confirmed" ? 1 : 0;
    if (args.json) {
      io.stdout(JSON.stringify({ ...r, exitCode: code }) + "\n");
    } else {
      const c = r.counts;
      io.stdout(
        `XWatch scan (${r.mode}): ${r.changed.count} changed path(s), ${r.affectedCandidates} affected candidate(s); ` +
          `confirmed ${c.confirmed}, suspected ${c.suspected}, no issue ${c.no_issue}, not assessed ${c.not_assessed}; ` +
          `ledger ${r.ledger.valid ? "verified" : "BROKEN"}\n`,
      );
    }
    if (!r.ledger.valid) {
      io.stderr("xwatch scan: the signed ledger did not verify\n");
      return 2;
    }
    if (code === 1) io.stderr(`xwatch scan: ${confirmed} Confirmed finding(s)\n`);
    return code;
  } catch (e) {
    if (e instanceof RepoRefusal) {
      io.stderr(`xwatch scan: ${e.code}: ${e.message}${HINTS[e.code] ?? ""}\n`);
    } else if (e instanceof WatchConfigError) {
      io.stderr(`xwatch scan: config: ${e.message}\n`);
    } else {
      io.stderr(`xwatch scan: failed: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    }
    return 2;
  }
}
