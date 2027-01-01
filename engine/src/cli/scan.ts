/**
 * `xwatch scan`: the MCP `xtarwall_scan_changes` tool from the command line (and the GitHub Action).
 *
 * One code path for findings: this builds the SAME config from the env (loadWatchConfig) and runs the SAME
 * XtarwallWatch.scan, so every gate holds unchanged: passive by default, active only with `--active` AND the env's
 * per-target consent AND a live active grant; no paid model call without the user's key and DH_RUN_BUDGET_CENTS;
 * the repo checks, ref validation and git hardening of repo.ts. This module only parses arguments and writes files.
 *
 *   xwatch scan [--repo <dir>] [--base <ref>] [--sarif <file>] [--comment <file>] [--json]
 *               [--fail-on confirmed|never] [--active] [--only-proven] [--include-detected]
 *
 * Infrastructure as code in the repo (engine/src/iac) is read locally too: SARIF carries each finding as a `note`
 * ("detected, not proven", never warning / error), --json carries them in full, and the terminal prints counts per
 * rule with the fix in our own words (never repo text). They never change the exit code. SARIF stays proven-only by
 * default ("no exploit, no alert"): the notes go into SARIF only with --include-detected (the run is then labelled
 * "detected notes included"). --only-proven leaves them out everywhere, and wins over --include-detected.
 *
 * The local code checks of `xwatch check` (engine/src/mapper: command injection, SSRF, path traversal, SQL built from
 * request input) run too, on the routes whose handler file is in the change. Same rules as the IaC notes: "detected,
 * not proven", never part of the exit code, SARIF only with --include-detected, counts per check in the terminal,
 * file and line in --json. They read code on this machine only; nothing is sent. Without this a static run (no
 * DH_CANDIDATES) checked nothing in the changed code and still printed "0 affected candidate(s); confirmed 0".
 * They run ONCE, inside XtarwallWatch.scan (mcp/code-checks.ts, the same function the MCP tool returns), and carry a
 * state (ok | incomplete | failed): a changed file not read, a cut change list or a failed run prints a fixed,
 * count-only line in the terminal, --json and the PR comment, so 0 findings never reads as clean when it is not.
 *
 * Exit codes: 0 ok · 1 a Confirmed finding and --fail-on confirmed (the default) · 2 error or bad arguments.
 *
 * Output safety: SARIF (full proof, for access-controlled code scanning) and the PR comment (proof always redacted,
 * every finding field escaped by md-escape.ts) go only to the files named. --json prints the redacted MCP result.
 * The human summary prints counts only, never repo-controlled text (a file name could be a CI log command).
 */
import { realpath } from "node:fs/promises";
import { resolve, dirname, basename, join } from "node:path";
import { writeFileAtomic } from "../util/safe-write.ts";
import { loadWatchConfig, WatchConfigError, XtarwallWatch, WATCH_VERSION, type WatchEnv } from "../mcp/watch.ts";
import { RepoRefusal, validateRef, within, resolveRepo, git } from "../mcp/repo.ts";
import { toSarifString } from "../report/sarif.ts";
import { renderPrComment, COMMENT_MARKER } from "../report/pr-comment.ts";
import { mdInlineCode } from "../report/md-escape.ts";
import { PRODUCT_NAME } from "../brand.ts";
import { exportArgsFrom, ExportArgsError, EXPORT_USAGE, EXPORT_VALUE_FLAGS, EXPORT_BOOL_FLAGS, fromScan, writeExports, exportRepoId, uploadExports, describeUpload, type ExportArgs } from "../export/index.ts";
import { RULES as IAC_RULES, countsByRule, scanIac, toDetectedNotes, type IacReport } from "../iac/index.ts";
import { LOCAL_TEXT } from "../app/check-app.ts";
import { codeCounts, codeDetectedLine, codeDetectedNotes, codeGapLine, codeHasNews, codeJson, codeNotAssessed, type CodeReport } from "../mcp/code-checks.ts";
import type { DetectedNoteIn } from "../report/sarif.ts";

export const SCAN_USAGE =
  "usage: xwatch scan [--repo <dir>] [--base <ref>|auto] [--sarif <file>] [--comment <file>] [--json] [--fail-on confirmed|never] [--active] [--include-detected] " + EXPORT_USAGE;

export class ScanUsageError extends Error {}

export interface ScanCliArgs {
  repo: string;
  base?: string;
  sarif?: string;
  comment?: string;
  json: boolean;
  failOn: "confirmed" | "never";
  active: boolean;
  onlyProven: boolean;
  /** write the IaC and code-check "detected, not proven" notes into SARIF too (off by default: SARIF results become alerts). */
  includeDetected: boolean;
  /** --format/--out: the export files (engine/src/export). */
  export?: ExportArgs;
}

const VALUE_FLAGS = new Set<string>(["--repo", "--base", "--sarif", "--comment", "--fail-on", ...EXPORT_VALUE_FLAGS]);
const BOOL_FLAGS = new Set<string>(["--json", "--active", "--only-proven", "--include-detected", ...EXPORT_BOOL_FLAGS]);

/** Parse `scan`'s arguments (argv after the word `scan`). Throws ScanUsageError; never touches the disk or git. */
export function parseScanArgs(argv: readonly string[], cwd: string, env: { [k: string]: string | undefined } = {}): ScanCliArgs {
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
  let exp: ExportArgs | undefined;
  // --only-proven is shared with the IaC strict mode, so on its own it does not ask for an export; any other
  // export flag does, and exportArgsFrom then also reads --only-proven as the export's strict mode.
  const asksExport = [...EXPORT_VALUE_FLAGS, ...EXPORT_BOOL_FLAGS.filter((f) => f !== "--only-proven")].some((k) => seen.has(k));
  if (asksExport) {
    try { exp = exportArgsFrom(seen, cwd, env); } catch (e) { if (e instanceof ExportArgsError) throw new ScanUsageError(e.message); throw e; }
    if (exp.closeFixed) throw new ScanUsageError("--close-fixed is for xwatch check: a scan reads only the changed paths, so it never closes findings");
  }
  // both would be tool XWatch, category xwatch/: GitHub refuses two such runs in one upload, and in two uploads one
  // replaces the other. Pick one (--format sarif supersedes --sarif).
  if (exp?.formats.includes("sarif") && seen.has("--sarif")) throw new ScanUsageError("--sarif and --format sarif write the same code-scanning run: use one (--format sarif supersedes --sarif)");
  return {
    ...(exp ? { export: exp } : {}),
    repo: path("--repo") ?? resolve(cwd),
    base,
    sarif: path("--sarif"),
    comment: path("--comment"),
    json: seen.has("--json"),
    failOn,
    active: seen.has("--active"),
    onlyProven: seen.has("--only-proven"),
    includeDetected: seen.has("--include-detected"),
  };
}

export interface ScanIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
}

/** Test seams, passed straight to loadWatchConfig (the same seams the MCP tests use). */
export type ScanSeams = Parameters<typeof loadWatchConfig>[1];

/** Outputs are atomic, no-follow writes (engine/src/util/safe-write.ts), world-readable like any report file. */
const writeOut = (file: string, body: string) => writeFileAtomic(file, body, 0o644);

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
  repo_config_refused: " (in GitHub Actions, check out with actions/checkout `persist-credentials: false`; on GitLab CI, use the job in ci/gitlab/.gitlab-ci.yml, which drops the runner's include.path and credential.* keys first)",
  bad_ref: " (in GitHub Actions, check out with actions/checkout `fetch-depth: 0` so the base commit exists)",
};

/** Run one scan. Returns the exit code; never calls process.exit. */
export async function runScan(argv: readonly string[], env: WatchEnv, io: ScanIo, seams: ScanSeams = {}): Promise<number> {
  let args: ScanCliArgs;
  try {
    args = parseScanArgs(argv, io.cwd, env as { [k: string]: string | undefined });
  } catch (e) {
    io.stderr(`xwatch scan: ${e instanceof Error ? e.message : String(e)}\n${SCAN_USAGE}\n`);
    return 2;
  }
  try {
    const resolved = await resolveRepo(args.repo); // before loadWatchConfig: nothing from env is loaded yet
    await refuseInsideRepo(resolved.top, env, [args.sarif, args.comment, args.export?.out]);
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
    // nothing changed (or a first commit with nothing to compare): say so plainly, so an empty scan never reads as
    // "all clear". The exit code is unchanged for CI.
    let nothingLine: string | undefined;
    if ((Number(r.changed.count) | 0) === 0) {
      const firstCommit = r.against === "empty" ||
        (baseRef === undefined && !(await git(resolved.top, ["rev-parse", "--verify", "--quiet", "HEAD~1^{commit}"]).then(() => true, () => false)));
      nothingLine = firstCommit
        ? "nothing to compare: this is the repo's first commit, so the change scan checked nothing. Run `xwatch check` to check the whole app."
        : baseRef === undefined
          ? "no uncommitted changes, so the change scan checked nothing. Pass --base <branch> to scan a branch's changes, or run `xwatch check` to check the whole app."
          : `nothing changed since ${baseRef}, so the change scan checked nothing. Run \`xwatch check\` to check the whole app.`;
    }
    // infrastructure as code: local, read-only, never part of the exit code; a failure here never fails the scan
    const infra: IacReport | null = args.onlyProven ? null : await scanIac(resolved).catch(() => null);
    // SARIF is proven-only unless the caller opts in (REVIEW-XWIAC M6): every SARIF result is an alert in code scanning
    // the local code checks on the changed routes: same rules (read-only, never the exit code, never fails the scan)
    // run once inside watch.scan (mcp/code-checks.ts, shared with the MCP tool); never null there: ok, incomplete or failed
    const codeReport: CodeReport | null = args.onlyProven ? null : watch.rawCodeReport();
    const notes: DetectedNoteIn[] = args.includeDetected
      ? [...(infra && infra.findings.length ? toDetectedNotes(infra) : []), ...(codeReport ? codeDetectedNotes(codeReport) : [])]
      : [];
    const detected = notes.length ? notes : undefined;
    const notAssessed = codeReport ? codeNotAssessed(codeReport) : undefined;
    const codeLine = codeReport ? codeDetectedLine(codeReport) : undefined;
    // no silent 0: a fixed, count-only line whenever something in the change was not read or the checks failed
    const gapLine = codeReport ? codeGapLine(codeReport) : undefined;

    if (args.sarif) await writeOut(args.sarif, toSarifString(raw, { toolVersion: WATCH_VERSION, category: "xwatch/", ...(notAssessed ? { notAssessed } : {}), ...(detected ? { detected } : {}) }) + "\n");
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
          codeLine || gapLine
            ? "ℹ️ **No candidates are configured** (`DH_CANDIDATES`), so no candidate was assessed and nothing is proven either way."
            : "ℹ️ **Change summary only.** No candidates are configured (`DH_CANDIDATES`), so nothing was assessed and nothing is claimed either way.",
        ].join("\n");
      } else {
        md = renderPrComment(raw, { changeRef: r.against, changedPaths: r.changed.count, redactProof: true });
      }
      if (r.mode === "passive" && r.affectedCandidates > 0) {
        md += "\n\n_Passive run: no proof of concept was executed, so nothing here could be Confirmed._";
      }
      if (codeLine) md += `\n\n⚠️ ${codeLine}`;
      if (gapLine) md += `\n\n⚠️ ${gapLine}`;
      if (nothingLine) md += `\n\nℹ️ ${nothingLine.replace(/^n/, "N")}`;
      await writeOut(args.comment, md + "\n");
    }

    let uploadFailed = false;
    if (args.export) {
      // only Confirmed findings: the terminal and the PR comment show Suspected ones as a count only (parity)
      const repoId = await exportRepoId(args.export, resolved.top, env as { [k: string]: string | undefined }, (l) => io.stderr(`xwatch scan: note: ${l}\n`));
      const list = fromScan(raw, { repoId });
      const now = new Date();
      const written = await writeExports(list, args.export, { repoTop: resolved.top, repoId, toolVersion: WATCH_VERSION, sarifCategory: "xwatch/", now, run: "scan", ...(notAssessed ? { notAssessed } : {}) });
      io.stderr(`xwatch scan: wrote ${written.length} export file(s): ${written.join(", ") || "none (no findings for ASFF)"}\n`);
      if (args.export.upload) {
        // opt-in only. A scan reads only the changed paths, so a finding missing from it is not fixed: never close.
        const close = { enabled: false, why: "a scan reads only the changed paths, so it never closes findings (xwatch check --upload closes fixed ones)" };
        const rs = await uploadExports(list, args.export, { repoId, run: "scan", now, toolVersion: WATCH_VERSION, close }, { env: env as { [k: string]: string | undefined } });
        if (!describeUpload(rs, (l) => io.stderr(`xwatch scan: ${l}\n`))) uploadFailed = true;
      }
    }

    const code = uploadFailed ? 2 : confirmed > 0 && args.failOn === "confirmed" ? 1 : 0;
    if (args.json) {
      const inf = infra && (infra.filesRead > 0 || infra.findings.length > 0) ? { infra: { detectedNotProven: true, filesRead: infra.filesRead, formats: infra.formats, findings: infra.findings, notUnderstood: infra.notUnderstood } } : {};
      // r.code is the MCP view (cleaned, capped); the local --json carries the full block, or none at all with
      // --only-proven or when there is nothing to say (so the key never appears twice and never reads as "ok, 0")
      const { code: _mcpCode, ...rest } = r;
      const cj = codeReport && codeHasNews(codeReport) ? { code: codeJson(codeReport) } : {};
      io.stdout(JSON.stringify({ ...rest, exitCode: code, ...inf, ...cj }) + "\n");
      if (nothingLine) io.stderr(`xwatch scan: note: ${nothingLine}\n`); // stdout stays pure JSON
    } else {
      const c = r.counts;
      io.stdout(
        `XWatch scan (${r.mode}): ${r.changed.count} changed path(s), ${r.affectedCandidates} affected candidate(s); ` +
          `confirmed ${c.confirmed}, suspected ${c.suspected}, no issue ${c.no_issue}, not assessed ${c.not_assessed}; ` +
          `ledger ${r.ledger.valid ? "verified" : "BROKEN"}\n`,
      );
      if (nothingLine) io.stdout(`${nothingLine.replace(/^n/, "N")}\n`);
      if (codeReport && codeReport.state !== "failed" && (codeReport.routesInChange > 0 || codeReport.findings.length > 0)) {
        // counts per check and the fix, in our own words only: no file names or other repo text in a CI log
        io.stdout(`Code checks on the changed routes: ${codeReport.findings.length} detected, not proven (${codeReport.routesInChange} route(s) that read a changed file, ${codeReport.notRead.length} not read${codeReport.signInUnknown?.length ? `, ${codeReport.signInUnknown.length} whose sign-in is not known` : ""}); file and line in --json, --sarif with --include-detected, or \`xwatch check\`\n`);
        for (const [cwe, n, kind] of codeCounts(codeReport.findings)) io.stdout(`  ${cwe} x${n}: ${LOCAL_TEXT[kind].title} Fix: ${LOCAL_TEXT[kind].fix[0]}\n`);
      }
      if (gapLine) io.stdout(`${gapLine}\n`);
      if (infra && infra.filesRead > 0) {
        // counts per rule and the fix, in our own words only: no file names or other repo text in a CI log
        io.stdout(`Infrastructure as code: ${infra.findings.length} detected, not proven (${infra.filesRead} file(s) read, ${infra.notUnderstood.length} not understood); file and line in --sarif, --json or \`xwatch check\`\n`);
        for (const [rule, n] of countsByRule(infra.findings)) {
          const info = IAC_RULES[rule as keyof typeof IAC_RULES];
          io.stdout(`  ${rule} x${n}: ${info.title} Fix: ${info.fix[0]}\n`);
        }
      }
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
