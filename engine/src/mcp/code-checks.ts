/**
 * The local code checks of `xwatch check` (engine/src/mapper: command injection, SSRF, path traversal, SQL built from
 * request input) on the routes whose handler file is in a change. ONE function for both doors: XtarwallWatch.scan
 * (the MCP `xtarwall_scan_changes` tool) runs it and returns it, and `xwatch scan` (cli/scan.ts, the GitHub Action and
 * the CI templates) renders that same result, so the two cannot drift.
 *
 * Rules (same as the IaC notes): "detected, not proven", never part of the exit code, read on this machine only (the
 * brain is not called, nothing is sent).
 *
 * No silent "0" (automated review 30 Dec 2026, fail-open): the result always carries a state.
 *   ok          every changed file the reader wanted was read and the change list was complete.
 *   incomplete  something in the change was not read (a file too large, past the file cap, a symlink, unreadable, a
 *               route body not read), a changed route was not checked (ANY coverage reason except the allowlist
 *               COVERAGE_OK: fail closed), a changed code file with a sink call that no checked route reaches (see
 *               `sinkPathsOf`), the time or byte budget ran out, or the change list was cut (cs.truncated), or paths were
 *               dropped (cs.dropped), or git listed more files than the reader takes (listTruncated).
 *   failed      the checks threw: findings are 0 because nothing ran, never because the code is clean.
 * "Not read" is only what the reader SAYS it skipped. A changed test file, README, manifest or deleted file is not a
 * code file the checks wanted, so it never makes a run incomplete.
 */
import type { ChangeSet, ResolvedRepo } from "./repo.ts";
import { readRepoFiles, CODE_EXT, type SkippedFile } from "../mapper/files.ts";
import { mapFiles, type LocalCheckHit, type LocalSkip, type MapResult } from "../mapper/map.ts";
import { fileSinkKinds, jsClientSide, sinkLangOf } from "../mapper/sinks.ts";
import type { CoverageReason } from "../mapper/types.ts";
import { LOCAL_TEXT } from "../app/check-app.ts";
import type { DetectedNoteIn } from "../report/sarif.ts";
import type { NotAssessedSummary } from "../export/sarif.ts";

export type CodeCheckState = "ok" | "incomplete" | "failed";
export type FileNotReadReason = SkippedFile["reason"];

/** Fail closed (automated review 30 Dec 2026 14:22): every coverage entry in a changed file is a route NOT checked,
 *  except these reasons, which cannot hide one of the app's own handlers from the checks:
 *   framework_owned  routes the framework serves itself (the Django admin site): no handler of the app's own.
 *   over_route_cap / over_size_cap  the route was dropped from the brain SUMMARY only; it is still in the mapper's
 *                    rows, so the local code checks read it (map.ts runs them over every row, before any cap). */
export const COVERAGE_OK: ReadonlySet<CoverageReason> = new Set<CoverageReason>(["framework_owned", "over_route_cap", "over_size_cap"]);
/** coverage reasons that are the reader's own skips: counted as a file not read (once per file), not as a route. */
const READER_REASONS: ReadonlySet<string> = new Set<string>(["file_too_large", "file_cap", "symlink", "unreadable"]);
const FILE_REASONS: readonly FileNotReadReason[] = ["file_too_large", "file_cap", "symlink", "unreadable"];
/** Total budget for one run of the checks (read + map). Under the A2A task deadline (120 s by default). */
export const CODE_BUDGET_MS = 90_000;
export const CODE_BUDGET_BYTES = 256 * 1024 * 1024;
export interface CodeBudget { ms?: number; bytes?: number }

export interface CodeReport {
  state: CodeCheckState;
  /** routes whose handler file is in the change. */
  routesInChange: number;
  findings: LocalCheckHit[];
  /** routes in the change the checks could not read (body too large, unreadable, in another file): never passed as clean. */
  notRead: LocalSkip[];
  /** routes in the change whose sign-in could not be proven either way (neither open nor safe). */
  signInUnknown?: { method: string; path: string; file: string; line: number }[];
  /** changed files the reader skipped, one entry per file (scan-root relative). */
  filesNotRead: { file: string; reason: FileNotReadReason }[];
  /** routes in changed files the mapper found but could not check (a coverage reason outside COVERAGE_OK), one per entry. */
  routesNotChecked: { file: string; line: number; reason: CoverageReason; method?: string }[];
  /** changed code files the reader read, with a sink call (`sinkPathsOf`), that no checked route reaches (not a route
   *  file, not a followed helper): their callers were not worked out, so those sinks were not checked through them. */
  helpersNotChecked: string[];
  /** the time or byte budget ran out: what was not reached is not checked. */
  budgetExhausted: boolean;
  /** the change list was cut at MAX_CHANGED paths. */
  changeTruncated: boolean;
  /** changed paths dropped (outside the scan root through a symlink, or too long). */
  changeDropped: number;
  /** git listed more files than the reader takes: a changed file may never have been listed. */
  listTruncated: boolean;
  /** the scan-root path relative to the git top ("" or "sub/dir/"), for SARIF URIs. */
  rootRel: string;
}

const rootRelOf = (repo: ResolvedRepo) => (repo.root === repo.top ? "" : repo.root.slice(repo.top.length + 1) + "/");

/** Pure core: the report from a change (top-relative paths), the reader's skips and the map. Tests call it directly. */
export function codeReportFrom(
  rootRel: string,
  change: { paths: readonly string[]; truncated: boolean; dropped: number },
  read: { skipped: readonly SkippedFile[]; listTruncated: boolean; paths?: readonly string[]; budgetExhausted?: boolean; sinkPaths?: ReadonlySet<string> },
  m: (Pick<MapResult, "allRoutes" | "localChecks" | "localSkipped" | "coverage"> & Partial<Pick<MapResult, "localRead" | "budgetExhausted">>) | null,
): CodeReport {
  const changed = new Set(change.paths.filter((p) => p.startsWith(rootRel)).map((p) => p.slice(rootRel.length)));
  const touches = (x: { file: string; files?: readonly string[] }) => changed.has(x.file) || (x.files ?? []).some((f) => changed.has(f));
  const files = new Map<string, FileNotReadReason>();
  for (const s of read.skipped) if (changed.has(s.path) && !files.has(s.path)) files.set(s.path, s.reason);
  const routesNotChecked: CodeReport["routesNotChecked"] = [];
  for (const c of m?.coverage ?? []) {
    if (!changed.has(c.file) || COVERAGE_OK.has(c.reason)) continue;
    if (READER_REASONS.has(c.reason)) { if (!files.has(c.file)) files.set(c.file, c.reason as FileNotReadReason); continue; }
    routesNotChecked.push({ file: c.file, line: c.line, reason: c.reason, ...(c.method ? { method: c.method } : {}) });
  }
  // a changed code file with a sink call that no checked route reaches: its sinks were not checked through its callers.
  // Review 30 Dec 2026 (H1): (a) a repo where the mapper found no server at all (no route, no route skipped, no coverage
  // entry other than the reader's own skips) has no route to check through, so no such gap; (b) only files with a sink
  // call count (`read.sinkPaths`; absent = every code file counts, fail closed). Residual risk: a changed, unreached file
  // with NO sink call that only passes input on to an unchanged sink file (that needs the linker to miss both the route
  // and the middle file).
  const helpersNotChecked: string[] = [];
  const noServer = !!m && m.allRoutes.length === 0 && m.localSkipped.length === 0 && (m.localRead ?? []).length === 0
    && !(m.coverage ?? []).some((c) => !READER_REASONS.has(c.reason));
  if (m && read.paths && !noServer) {
    const reached = new Set<string>();
    for (const x of m.localRead ?? m.allRoutes) { reached.add(x.file); for (const f of (x as { files?: string[] }).files ?? []) reached.add(f); }
    const covered = new Set((m.coverage ?? []).filter((c) => !COVERAGE_OK.has(c.reason)).map((c) => c.file));
    for (const p of read.paths) {
      if (changed.has(p) && CODE_EXT.test(p) && !reached.has(p) && !covered.has(p) && !files.has(p) && (!read.sinkPaths || read.sinkPaths.has(p))) helpersNotChecked.push(p);
    }
    helpersNotChecked.sort();
  }
  const r: CodeReport = {
    state: "ok",
    routesInChange: m ? (m.localRead ?? m.allRoutes).filter(touches).length : 0,
    findings: m ? m.localChecks.filter((h) => h.kind in LOCAL_TEXT && touches(h)) : [],
    notRead: m ? m.localSkipped.filter(touches) : [],
    signInUnknown: m ? m.allRoutes.filter((x) => x.facts?.guard === "unknown" && changed.has(x.file)).map(({ method, path, file, line }) => ({ method, path, file, line })) : [],
    filesNotRead: [...files].map(([file, reason]) => ({ file, reason })).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0)),
    routesNotChecked,
    helpersNotChecked,
    budgetExhausted: read.budgetExhausted === true || m?.budgetExhausted === true,
    changeTruncated: change.truncated === true,
    changeDropped: Math.max(0, Number(change.dropped) | 0),
    listTruncated: changed.size > 0 && read.listTruncated === true,
    rootRel,
  };
  if (r.filesNotRead.length || r.notRead.length || r.routesNotChecked.length || r.helpersNotChecked.length || r.budgetExhausted
    || r.changeTruncated || r.changeDropped || r.listTruncated) r.state = "incomplete";
  return r;
}

/** Folders whose files a server does not import (developer scripts, database migrations and seed data). */
const OFFLINE_DIR = /(^|\/)(scripts|migrations|migrate|seeds|seeders)\//;
const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/") + 1) : "");

/** Review 30 Dec 2026 (H1 rules b and c): the changed code files (scan-root relative) that hold a sink call worth a
 *  "not checked" gap. A file counts when it calls a sink the checks know for its language (`fileSinkKinds`), except:
 *   - a file under scripts/, migrations/, migrate/, seeds/ or seeders/ (run by a developer, not imported by a server);
 *   - a JS/TS file whose ONLY sink calls are fetch-like (fetch, axios, got, ky...) and that runs in the browser: it says
 *     "use client", is .jsx/.tsx without "use server", imports react / react-dom / vue / svelte / @angular/* /
 *     next/navigation, sits under components|client|frontend|web|ui|public|static|browser (not pages/api, app/api), or
 *     its nearest package.json folder holds no route file. A browser fetch is not a server-side request forgery. */
export function sinkPathsOf(
  files: readonly { path: string; text: string }[], changed: ReadonlySet<string>, routeFiles: readonly string[],
): Set<string> {
  const pkgDirs = new Set(files.filter((f) => /(^|\/)package\.json$/.test(f.path)).map((f) => dirOf(f.path)));
  const nearestPkg = (p: string) => { let d = dirOf(p); for (;;) { if (pkgDirs.has(d)) return d; if (!d) return ""; d = dirOf(d.slice(0, -1)); } };
  const routePkgs = new Set(routeFiles.map(nearestPkg));
  const out = new Set<string>();
  for (const f of files) {
    if (!changed.has(f.path) || !CODE_EXT.test(f.path) || OFFLINE_DIR.test(f.path)) continue;
    const kinds = fileSinkKinds(f.path, f.text);
    if (!kinds.size) continue;
    const fetchOnly = kinds.size === 1 && kinds.has("ssrf") && sinkLangOf(f.path) === "js";
    if (fetchOnly && (jsClientSide(f.path, f.text) || !routePkgs.has(nearestPkg(f.path)))) continue;
    out.add(f.path);
  }
  return out;
}

/** A run that threw: state failed, nothing claimed. */
export function failedCodeReport(rootRel: string, change?: { truncated: boolean; dropped: number }): CodeReport {
  return {
    state: "failed", routesInChange: 0, findings: [], notRead: [], filesNotRead: [], routesNotChecked: [], helpersNotChecked: [], budgetExhausted: false,
    changeTruncated: change?.truncated === true, changeDropped: Math.max(0, Number(change?.dropped ?? 0) | 0), listTruncated: false, rootRel,
  };
}

/** Run the checks on `changedPaths` (top-relative, already scoped by the caller) of an ALREADY RESOLVED repo (so the
 *  MCP server's allowed roots hold: nothing is resolved again). Never throws: a failure is state "failed". */
export async function changedCodeChecks(repo: ResolvedRepo, cs: Pick<ChangeSet, "truncated" | "dropped">, changedPaths: readonly string[], budget: CodeBudget = {}): Promise<CodeReport> {
  const rootRel = rootRelOf(repo);
  try {
    const change = { paths: changedPaths, truncated: cs.truncated, dropped: cs.dropped };
    if (!changedPaths.some((p) => p.startsWith(rootRel))) return codeReportFrom(rootRel, change, { skipped: [], listTruncated: false }, null);
    // one total budget for the read and the checks (automated review 30 Dec 14:22): past it the run is incomplete, never ok
    const ms = Number.isFinite(budget.ms) ? Math.max(0, budget.ms!) : CODE_BUDGET_MS;
    const maxBytes = Number.isFinite(budget.bytes) ? Math.max(0, budget.bytes!) : CODE_BUDGET_BYTES;
    const deadline = Date.now() + ms;
    const { files, skipped, listTruncated, budgetExhausted } = await readRepoFiles(repo, { deadline, maxBytes });
    const paths = files.map((f) => f.path);
    // the read stopped short: the map would see a partial repo (and spend more time), so nothing is claimed
    if (budgetExhausted) return codeReportFrom(rootRel, change, { skipped, listTruncated, budgetExhausted: true }, null);
    await new Promise<void>((res) => setImmediate(res)); // let a waiting deadline timer run before the synchronous map
    const m = mapFiles(files, skipped, listTruncated, { deadline });
    const changed = new Set(changedPaths.filter((p) => p.startsWith(rootRel)).map((p) => p.slice(rootRel.length)));
    const sinkPaths = sinkPathsOf(files, changed, [...m.allRoutes, ...(m.localRead ?? [])].map((x) => x.file));
    return codeReportFrom(rootRel, change, { skipped, listTruncated, paths, sinkPaths }, m);
  } catch {
    return failedCodeReport(rootRel, cs);
  }
}

/** counts of what was not read, by reason (fixed keys, numbers only). */
export function notReadCounts(r: CodeReport): Record<FileNotReadReason, number> {
  const out = Object.fromEntries(FILE_REASONS.map((k) => [k, 0])) as Record<FileNotReadReason, number>;
  for (const f of r.filesNotRead) out[f.reason]++;
  return out;
}

/** counts per CWE, in a stable order (our own words only: no repo text). */
export function codeCounts(findings: readonly LocalCheckHit[]): [string, number, LocalCheckHit["kind"]][] {
  const m = new Map<LocalCheckHit["kind"], number>();
  for (const f of findings) m.set(f.kind, (m.get(f.kind) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([k, n]) => [LOCAL_TEXT[k].cwe, n, k]);
}

/** Fixed text, counts only (never a file name or other repo text: a CI log or a public PR comment). Undefined when the
 *  run was complete. */
export function codeGapLine(r: CodeReport): string | undefined {
  if (r.state === "failed") {
    return "Code checks on the changed routes did not run (they failed), so a count of 0 here does not mean the changed code is clean. Run `xwatch check` to check the app.";
  }
  if (r.state !== "incomplete") return undefined;
  const parts: string[] = [];
  if (r.filesNotRead.length) parts.push(`${r.filesNotRead.length} changed file(s) not read`);
  if (r.notRead.length) parts.push(`${r.notRead.length} changed route(s) not read`);
  if (r.routesNotChecked.length) parts.push(`${r.routesNotChecked.length} changed route(s) the checks could not follow`);
  if (r.helpersNotChecked.length) parts.push(`${r.helpersNotChecked.length} changed code file(s) with a sink call that no checked route reaches`);
  if (r.budgetExhausted) parts.push("the time or size budget for one run ran out");
  if (r.changeTruncated) parts.push("the change list was cut short");
  if (r.changeDropped) parts.push(`${r.changeDropped} changed path(s) skipped (outside the scan folder or too long)`);
  if (r.listTruncated) parts.push("the repo has more files than one run reads");
  return `Code checks on the changed routes are incomplete: ${parts.join("; ")}. Findings cover only what was read; this does not mean the rest is clean.`;
}

/** The "detected, not proven" line (terminal and PR comment), counts only. Undefined with no findings. */
export function codeDetectedLine(r: CodeReport): string | undefined {
  if (!r.findings.length) return undefined;
  // one finding per kind per route: the route count is the distinct routes (review 30 Dec 2026, M1)
  const routes = new Set(r.findings.map((h) => `${h.method} ${h.path} ${h.file} ${h.line}`)).size;
  return `Detected, not proven: the local code checks flagged ${r.findings.length} finding(s) on ${routes} route(s) touched by the change (${codeCounts(r.findings).map(([cwe, n]) => `${cwe} x${n}`).join(", ")}). Nothing was attacked; \`xwatch check\` shows file, line and the fix.`;
}

/** true when the report has anything to show (it ran on a changed route, found something, or did not read something). */
export function codeHasNews(r: CodeReport): boolean {
  return r.routesInChange > 0 || r.findings.length > 0 || r.state !== "ok";
}

export function codeDetectedNotes(r: CodeReport): DetectedNoteIn[] {
  return r.findings.map((h) => {
    const t = LOCAL_TEXT[h.kind];
    return {
      ruleId: `xwatch-code/${h.kind}`, title: t.title, cwe: t.cwe, fix: [...t.fix], uri: r.rootRel + h.file, startLine: h.line,
      resource: `${h.method} ${h.path}`, tag: "local-code-check", ...(h.weak ? { detail: "Possible: a check was seen in this handler" } : {}),
    };
  });
}

/** What the change scan could not assess, for the notes of a SARIF run: routes whose sign-in is not known and routes whose
 *  code was not read. A route that is both is counted once. */
export function codeNotAssessed(r: CodeReport): NotAssessedSummary | undefined {
  const at = (x: { method: string; path: string; file: string; line: number }) => `${x.method} ${x.path} ${x.file}:${x.line}`;
  const open = (r.signInUnknown ?? []).map(({ method, path, file, line }) => ({ method, path, file: r.rootRel + file, line, reason: "Its sign-in is not known: neither open nor protected", signIn: true as const }));
  const seen = new Set((r.signInUnknown ?? []).map(at));
  const unread = r.notRead.filter((x) => !seen.has(at(x))).map(({ method, path, file, line }) => ({ method, path, file: r.rootRel + file, line, reason: "Its code was not fully read" }));
  const list = [...open, ...unread];
  return list.length ? { routes: list.length, signInUnknown: open.length, list } : undefined;
}

/** The --json block of `xwatch scan` (local output: file and line included). */
export function codeJson(r: CodeReport) {
  return {
    detectedNotProven: true,
    state: r.state,
    routesInChange: r.routesInChange,
    findings: r.findings.map((h) => ({ ...h, cwe: LOCAL_TEXT[h.kind].cwe, title: LOCAL_TEXT[h.kind].title, fix: [...LOCAL_TEXT[h.kind].fix] })),
    notRead: r.notRead,
    signInNotKnown: r.signInUnknown ?? [],
    filesNotRead: r.filesNotRead,
    notReadCounts: notReadCounts(r),
    routesNotChecked: r.routesNotChecked,
    helpersNotChecked: r.helpersNotChecked,
    budgetExhausted: r.budgetExhausted,
    changeTruncated: r.changeTruncated,
    changeDropped: r.changeDropped,
    listTruncated: r.listTruncated,
    ...(codeGapLine(r) ? { gap: codeGapLine(r) } : {}),
  };
}

/** The MCP view: repo-controlled text (method, path, file) cleaned and capped like `changed.files`. */
export function codeMcpView(r: CodeReport, clean: (s: unknown, max?: number) => string, maxList: number) {
  return {
    detectedNotProven: true,
    state: r.state,
    routesInChange: r.routesInChange,
    detected: r.findings.length,
    findings: r.findings.slice(0, maxList).map((h) => ({
      kind: h.kind, cwe: LOCAL_TEXT[h.kind].cwe, title: LOCAL_TEXT[h.kind].title, fix: [...LOCAL_TEXT[h.kind].fix],
      method: clean(h.method, 10), path: clean(h.path, 200), file: clean(r.rootRel + h.file, 200), line: Number(h.line) | 0, ...(h.weak ? { weak: true } : {}),
    })),
    more: Math.max(0, r.findings.length - maxList),
    routesNotRead: r.notRead.length,
    routesSignInNotKnown: (r.signInUnknown ?? []).length,
    notReadCounts: notReadCounts(r),
    routesNotChecked: r.routesNotChecked.length,
    helpersNotChecked: r.helpersNotChecked.length,
    budgetExhausted: r.budgetExhausted,
    changeTruncated: r.changeTruncated,
    changeDropped: r.changeDropped,
    listTruncated: r.listTruncated,
    ...(codeGapLine(r) ? { gap: codeGapLine(r) } : {}),
  };
}
