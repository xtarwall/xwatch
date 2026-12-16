/**
 * XWatch 0.3.0 private report link (BUILD-PLAN K1, K7, R2; legal F7, N1).
 *
 *  - reportLinkDecision: the K7 `report: 0|1` value sent with the coded summary. 0 = the brain stores nothing and no
 *    link is printed. It is 0 on a GitHub Actions run unless the event payload says the repository is private, in any
 *    other CI (ci.ts isCi, fail closed) unless XWATCH_REPORT_LINK=1 is set (a private runner), and whenever
 *    XWATCH_REPORT_LINK=0 is set. On the CLI `xwatch check` path it is also 0 when stdout is not a terminal (a log or
 *    a pipe: the backstop for any CI the list misses) unless XWATCH_REPORT_LINK=1. MCP never gets that rule (its
 *    stdio is always a pipe); it relies on isCi.
 *  - The local report record: <xwatch home>/reports/<id>.json (mode 0600, directory 0700, outside every repo) keeps
 *    the coded label → route map for one report, its expiry (from the brain) and whether the check ran in CI. It never
 *    leaves the machine; `xwatch report send` reads it. Each record (and its `sent/…-routes.json` copy, if any) is
 *    deleted the next time XWatch runs a check or `report send` after its expiry.
 *  - isPlainPath: the leads Worker's path rule (xtarwall-site leads/src/k1b.ts, 16 Dec 2026 fix round), copied
 *    character for character. A path that fails it is never offered for upload (one bad path refuses the whole upload).
 *
 * Every function takes its environment as an argument; none reads process.env.
 */
import { open, readdir, unlink } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { join } from "node:path";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";
import { assertOutsideRepos } from "../brain/sent-log.ts";
import { REPORT_ID_RE } from "../brain/schema-v1.ts";
import { isCi, isSet } from "./ci.ts";

/** K1: the report page. The link carries the id only: no fragment, no route names (R3, N4). */
export const REPORT_PAGE = "https://xtarwall.com/r/";
export const reportUrl = (id: string): string => {
  if (!REPORT_ID_RE.test(id)) throw new Error("bad report id");
  return REPORT_PAGE + id;
};
/** Legal F7, word for word (approved 16 Dec 2026). */
export const F7_LINE = (link: string) => `Full report and every fix: ${link} (kept 7 days; anyone with this link can open it)`;

type Env = { [k: string]: string | undefined };

export interface LinkDecision {
  report: 0 | 1;
  /** true when the check runs in CI (ci.ts isCi): no local record is written, and `report send` refuses */
  ci: boolean;
  /** one plain line saying why there is no link (null when report is 1) */
  why: string | null;
}

const EVENT_MAX_BYTES = 4 * 1024 * 1024;

/** Does the GitHub Actions event payload say `repository.private === true`? Anything else (missing, unreadable,
 *  too large, malformed, public) is false. */
export async function githubRepoIsPrivate(env: Env): Promise<boolean> {
  const p = env.GITHUB_EVENT_PATH;
  if (!p) return false;
  let fh;
  try { fh = await open(p, FS.O_RDONLY); } catch { return false; }
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size > EVENT_MAX_BYTES) return false;
    const o = JSON.parse(await fh.readFile("utf8")) as { repository?: { private?: unknown } };
    return o?.repository?.private === true;
  } catch { return false; } finally { await fh.close(); }
}

export interface LinkOptions {
  /** CLI `xwatch check` only: whether stdout is a terminal. Absent = the MCP path, where no terminal rule applies. */
  cliStdoutIsTTY?: boolean;
}

/** K7 / R2: whether to ask the brain for a report link on this run. */
export async function reportLinkDecision(env: Env, opts: LinkOptions = {}): Promise<LinkDecision> {
  const gha = isSet(env.GITHUB_ACTIONS);
  const ci = isCi(env);
  const want = (env.XWATCH_REPORT_LINK ?? "").trim();
  if (want === "0") return { report: 0, ci, why: "No report link: XWATCH_REPORT_LINK=0 is set, so nothing was kept for this check." };
  if (gha) {
    if (!(await githubRepoIsPrivate(env))) return { report: 0, ci, why: "No report link: this GitHub Actions run is on a public repository, or its visibility is unknown, and its log may be public." };
  } else if (ci && want !== "1") {
    return { report: 0, ci, why: "No report link: this check runs in CI, whose log others may read. On a private runner, set XWATCH_REPORT_LINK=1." };
  }
  // the CLI backstop: a build agent has no terminal, so output that is not going to one gets no link unless asked for
  if (opts.cliStdoutIsTTY === false && want !== "1") {
    return { report: 0, ci, why: "No report link: this output is not going to a terminal (it may land in a log others can read). To get one here, set XWATCH_REPORT_LINK=1." };
  }
  return { report: 1, ci, why: null };
}

// ---- the K1b path rule, copied from xtarwall-site leads/src/k1b.ts (keep them equal) ----

export const MAX_PATH_CHARS = 256;
/** file extensions a route segment may end in; none of them is a top-level domain, so no mail client links them */
const FILE_EXT = /^(xml|txt|json|html?|js|mjs|css|map|ico|png|jpe?g|gif|svg|webp|webmanifest|pdf|csv|php|aspx?|jsp|rss|atom|wasm)$/;

function plainSegment(seg: string): boolean {
  if (!seg.includes(".")) return true;
  if (/^\.[A-Za-z0-9_~\-]+$/.test(seg)) return true; // .well-known
  const m = /^([A-Za-z0-9_~\-:{}\[\]()*%]+)\.([A-Za-z0-9]+)$/.exec(seg);
  return !!m && FILE_EXT.test(m[2].toLowerCase());
}
export function isPlainPath(v: unknown): v is string {
  if (typeof v !== "string" || v.length < 1 || v.length > MAX_PATH_CHARS || v[0] !== "/" || v.includes("//")) return false;
  if (!/^\/[A-Za-z0-9._~\-\/:%{}\[\]()*]*$/.test(v)) return false;
  if (/^\/[A-Za-z][A-Za-z0-9+.\-]*:/.test(v)) return false; // a scheme-shaped first segment ("/javascript:x"); "/:id" and "/users/:id" pass
  return v.split("/").slice(1).every(plainSegment);
}

// ---- the local report record ----

export const LABEL_RE = /^r(?:0|[1-9][0-9]{0,3})$/;
export const RECORD_NAME_RE = /^[A-Za-z0-9_-]{22}\.json$/;
const RECORD_MAX_BYTES = 256 * 1024;

export interface ReportRecord {
  v: 1;
  id: string;
  /** Unix seconds, from the brain's signed answer */
  expires: number;
  ci: boolean;
  /** coded label → route path as written in the app (local only) */
  routes: Record<string, string>;
}

export const reportsDir = (home: string) => join(home, "reports");

export async function writeReportRecord(home: string, rec: ReportRecord, repoTop?: string): Promise<string> {
  if (!REPORT_ID_RE.test(rec.id)) throw new Error("bad report id");
  await assertOutsideRepos(home, repoTop);
  await ensurePrivateDir(home);
  const dir = reportsDir(home);
  await ensurePrivateDir(dir);
  const file = join(dir, `${rec.id}.json`);
  await writeFileAtomic(file, JSON.stringify(rec) + "\n", 0o600);
  return file;
}

/** Read one record; null when there is none or it is malformed (never follows a link). */
export async function readReportRecord(home: string, id: string): Promise<ReportRecord | null> {
  if (!REPORT_ID_RE.test(id)) return null;
  let fh;
  try { fh = await open(join(reportsDir(home), `${id}.json`), FS.O_RDONLY | FS.O_NOFOLLOW); } catch { return null; }
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size > RECORD_MAX_BYTES || (st.mode & 0o077) !== 0) return null;
    const o = JSON.parse(await fh.readFile("utf8")) as ReportRecord;
    if (!o || o.v !== 1 || o.id !== id || !Number.isSafeInteger(o.expires) || typeof o.ci !== "boolean" || typeof o.routes !== "object" || o.routes === null || Array.isArray(o.routes)) return null;
    const routes: Record<string, string> = {};
    for (const [k, v] of Object.entries(o.routes)) if (LABEL_RE.test(k) && typeof v === "string") routes[k] = v;
    return { v: 1, id, expires: o.expires, ci: o.ci, routes };
  } catch { return null; } finally { await fh.close(); }
}

export async function deleteReportRecord(home: string, id: string): Promise<void> {
  if (!REPORT_ID_RE.test(id)) return;
  await unlink(join(reportsDir(home), `${id}.json`)).catch(() => {});
}

/** The copy `xwatch report send` keeps of each upload: <xwatch home>/sent/<UTC time>-<report id>-routes.json. */
export const ROUTES_COPY_RE = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-([A-Za-z0-9_-]{22})-routes\.json$/;

/** Delete every record past its expiry (and any malformed one), then every `sent/…-<id>-routes.json` copy whose
 *  record is gone, so a copy of real route paths lives exactly as long as its report's record (REVIEW-XW1 finding 3).
 *  Only names this module and send.ts write are touched; unlink never follows a link. Runs on every `xwatch check`,
 *  every MCP check and every `xwatch report send`. */
export async function pruneReportRecords(home: string, nowMs: number): Promise<number> {
  let gone = 0;
  let names: string[] = [];
  try { names = await readdir(reportsDir(home)); } catch { /* no records yet */ }
  const live = new Set<string>();
  for (const n of names) {
    if (!RECORD_NAME_RE.test(n)) continue;
    const id = n.slice(0, 22);
    const r = await readReportRecord(home, id);
    if (!r || r.expires * 1000 <= nowMs) { await deleteReportRecord(home, id); gone++; } else live.add(id);
  }
  let sent: string[];
  try { sent = await readdir(join(home, "sent")); } catch { return gone; }
  for (const n of sent) {
    const m = ROUTES_COPY_RE.exec(n);
    if (!m || live.has(m[1]!)) continue;
    await unlink(join(home, "sent", n)).then(() => { gone++; }, () => {});
  }
  return gone;
}
