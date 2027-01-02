/**
 * The opt-in direct upload: `--upload securityhub` (AWS Security Hub BatchImportFindings) and `--upload scc` (Google
 * Security Command Center findings.patch). OFF unless the flag is given: without it this module is never called and
 * XWatch makes no cloud call. With it, the customer's own login is used (cloud-creds.ts), only for the cloud's own
 * endpoint, and the bodies are exactly the export files of the same run (exportAsff / exportScc).
 *
 * Closing fixed findings (Security Hub RecordState ARCHIVED, SCC state INACTIVE) is stateless, so it works on fresh CI
 * runners: list the cloud's ACTIVE findings of THIS repo and THIS kind of run (ProductFields / source properties
 * xwatch/repo + xwatch/run), and close the ones this run no longer reports. It fails CLOSED (Rules.md 1: a real finding
 * must never go quiet), so nothing is closed when:
 *   - the run is narrower than a full one (`scan` reads only the changed paths; `--only-proven`), or the caller says so;
 *   - any import of this run failed, the run checked zero routes, or a reader stopped early (failed or hit a cap);
 *   - the brain checked fewer routes than it was sent (a partial check);
 *   - (per finding) its file is "Not assessed" this run, or its own check family did not run: a brain finding on an
 *     offline run, a baseline finding on an online run.
 */
import { exportAsff, asffBatches, asffProductArn, cut } from "./asff.ts";
import { plainSafe } from "../app/check-app.ts";
import { exportScc } from "./scc.ts";
import { onlyProven, type ExportFinding } from "./model.ts";
import type { ExportArgs } from "./args.ts";
import { signV4 } from "./sigv4.ts";
import { awsCredentials, googleAccessToken, type CredDeps, type FetchFn } from "./cloud-creds.ts";

export const UPLOAD_TARGETS = ["securityhub", "scc"] as const;
export type UploadTarget = (typeof UPLOAD_TARGETS)[number];
export type RunKind = "check" | "scan";

export class UploadError extends Error {}

export interface ClosePolicy {
  /** false = never close anything (scan, --only-proven, ...); the reason is printed. */
  enabled: boolean;
  why?: string;
  /** files listed as Not assessed this run: their open findings stay open. */
  notAssessedFiles?: ReadonlySet<string>;
  /** files with a route whose sign-in is not known this run: open findings of the sign-in checks (public checks, brain) stay open. */
  signInUnknownFiles?: ReadonlySet<string>;
  /** this run did not reach the brain: findings with origin "brain" stay open. */
  offline?: boolean;
  /** routes this run checked; 0 = nothing is closed (even when other readers found something). */
  checked?: number;
  /** routes this run sent to be checked: checked < sent (a partial brain check) = nothing is closed. */
  sent?: number;
  /** a reader of this run stopped early (failed or hit a cap): nothing is closed, with this reason. */
  incomplete?: string;
}

export interface UploadOptions { repoId: string; run: RunKind; now: Date; toolVersion?: string; close: ClosePolicy }

export interface UploadDeps extends CredDeps {
  /** tests only: base URLs of a local mock (never from env or flags). */
  endpoints?: { securityhub?: string; scc?: string };
}

export interface UploadResult { target: UploadTarget; imported: number; failed: { id: string; why: string }[]; closed: number; closeNote?: string }

const HUB_PAGE = 100, SCC_PAGE = 1000, MAX_PAGES = 200;
const clean = (s: unknown, n = 200) => String(s ?? "").slice(0, n).replace(/[^\x20-\x7e]/g, "?");

/** Security Hub's host for a partition; undefined = not verified, so the upload is refused. */
export function securityHubHost(partition: string, region: string): string | undefined {
  if (partition === "aws" || partition === "aws-us-gov") return `securityhub.${region}.amazonaws.com`;
  if (partition === "aws-cn") return `securityhub.${region}.amazonaws.com.cn`;
  return undefined;
}

export async function uploadExports(all: readonly ExportFinding[], a: ExportArgs, o: UploadOptions, d: UploadDeps): Promise<UploadResult[]> {
  const out: UploadResult[] = [];
  for (const t of a.upload ?? []) out.push(t === "securityhub" ? await toSecurityHub(all, a, o, d) : await toScc(all, a, o, d));
  return out;
}

function closeBlock(o: UploadOptions, failed: number, _current: number): string | undefined {
  if (!o.close.enabled) return o.close.why ?? "closing fixed findings is off for this run";
  if (failed > 0) return "some findings did not import, so nothing was closed";
  if (o.close.incomplete) return `${o.close.incomplete}, so nothing was closed`;
  if ((o.close.checked ?? 1) === 0) return "this run checked no routes, so nothing was closed";
  if (o.close.sent !== undefined && (o.close.checked ?? 0) < o.close.sent) return `only ${o.close.checked ?? 0} of ${o.close.sent} routes were checked, so nothing was closed`;
  return undefined;
}

const naCache = new WeakMap<ReadonlySet<string>, Set<string>>();
/** The Not assessed files in every form a stored record can hold them: plainSafe (SCC, SARIF) and cut to 1024 (ASFF). */
function notAssessedKeys(files: ReadonlySet<string> | undefined): Set<string> {
  if (!files || files.size === 0) return new Set();
  let k = naCache.get(files);
  if (!k) {
    k = new Set();
    for (const f of files) { const p = plainSafe(f); k.add(p); k.add(cut(p, 1024)); }
    naCache.set(files, k);
  }
  return k;
}

/** Keep this open finding open? (per-finding fail-closed rules) */
function keepOpen(o: UploadOptions, origin: unknown, file: unknown): boolean {
  const na = notAssessedKeys(o.close.notAssessedFiles);
  if (na.size > 0) {
    // stored files went through plainSafe (and cut to 1024 for ASFF): compare both sides in that same form
    if (typeof file !== "string" || plainSafe(file) === "") return true; // no usable file: it may be a Not assessed one
    if (na.has(file) || na.has(plainSafe(file))) return true;
  }
  if (origin === "baseline" || origin === "brain") {
    const si = notAssessedKeys(o.close.signInUnknownFiles);
    if (si.size > 0 && (typeof file !== "string" || si.has(file) || si.has(plainSafe(file)))) return true;
  }
  if (o.close.offline && origin === "brain") return true;
  if (!o.close.offline && origin === "baseline") return true; // baseline checks run offline only: an online run cannot say it is fixed
  return false;
}

async function call(f: FetchFn, url: string, init: { method: string; headers: Record<string, string>; body?: string }, what: string): Promise<unknown> {
  let res;
  try { res = await f(url, { ...init, signal: AbortSignal.timeout(30_000) }); } catch (e) { throw new UploadError(`${what}: ${clean(e instanceof Error ? e.message : e)}`); }
  const text = await res.text();
  if (!res.ok) {
    let why = res.headers.get("x-amzn-errortype") ?? "";
    try { const j = JSON.parse(text); why = why || j.__type || j.error?.status || ""; why += j.message || j.Message || j.error?.message ? `: ${j.message ?? j.Message ?? j.error?.message}` : ""; } catch { /* not JSON */ }
    throw new UploadError(`${what}: HTTP ${res.status} ${clean(why)}`);
  }
  try { return text ? JSON.parse(text) : {}; } catch { throw new UploadError(`${what}: the answer was not JSON`); }
}

async function toSecurityHub(all: readonly ExportFinding[], a: ExportArgs, o: UploadOptions, d: UploadDeps): Promise<UploadResult> {
  const asff = a.asff;
  if (!asff) throw new UploadError("--upload securityhub needs --format asff");
  const host = securityHubHost(asff.partition, asff.region);
  if (!host) throw new UploadError(`--upload securityhub: partition ${asff.partition} is not supported for upload yet (write the files and upload them with your CLI)`);
  const creds = await awsCredentials(d); // before any network call: a missing login fails with no request sent
  const base = d.endpoints?.securityhub ?? `https://${host}`;
  const f = d.fetch ?? (globalThis.fetch as unknown as FetchFn);
  const post = async (path: string, payload: unknown, what: string) => {
    const body = JSON.stringify(payload);
    const signed = signV4({ method: "POST", host, path, body, region: asff.region, service: "securityhub", now: o.now, creds, headers: { "content-type": "application/json" } });
    const { host: _h, ...headers } = signed; // fetch sets Host from the URL
    return call(f, base + path, { method: "POST", headers, body }, what) as Promise<Record<string, unknown>>;
  };
  const list = a.onlyProven ? onlyProven(all) : [...all];
  const findings = exportAsff(list, { ...asff, repoId: o.repoId, now: o.now, toolVersion: o.toolVersion, run: o.run });
  const r: UploadResult = { target: "securityhub", imported: 0, failed: [], closed: 0 };
  for (const batch of asffBatches(findings)) {
    const res = await post("/findings/import", { Findings: batch }, "Security Hub BatchImportFindings");
    r.imported += Number(res.SuccessCount ?? 0);
    for (const x of (res.FailedFindings as { Id?: string; ErrorCode?: string; ErrorMessage?: string }[] | undefined) ?? []) r.failed.push({ id: clean(x.Id), why: clean(`${x.ErrorCode ?? ""} ${x.ErrorMessage ?? ""}`.trim()) });
    if (Number(res.FailedCount ?? 0) > r.failed.length) r.failed.push({ id: "?", why: `${res.FailedCount} failed` });
  }
  const blocked = closeBlock(o, r.failed.length, findings.length);
  if (blocked) { r.closeNote = blocked; return r; }

  const productArn = asffProductArn(asff);
  const current = new Set(findings.map((x) => x.Id as string));
  const vanished: Record<string, unknown>[] = [];
  let token: string | undefined, pages = 0;
  do {
    const res = await post("/findings", {
      Filters: {
        ProductArn: [{ Value: productArn, Comparison: "EQUALS" }],
        RecordState: [{ Value: "ACTIVE", Comparison: "EQUALS" }],
        ProductFields: [{ Key: "xwatch/repo", Value: o.repoId, Comparison: "EQUALS" }, { Key: "xwatch/run", Value: o.run, Comparison: "EQUALS" }],
      },
      MaxResults: HUB_PAGE, ...(token ? { NextToken: token } : {}),
    }, "Security Hub GetFindings");
    for (const x of (res.Findings as Record<string, unknown>[] | undefined) ?? []) {
      const pf = (x.ProductFields ?? {}) as Record<string, string>;
      const id = String(x.Id ?? "");
      if (!id.startsWith("xwatch/") || current.has(id) || x.ProductArn !== productArn || x.RecordState !== "ACTIVE") continue;
      if (pf["xwatch/repo"] !== o.repoId || pf["xwatch/run"] !== o.run) continue; // the filter again, on our side
      const res0 = ((x.Resources as Record<string, unknown>[] | undefined) ?? [])[0] as { Details?: { Other?: Record<string, string> } } | undefined;
      if (keepOpen(o, pf["xwatch/origin"], res0?.Details?.Other?.file)) continue;
      vanished.push(x);
    }
    token = typeof res.NextToken === "string" && res.NextToken ? res.NextToken : undefined;
  } while (token && ++pages < MAX_PAGES);
  if (token) r.closeNote = `more than ${HUB_PAGE * MAX_PAGES} open findings: only the first pages were closed`;
  const ts = o.now.toISOString();
  // re-import the finding's own required fields with RecordState ARCHIVED (the provider's way to close its finding)
  const KEEP = ["SchemaVersion", "Id", "ProductArn", "ProductName", "CompanyName", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "Severity", "Title", "Description", "Remediation", "ProductFields", "Resources"];
  const archive = vanished.map((x) => {
    const y: Record<string, unknown> = {};
    for (const k of KEEP) if (x[k] !== undefined) y[k] = x[k];
    const pf = { ...(y.ProductFields as Record<string, string>) };
    for (const k of Object.keys(pf)) if (k.startsWith("aws/")) delete pf[k]; // Security Hub's own fields, not ours to send
    return { ...y, ProductFields: pf, UpdatedAt: ts, RecordState: "ARCHIVED" };
  });
  for (const batch of asffBatches(archive)) {
    const res = await post("/findings/import", { Findings: batch }, "Security Hub BatchImportFindings (archive)");
    r.closed += Number(res.SuccessCount ?? 0);
    for (const x of (res.FailedFindings as { Id?: string; ErrorCode?: string }[] | undefined) ?? []) r.failed.push({ id: clean(x.Id), why: `archive: ${clean(x.ErrorCode)}` });
  }
  return r;
}

async function toScc(all: readonly ExportFinding[], a: ExportArgs, o: UploadOptions, d: UploadDeps): Promise<UploadResult> {
  const scc = a.scc;
  if (!scc) throw new UploadError("--upload scc needs --format scc");
  const token = await googleAccessToken(d); // before any SCC call
  const base = d.endpoints?.scc ?? "https://securitycenter.googleapis.com";
  const f = d.fetch ?? (globalThis.fetch as unknown as FetchFn);
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  const list = a.onlyProven ? onlyProven(all) : [...all];
  const items = exportScc(list, { ...scc, repoId: o.repoId, now: o.now, run: o.run }) as { name: string; findingId: string; finding: unknown }[];
  const r: UploadResult = { target: "scc", imported: 0, failed: [], closed: 0 };
  for (const it of items) {
    try { await call(f, `${base}/v1/${it.name}`, { method: "PATCH", headers, body: JSON.stringify(it.finding) }, "SCC findings.patch"); r.imported++; }
    catch (e) { r.failed.push({ id: it.findingId, why: clean(e instanceof Error ? e.message : e) }); }
  }
  const blocked = closeBlock(o, r.failed.length, items.length);
  if (blocked) { r.closeNote = blocked; return r; }

  const current = new Set(items.map((x) => x.name));
  const filter = `state="ACTIVE" AND source_properties.repo="${o.repoId.replace(/["\\]/g, "\\$&")}" AND source_properties.run="${o.run}"`; // escaped: review PR #50 LOW 6
  const prefix = `${scc.source}/findings/`;
  let page: string | undefined, pages = 0;
  const vanished: string[] = [];
  do {
    const q = new URLSearchParams({ filter, pageSize: String(SCC_PAGE), ...(page ? { pageToken: page } : {}) });
    const res = await call(f, `${base}/v1/${scc.source}/findings?${q}`, { method: "GET", headers }, "SCC findings.list") as { listFindingsResults?: { finding?: Record<string, unknown> }[]; nextPageToken?: string };
    for (const x of res.listFindingsResults ?? []) {
      const fd = x.finding ?? {};
      const name = String(fd.name ?? "");
      const sp = (fd.sourceProperties ?? {}) as Record<string, unknown>;
      if (!name.startsWith(prefix) || !/^[0-9a-f]{32}$/.test(name.slice(prefix.length)) || current.has(name) || fd.state !== "ACTIVE") continue;
      if (sp.repo !== o.repoId || sp.run !== o.run) continue;
      if (keepOpen(o, sp.origin, sp.file)) continue;
      vanished.push(name);
    }
    page = res.nextPageToken || undefined;
  } while (page && ++pages < MAX_PAGES);
  if (page) r.closeNote = `more than ${SCC_PAGE * MAX_PAGES} open findings: only the first pages were closed`;
  for (const name of vanished) {
    try { await call(f, `${base}/v1/${name}:setState`, { method: "POST", headers, body: JSON.stringify({ state: "INACTIVE", startTime: o.now.toISOString() }) }, "SCC setState"); r.closed++; }
    catch (e) { r.failed.push({ id: name.slice(prefix.length), why: `close: ${clean(e instanceof Error ? e.message : e)}` }); }
  }
  return r;
}

/** One line per target for stderr; true when every finding landed. */
export function describeUpload(rs: readonly UploadResult[], line: (s: string) => void): boolean {
  let ok = true;
  for (const r of rs) {
    const name = r.target === "securityhub" ? "AWS Security Hub" : "Google SCC";
    line(`uploaded ${r.imported} finding(s) to ${name}; closed ${r.closed} that this run no longer reports${r.closeNote ? ` (${r.closeNote})` : ""}`);
    if (r.failed.length) {
      ok = false;
      line(`${r.failed.length} finding(s) did NOT reach ${name}: ${r.failed.slice(0, 10).map((x) => `${x.id} ${x.why}`).join("; ")}${r.failed.length > 10 ? " ..." : ""}`);
    }
  }
  return ok;
}
