/**
 * Persistent app intelligence (tracker P3-03): the guardian that improves with tenure.
 *
 * One profile per (org, application), kept in the customer's own org and inside its
 * retention window. It holds three things, each as small
 * rows with their OWN timestamp so retention can cut every fact on its own age:
 *
 *   • facts  — the learned app model: stack, routes seen, auth model per route,
 *              data sensitivity per route (`kind`, `key`, `value`, first/last seen);
 *   • areas  — one row per candidate area (route + technique): its last verdict,
 *              counts, and the PROOF a clean verdict stands on (scope, content key,
 *              technique-set version, verdict time) — the durable P1-06 skip cache;
 *   • checks — what was (re-)checked or skipped, and when.
 *
 * Data minimisation (PW-04): route TEMPLATES only (`/v1/docs/:id`), never a query
 * string, a literal id, a request body, a PoC or evidence. Every text goes through
 * the same secret-shape check as app-context bodies.
 *
 * Pure: no I/O, no SQL. Storage is `IntelPort` (engine/src/store/intel-port.ts).
 */
import { assertSummaryBody } from "../store/context-port.ts";

export const FACT_KINDS = ["stack", "route", "auth", "sensitivity"] as const;
export type FactKind = (typeof FACT_KINDS)[number];
export const AUTH_MODELS = ["none", "session", "api_key", "signature", "admin", "unknown"] as const;
export type AuthModel = (typeof AUTH_MODELS)[number];
export const SENSITIVITIES = ["money", "personal_data", "content", "credentials", "admin", "none", "unknown"] as const;
export type Sensitivity = (typeof SENSITIVITIES)[number];
export const AREA_VERDICTS = ["confirmed", "no_issue", "suspected", "not_assessed", "failed"] as const;
export type AreaVerdict = (typeof AREA_VERDICTS)[number];
export const CHECK_OUTCOMES = [...AREA_VERDICTS, "skipped"] as const;
export type CheckOutcome = (typeof CHECK_OUTCOMES)[number];

export interface AppFact {
  orgId: string;
  applicationId: string;
  kind: FactKind;
  /** stack: a component name; route/auth/sensitivity: the route template `METHOD /path`. */
  key: string;
  /** "" for stack/route; the AuthModel / Sensitivity for auth / sensitivity. */
  value: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface AreaRecord {
  orgId: string;
  applicationId: string;
  /** the candidate id (stable across runs). */
  candidateId: string;
  /** the area (route template or component) this candidate sits in. */
  area: string;
  /** technique / class assessed here (e.g. CWE-639), "" when unknown. */
  technique: string;
  lastVerdict: AreaVerdict;
  lastVerdictAt: string;
  lastCheckedAt: string;
  checks: number;
  confirmedCount: number;
  cleanCount: number;
  skips: number;
  lastSkippedAt: string | null;
  /** the conclusive verdict the skip cache may stand on (null = none). Same rules as P1-06. */
  proof: AreaProof | null;
}

export interface AreaProof {
  /** delivery scope (org/app/ref) the verdict was delivered in. */
  scope: string;
  /** sha256 content key of the watched files at that verdict (skip-cache.ts contentKey). */
  contentKey: string;
  techniqueSetVersion: string;
  verdict: "confirmed" | "no_issue";
  verdictAt: string;
}

export interface CheckRecord {
  orgId: string;
  applicationId: string;
  candidateId: string;
  outcome: CheckOutcome;
  at: string;
  /** when the run that produced this check started (groups checks into runs). */
  runAt: string;
}

export interface IntelProfile {
  orgId: string;
  applicationId: string;
  facts: AppFact[];
  areas: AreaRecord[];
  /** most recent first; adapters may cap how many they load (the rest stay stored). */
  checks: CheckRecord[];
}

/** What a run learned about the app (from the target's own description / crawl). */
export interface AppObservation {
  stack?: string[];
  routes?: { method: string; path: string; auth?: AuthModel; sensitivity?: Sensitivity }[];
}

export class IntelValidationError extends Error {
  constructor(msg: string) { super(msg); this.name = "IntelValidationError"; }
}

const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const PATH_RE = /^\/[A-Za-z0-9._~:@\-\/*{}]*$/;
const LITERAL_ID = /^(?:[0-9]{6,}|[0-9a-f]{24,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const STACK_RE = /^[A-Za-z0-9.+#_\- ]{1,60}$/;
const ID_MAX = 200;

function text(v: unknown, what: string, max = ID_MAX): string {
  if (typeof v !== "string" || v.trim() === "" || v.length > max) throw new IntelValidationError(`${what} must be 1..${max} chars`);
  try { assertSummaryBody(v); } catch { throw new IntelValidationError(`${what} looks like it carries a secret`); }
  return v;
}

/** `METHOD /path` with the path a TEMPLATE: no query/fragment, no literal ids. */
export function routeKey(method: string, path: string): string {
  const m = String(method ?? "").toUpperCase();
  if (!METHODS.has(m)) throw new IntelValidationError(`unknown HTTP method: ${String(method).slice(0, 20)}`);
  if (typeof path !== "string" || path.length > 300 || !PATH_RE.test(path)) {
    throw new IntelValidationError("route path must be a template like /v1/docs/:id (no query string, fragment or spaces)");
  }
  if (path.split("/").some((seg) => LITERAL_ID.test(seg))) throw new IntelValidationError("route path carries a literal id: store the template (:id)");
  return text(`${m} ${path}`, "route", 320);
}

export function assertFact(f: AppFact): void {
  if (!FACT_KINDS.includes(f.kind)) throw new IntelValidationError(`unknown fact kind: ${String(f.kind)}`);
  text(f.orgId, "orgId"); text(f.applicationId, "applicationId");
  if (f.kind === "stack") { if (!STACK_RE.test(f.key)) throw new IntelValidationError("stack entry must be a short component name"); text(f.key, "stack"); }
  else { const [m, ...p] = f.key.split(" "); routeKey(m, p.join(" ")); }
  if (f.kind === "auth" && !AUTH_MODELS.includes(f.value as AuthModel)) throw new IntelValidationError("unknown auth model");
  if (f.kind === "sensitivity" && !SENSITIVITIES.includes(f.value as Sensitivity)) throw new IntelValidationError("unknown sensitivity");
  if ((f.kind === "stack" || f.kind === "route") && f.value !== "") throw new IntelValidationError("stack/route facts carry no value");
  iso(f.firstSeenAt, "firstSeenAt"); iso(f.lastSeenAt, "lastSeenAt");
}

/** Candidate ids and areas are labels, never raw requests: no query/fragment, no literal ids. */
export function assertLabel(v: unknown, what: string, max = ID_MAX): string {
  const s = text(v, what, max);
  if (/[?#\u0000-\u001f\u007f]/.test(s)) throw new IntelValidationError(`${what} must not carry a query string, fragment or control characters`);
  if (s.split(/[\/ ]/).some((seg) => LITERAL_ID.test(seg))) throw new IntelValidationError(`${what} carries a literal id: use the template (:id)`);
  return s;
}

export function assertArea(a: AreaRecord): void {
  text(a.orgId, "orgId"); text(a.applicationId, "applicationId"); assertLabel(a.candidateId, "candidateId");
  assertLabel(a.area, "area", 320);
  if (a.technique !== "") text(a.technique, "technique", 80);
  if (!AREA_VERDICTS.includes(a.lastVerdict)) throw new IntelValidationError("unknown verdict");
  for (const n of [a.checks, a.confirmedCount, a.cleanCount, a.skips]) if (!Number.isInteger(n) || n < 0) throw new IntelValidationError("counts must be whole numbers >= 0");
  iso(a.lastVerdictAt, "lastVerdictAt"); iso(a.lastCheckedAt, "lastCheckedAt");
  if (a.lastSkippedAt !== null) iso(a.lastSkippedAt, "lastSkippedAt");
  if (a.proof) {
    text(a.proof.scope, "proof.scope", 400);
    if (!/^[0-9a-f]{64}$/.test(a.proof.contentKey)) throw new IntelValidationError("proof.contentKey must be a sha256 hex");
    text(a.proof.techniqueSetVersion, "proof.techniqueSetVersion", 80);
    if (a.proof.verdict !== "confirmed" && a.proof.verdict !== "no_issue") throw new IntelValidationError("a proof is a conclusive verdict only");
    iso(a.proof.verdictAt, "proof.verdictAt");
  }
}

export function assertCheck(c: CheckRecord): void {
  text(c.orgId, "orgId"); text(c.applicationId, "applicationId"); assertLabel(c.candidateId, "candidateId");
  if (!CHECK_OUTCOMES.includes(c.outcome)) throw new IntelValidationError("unknown check outcome");
  iso(c.at, "at"); iso(c.runAt, "runAt");
}

function iso(v: unknown, what: string): void {
  if (typeof v !== "string" || !Number.isFinite(Date.parse(v))) throw new IntelValidationError(`${what} must be an ISO time`);
}

export function emptyProfile(orgId: string, applicationId: string): IntelProfile {
  return { orgId, applicationId, facts: [], areas: [], checks: [] };
}

/** Merge an observation into the fact list (upsert by kind+key; last_seen moves on). */
export function mergeObservation(profile: IntelProfile, obs: AppObservation, at: string): AppFact[] {
  const byKey = new Map(profile.facts.map((f) => [`${f.kind}\u0000${f.key}`, { ...f }]));
  const touched = new Map<string, AppFact>();
  const put = (kind: FactKind, key: string, value: string) => {
    const k = `${kind}\u0000${key}`;
    const prev = byKey.get(k);
    const f: AppFact = prev ? { ...prev, value, lastSeenAt: at } : { orgId: profile.orgId, applicationId: profile.applicationId, kind, key, value, firstSeenAt: at, lastSeenAt: at };
    assertFact(f);
    byKey.set(k, f); touched.set(k, f);
  };
  for (const s of obs.stack ?? []) put("stack", s.trim(), "");
  for (const r of obs.routes ?? []) {
    const key = routeKey(r.method, r.path);
    put("route", key, "");
    if (r.auth) put("auth", key, r.auth);
    if (r.sensitivity) put("sensitivity", key, r.sensitivity);
  }
  return [...touched.values()];
}

/** Coverage per area: which techniques were assessed there, and the latest verdict. */
export function coverageByArea(profile: IntelProfile): Record<string, { techniques: string[]; verdicts: Record<string, AreaVerdict>; lastCheckedAt: string }> {
  const out: Record<string, { techniques: string[]; verdicts: Record<string, AreaVerdict>; lastCheckedAt: string }> = {};
  for (const a of profile.areas) {
    const c = (out[a.area] ??= { techniques: [], verdicts: {}, lastCheckedAt: a.lastCheckedAt });
    if (a.technique && !c.techniques.includes(a.technique)) c.techniques.push(a.technique);
    c.verdicts[a.candidateId] = a.lastVerdict;
    if (a.lastCheckedAt > c.lastCheckedAt) c.lastCheckedAt = a.lastCheckedAt;
  }
  for (const c of Object.values(out)) c.techniques.sort();
  return out;
}

/** A short, PoC-free summary (for `dh intel show`). */
export function summarise(profile: IntelProfile) {
  const count = (k: FactKind) => profile.facts.filter((f) => f.kind === k).length;
  const verdicts: Record<string, number> = {};
  for (const a of profile.areas) verdicts[a.lastVerdict] = (verdicts[a.lastVerdict] ?? 0) + 1;
  const runs = new Set(profile.checks.map((c) => c.runAt)).size;
  return {
    orgId: profile.orgId, applicationId: profile.applicationId,
    stack: profile.facts.filter((f) => f.kind === "stack").map((f) => f.key).sort(),
    routes: count("route"),
    authModel: Object.fromEntries(profile.facts.filter((f) => f.kind === "auth").map((f) => [f.key, f.value])),
    sensitivity: Object.fromEntries(profile.facts.filter((f) => f.kind === "sensitivity").map((f) => [f.key, f.value])),
    areas: profile.areas.length,
    verdicts,
    provenClean: profile.areas.filter((a) => a.proof?.verdict === "no_issue").length,
    runsInWindow: runs,
    lastCheckedAt: profile.areas.reduce<string | null>((m, a) => (m === null || a.lastCheckedAt > m ? a.lastCheckedAt : m), null),
    coverage: coverageByArea(profile),
  };
}
