/**
 * App-context port (tracker F7): what the engine remembers about each application
 * BETWEEN runs — architecture notes, prior finding summaries, coverage — and how it
 * recalls the relevant items on the next run (similarity blended with recency).
 *
 * Schema: db/migrations/0002_app_context.sql (pgvector, RLS like 0001).
 * Adapters: context-memory.ts (tests, local runs) and context-postgres.ts.
 *
 * The invariants live HERE so every adapter enforces them identically:
 *   • every item and every query names org_id + application_id; recall never
 *     returns another org's (or another app's) item;
 *   • the embedding has exactly CONTEXT_EMBEDDING_DIM finite values, not all zero
 *     (a zero vector makes cosine NaN in Postgres and in TS alike);
 *   • the body is a SUMMARY: ≤ CONTEXT_BODY_MAX chars and nothing that looks like
 *     a key, token or private key. PoCs live in finding.exploit_artifact only;
 *   • ranking is ONE pure function (`rankContext`) both adapters call, so memory
 *     and Postgres return the same order for the same data.
 *
 * Embeddings are supplied by the CALLER (an `Embedder`); no model key exists yet —
 * the embedding model is a spend decision that waits on the maintainer.
 */

/** Fixed vector size. Must equal `vector(1024)` in 0002_app_context.sql (why 1024: see the migration header). */
export const CONTEXT_EMBEDDING_DIM = 1024;
/** Must equal the char_length CHECK in 0002. */
export const CONTEXT_BODY_MAX = 2000;
export const CONTEXT_KINDS = ["architecture", "finding_summary", "coverage", "note"] as const;
export type ContextKind = (typeof CONTEXT_KINDS)[number];

export interface ContextItem {
  id?: string;
  orgId: string;
  applicationId: string;
  kind: ContextKind;
  /** a summary — never a PoC body, request, credential or secret */
  body: string;
  embedding: number[];
  sourceRunId?: string | null;
  /** ISO; defaults to now. Settable for backfills and deterministic tests. */
  createdAt?: string;
  /** ISO; an expired item is never recalled. */
  expiresAt?: string | null;
}

/** A recalled item: no embedding (1024 floats are dead weight to the caller). */
export interface RecalledContext {
  id: string;
  orgId: string;
  applicationId: string;
  kind: ContextKind;
  body: string;
  sourceRunId: string | null;
  createdAt: string;
  expiresAt: string | null;
  /** cosine similarity to the query, in [-1, 1] */
  similarity: number;
  /** the blended rank score (see rankContext) */
  score: number;
}

export interface RecallOptions {
  /** how many items to return (1..100, default 8) */
  k?: number;
  /** only these kinds (default: all) */
  kinds?: ContextKind[];
  /** only items created at or after this ISO instant */
  since?: string;
  /** the "now" recency and expiry are measured against (ISO; default: the clock) */
  now?: string;
  /** weight of recency in the score, 0..1 (default 0.2) */
  recencyWeight?: number;
  /** recency half-life in days (default 30) */
  halfLifeDays?: number;
}

/** The embedding source the engine wires in. */
export interface Embedder {
  readonly dim: number;
  embed(texts: string[]): Promise<number[][]>;
}

export interface ContextPort {
  /** Store items (one org per call; atomic where the adapter supports it). Returns ids in order. */
  put(items: ContextItem[]): Promise<string[]>;
  /** The k most relevant, unexpired items for this org + app, best first. */
  recall(orgId: string, applicationId: string, queryEmbedding: number[], opts?: RecallOptions): Promise<RecalledContext[]>;
  /** Delete every item a run produced (deletion / re-run). Returns the count. */
  forgetRun(orgId: string, runId: string): Promise<number>;
  /** Delete all of an application's context (deletion request). Returns the count. */
  forgetApplication(orgId: string, applicationId: string): Promise<number>;
  /** Every item held for this org, embeddings included, oldest first (PW-04 data
   *  export). Optional so a hand-rolled port still works (the export says so). */
  listForOrg?(orgId: string): Promise<ContextItem[]>;
}

export class ContextValidationError extends Error {
  constructor(msg: string) { super(msg); this.name = "ContextValidationError"; }
}

// Shapes that must never be remembered. Cheap structural guard, not a DLP engine:
// summaries are produced by our own code, this catches a caller pasting raw material.
const SECRET_SHAPES: RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,          // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,                   // AWS access key id
  /\bsk-[A-Za-z0-9_-]{20,}/,                // OpenAI / Anthropic-style API keys
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,         // Slack
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, // a JWT
  /\bpostgres(ql)?:\/\/[^\s:@\/]+:[^\s@\/]+@/, // a URL carrying a password
];

/** True when `text` contains a key, token or credential-URL shape. No length cap, so it can screen a whole payload
 *  (the XWatch brain summary's second wall, engine/test/brain-canary.test.ts); assertSummaryBody adds the cap. */
export function hasSecretShape(text: string): boolean {
  return SECRET_SHAPES.some((re) => re.test(text));
}

export function assertEmbedding(v: unknown, what = "embedding"): asserts v is number[] {
  if (!Array.isArray(v) || v.length !== CONTEXT_EMBEDDING_DIM) {
    throw new ContextValidationError(`${what} must have exactly ${CONTEXT_EMBEDDING_DIM} values (got ${Array.isArray(v) ? v.length : typeof v})`);
  }
  let norm = 0;
  for (const x of v) {
    if (typeof x !== "number" || !Number.isFinite(x)) throw new ContextValidationError(`${what} has a non-finite value`);
    norm += x * x;
  }
  if (norm === 0) throw new ContextValidationError(`${what} is all zeros (cosine is undefined)`);
}

export function assertSummaryBody(body: unknown): asserts body is string {
  if (typeof body !== "string" || body.trim().length === 0) throw new ContextValidationError("body must be a non-empty summary");
  if (body.length > CONTEXT_BODY_MAX) throw new ContextValidationError(`body exceeds ${CONTEXT_BODY_MAX} chars — store a summary, never a PoC or raw output`);
  for (const re of SECRET_SHAPES) {
    if (re.test(body)) throw new ContextValidationError("body looks like it carries a secret (key, token or credential URL) — store a summary only");
  }
}

export function validateItem(it: ContextItem): void {
  if (!it.orgId || !it.applicationId) throw new ContextValidationError("orgId and applicationId are required");
  if (!(CONTEXT_KINDS as readonly string[]).includes(it.kind)) throw new ContextValidationError(`unknown kind "${String(it.kind)}"`);
  assertSummaryBody(it.body);
  assertEmbedding(it.embedding);
  if (it.createdAt !== undefined && Number.isNaN(Date.parse(it.createdAt))) throw new ContextValidationError("createdAt is not a date");
  if (it.expiresAt != null) {
    const exp = Date.parse(it.expiresAt);
    if (Number.isNaN(exp)) throw new ContextValidationError("expiresAt is not a date");
    const created = it.createdAt ? Date.parse(it.createdAt) : Date.now();
    if (exp <= created) throw new ContextValidationError("expiresAt must be after createdAt");
  }
}

/** All items in one put() belong to one org (one transaction, one tenant scope). */
export function validateBatch(items: ContextItem[]): string | null {
  if (!Array.isArray(items)) throw new ContextValidationError("items must be an array");
  for (const it of items) validateItem(it);
  const orgs = new Set(items.map((i) => i.orgId));
  if (orgs.size > 1) throw new ContextValidationError("one org per put() call");
  return items[0]?.orgId ?? null;
}

export interface ResolvedRecall {
  k: number;
  /** how many nearest neighbours to fetch before the recency rerank */
  pool: number;
  kinds: ContextKind[] | null;
  since: string | null;
  now: string;
  recencyWeight: number;
  halfLifeDays: number;
}

export function resolveRecall(opts: RecallOptions = {}): ResolvedRecall {
  const k = opts.k ?? 8;
  if (!Number.isInteger(k) || k < 1 || k > 100) throw new ContextValidationError("k must be an integer 1..100");
  // default 0 = pure cosine order (the recall contract); a recency blend is opt-in.
  const w = opts.recencyWeight ?? 0;
  if (!(w >= 0 && w <= 1)) throw new ContextValidationError("recencyWeight must be 0..1");
  const h = opts.halfLifeDays ?? 30;
  if (!(h > 0) || !Number.isFinite(h)) throw new ContextValidationError("halfLifeDays must be > 0");
  if (opts.kinds) for (const kd of opts.kinds) {
    if (!(CONTEXT_KINDS as readonly string[]).includes(kd)) throw new ContextValidationError(`unknown kind "${String(kd)}"`);
  }
  if (opts.since !== undefined && Number.isNaN(Date.parse(opts.since))) throw new ContextValidationError("since is not a date");
  const now = opts.now ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(now))) throw new ContextValidationError("now is not a date");
  return {
    k, pool: Math.min(Math.max(k * 4, 40), 400),
    kinds: opts.kinds && opts.kinds.length ? [...opts.kinds] : null,
    since: opts.since ?? null, now, recencyWeight: w, halfLifeDays: h,
  };
}

/**
 * THE ranking, shared by both adapters. Candidates are the `pool` nearest
 * neighbours (by cosine); each gets
 *     score = (1 − w)·similarity + w·0.5^(ageDays / halfLifeDays)
 * then best score first; ties → newer first → id. Deterministic for equal inputs.
 */
export function rankContext<T extends { id: string; createdAt: string; similarity: number }>(
  candidates: T[], r: ResolvedRecall,
): Array<T & { score: number }> {
  const now = Date.parse(r.now);
  return candidates
    .map((c) => {
      const ageDays = Math.max(0, now - Date.parse(c.createdAt)) / 86_400_000;
      const recency = Math.pow(0.5, ageDays / r.halfLifeDays);
      // quantised to 1e-6: pgvector computes in float4, JS in float64; noise below
      // that must not decide the order (memory/Postgres parity)
      const raw = (1 - r.recencyWeight) * c.similarity + r.recencyWeight * recency;
      return { ...c, score: Math.round(raw * 1e6) / 1e6 };
    })
    .sort((a, b) => b.score - a.score
      || Date.parse(b.createdAt) - Date.parse(a.createdAt)
      || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .slice(0, r.k);
}

export function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

/** pgvector text form: '[a,b,…]'. */
export function toVectorLiteral(v: number[]): string {
  return "[" + v.map((x) => String(x)).join(",") + "]";
}
