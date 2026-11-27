/**
 * Corpus retrieval-before-reasoning (tracker P3-01) — PLUMBING ONLY.
 *
 * When a new candidate looks like something the engine already PROVED, it can
 * start from that prior (and route to a cheaper model) instead of reasoning from
 * scratch. This file is the lookup half: given a candidate's non-sensitive
 * descriptor, return the most similar validated corpus entries of the SAME org.
 *
 * Corpus entries are OPAQUE here. The retriever reads only:
 *   • `class` (CWE / finding class) — straight from the record;
 *   • `provenance.summary` and `provenance.tags` — short, non-sensitive
 *     descriptors (jsonb, so no schema change). Written at confirm time by
 *     `toCorpusEntry` (corpus.ts `corpusDescriptorFor`, P3-01b) from fixed
 *     vocabularies only; a candidate's query should be built with the SAME
 *     function so a match tokenises identically. Older entries without them
 *     still rank on class (+ application);
 *   • `applicationId` — joined from the entry's `sourceFinding` row, reading
 *     ONLY that row's `applicationId`.
 * It NEVER reads `pattern` (a generalized PoC body), the proof digest, evidence,
 * targets, the finding's hypothesis or its exploit artifact, and its output is
 * built from an explicit allowlist: { id, class, score, summary }.
 *
 * Ranking: a deterministic, $0 lexical score —
 *     score = 0.5·classMatch + 0.3·jaccard(summary tokens)
 *           + 0.1·jaccard(tags) + 0.1·sameApplication
 * quantised to 1e-6; ties → id ascending. Why not the F7 embedding contract
 * (`store/context-port.ts`): it is org+application scoped, needs exactly 1024-dim
 * vectors from an embedding model, and no model key exists yet (spend waits on
 * the maintainer). The score is a pure function (`scoreDescriptor`), so an embedding
 * similarity can replace the jaccard term later without changing the port.
 */
import type { StoragePort, CorpusRecord } from "../store/port.ts";
import { CONTEXT_BODY_MAX } from "../store/context-port.ts";
import { corpusClass } from "./corpus.ts";

/** What the caller knows about the NEW candidate. All non-sensitive. */
export interface RetrievalQuery {
  /** finding class / CWE, e.g. "CWE-639" */
  class?: string;
  /** a short, human summary of the candidate (never a PoC or request) */
  summary?: string;
  applicationId?: string;
  tags?: string[];
}

export interface RetrievalOptions {
  /** how many hits (integer 1..MAX_RETRIEVAL_K, default 5) */
  k?: number;
  /** drop hits scoring below this (0..1, default: anything > 0) */
  minScore?: number;
}

/** A hit. EXACTLY these keys; never a PoC, target, digest or evidence. */
export interface RetrievalHit {
  id: string;
  class: string;
  score: number;
  summary: string | null;
}

export interface CorpusRetriever {
  /** The k most similar validated entries of THIS org, best first. */
  retrieve(orgId: string, query: RetrievalQuery, opts?: RetrievalOptions): Promise<RetrievalHit[]>;
}

export const MAX_RETRIEVAL_K = 20;
/** summaries returned are capped well below the F7 body cap. */
export const RETRIEVAL_SUMMARY_MAX = Math.min(280, CONTEXT_BODY_MAX);
export const RETRIEVAL_WEIGHTS = Object.freeze({ class: 0.5, summary: 0.3, tags: 0.1, application: 0.1 });

export class RetrievalValidationError extends Error {
  constructor(msg: string) { super(msg); this.name = "RetrievalValidationError"; }
}

// Shapes that must never leave the retriever (mirrors context-port's guard;
// a non-throwing check: an unsafe summary is DROPPED, not returned).
const UNSAFE_SHAPES: RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\bpostgres(ql)?:\/\/[^\s:@\/]+:[^\s@\/]+@/,
  /https?:\/\//i, // a URL is a target, not a summary
  // request / response / header / host / IP / id shapes (Codex review #7)
  /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\/\S*/,              // an HTTP request line
  /\bHTTP\/\d(\.\d)?\b/i,                                            // a status line / protocol
  /(^|\s)(authorization|cookie|set-cookie|x-[a-z0-9-]+|host|content-type)\s*:/i, // a header
  /\b\d{1,3}(\.\d{1,3}){3}\b/,                                       // an IPv4 address
  /\[?[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}\]?/i,                          // an IPv6 address
  /\blocalhost\b|:\d{2,5}\b/i,                                         // localhost / a port
  /\b[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}\b/i, // any dotted name with a 2+ letter suffix (host names incl. two-label ones; over-rejects e.g. "next.js" — fail safe)
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i, // a uuid (a concrete id)
  /\/\d{2,}\b/,                                                         // a numeric id in a path
  /\b[A-Za-z0-9+/_-]{32,}={0,2}/,                                       // a long token / hash
];

/** A summary safe to return, or null. Never throws. */
export function safeSummary(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const s = v.trim();
  if (!s || s.length > RETRIEVAL_SUMMARY_MAX) return null;
  for (const re of UNSAFE_SHAPES) if (re.test(s)) return null;
  return s;
}

function safeTags(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((t): t is string => typeof t === "string" && t.length > 0 && t.length <= 64)
    .map((t) => t.trim().toLowerCase()).filter(Boolean);
}

/** The non-sensitive projection of a corpus entry. Built field by field. */
export interface CorpusDescriptor {
  id: string;
  class: string;
  summary: string | null;
  tags: string[];
  applicationId: string | null;
}

export function describe(rec: CorpusRecord, applicationId: string | null): CorpusDescriptor {
  const prov = (rec.provenance ?? {}) as Record<string, unknown>;
  return {
    id: String(rec.id ?? ""),
    class: typeof rec.class === "string" ? rec.class : "unclassified",
    summary: safeSummary(prov.summary),
    tags: safeTags(prov.tags),
    applicationId,
  };
}

export function tokens(s: string | null | undefined): Set<string> {
  const out = new Set<string>();
  if (!s) return out;
  for (const t of s.toLowerCase().split(/[^a-z0-9]+/)) if (t.length >= 2) out.add(t);
  return out;
}

export function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

/** both sides through corpusClass (stored classes are canonical since PW-04 6a), so
 *  "CWE-639/IDOR" still matches a stored "CWE-639"; an unknown class keeps its own text
 *  so two different unknowns never match on "unclassified". */
const normClass = (c: string | undefined | null) => {
  const k = corpusClass(c);
  return (k === "unclassified" ? (c ?? "").trim() : k).toUpperCase();
};

/** THE score. Pure, deterministic, in [0, 1], quantised to 1e-6. */
export function scoreDescriptor(q: RetrievalQuery, d: CorpusDescriptor): number {
  const w = RETRIEVAL_WEIGHTS;
  const cls = q.class && normClass(q.class) === normClass(d.class) ? 1 : 0;
  const sum = jaccard(tokens(q.summary), tokens(d.summary));
  const tag = jaccard(new Set(safeTags(q.tags)), new Set(d.tags));
  const app = q.applicationId && d.applicationId && q.applicationId === d.applicationId ? 1 : 0;
  const raw = w.class * cls + w.summary * sum + w.tags * tag + w.application * app;
  return Math.round(raw * 1e6) / 1e6;
}

export function resolveRetrieval(opts: RetrievalOptions = {}): { k: number; minScore: number } {
  const k = opts.k ?? 5;
  if (!Number.isInteger(k) || k < 1 || k > MAX_RETRIEVAL_K) {
    throw new RetrievalValidationError(`k must be an integer 1..${MAX_RETRIEVAL_K}`);
  }
  const minScore = opts.minScore ?? 0;
  if (!(minScore >= 0 && minScore <= 1)) throw new RetrievalValidationError("minScore must be 0..1");
  return { k, minScore };
}

/** Rank descriptors: score desc, then id asc. Zero-score entries are never hits. */
export function rankDescriptors(q: RetrievalQuery, ds: CorpusDescriptor[], opts: RetrievalOptions = {}): RetrievalHit[] {
  const { k, minScore } = resolveRetrieval(opts);
  return ds
    .map((d) => ({ d, score: scoreDescriptor(q, d) }))
    .filter((x) => x.score > 0 && x.score >= minScore)
    .sort((a, b) => b.score - a.score || (a.d.id < b.d.id ? -1 : a.d.id > b.d.id ? 1 : 0))
    .slice(0, k)
    .map(({ d, score }) => ({ id: d.id, class: d.class, score, summary: d.summary }));
}

/** The StoragePort-backed retriever. Org-scoped reads only. */
export class StoreCorpusRetriever implements CorpusRetriever {
  private store: Pick<StoragePort, "corpusForOrg" | "listFindings">;
  constructor(store: Pick<StoragePort, "corpusForOrg" | "listFindings">) {
    this.store = store;
  }

  async retrieve(orgId: string, query: RetrievalQuery, opts: RetrievalOptions = {}): Promise<RetrievalHit[]> {
    if (!orgId) throw new RetrievalValidationError("orgId is required");
    resolveRetrieval(opts); // fail fast before any read
    // belt and braces: re-check org on every row, like the adapters do.
    const recs = (await this.store.corpusForOrg(orgId)).filter((r) => r.orgId === orgId && r.id);
    let appOf = new Map<string, string>();
    if (query.applicationId && recs.some((r) => r.sourceFinding)) {
      const fs = await this.store.listFindings(orgId);
      // read ONLY id → applicationId; nothing else from the finding row.
      appOf = new Map(fs.filter((f) => f.orgId === orgId && f.id).map((f) => [f.id as string, f.applicationId]));
    }
    const ds = recs.map((r) => describe(r, (r.sourceFinding && appOf.get(r.sourceFinding)) || null));
    return rankDescriptors(query, ds, opts);
  }
}
