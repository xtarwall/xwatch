/**
 * Re-assessment skip cache — the "cheap retrieval" half
 * of always-on economics.
 *
 * change-impact already narrows a change to the candidates it can reach. This
 * goes one step further: an affected candidate whose watched files are byte-for-
 * byte what they were when it was last assessed TO A CONCLUSION, under the same
 * technique set, does not need the expensive run again. Its earlier verdict still
 * stands, and the skip is recorded (with that verdict's age) so coverage maths
 * stays honest.
 *
 * Skip ONLY when every one of these holds (fail safe, not fail cheap):
 *   • the earlier verdict was delivered in the SAME scope (org/app/ref): code
 *     scanning keeps analyses per ref, so a verdict on PR #1 must never stand in
 *     for PR #2 (its confirmed alert would never show on PR #2);
 *   • the candidate has watches (an unscoped candidate is always re-assessed);
 *   • the content of every watched file is available and hashes to the same key;
 *   • the technique-set version is the same as at the earlier verdict;
 *   • the earlier verdict was CLEAN (no_issue). A confirmed finding is never
 *     skipped — it is re-proven on every change so each new head gets its alert
 *     (or proves the fix). Never skip after suspected, not_assessed or a failure;
 *   • the earlier verdict is younger than the max verdict age.
 * Anything else re-assesses. Recording a non-conclusive result (or a failure)
 * DROPS the cache entry, so a later run cannot skip on stale ground.
 *
 * In-memory and pure (the caller injects file contents and the clock). A durable
 * cache needs a store table, which is a migration: not built here.
 */
import { createHash } from "node:crypto";
import type { WatchedCandidate } from "./change-impact.ts";
import { PROPOSED_SLO_TARGETS, type SkipRecord } from "../economics/slo.ts";

/** A verdict as the cache sees it: a finding state, or a run that failed outright. */
export type Verdict = "confirmed" | "no_issue" | "suspected" | "not_assessed" | "failed";
const CONCLUSIVE: ReadonlySet<string> = new Set(["confirmed", "no_issue"]);
export function isConclusive(v: string): boolean { return CONCLUSIVE.has(v); }

const sha = (s: string) => createHash("sha256").update(s).digest("hex");

/**
 * Content key for a candidate's watched files: sha256 over the sorted
 * (path, sha256(content)) pairs. Returns null (= cannot skip) when there are no
 * files or any file's content is missing.
 */
export function contentKey(files: Record<string, string | null | undefined> | null | undefined): string | null {
  if (!files) return null;
  const paths = Object.keys(files).sort();
  if (paths.length === 0) return null;
  const pairs: [string, string][] = [];
  for (const p of paths) {
    const c = files[p];
    if (typeof c !== "string") return null;
    pairs.push([p.replace(/^\.?\//, ""), sha(c)]);
  }
  return sha(JSON.stringify(pairs));
}

export interface CacheEntry {
  scope: string;
  candidateId: string;
  contentKey: string;
  techniqueSetVersion: string;
  verdict: "confirmed" | "no_issue";
  verdictAt: string;
}

export type SkipDecision =
  | { skip: true; prior: CacheEntry; ageMs: number }
  | { skip: false; reason: string };

export interface SkipCacheOptions {
  /** an earlier verdict older than this is not trusted (default: the proposed SLO max verdict age). */
  maxVerdictAgeMs?: number;
}

export class ReassessmentCache {
  private entries = new Map<string, CacheEntry>();
  private readonly maxAge: number;

  constructor(opts: SkipCacheOptions = {}) {
    this.maxAge = opts.maxVerdictAgeMs ?? PROPOSED_SLO_TARGETS.maxVerdictAgeMs;
  }

  /** May this candidate be skipped right now, in this delivery scope (org/app/ref)? */
  decide(scope: string, candidate: WatchedCandidate, key: string | null, techniqueSetVersion: string, nowMs: number): SkipDecision {
    if (candidate.watches.length === 0) return { skip: false, reason: "unscoped candidate (no watches): always re-assessed" };
    if (!key) return { skip: false, reason: "watched content unavailable: cannot prove it is unchanged" };
    if (!scope) return { skip: false, reason: "no delivery scope" };
    const prior = this.entries.get(slot(scope, candidate.id));
    if (!prior) return { skip: false, reason: "no earlier conclusive verdict in this scope" };
    if (prior.techniqueSetVersion !== techniqueSetVersion) return { skip: false, reason: "technique set changed" };
    if (prior.contentKey !== key) return { skip: false, reason: "watched content changed" };
    if (!isConclusive(prior.verdict)) return { skip: false, reason: "earlier verdict was not a conclusion" };
    // A known vulnerability is never skipped: it is re-proven on every relevant
    // change, so each new head gets its comment + SARIF (or proves the fix).
    // Only a clean (no_issue) verdict may stand in. Security review, 26 Nov.
    if (prior.verdict !== "no_issue") return { skip: false, reason: "earlier verdict was confirmed: re-proven on every change" };
    const ageMs = nowMs - new Date(prior.verdictAt).getTime();
    if (!(ageMs >= 0) || ageMs > this.maxAge) return { skip: false, reason: "earlier verdict too old" };
    return { skip: true, prior: { ...prior }, ageMs };
  }

  /** Remember a fresh result. Only a conclusion with a content key is kept; anything
   *  else (suspected, not_assessed, failed, unknown content) drops the entry. */
  record(scope: string, candidateId: string, key: string | null, techniqueSetVersion: string, verdict: Verdict, verdictAt: string): void {
    const s = slot(scope, candidateId);
    if (!scope || !key || !isConclusive(verdict)) { this.entries.delete(s); return; }
    this.entries.set(s, { scope, candidateId, contentKey: key, techniqueSetVersion, verdict: verdict as "confirmed" | "no_issue", verdictAt });
  }

  get(scope: string, candidateId: string): CacheEntry | undefined {
    const e = this.entries.get(slot(scope, candidateId));
    return e ? { ...e } : undefined;
  }

  get size(): number { return this.entries.size; }
}

const slot = (scope: string, candidateId: string) => JSON.stringify([scope, candidateId]);

/** A skip, as reported by scanOnChange and fed to measureSlos. */
export interface SkippedCandidate extends SkipRecord {
  ageMs: number;
}
