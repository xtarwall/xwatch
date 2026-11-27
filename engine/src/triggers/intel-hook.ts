/**
 * The app-intelligence hook on the continuous loop (P3-03). Wraps ONE scanOnChange
 * run with the application's persistent profile:
 *
 *   open    load the profile; seed a P1-06 ReassessmentCache from the stored proofs of
 *           THIS delivery scope only (org/app/ref), so the skip rules are exactly
 *           skip-cache.ts's: a confirmed finding is never skipped (re-proven on every
 *           change), only a clean verdict at an unchanged content key + technique set,
 *           younger than the max verdict age, may stand in;
 *   order   prioritise(): candidates with history first (prior confirmed, then
 *           inconclusive, then clean; stalest first), new areas last. It only REORDERS;
 *           nothing is ever dropped here;
 *   wrap    record each assessed candidate's verdict (a throw = failed, re-thrown so
 *           scanOnChange still reports it not_assessed);
 *   commit  write back verdicts, counts, proofs (read back from the cache: a result that
 *           is not a conclusion clears the stored proof), skips and checks, plus the
 *           learned app model, in one save.
 *
 * No SQL, no network: storage is the injected IntelPort.
 */
import { ReassessmentCache, type SkipCacheOptions } from "./skip-cache.ts";
import { PROPOSED_SLO_TARGETS } from "../economics/slo.ts";
import type { WatchedCandidate } from "./change-impact.ts";
import type { Scanner, ScanOnChangeResult } from "../github/scan-on-change.ts";
import type { IntelPort, IntelSave } from "../store/intel-port.ts";
import {
  mergeObservation,
  type AppFact, type AppObservation, type AreaRecord, type AreaVerdict, type CheckRecord, type IntelProfile,
} from "../intel/profile.ts";

/** A candidate as the profile sees it: the area (route) it sits in and its technique. */
export interface IntelCandidate extends WatchedCandidate {
  area?: string;
  technique?: string;
}

function tier(a: AreaRecord | undefined): number {
  if (!a) return 3;                                                   // new: no history
  if (a.confirmedCount > 0 || a.lastVerdict === "confirmed") return 0; // known weakness: re-prove first
  if (a.lastVerdict !== "no_issue") return 1;                          // suspected / not assessed / failed
  return 2;                                                            // clean history
}

/** Reorder (never drop) candidates: history first, stalest first within a tier, else input order. */
export function prioritise<T extends WatchedCandidate>(candidates: T[], profile: IntelProfile): T[] {
  const byId = new Map(profile.areas.map((a) => [a.candidateId, a]));
  return candidates
    .map((c, i) => ({ c, i, a: byId.get(c.id) }))
    .sort((x, y) => tier(x.a) - tier(y.a)
      || (x.a && y.a ? x.a.lastCheckedAt.localeCompare(y.a.lastCheckedAt) : 0)
      || x.i - y.i)
    .map((x) => x.c);
}

export interface IntelSessionOptions {
  orgId: string;
  applicationId: string;
  /** delivery scope, the SAME string passed to scanOnChange's skip deps (org/app/ref). */
  scope: string;
  techniqueSetVersion: string;
  cache?: SkipCacheOptions;
}

export class IntelSession {
  readonly cache: ReassessmentCache;
  /** candidate ids in the order the scanner was actually called. */
  readonly assessedOrder: string[] = [];
  private verdicts = new Map<string, AreaVerdict>();
  private facts: AppFact[] = [];

  private readonly port: IntelPort;
  readonly profile: IntelProfile;
  private readonly o: IntelSessionOptions;
  private readonly maxAge: number;

  private constructor(port: IntelPort, profile: IntelProfile, o: IntelSessionOptions) {
    this.port = port; this.profile = profile; this.o = o;
    this.maxAge = o.cache?.maxVerdictAgeMs ?? PROPOSED_SLO_TARGETS.maxVerdictAgeMs;
    this.cache = new ReassessmentCache(o.cache);
    for (const a of profile.areas) {
      // only a proof delivered in THIS scope may seed the cache (P1-06: per-ref verdicts)
      if (a.proof && a.proof.scope === o.scope) {
        this.cache.record(o.scope, a.candidateId, a.proof.contentKey, a.proof.techniqueSetVersion, a.proof.verdict, a.proof.verdictAt);
      }
    }
  }

  static async open(port: IntelPort, o: IntelSessionOptions): Promise<IntelSession> {
    if (!o.scope || !o.techniqueSetVersion) throw new Error("intel: scope and technique-set version are required");
    return new IntelSession(port, await port.load(o.orgId, o.applicationId), o);
  }

  prioritise<T extends WatchedCandidate>(candidates: T[]): T[] {
    return prioritise(candidates, this.profile);
  }

  /** Learn from what the run saw of the app (stack, route templates, auth, sensitivity). */
  observe(obs: AppObservation, at: string): void {
    const merged = mergeObservation({ ...this.profile, facts: [...this.profile.facts, ...this.facts] }, obs, at);
    const keys = new Set(merged.map((f) => `${f.kind}\u0000${f.key}`));
    this.facts = [...this.facts.filter((f) => !keys.has(`${f.kind}\u0000${f.key}`)), ...merged];
  }

  wrap(scanner: Scanner): Scanner {
    return {
      assess: async (c, ctx) => {
        this.assessedOrder.push(c.id);
        try {
          const f = await scanner.assess(c, ctx);
          this.verdicts.set(c.id, f.state);
          return f;
        } catch (e) {
          this.verdicts.set(c.id, "failed");
          throw e;
        }
      },
    };
  }

  /** Persist what this run learned. `runAt` = when the run started. Returns what was saved. */
  async commit(result: ScanOnChangeResult, candidates: IntelCandidate[], runAt: string, now: string = new Date().toISOString()): Promise<IntelSave> {
    const { orgId, applicationId, scope } = this.o;
    const nowMs = Date.parse(now);
    const byId = new Map(candidates.map((c) => [c.id, c]));
    const prior = new Map(this.profile.areas.map((a) => [a.candidateId, a]));
    const areas = new Map<string, AreaRecord>();
    const checks: CheckRecord[] = [];
    const base = (id: string): AreaRecord => {
      const p = areas.get(id) ?? prior.get(id);
      const c = byId.get(id);
      if (p) return { ...p, area: c?.area ?? p.area, technique: c?.technique ?? p.technique };
      return { orgId, applicationId, candidateId: id, area: c?.area ?? id, technique: c?.technique ?? "", lastVerdict: "not_assessed",
        lastVerdictAt: now, lastCheckedAt: now, checks: 0, confirmedCount: 0, cleanCount: 0, skips: 0, lastSkippedAt: null, proof: null };
    };
    for (const [id, verdict] of this.verdicts) {
      const a = base(id);
      const entry = this.cache.get(scope, id); // set only for a conclusion with a content key
      // One proof per area. A run may replace it only when the stored proof is of THIS scope,
      // absent, or past the max verdict age: a PR run never wipes the default branch's proof
      // (and, seeded per scope, can never stand in for it either).
      const held = a.proof;
      const mine = !held || held.scope === scope || nowMs - Date.parse(held.verdictAt) > this.maxAge;
      const proof = !mine ? held
        : entry ? { scope, contentKey: entry.contentKey, techniqueSetVersion: entry.techniqueSetVersion, verdict: entry.verdict, verdictAt: entry.verdictAt } : null;
      areas.set(id, {
        // `checks` counts real re-checks; a candidate that was not assessed (or failed) is logged, not counted
        ...a, lastVerdict: verdict, lastVerdictAt: now, lastCheckedAt: now, checks: a.checks + (verdict === "not_assessed" || verdict === "failed" ? 0 : 1),
        confirmedCount: a.confirmedCount + (verdict === "confirmed" ? 1 : 0),
        cleanCount: a.cleanCount + (verdict === "no_issue" ? 1 : 0),
        proof,
      });
      checks.push({ orgId, applicationId, candidateId: id, outcome: verdict, at: now, runAt });
    }
    for (const s of result.skipped) {
      const a = base(s.candidateId);
      areas.set(s.candidateId, { ...a, skips: a.skips + 1, lastSkippedAt: s.skippedAt });
      checks.push({ orgId, applicationId, candidateId: s.candidateId, outcome: "skipped", at: s.skippedAt, runAt });
    }
    const save: IntelSave = { orgId, applicationId, facts: this.facts, areas: [...areas.values()], checks };
    await this.port.save(save);
    return save;
  }
}
