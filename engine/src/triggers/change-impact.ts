/**
 * Change-impact + technique triggers — the "continuous" engine.
 *
 * A report is never a stale snapshot. Two things re-open the question:
 *   1. the CODE changed (a PR / deploy / dependency bump), or
 *   2. a new ATTACK TECHNIQUE was published.
 *
 * Re-reasoning everything on every change is what makes always-on unaffordable, so
 * we re-assess ONLY what a change can actually reach: the candidates whose watched
 * source paths intersect the diff, and the apps a new technique's profile matches.
 * These are pure, deterministic functions — cheap, testable, no model calls.
 */

/** A candidate weakness tied to the source paths that could affect it. */
export interface WatchedCandidate {
  id: string;
  /** source paths (files or path-prefixes) whose change could affect this. */
  watches: string[];
}

export function pathHit(changed: string, watch: string): boolean {
  const c = changed.replace(/^\.?\//, "");
  const w = watch.replace(/^\.?\//, "");
  if (c === w) return true;
  if (w.endsWith("/")) return c.startsWith(w);          // directory watch
  if (c.startsWith(w + "/")) return true;                // prefix dir
  return false;
}

/**
 * Given the files a change touched, return the candidates that must be
 * re-assessed. A candidate with no watches is conservatively always re-assessed
 * (we never silently skip something we cannot scope — fail safe, not fail cheap).
 */
export function affectedCandidates(changedPaths: string[], candidates: WatchedCandidate[]): WatchedCandidate[] {
  const changed = changedPaths.map((p) => p.replace(/^\.?\//, ""));
  return candidates.filter((cand) => {
    if (cand.watches.length === 0) return true;
    return cand.watches.some((w) => changed.some((c) => pathHit(c, w)));
  });
}

/** A published attack class + a predicate over an app's profile. */
export interface Technique {
  id: string;
  attackClass: string;
  /** which apps are at risk — matched against the app profile's tags/stack. */
  appliesTo: (profile: AppProfile) => boolean;
}
export interface AppProfile {
  id: string;
  stack: string[];        // e.g. ["next", "supabase", "stripe"]
  surfaces: string[];     // e.g. ["payments", "multi-tenant", "file-upload"]
  /**
   * The technique-set version this stored app was last scored at. The feed uses it
   * to stay idempotent: an app already scored at the new version is NOT re-scored,
   * so replaying the same technique publication is a no-op. Absent = never scored.
   */
  lastScoredTechniqueSetVersion?: string;
}

/** Which apps a freshly-published technique should trigger a re-assessment on. */
export function appsForTechnique(technique: Technique, apps: AppProfile[]): AppProfile[] {
  return apps.filter((a) => technique.appliesTo(a));
}

/** One technique-triggered re-assessment the feed schedules for a stored app. */
export interface ReScoreOrder {
  appId: string;
  techniqueId: string;
  attackClass: string;
  /** matches StoragePort's RunTrigger — a run opened because a technique was published, not a code change. */
  trigger: "technique";
  techniqueSetVersion: string;
  reason: string;
}

/**
 * The technique feed. When a NEW attack technique is published the
 * technique-set version advances, so prior clean verdicts no longer stand: every STORED
 * app whose profile the technique matches must be re-scored even though its code never
 * changed. This turns a match into a concrete re-assessment order the caller enqueues as
 * a `trigger:"technique"` run.
 *
 * Deterministic and cost-controlled, in the house style of the functions above: the caller
 * supplies the stored app models (read from the store) and the new technique-set version;
 * the engine decides WHO re-scores. It is idempotent — an app already scored at the new
 * version is skipped, so re-delivering the same publication re-scores nothing. A non-matching
 * app is never touched (we re-reason only what the technique can actually reach).
 */
export function reScoreForTechnique(
  technique: Technique,
  storedApps: AppProfile[],
  newTechniqueSetVersion: string,
): ReScoreOrder[] {
  if (!newTechniqueSetVersion) throw new Error("reScoreForTechnique: a technique-set version is required");
  const orders: ReScoreOrder[] = [];
  for (const a of appsForTechnique(technique, storedApps)) {
    if (a.lastScoredTechniqueSetVersion === newTechniqueSetVersion) continue; // already current → idempotent no-op
    orders.push({
      appId: a.id,
      techniqueId: technique.id,
      attackClass: technique.attackClass,
      trigger: "technique",
      techniqueSetVersion: newTechniqueSetVersion,
      reason: `technique ${technique.id} (${technique.attackClass}) matches this app; last scored at ${a.lastScoredTechniqueSetVersion ?? "never"}`,
    });
  }
  return orders;
}

/** Convenience: a technique that fires on any app carrying a given surface/stack tag. */
export function techniqueByTag(id: string, attackClass: string, tag: string): Technique {
  return {
    id,
    attackClass,
    appliesTo: (p) => p.stack.includes(tag) || p.surfaces.includes(tag),
  };
}
