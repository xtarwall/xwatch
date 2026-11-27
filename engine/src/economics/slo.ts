/**
 * Freshness + economics SLOs — the MEASURING half.
 *
 * Always-on testing must be affordable and provably current. This file holds:
 *   • PROPOSED_SLO_TARGETS: internal targets, PROPOSED only. They are not a
 *     public promise, and the cost ceiling is
 *     deliberately UNSET: a money figure is his call, never ours.
 *   • measureSlos(): a pure read over the StoragePort that computes what the
 *     stored runs, findings and audit chain can honestly support, and says
 *     plainly what it cannot measure yet (never fills a gap with a 0).
 *
 * Honesty rules:
 *   • Freshness needs the time the trigger was RECEIVED. The run row has no such
 *     column; persist.ts stamps startedAt/finishedAt at write time, after the
 *     assessment already ran, so finishedAt − startedAt is NOT freshness. We read
 *     `triggerReceivedAt` from the run's audit payloads (the hosted webhook path
 *     records it on `candidate.selected`); a run without it is "untimed".
 *   • Cost: both adapters store 0 when nobody wrote a cost (DB column NOT NULL
 *     DEFAULT 0). So a run is "metered" only when costCents > 0; everything else
 *     is "unmetered", never counted as a zero-cost assessment.
 *   • Coverage read from the store is an UPPER BOUND: the engine scanner does not
 *     persist an assessment that crashed (env/infra failure), so those misses
 *     never reach the store.
 *
 * Percentiles use the NEAREST-RANK method: sort ascending, rank = ceil(p/100 × n)
 * (at least 1), value = sorted[rank − 1]. 0 samples → null.
 */
import type { StoragePort, FindingRecord, AuditRecord, RunTrigger } from "../store/port.ts";
import { parseWindow } from "../report/evidence-pack.ts";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

export interface SloTargets {
  /** always "PROPOSED": internal targets, not a public SLA until the maintainer approves. */
  status: "PROPOSED";
  note: string;
  /** change → verdict latency (trigger received → run finished), p50 and p95. */
  changeFreshnessP50Ms: number;
  changeFreshnessP95Ms: number;
  /** a newly published technique is re-checked on every app it matches within this (p95). */
  techniqueRecheckWindowMs: number;
  /** share of affected candidates that reached a conclusion (confirmed / no_issue). */
  coverageMin: number;
  /** a skipped candidate counts as covered only while its earlier verdict is younger than this. */
  maxVerdictAgeMs: number;
  /** cost ceiling per assessment, in cents. UNSET (null): a money figure waits on the maintainer.
   *  While null, cost is measured and reported but never judged. */
  costPerAssessmentCeilingCents: number | null;
}

/** PROPOSED internal targets. Not a public SLA; no prices; cost ceiling unset. */
export const PROPOSED_SLO_TARGETS: Readonly<SloTargets> = Object.freeze({
  status: "PROPOSED",
  note: "Internal PROPOSED targets. Not a public SLA until the maintainer approves. Cost ceiling UNSET.",
  changeFreshnessP50Ms: 10 * MIN,
  changeFreshnessP95Ms: 30 * MIN,
  techniqueRecheckWindowMs: 7 * DAY,
  coverageMin: 0.9,
  maxVerdictAgeMs: 30 * DAY,
  costPerAssessmentCeilingCents: null,
});

/** Nearest-rank percentile. 0 samples → null. */
export function percentile(samples: readonly number[], p: number): number | null {
  if (samples.length === 0) return null;
  if (!(p > 0 && p <= 100)) throw new RangeError(`percentile p must be in (0, 100], got ${p}`);
  const s = [...samples].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((p / 100) * s.length));
  return s[rank - 1];
}

/** A candidate the skip cache did not re-run (see triggers/skip-cache.ts). Skips
 *  are not stored yet (no store field), so the caller passes them in. */
export interface SkipRecord {
  /** the org the skip belongs to; a record without it is never counted. */
  orgId?: string;
  candidateId: string;
  /** the earlier verdict the skip relies on. */
  priorVerdict: string;
  /** when that earlier verdict was reached (ISO). */
  verdictAt: string;
  /** when the skip happened (ISO). */
  skippedAt: string;
}

export interface Distribution { samples: number; p50: number | null; p95: number | null; }

export interface SloBreach { slo: string; target: number; actual: number; detail: string; }
export interface SloUnmeasured { slo: string; reason: string; }

export interface SloMeasurement {
  orgId: string;
  status: "PROPOSED";
  note: string;
  window: { from: string; to: string; rule: string };
  targets: SloTargets;
  freshness: {
    change: Distribution & { untimed: number };
    technique: Distribution & { untimed: number };
    source: string;
  };
  coverage: {
    /** runs in window + skips in window. */
    affected: number;
    concluded: number;
    suspected: number;
    notAssessed: number;
    failed: number;
    noFinding: number;
    skippedCovered: number;
    skippedStale: number;
    ratio: number | null;
    /** oldest earlier verdict a counted skip relied on, ms (null when no skips). */
    oldestSkippedVerdictAgeMs: number | null;
    upperBound: true;
    caveat: string;
  };
  cost: {
    assessments: number;
    metered: number;
    /** of the metered, how many ran on the mock only (cost 0 by construction, not a provider cost). */
    mock: number;
    unmetered: number;
    totalMeteredCents: number;
    perAssessmentCents: Distribution & { mean: number | null };
    ceilingCents: number | null;
  };
  breaches: SloBreach[];
  unmeasured: SloUnmeasured[];
}

const CONCLUSIVE = new Set(["confirmed", "no_issue"]);

/** THE metering rule, shared with margin.ts. Since N3 the engine meters every run and sets `metered`: then its
 *  costCents counts, 0 included (a mock run). A legacy row (metered absent/false) counts only when something wrote a
 *  cost (> 0): both adapters store 0 when nobody did, so 0 / missing → null = "unmetered", never a zero-cost run. */
export function meteredCents(r: { costCents?: number | null; metered?: boolean | null }): number | null {
  const c = r.costCents;
  if (typeof c !== "number" || !Number.isFinite(c) || c < 0) return null;
  if (r.metered === true) return c;
  return c > 0 ? c : null;
}

/** N3: a metered run whose model calls all went to the mock (or a simulated tier): its 0 is real, but it is not a
 *  provider cost, so margin reports it as "mock", never as a measured $0. */
export function isMockMetered(r: { metered?: boolean | null; costProvider?: string | null }): boolean {
  return r.metered === true && r.costProvider === "mock";
}

/** A run's verdict time (finishedAt, else startedAt), ms, or null — the window rule. */
export function runTime(r: { finishedAt?: string | null; startedAt?: string | null }): number | null {
  return ms(r.finishedAt) ?? ms(r.startedAt);
}

function ms(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const t = new Date(v as string).getTime();
  return Number.isNaN(t) ? null : t;
}

/** the trigger-received time recorded in a run's audit payloads, if any. */
function receivedAtFor(events: AuditRecord[]): number | null {
  for (const e of events) {
    const v = (e.payload as Record<string, unknown> | undefined)?.triggerReceivedAt;
    if (typeof v === "string") {
      const t = ms(v);
      if (t !== null) return t;
    }
  }
  return null;
}

function dist(samples: number[]): Distribution {
  return { samples: samples.length, p50: percentile(samples, 50), p95: percentile(samples, 95) };
}

export interface MeasureOptions {
  /** skips the cache made (not stored yet); counted as covered by their earlier verdict. */
  skips?: SkipRecord[];
}

/**
 * Compute the SLOs for one org over [from, to]. A run is in the window when its
 * verdict time (finishedAt, else startedAt) falls in it; a skip, when skippedAt does.
 */
export async function measureSlos(
  store: StoragePort,
  orgId: string,
  window: { from: string; to: string },
  targets: SloTargets = PROPOSED_SLO_TARGETS,
  opts: MeasureOptions = {},
): Promise<SloMeasurement> {
  const win = parseWindow(window.from, window.to);
  const lo = win.from.getTime(), hi = win.to.getTime();
  const inWin = (t: number | null) => t !== null && t >= lo && t <= hi;

  const [runsAll, findingsAll, auditAll] = await Promise.all([
    store.listRuns(orgId), store.listFindings(orgId), store.listAudit(orgId),
  ]);
  // org scoping is the adapter's job, but never trust a row from another org.
  const runs = runsAll.filter((r) => r.orgId === orgId && inWin(runTime(r)));
  const findingsByRun = new Map<string, FindingRecord[]>();
  for (const f of findingsAll) if (f.orgId === orgId) findingsByRun.set(f.runId, [...(findingsByRun.get(f.runId) ?? []), f]);
  const auditByRun = new Map<string, AuditRecord[]>();
  for (const a of auditAll) if (a.orgId === orgId && a.runId) auditByRun.set(a.runId, [...(auditByRun.get(a.runId) ?? []), a]);

  // ── freshness ────────────────────────────────────────────────────────────
  const lat: Record<"change" | "technique", number[]> = { change: [], technique: [] };
  const untimed = { change: 0, technique: 0 };
  for (const r of runs) {
    const bucket = bucketFor(r.trigger);
    if (!bucket) continue;
    const rec = receivedAtFor(auditByRun.get(r.id) ?? []);
    const fin = ms(r.finishedAt);
    if (rec === null || fin === null || fin < rec) { untimed[bucket]++; continue; }
    lat[bucket].push(fin - rec);
  }

  // ── coverage ─────────────────────────────────────────────────────────────
  let concluded = 0, suspected = 0, notAssessed = 0, failed = 0, noFinding = 0;
  for (const r of runs) {
    if (r.status === "failed" || r.status === "refused") { failed++; continue; }
    const fs = findingsByRun.get(r.id) ?? [];
    if (fs.length === 0) { noFinding++; continue; }
    if (fs.some((f) => CONCLUSIVE.has(f.state))) concluded++;
    else if (fs.some((f) => f.state === "suspected")) suspected++;
    else notAssessed++;
  }
  let skippedCovered = 0, skippedStale = 0;
  let oldest: number | null = null;
  for (const s of opts.skips ?? []) {
    if (s.orgId !== orgId) continue; // org isolation (Codex review #4)
    const at = ms(s.skippedAt), vAt = ms(s.verdictAt);
    if (!inWin(at)) continue;
    const age = vAt === null ? null : (at as number) - vAt;
    if (CONCLUSIVE.has(s.priorVerdict) && age !== null && age >= 0 && age <= targets.maxVerdictAgeMs) {
      skippedCovered++;
      oldest = oldest === null ? age : Math.max(oldest, age);
    } else skippedStale++;
  }
  const affected = runs.length + skippedCovered + skippedStale;
  const covered = concluded + skippedCovered;
  const ratio = affected === 0 ? null : covered / affected;

  // ── cost ─────────────────────────────────────────────────────────────────
  const assessed = runs.filter((r) => r.status !== "failed" && r.status !== "refused");
  const metered = assessed.map(meteredCents).filter((c): c is number => c !== null);
  const total = metered.reduce((a, b) => a + b, 0);

  // ── judge ────────────────────────────────────────────────────────────────
  const breaches: SloBreach[] = [];
  const unmeasured: SloUnmeasured[] = [];
  const fc = dist(lat.change), ft = dist(lat.technique);
  if (fc.samples === 0) unmeasured.push({ slo: "change-freshness", reason: `no change-triggered run in the window carries a recorded trigger-received time (${untimed.change} untimed)` });
  else {
    if (fc.p50! > targets.changeFreshnessP50Ms) breaches.push({ slo: "change-freshness-p50", target: targets.changeFreshnessP50Ms, actual: fc.p50!, detail: `p50 over ${fc.samples} timed run(s)` });
    if (fc.p95! > targets.changeFreshnessP95Ms) breaches.push({ slo: "change-freshness-p95", target: targets.changeFreshnessP95Ms, actual: fc.p95!, detail: `p95 over ${fc.samples} timed run(s)` });
  }
  if (ft.samples === 0) unmeasured.push({ slo: "technique-recheck", reason: `no technique-triggered run in the window carries a recorded trigger-received time (${untimed.technique} untimed)` });
  else if (ft.p95! > targets.techniqueRecheckWindowMs) breaches.push({ slo: "technique-recheck-p95", target: targets.techniqueRecheckWindowMs, actual: ft.p95!, detail: `p95 over ${ft.samples} timed run(s)` });
  if (ratio === null) unmeasured.push({ slo: "coverage", reason: "no assessed or skipped candidate in the window" });
  else if (ratio < targets.coverageMin) breaches.push({ slo: "coverage", target: targets.coverageMin, actual: ratio, detail: `${covered} of ${affected} affected candidate(s) reached a conclusion` });
  const costP95 = percentile(metered, 95);
  if (targets.costPerAssessmentCeilingCents === null) unmeasured.push({ slo: "cost-per-assessment", reason: "ceiling UNSET; cost is reported, not judged" });
  else if (costP95 === null) unmeasured.push({ slo: "cost-per-assessment", reason: `no metered assessment in the window (${assessed.length - metered.length} unmetered)` });
  else if (costP95 > targets.costPerAssessmentCeilingCents) breaches.push({ slo: "cost-per-assessment-p95", target: targets.costPerAssessmentCeilingCents, actual: costP95, detail: `p95 over ${metered.length} metered assessment(s)` });

  return {
    orgId,
    status: "PROPOSED",
    note: targets.note,
    window: {
      from: win.from.toISOString(), to: win.to.toISOString(),
      rule: "A run is in the window when its finish time (else its start time) falls between from and to (inclusive); a skip, when its skip time does.",
    },
    targets: { ...targets },
    freshness: {
      change: { ...fc, untimed: untimed.change },
      technique: { ...ft, untimed: untimed.technique },
      source: "trigger received (audit payload triggerReceivedAt) → run finishedAt; runs without a recorded receive time are untimed, never guessed",
    },
    coverage: {
      affected, concluded, suspected, notAssessed, failed, noFinding, skippedCovered, skippedStale, ratio,
      oldestSkippedVerdictAgeMs: oldest,
      upperBound: true,
      caveat: "Upper bound: an assessment that crashed before persisting (env/infra failure) is not in the store. Skips count only when passed in (not stored yet).",
    },
    cost: {
      assessments: assessed.length,
      metered: metered.length,
      mock: assessed.filter(isMockMetered).length,
      unmetered: assessed.length - metered.length,
      totalMeteredCents: total,
      perAssessmentCents: { ...dist(metered), mean: metered.length ? total / metered.length : null },
      ceilingCents: targets.costPerAssessmentCeilingCents,
    },
    breaches,
    unmeasured,
  };
}

function bucketFor(t: RunTrigger): "change" | "technique" | null {
  if (t === "change") return "change";
  if (t === "technique") return "technique";
  return null;
}

