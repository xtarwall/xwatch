import { test } from "node:test";
import assert from "node:assert/strict";
import { MemoryStore } from "../src/store/memory.ts";
import { logAuditToStore } from "../src/store/persist.ts";
import { AuditLog, sealEvents } from "../src/audit/log.ts";
import { measureSlos, percentile, PROPOSED_SLO_TARGETS, type SloTargets } from "../src/economics/slo.ts";
import type { RunTrigger, RunStatus, FindingRecord } from "../src/store/port.ts";

const key = AuditLog.newKeypair().privateKey;
const MIN = 60_000;
const T0 = Date.parse("2026-11-20T10:00:00.000Z");
const iso = (t: number) => new Date(t).toISOString();

interface Seed {
  id: string; org?: string; trigger?: RunTrigger; status?: RunStatus; state?: FindingRecord["state"] | null;
  receivedAt?: number | null; finishedAt?: number | null; costCents?: number;
}

async function seed(store: MemoryStore, s: Seed) {
  const org = s.org ?? "o";
  await store.createRun({
    id: s.id, orgId: org, applicationId: "app", trigger: s.trigger ?? "change", status: s.status ?? "done",
    startedAt: s.finishedAt != null ? iso(s.finishedAt - 1) : null,
    finishedAt: s.finishedAt != null ? iso(s.finishedAt) : null,
    ...(s.costCents !== undefined ? { costCents: s.costCents } : {}),
  });
  if (s.state) {
    const confirmed = s.state === "confirmed";
    await store.saveFinding({
      orgId: org, runId: s.id, applicationId: "app", state: s.state,
      exploitArtifact: confirmed ? { poc: "p", evidence: {}, digest: "d", target: "t", capturedAt: iso(T0) } : null,
    });
  }
  const payload: Record<string, unknown> = { candidateId: `cand-${s.id}` };
  if (s.receivedAt != null) payload.triggerReceivedAt = iso(s.receivedAt);
  const sealed = sealEvents(key, org, await store.auditHead(org), [{ runId: s.id, action: "candidate.selected", payload }]);
  for (const r of sealed) await store.appendAudit(logAuditToStore(r));
}

const WIN = { from: "2026-11-20", to: "2026-11-20" };

test("percentile (nearest-rank) at the edges: 0, 1, 2 samples", () => {
  assert.equal(percentile([], 50), null);
  assert.equal(percentile([], 95), null);
  assert.equal(percentile([7], 50), 7);
  assert.equal(percentile([7], 95), 7);
  assert.equal(percentile([9, 3], 50), 3, "p50 of two is the smaller");
  assert.equal(percentile([9, 3], 95), 9, "p95 of two is the larger");
  assert.equal(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95), 10);
  assert.equal(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50), 5);
  assert.throws(() => percentile([1], 0), RangeError);
});

test("targets are PROPOSED and carry no cost figure", () => {
  assert.equal(PROPOSED_SLO_TARGETS.status, "PROPOSED");
  assert.equal(PROPOSED_SLO_TARGETS.costPerAssessmentCeilingCents, null);
  assert.match(PROPOSED_SLO_TARGETS.note, /not a public SLA/i);
  assert.ok(Object.isFrozen(PROPOSED_SLO_TARGETS));
});

test("empty org: nothing measured, nothing breached, no NaN", async () => {
  const m = await measureSlos(new MemoryStore(), "o", WIN);
  assert.equal(m.freshness.change.samples, 0);
  assert.equal(m.freshness.change.p95, null);
  assert.equal(m.coverage.ratio, null);
  assert.equal(m.cost.perAssessmentCents.mean, null);
  assert.deepEqual(m.breaches, []);
  assert.deepEqual(m.unmeasured.map((u) => u.slo).sort(), ["change-freshness", "cost-per-assessment", "coverage", "technique-recheck"]);
});

test("freshness = trigger received → finished; runs without a receive time are untimed, never guessed", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "r1", state: "no_issue", receivedAt: T0, finishedAt: T0 + 5 * MIN });
  await seed(s, { id: "r2", state: "no_issue", receivedAt: T0, finishedAt: T0 + 40 * MIN });
  await seed(s, { id: "r3", state: "no_issue", receivedAt: null, finishedAt: T0 + 1 * MIN }); // untimed
  const m = await measureSlos(s, "o", WIN);
  assert.equal(m.freshness.change.samples, 2);
  assert.equal(m.freshness.change.untimed, 1);
  assert.equal(m.freshness.change.p50, 5 * MIN);
  assert.equal(m.freshness.change.p95, 40 * MIN);
  assert.deepEqual(m.breaches.map((b) => b.slo), ["change-freshness-p95"], "40 min p95 breaches the proposed 30 min");
});

test("a single timed run: p50 = p95 = that latency", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "r1", state: "confirmed", receivedAt: T0, finishedAt: T0 + 2 * MIN });
  const m = await measureSlos(s, "o", WIN);
  assert.equal(m.freshness.change.p50, 2 * MIN);
  assert.equal(m.freshness.change.p95, 2 * MIN);
  assert.ok(!m.unmeasured.some((u) => u.slo === "change-freshness"));
});

test("technique runs are judged against the re-check window, separately from change freshness", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "t1", trigger: "technique", state: "no_issue", receivedAt: T0 - 8 * 24 * 60 * MIN, finishedAt: T0 });
  const m = await measureSlos(s, "o", WIN);
  assert.equal(m.freshness.technique.samples, 1);
  assert.equal(m.freshness.change.samples, 0);
  assert.ok(m.breaches.some((b) => b.slo === "technique-recheck-p95"));
});

test("coverage: only confirmed / no_issue conclude; suspected, not_assessed, failed and finding-less runs do not", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "a", state: "confirmed", finishedAt: T0 });
  await seed(s, { id: "b", state: "no_issue", finishedAt: T0 });
  await seed(s, { id: "c", state: "suspected", finishedAt: T0 });
  await seed(s, { id: "d", state: "not_assessed", finishedAt: T0 });
  await seed(s, { id: "e", status: "failed", state: null, finishedAt: T0 });
  await seed(s, { id: "f", state: null, finishedAt: T0 });
  const c = (await measureSlos(s, "o", WIN)).coverage;
  assert.deepEqual([c.affected, c.concluded, c.suspected, c.notAssessed, c.failed, c.noFinding], [6, 2, 1, 1, 1, 1]);
  assert.equal(c.ratio, 2 / 6);
  assert.equal(c.upperBound, true);
});

test("coverage counts a skip as covered by its earlier conclusive verdict, within the max verdict age", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "a", state: "no_issue", finishedAt: T0 });
  const skips = [
    { orgId: "o", candidateId: "x", priorVerdict: "no_issue", verdictAt: iso(T0 - 2 * 24 * 60 * MIN), skippedAt: iso(T0) },
    { orgId: "o", candidateId: "y", priorVerdict: "confirmed", verdictAt: iso(T0 - 60 * 24 * 60 * MIN), skippedAt: iso(T0) }, // too old
    { orgId: "o", candidateId: "z", priorVerdict: "suspected", verdictAt: iso(T0), skippedAt: iso(T0) }, // never valid
    { orgId: "o", candidateId: "w", priorVerdict: "no_issue", verdictAt: iso(T0), skippedAt: "2026-12-01T00:00:00Z" }, // out of window
    { orgId: "other", candidateId: "v", priorVerdict: "no_issue", verdictAt: iso(T0 - MIN), skippedAt: iso(T0) }, // another org: never counted (Codex #4)
    { candidateId: "u", priorVerdict: "no_issue", verdictAt: iso(T0 - MIN), skippedAt: iso(T0) }, // no org: never counted
  ];
  const c = (await measureSlos(s, "o", WIN, PROPOSED_SLO_TARGETS, { skips })).coverage;
  assert.equal(c.affected, 4);
  assert.equal(c.skippedCovered, 1);
  assert.equal(c.skippedStale, 2);
  assert.equal(c.ratio, 2 / 4);
  assert.equal(c.oldestSkippedVerdictAgeMs, 2 * 24 * 60 * MIN);
});

test("cost: a run without a written cost is unmetered, never a zero-cost assessment", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "m1", state: "no_issue", finishedAt: T0, costCents: 12 });
  await seed(s, { id: "m2", state: "no_issue", finishedAt: T0, costCents: 30 });
  await seed(s, { id: "u1", state: "no_issue", finishedAt: T0 }); // adapter stores 0
  await seed(s, { id: "f1", status: "failed", state: null, finishedAt: T0, costCents: 99 }); // not an assessment
  const m = await measureSlos(s, "o", WIN);
  assert.equal(m.cost.assessments, 3);
  assert.equal(m.cost.metered, 2);
  assert.equal(m.cost.unmetered, 1);
  assert.equal(m.cost.totalMeteredCents, 42);
  assert.equal(m.cost.perAssessmentCents.mean, 21);
  assert.equal(m.cost.perAssessmentCents.p95, 30);
  assert.equal(m.cost.ceilingCents, null);
  assert.ok(!m.breaches.some((b) => b.slo.startsWith("cost")), "an unset ceiling is never judged");
  assert.ok(m.unmeasured.some((u) => u.slo === "cost-per-assessment" && /UNSET/.test(u.reason)));
});

test("cost is judged only when a ceiling is set (test-only value, not a proposal)", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "m1", state: "no_issue", finishedAt: T0, costCents: 50 });
  const t: SloTargets = { ...PROPOSED_SLO_TARGETS, costPerAssessmentCeilingCents: 10 };
  const m = await measureSlos(s, "o", WIN, t);
  assert.ok(m.breaches.some((b) => b.slo === "cost-per-assessment-p95" && b.actual === 50));
});

test("window and org isolation: out-of-window and other-org runs are ignored", async () => {
  const s = new MemoryStore();
  await seed(s, { id: "in", state: "no_issue", finishedAt: T0, receivedAt: T0 - MIN });
  await seed(s, { id: "old", state: "suspected", finishedAt: Date.parse("2026-11-01T00:00:00Z") });
  await seed(s, { id: "other", org: "p", state: "suspected", finishedAt: T0 });
  const m = await measureSlos(s, "o", WIN);
  assert.equal(m.coverage.affected, 1);
  assert.equal(m.coverage.ratio, 1);
  assert.equal(m.freshness.change.samples, 1);
});

test("a bad window fails", async () => {
  await assert.rejects(measureSlos(new MemoryStore(), "o", { from: "nope", to: "2026-11-20" }), /bad window/);
  await assert.rejects(measureSlos(new MemoryStore(), "o", { from: "2026-11-21", to: "2026-11-20" }), /after/);
});
