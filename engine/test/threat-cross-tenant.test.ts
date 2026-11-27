/**
 * THR-5 — no cross-tenant read OR write of findings / corpus / runs / audit.
 *
 * Every tenant's findings, confirmed-exploit corpus, runs and audit ledger are
 * private to its org. A tenant must not be able to read OR mutate another org's
 * rows even when it KNOWS the other org's run/finding ids (an IDOR attempt). The
 * store API is org-scoped by construction: every read filters by orgId, every
 * targeted write checks ownership, run ids are created once (no overwrite), and an
 * audit event may only reference a run in its own org.
 *
 * (The database enforces the same with row-level security + a composite FK —
 * covered by the db/ RLS test; this is the application-layer parity proof.)
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { MemoryStore } from "../src/store/memory.ts";
import { StoreInvariantError } from "../src/store/port.ts";
import type { FindingRecord, CorpusRecord, RunRecord } from "../src/store/port.ts";

const ORG_A = "acme";
const ORG_B = "globex"; // the attacker tenant

// valid even-length hex fixtures (the columns are bytea/hex).
const HASH = { a1: "ac0e0001", a2: "ac0e0002", b1: "90bec001", b2: "90bec002" };
const SIG = { a1: "ac0e5001", a2: "ac0e5002", b1: "90bec5a1", b2: "90bec5a2" };

function run(orgId: string, id: string): RunRecord {
  return { id, orgId, applicationId: "app", trigger: "manual" };
}
function finding(orgId: string, runId: string, id: string): FindingRecord {
  return { id, orgId, runId, applicationId: "app", state: "suspected", class: "business-logic" };
}
function corpus(orgId: string, id: string): CorpusRecord {
  return { id, orgId, class: "business-logic", pattern: `${orgId}-secret-pattern`, provenance: { org: orgId } };
}

/** Seed two isolated tenants with one of everything each. */
async function seed() {
  const s = new MemoryStore();
  const h1: Record<string, string> = { [ORG_A]: HASH.a1, [ORG_B]: HASH.b1 };
  const sig1: Record<string, string> = { [ORG_A]: SIG.a1, [ORG_B]: SIG.b1 };
  for (const org of [ORG_A, ORG_B]) {
    await s.createRun(run(org, `run-${org}`));
    await s.saveFinding(finding(org, `run-${org}`, `find-${org}`));
    await s.saveCorpusEntry(corpus(org, `corp-${org}`));
    await s.appendAudit({ orgId: org, runId: `run-${org}`, seq: 1, action: "confirmed", payload: { org }, prevHash: null, thisHash: h1[org], signature: sig1[org] });
  }
  return s;
}

test("THR-5: a tenant cannot READ another org's findings, even knowing its run id", async () => {
  const s = await seed();
  assert.deepEqual(await s.findingsForRun(ORG_B, "run-acme"), [], "B cannot read A's findings by A's run id");
  const mine = await s.listFindings(ORG_B);
  assert.equal(mine.length, 1);
  assert.ok(mine.every((f) => f.orgId === ORG_B), "listFindings returns only the caller's org");
  const aFindings = await s.findingsForRun(ORG_A, "run-acme");
  assert.equal(aFindings.length, 1);
  assert.equal(aFindings[0].id, "find-acme", "A still sees its own (scoping is precise, not a blanket deny)");
});

test("THR-5: a tenant cannot READ another org's corpus, runs, audit, or audit head", async () => {
  const s = await seed();
  for (const [org, other] of [[ORG_A, ORG_B], [ORG_B, ORG_A]] as const) {
    const corp = await s.corpusForOrg(org);
    assert.ok(corp.length === 1 && corp.every((c) => c.orgId === org), `${org} corpus is only its own`);
    assert.doesNotMatch(JSON.stringify(corp), new RegExp(`${other}-secret-pattern`), `${org} never sees ${other}'s corpus`);

    const runs = await s.listRuns(org);
    assert.ok(runs.length === 1 && runs.every((r) => r.orgId === org), `${org} runs are only its own`);

    const log = await s.listAudit(org);
    assert.ok(log.length === 1 && log.every((a) => a.orgId === org), `${org} audit ledger is only its own`);
  }
  // auditHead is org-scoped too — it must never hand back another org's head hash.
  assert.equal((await s.auditHead(ORG_B))?.thisHash, HASH.b1, "B's head is B's");
  assert.equal((await s.auditHead(ORG_A))?.thisHash, HASH.a1, "A's head is A's");
});

test("THR-5: a tenant cannot MUTATE or OVERWRITE another org's finding or run (IDOR)", async () => {
  const s = await seed();
  // mutate another org's rows by id → refused.
  await assert.rejects(() => s.setRemediationState(ORG_B, "find-acme", "closed"), StoreInvariantError, "B cannot mutate A's finding by id");
  await assert.rejects(() => s.updateRunStatus(ORG_B, "run-acme", "done"), StoreInvariantError, "B cannot mutate A's run by id");
  // OVERWRITE A's run by re-creating its id under B → refused (run ids are created once).
  await assert.rejects(() => s.createRun(run(ORG_B, "run-acme")), StoreInvariantError, "B cannot overwrite A's run via a known id");
  // A's rows are untouched by the failed cross-tenant writes.
  assert.equal((await s.listFindings(ORG_A))[0].remediationState, "open", "A's finding unchanged");
  const aRun = (await s.listRuns(ORG_A))[0];
  assert.equal(aRun.orgId, ORG_A, "A's run still belongs to A (not overwritten)");
  assert.notEqual(aRun.status, "done", "A's run status unchanged");
  // the owner CAN mutate its own (positive control).
  await s.setRemediationState(ORG_A, "find-acme", "closed");
  assert.equal((await s.listFindings(ORG_A))[0].remediationState, "closed");
});

test("THR-5: audit ledgers are per-org — a tenant cannot seal onto or reference another org's chain", async () => {
  const s = await seed();
  // Advance A so A is the latest-written head overall (a global-head bug would now
  // expect the next append to continue acme-h2).
  await s.appendAudit({ orgId: ORG_A, runId: "run-acme", seq: 2, action: "x", payload: {}, prevHash: HASH.a1, thisHash: HASH.a2, signature: SIG.a2 });

  // B's own chain still continues from B's head (globex-h1) — PROVING per-org heads,
  // not one global head (a global-head impl would reject this because A is latest).
  await s.appendAudit({ orgId: ORG_B, runId: "run-globex", seq: 2, action: "x", payload: {}, prevHash: HASH.b1, thisHash: HASH.b2, signature: SIG.b2 });
  assert.equal((await s.listAudit(ORG_B)).length, 2, "B's chain advanced on its own head");

  // B cannot seal onto A's head hash.
  await assert.rejects(
    () => s.appendAudit({ orgId: ORG_B, runId: "run-globex", seq: 3, action: "x", payload: {}, prevHash: HASH.a2, thisHash: "90bec003", signature: "90bec5a3" }),
    StoreInvariantError, "B cannot continue its chain from A's head hash",
  );
  // B cannot attach an audit event to A's run id (composite-FK parity).
  await assert.rejects(
    () => s.appendAudit({ orgId: ORG_B, runId: "run-acme", seq: 3, action: "x", payload: {}, prevHash: HASH.b2, thisHash: "90bec003", signature: "90bec5a3" }),
    StoreInvariantError, "B cannot reference A's run id in its audit",
  );
  assert.equal((await s.listAudit(ORG_A)).length, 2, "A's ledger is unaffected by B's attempts");
});
