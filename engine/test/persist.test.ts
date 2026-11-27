import { test } from "node:test";
import assert from "node:assert/strict";
import { MemoryStore } from "../src/store/memory.ts";
import { recordAssessment, logAuditToStore, storeAuditToLog } from "../src/store/persist.ts";
import { StoreInvariantError, type StoragePort } from "../src/store/port.ts";
import { AuditLog, sealEvents, verifyChain, type AuditEventInput } from "../src/audit/log.ts";
import {
  confirmWithProof, suspected,
  type FindingBase, type ProofArtifact,
} from "../src/findings/state.ts";
import { proofDigest } from "../src/verify/engine.ts";
import type { KeyObject } from "node:crypto";

const verify = (p: ProofArtifact) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>);
function confirmedFinding(runId: string) {
  const base: FindingBase = { orgId: "org-a", runId, applicationId: "app-1", hypothesis: "idor", class: "CWE-639/IDOR", moneyDataImpact: "read $900 order", suggestedPatch: "owner check" };
  const poc = "GET /api/orders/2002", evidence = { status: 200, owner: "bob" };
  const proof: ProofArtifact = { poc, evidence, digest: proofDigest(poc, evidence), target: "http://127.0.0.1:9#ephemeral", capturedAt: new Date(0).toISOString() };
  return confirmWithProof(base, proof, verify);
}
const kp = AuditLog.newKeypair();
const events = (runId: string): AuditEventInput[] =>
  ["hypothesis", "authorized", "executed", "confirmed"].map((action) => ({ runId, action, payload: { action } }));

async function verifyOrgChain(store: MemoryStore, orgId: string, pub: KeyObject) {
  const chain = store.auditFor(orgId).map(storeAuditToLog).sort((a, b) => a.seq - b.seq);
  return verifyChain(chain, pub);
}

test("recordAssessment persists run + confirmed finding + audit chain + corpus", async () => {
  const store = new MemoryStore();
  const res = await recordAssessment(store, {
    run: { id: "run-1", orgId: "org-a", applicationId: "app-1", trigger: "manual" },
    finding: confirmedFinding("run-1"),
    signingKey: kp.privateKey,
    auditEvents: events("run-1"),
  });
  assert.equal(res.runId, "run-1");
  assert.ok(res.findingId);
  assert.ok(res.corpusId, "a confirmed finding wrote a corpus entry");

  const findings = await store.findingsForRun("org-a", "run-1");
  assert.equal(findings.length, 1);
  assert.ok(findings[0].exploitArtifact?.digest, "proof persisted");

  const corpus = await store.corpusForOrg("org-a");
  assert.equal(corpus[0].sourceFinding, res.findingId, "corpus ties back to the finding");
  assert.equal(corpus[0].pattern.includes("{id}"), true, "pattern generalized");

  assert.equal(store.auditFor("org-a").length, 4);
  assert.equal(await verifyOrgChain(store, "org-a", kp.publicKey), null, "chain valid");
});

test("TWO assessments for one org extend ONE continuous, valid chain", async () => {
  const store = new MemoryStore();
  await recordAssessment(store, { run: { id: "run-1", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-1"), signingKey: kp.privateKey, auditEvents: events("run-1") });
  // second run, same org — this threw before the per-org chain fix
  await recordAssessment(store, { run: { id: "run-2", orgId: "org-a", applicationId: "app-1", trigger: "change" }, finding: confirmedFinding("run-2"), signingKey: kp.privateKey, auditEvents: events("run-2") });

  const chain = store.auditFor("org-a").sort((a, b) => a.seq - b.seq);
  assert.equal(chain.length, 8);
  assert.deepEqual(chain.map((r) => r.seq), [1, 2, 3, 4, 5, 6, 7, 8], "one continuous per-org sequence");
  assert.equal(chain[0].prevHash, null, "genesis");
  assert.equal(await verifyOrgChain(store, "org-a", kp.publicKey), null, "the whole org ledger verifies");
});

test("the genesis event's prevHash maps to NULL for the DB", () => {
  const sealed = sealEvents(kp.privateKey, "org-a", null, events("run-1"));
  assert.equal(logAuditToStore(sealed[0]).prevHash, null);
  assert.notEqual(logAuditToStore(sealed[1]).prevHash, null);
});

test("a non-confirmed finding records no corpus entry", async () => {
  const store = new MemoryStore();
  const base: FindingBase = { orgId: "org-a", runId: "run-1", applicationId: "app-1", hypothesis: "idor" };
  const res = await recordAssessment(store, {
    run: { id: "run-1", orgId: "org-a", applicationId: "app-1", trigger: "change" },
    finding: suspected(base, "needs an active grant"),
    signingKey: kp.privateKey,
    auditEvents: events("run-1"),
  });
  assert.equal(res.corpusId, undefined);
  assert.equal((await store.corpusForOrg("org-a")).length, 0);
});

test("recordAssessment refuses a finding whose runId does not match the run", async () => {
  const store = new MemoryStore();
  await assert.rejects(
    () => recordAssessment(store, { run: { id: "DIFFERENT", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-1"), signingKey: kp.privateKey, auditEvents: events("run-1") }),
    StoreInvariantError,
  );
});

test("a mid-write failure marks the run failed, never leaves it running", async () => {
  // a store that fails on the corpus write (after run+finding+audit)
  const inner = new MemoryStore();
  const flaky: StoragePort = Object.assign(Object.create(Object.getPrototypeOf(inner)), inner, {
    saveCorpusEntry: async () => { throw new Error("boom"); },
  });
  await assert.rejects(
    () => recordAssessment(flaky, { run: { id: "run-x", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-x"), signingKey: kp.privateKey, auditEvents: events("run-x") }),
    /boom/,
  );
  // the run was compensated to failed on the underlying store
  const status = (inner as any).runs.get("run-x")?.status;
  assert.equal(status, "failed");
});

test("OPS-02b: N concurrent recordAssessment calls for one org all land on one contiguous, verifying chain", async () => {
  const store = new MemoryStore();
  const N = 10;
  const ids = Array.from({ length: N }, (_, i) => `run-c${i}`);
  const results = await Promise.allSettled(ids.map((id, i) => recordAssessment(store, {
    run: { id, orgId: "org-a", applicationId: "app-1", trigger: "change" },
    finding: i % 2 ? confirmedFinding(id) : suspected({ orgId: "org-a", runId: id, applicationId: "app-1", hypothesis: "maybe", class: "CWE-285" }, "needs grant"),
    signingKey: kp.privateKey,
    auditEvents: events(id),
  })));
  assert.deepEqual(results.filter((r) => r.status === "rejected").map((r) => String((r as PromiseRejectedResult).reason)), [], "every concurrent write lands");
  const runs = await store.listRuns("org-a");
  assert.equal(runs.length, N);
  assert.ok(runs.every((r) => r.status === "done"), "no run is marked failed");
  const audit = await store.listAudit("org-a");
  assert.deepEqual(audit.map((a) => a.seq), Array.from({ length: N * 4 }, (_, i) => i + 1), "seq is contiguous 1..N×events");
  assert.equal(await verifyOrgChain(store, "org-a", kp.publicKey), null, "the org chain verifies");
  // each run's 4 events are contiguous (serialised, not interleaved) and every finding has its ledger entries
  for (const id of ids) {
    const seqs = audit.filter((a) => a.runId === id).map((a) => a.seq);
    assert.equal(seqs.length, 4);
    assert.equal(seqs[3] - seqs[0], 3, `run ${id}'s events are one contiguous block`);
    assert.equal((await store.findingsForRun("org-a", id)).length, 1);
  }
});

test("OPS-02b: a failed atomic write leaves no finding/audit/corpus behind, and the run is recorded failed", async () => {
  const store = new MemoryStore();
  await recordAssessment(store, { run: { id: "run-ok", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-ok"), signingKey: kp.privateKey, auditEvents: events("run-ok") });
  const flaky: StoragePort = Object.assign(Object.create(Object.getPrototypeOf(store)), store, {
    saveCorpusEntry: async () => { throw new Error("boom"); },
  });
  await assert.rejects(() => recordAssessment(flaky, { run: { id: "run-bad", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-bad"), signingKey: kp.privateKey, auditEvents: events("run-bad") }), /boom/);
  assert.equal((await store.findingsForRun("org-a", "run-bad")).length, 0, "the finding rolled back");
  assert.deepEqual((await store.listAudit("org-a")).map((a) => a.seq), [1, 2, 3, 4], "no ledger entries from the failed run");
  assert.equal((await store.auditHead("org-a"))?.seq, 4, "the chain head rolled back too");
  assert.equal((await store.listRuns("org-a")).find((r) => r.id === "run-bad")?.status, "failed");
  // and the next write continues the chain cleanly
  await recordAssessment(store, { run: { id: "run-next", orgId: "org-a", applicationId: "app-1", trigger: "manual" }, finding: confirmedFinding("run-next"), signingKey: kp.privateKey, auditEvents: events("run-next") });
  assert.equal(await verifyOrgChain(store, "org-a", kp.publicKey), null);
});
