/**
 * Record a whole assessment — the assess→persist bridge.
 *
 * The engine produces three things for one assessed candidate: a four-state
 * Finding, a set of audit events, and — for a Confirmed — a corpus entry. This
 * writes them through the StoragePort under one run.
 *
 * Audit is a PER-ORG chain (the DB enforces UNIQUE(org_id, seq); the design is
 * one tamper-evident ledger per org). A run's in-memory AuditLog restarts at
 * seq 1, so it is only a buffer: here the raw events are SEALED onto the org's
 * real chain head (sealEvents) and then appended. We never rewrite a hashed
 * field after sealing, so a stored chain still passes verifyChain.
 *
 * Atomicity (OPS-02b): when the store offers `atomically` (PostgresStore,
 * MemoryStore), run + finding + audit + corpus are written as ONE transaction
 * under a per-org lock, so overlapping scans for one org serialise on the chain
 * head instead of racing it. On failure everything rolls back and the run is
 * re-recorded as `failed` (outside the transaction, best effort). A port without
 * `atomically` falls back to compensation: the run is marked `failed`, never
 * left `running`.
 *
 * Key management (out of scope here): verifyChain needs the org's PUBLIC key.
 * The signing key is supplied by the caller (a KMS/secret in production) and the
 * public key must be stored out of band (e.g. org settings) to audit the chain.
 */
import type { KeyObject } from "node:crypto";
import type { StoragePort, RunRecord, AuditRecord as StoreAuditRecord } from "./port.ts";
import { toFindingRecord, StoreInvariantError } from "./port.ts";
import type { Finding, Confirmed } from "../findings/state.ts";
import { sealEvents, type AuditRecord as LogAuditRecord, type AuditEventInput } from "../audit/log.ts";
import { toCorpusEntry } from "../corpus/corpus.ts";

/** Map a sealed AuditLog/sealEvents record to the store shape (genesis "" → NULL). */
export function logAuditToStore(r: LogAuditRecord): StoreAuditRecord {
  return {
    orgId: r.orgId,
    runId: r.runId ?? null,
    seq: r.seq,
    action: r.action,
    payload: (r.payload ?? {}) as Record<string, unknown>,
    prevHash: r.prevHash === "" ? null : r.prevHash,
    thisHash: r.thisHash,
    signature: r.signature,
    hashVersion: r.hashVersion ?? 1,
    payloadDigest: r.payloadDigest ?? null,
    compacted: r.compacted === true,
  };
}

/** Inverse of logAuditToStore: rebuild a verifiable chain record from a stored
 *  one (NULL prevHash → "" genesis) so a persisted chain can be verifyChain'd. */
export function storeAuditToLog(r: StoreAuditRecord): LogAuditRecord {
  return {
    orgId: r.orgId,
    runId: r.runId ?? null,
    seq: r.seq,
    action: r.action,
    payload: r.payload,
    prevHash: r.prevHash ?? "",
    thisHash: r.thisHash,
    signature: r.signature,
    hashVersion: r.hashVersion ?? 1,
    payloadDigest: r.payloadDigest ?? null,
    compacted: r.compacted === true,
  };
}

export interface RecordAssessmentInput {
  /** the run under which this was assessed. Its id must be set up-front. */
  run: RunRecord;
  finding: Finding;
  /** the org's audit signing key (Ed25519 private key). */
  signingKey: KeyObject;
  /** raw audit events buffered during the run (e.g. AuditLog.all() stripped to
   *  content, or the engine's own event list). Sealed onto the org chain here. */
  auditEvents: AuditEventInput[];
  /** write a corpus entry for a Confirmed finding (default true). */
  writeCorpus?: boolean;
}

export interface RecordAssessmentResult {
  runId: string;
  findingId: string;
  corpusId?: string;
}

export async function recordAssessment(store: StoragePort, input: RecordAssessmentInput): Promise<RecordAssessmentResult> {
  if (!input.run.id) {
    throw new StoreInvariantError("run.id must be set before recording (finding + audit reference it)");
  }
  if ("runId" in input.finding && input.finding.runId !== input.run.id) {
    throw new StoreInvariantError(`finding.runId (${(input.finding as any).runId}) does not match run.id (${input.run.id})`);
  }

  const orgId = input.run.orgId;
  if (store.atomically) {
    // OPS-02b: one transaction, serialised per org — no lost or forked appends.
    try {
      return await store.atomically(orgId, (tx) => writeAssessment(tx, input));
    } catch (err) {
      // everything rolled back (the run row too): record the run as `failed` so
      // it is visible and never left `running`. Best effort, outside the tx.
      try {
        const now = new Date().toISOString();
        await store.createRun({ ...input.run, status: "failed", startedAt: input.run.startedAt ?? now, finishedAt: now });
      } catch { /* best effort */ }
      throw err;
    }
  }
  return writeAssessment(store, input);
}

/** The writes themselves. Without `atomically` (a hand-rolled port) a mid-way
 *  failure is compensated by marking the run `failed` (no all-or-nothing then). */
async function writeAssessment(store: StoragePort, input: RecordAssessmentInput): Promise<RecordAssessmentResult> {
  const orgId = input.run.orgId;
  const runId = await store.createRun(input.run);
  await store.updateRunStatus(orgId, runId, "running", { startedAt: new Date().toISOString() });

  try {
    const findingId = await store.saveFinding(toFindingRecord(input.finding, input.run.applicationId));

    // seal the run's events onto the org's real chain head, then append.
    const head = await store.auditHead(orgId);
    const events: AuditEventInput[] = input.auditEvents.map((e) => ({
      runId: e.runId ?? runId,
      action: e.action,
      payload: e.payload,
    }));
    const sealed = sealEvents(input.signingKey, orgId, head, events);
    for (const r of sealed) await store.appendAudit(logAuditToStore(r));

    let corpusId: string | undefined;
    if (input.finding.state === "confirmed" && (input.writeCorpus ?? true)) {
      const ce = toCorpusEntry(input.finding as Confirmed);
      corpusId = await store.saveCorpusEntry({
        orgId: ce.orgId,
        sourceFinding: findingId,
        class: ce.sourceFindingClass,
        pattern: ce.pattern,
        provenance: ce.provenance,
      });
    }

    await store.updateRunStatus(orgId, runId, "done", { finishedAt: new Date().toISOString() });
    return { runId, findingId, corpusId };
  } catch (err) {
    // compensate: never leave the run stuck in `running`.
    try { await store.updateRunStatus(orgId, runId, "failed", { finishedAt: new Date().toISOString() }); } catch { /* best effort */ }
    throw err;
  }
}
