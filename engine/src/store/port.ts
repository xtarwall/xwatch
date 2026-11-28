/**
 * Storage port — the one contract the engine persists through.
 *
 * The proven schema (db/migrations/0001_init.sql) enforces tenant isolation,
 * append-only audit, and "a confirmed finding must carry a proof" at the database.
 * This port mirrors those invariants in TypeScript so the SAME guarantees hold
 * for every adapter, and so the engine never depends on a concrete driver:
 *   • every write carries org_id explicitly — the service role is BYPASSRLS, so
 *     the adapter, not the database, is the last line that keeps orgs apart;
 *   • a confirmed finding without an exploit artifact is refused (DB CHECK
 *     confirmed_requires_proof, in code);
 *   • audit has append-only methods only — there is no update or delete.
 *
 * Records use the engine's own shapes; mapping to columns lives in the adapters.
 */
import type { Finding, Confirmed } from "../findings/state.ts";
import { isPackAction, type ChainHead } from "../audit/log.ts";

export type RunTrigger = "change" | "technique" | "scheduled" | "manual";
export type RunStatus = "queued" | "running" | "done" | "failed" | "refused";
export type RemediationState = "open" | "fix_proposed" | "reverify_pending" | "closed";

/** What a status change may also set. The cost fields are written by the engine (service role) only. */
export interface RunStatusPatch { startedAt?: string; finishedAt?: string; costCents?: number; metered?: boolean; costProvider?: string }

export interface RunRecord {
  id: string;
  orgId: string;
  applicationId: string;
  trigger: RunTrigger;
  status?: RunStatus;
  costCents?: number;
  /** N3: true once the run's model cost was metered (0 allowed, e.g. a mock run). Absent/false = unmetered. */
  metered?: boolean;
  /** N3: "mock", or the billing adapters' names joined by "+" (model/router.ts RunCost.provider). */
  costProvider?: string | null;
  startedAt?: string | null;
  finishedAt?: string | null;
  /** P1-05c (0019): a technique run's bound live PASSIVE grant (re-checked at dispatch). */
  scopeGrantId?: string | null;
  /** P1-05c (0019): the technique-set version that queued this run. */
  techniqueSetVersion?: string | null;
}

/** The jsonb we store for a confirmed finding's proof. */
export interface ExploitArtifact {
  poc: string;
  evidence: Record<string, unknown>;
  digest: string;
  target: string;
  capturedAt: string;
}

export interface FindingRecord {
  id?: string;
  orgId: string;
  runId: string;
  applicationId: string;
  state: Finding["state"];
  class?: string | null;
  severity?: string | null;
  moneyDataImpact?: string | null;
  hypothesis?: string | null;
  exploitArtifact?: ExploitArtifact | null;
  suggestedPatch?: string | null;
  remediationState?: RemediationState;
}

export interface AuditRecord {
  orgId: string;
  runId?: string | null;
  seq: number;
  action: string;
  payload: Record<string, unknown>;
  prevHash: string | null; // hex of the bytea
  thisHash: string;        // hex
  signature: string;       // hex
  /** 1 = pre-0006 inline payload hash; 2 = payload hashed via payloadDigest. Absent = 1. */
  hashVersion?: 1 | 2;
  /** hex sha256(canonical(payload)) for v2 events; kept after compaction. */
  payloadDigest?: string | null;
  /** retention removed the payload (0006); `payload` is then {} and carries nothing. */
  compacted?: boolean;
}

export interface CorpusRecord {
  id?: string;
  orgId: string;
  sourceFinding?: string | null;
  class: string;
  pattern: string;
  embedding?: number[] | null;
  provenance: Record<string, unknown>;
}

/**
 * P1-05b: one stored app profile (migration 0018 app_profile) — what a newly published
 * technique is matched against. `stack` = declared tags plus (on Postgres) the stack facts
 * app intelligence already learned (0011); all tags lowercase. The declared-profile upsert
 * never touches `lastScoredTechniqueSetVersion`: only the feed advances it (compare-and-set).
 */
export interface AppProfileRecord {
  orgId: string;
  applicationId: string;
  stack: string[];
  /** operator-DECLARED surfaces only. */
  surfaces: string[];
  /** 0020: surfaces LEARNED from trusted scans (fixed vocabulary), replaced on each trusted scan; absent = none. */
  learnedSurfaces?: string[];
  lastScoredTechniqueSetVersion: string | null;
  /** the feed matched this app but queued no run (no live grant). Cleared when it is scored. */
  skip: { techniqueSetVersion: string; reason: TechniqueSkipReason; at: string } | null;
  updatedAt?: string;
}
export type TechniqueSkipReason = "no_live_grant";
/** what the declared-profile upsert writes (never the scored version or the skip). */
export interface AppProfileDeclaration { orgId: string; applicationId: string; stack: string[]; surfaces: string[] }

export const PROFILE_TAG_RE = /^[a-z0-9][a-z0-9._+-]{0,63}$/;
export const PROFILE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,79}$/;
/** lowercase, trim, dedupe and validate profile tags (0018's CHECK, in code). */
export function normaliseTags(tags: unknown, what: string): string[] {
  if (!Array.isArray(tags) || tags.length > 64) throw new StoreInvariantError(`${what}: a list of at most 64 tags is required`);
  const out = new Set<string>();
  for (const t of tags) {
    const v = typeof t === "string" ? t.trim().toLowerCase() : "";
    if (!PROFILE_TAG_RE.test(v)) throw new StoreInvariantError(`${what}: bad tag (a-z, 0-9, . _ + -, at most 64 characters)`);
    out.add(v);
  }
  return [...out].sort();
}
export function assertTechniqueSetVersion(v: unknown): string {
  if (typeof v !== "string" || !PROFILE_VERSION_RE.test(v)) throw new StoreInvariantError("technique-set version: 1-80 characters of A-Z a-z 0-9 . _ : + -");
  return v;
}

export interface StoragePort {
  createRun(run: RunRecord): Promise<string>;
  updateRunStatus(orgId: string, runId: string, status: RunStatus, patch?: RunStatusPatch): Promise<void>;
  saveFinding(f: FindingRecord): Promise<string>;
  setRemediationState(orgId: string, findingId: string, state: RemediationState): Promise<void>;
  appendAudit(e: AuditRecord): Promise<void>;
  /** the head of this org's audit chain, or null if it has no events yet. */
  auditHead(orgId: string): Promise<ChainHead | null>;
  saveCorpusEntry(c: CorpusRecord): Promise<string>;
  // org-scoped reads
  findingsForRun(orgId: string, runId: string): Promise<FindingRecord[]>;
  corpusForOrg(orgId: string): Promise<CorpusRecord[]>;
  // org-wide reads (for the dashboard / API)
  listRuns(orgId: string): Promise<RunRecord[]>;
  listFindings(orgId: string): Promise<FindingRecord[]>;
  listAudit(orgId: string): Promise<AuditRecord[]>;
  // P1-05b app profiles (0018)
  /** create or update the DECLARED profile (stack, surfaces); never the scored version or skip. */
  upsertAppProfile(p: AppProfileDeclaration): Promise<void>;
  /**
   * P1-05c: add tags a scan learned to the DECLARED profile (union, never a removal; creates the row when
   * missing). Never touches the scored version or the skip. Optional: a hand-rolled port may lack it.
   */
  mergeAppProfile?(p: AppProfileDeclaration): Promise<void>;
  /** 0020: REPLACE the app's learned surfaces (trusted scans only: local Watch, a default-branch scan). Creates the
   *  row when missing (so the feed sees the app); never touches the declared stack / surfaces. */
  setLearnedSurfaces?(orgId: string, applicationId: string, surfaces: string[]): Promise<void>;
  /** the org's stored app profiles, application id order. */
  listAppProfiles(orgId: string): Promise<AppProfileRecord[]>;
  /** service only: the orgs that have at least one stored profile (the technique feed's fan-out). */
  listAppProfileOrgs(): Promise<string[]>;
  /**
   * compare-and-set: move the app's last scored technique-set version to `version` and clear
   * its skip. false (nothing changed) when it is already at `version` or the profile is gone.
   */
  markTechniqueScored(orgId: string, applicationId: string, version: string): Promise<boolean>;
  /** record that the feed matched the app at `version` but queued no run, and why. */
  recordTechniqueSkip(orgId: string, applicationId: string, version: string, reason: TechniqueSkipReason): Promise<void>;
  /**
   * OPS-02b: run `fn` as ONE all-or-nothing unit, serialised against every other
   * `atomically` call for the same org. `fn` must do all its work through the
   * store it is handed (`tx`), never the outer one. If `fn` throws, none of its
   * writes persist. Optional so a hand-rolled port still works (no guarantee then).
   */
  atomically?<T>(orgId: string, fn: (tx: StoragePort) => Promise<T>): Promise<T>;
}

export class StoreInvariantError extends Error {
  constructor(msg: string) { super(msg); this.name = "StoreInvariantError"; }
}

/** DEF-3b: the org ledger stores ledger records only: never an evidence-pack entry (its context, hash version 3 or an
 *  action in the pack namespace). The DB also refuses hash_version 3 (CHECK hash_version IN (1, 2), 0006). */
export function assertLedgerRecord(e: AuditRecord): void {
  const v = (e as { hashVersion?: unknown }).hashVersion;
  if ((e as { ctx?: unknown }).ctx !== undefined || (v !== undefined && v !== 1 && v !== 2) || isPackAction(e.action))
    throw new StoreInvariantError(`seq ${e.seq}: an evidence-pack entry is not a ledger record`);
}

/**
 * Map an engine Finding to a storable record, enforcing confirmed→proof in code
 * (the same rule the DB enforces). Throws on a confirmed finding with no proof.
 */
export function toFindingRecord(f: Finding, applicationId?: string): FindingRecord {
  const common = {
    orgId: f.orgId,
    runId: f.runId,
    applicationId: applicationId ?? ("applicationId" in f ? f.applicationId : ""),
  };
  if (f.state === "confirmed") {
    const c = f as Confirmed;
    if (!c.proof) throw new StoreInvariantError("confirmed finding has no proof artifact");
    return {
      ...common,
      state: "confirmed",
      class: c.class ?? null,
      severity: c.severity ?? null,
      moneyDataImpact: c.moneyDataImpact ?? null,
      hypothesis: c.hypothesis ?? null,
      suggestedPatch: c.suggestedPatch ?? null,
      exploitArtifact: {
        poc: c.proof.poc,
        evidence: c.proof.evidence as Record<string, unknown>,
        digest: c.proof.digest,
        target: c.proof.target,
        capturedAt: c.proof.capturedAt,
      },
      remediationState: "open",
    };
  }
  if (f.state === "not_assessed") {
    return { ...common, state: "not_assessed", hypothesis: null };
  }
  // suspected | no_issue
  return {
    ...common,
    state: f.state,
    class: f.class ?? null,
    severity: f.severity ?? null,
    moneyDataImpact: f.moneyDataImpact ?? null,
    hypothesis: f.hypothesis ?? null,
    suggestedPatch: f.suggestedPatch ?? null,
    exploitArtifact: null,
    remediationState: "open",
  };
}
