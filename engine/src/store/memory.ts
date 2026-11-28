/**
 * In-memory StoragePort adapter — for tests and local runs.
 *
 * It enforces the SAME invariants the database does, so a test catches a broken
 * one without a Postgres cluster:
 *   • confirmed finding ⇒ exploit artifact present (DB: confirmed_requires_proof);
 *   • audit is append-only and seq is strictly increasing per org (the hash chain
 *     ordering) — there is no update or delete;
 *   • every read is filtered by org_id, so one org can never read another's rows.
 */
import { randomUUID } from "node:crypto";
import {
  StoreInvariantError, assertLedgerRecord,
  type StoragePort, type RunRecord, type RunStatus, type FindingRecord,
  type AuditRecord, type CorpusRecord, type RemediationState,
  type RunStatusPatch, type AppProfileRecord, type AppProfileDeclaration, type TechniqueSkipReason,
  normaliseTags, assertTechniqueSetVersion,
} from "./port.ts";
import type { ChainHead } from "../audit/log.ts";

export class MemoryStore implements StoragePort {
  private runs = new Map<string, RunRecord>();
  private findings: FindingRecord[] = [];
  private corpus: CorpusRecord[] = [];
  private audit: AuditRecord[] = [];
  private head = new Map<string, ChainHead>(); // per org: last {seq, thisHash}
  private orgLocks = new Map<string, Promise<unknown>>(); // per org: tail of the atomically() queue
  private profiles = new Map<string, AppProfileRecord>(); // key: org/app (P1-05b)
  /** P1-05b: applications that exist, per org (mirrors 0018's FK to application). Unset = any app accepted. */
  knownApps: Map<string, Set<string>> | null = null;
  /** clock for profile writes (tests may pin it). */
  now: () => Date = () => new Date();

  /**
   * OPS-02b — the same guarantee PostgresStore gives (one transaction + a per-org
   * advisory lock): calls for one org run one at a time (a promise-chain mutex),
   * and if `fn` throws, this org's runs/findings/corpus/audit/head are restored.
   * `fn` gets `this` (so a wrapped/overridden store still routes through itself).
   * Collections are mutated IN PLACE on rollback so other orgs' writes made in the
   * meantime are kept.
   */
  async atomically<T>(orgId: string, fn: (tx: StoragePort) => Promise<T>): Promise<T> {
    const prev = this.orgLocks.get(orgId) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => { release = r; });
    const tail = prev.then(() => mine);
    this.orgLocks.set(orgId, tail);
    await prev;
    const snap = {
      runs: [...this.runs].filter(([, r]) => r.orgId === orgId).map(([k, r]) => [k, { ...r }] as const),
      findings: new Set(this.findings.filter((f) => f.orgId === orgId)),
      corpus: new Set(this.corpus.filter((c) => c.orgId === orgId)),
      audit: new Set(this.audit.filter((a) => a.orgId === orgId)),
      head: this.head.get(orgId),
      profiles: [...this.profiles].filter(([, p]) => p.orgId === orgId).map(([k, p]) => [k, structuredClone(p)] as const),
    };
    try {
      return await fn(this);
    } catch (err) {
      for (const [k, r] of [...this.runs]) if (r.orgId === orgId) this.runs.delete(k);
      for (const [k, r] of snap.runs) this.runs.set(k, r);
      const keep = <X extends { orgId: string }>(arr: X[], s: Set<X>) => {
        for (let i = arr.length - 1; i >= 0; i--) if (arr[i].orgId === orgId && !s.has(arr[i])) arr.splice(i, 1);
      };
      keep(this.findings, snap.findings); keep(this.corpus, snap.corpus); keep(this.audit, snap.audit);
      if (snap.head) this.head.set(orgId, snap.head); else this.head.delete(orgId);
      for (const [k, p] of [...this.profiles]) if (p.orgId === orgId) this.profiles.delete(k);
      for (const [k, p] of snap.profiles) this.profiles.set(k, p);
      throw err;
    } finally {
      release();
      if (this.orgLocks.get(orgId) === tail) this.orgLocks.delete(orgId);
    }
  }

  async createRun(run: RunRecord): Promise<string> {
    const id = run.id || randomUUID();
    // Mirror the DB primary key: a run id is created once. Reusing an existing id
    // (e.g. another org passing a known run id) must NOT overwrite the stored run.
    if (this.runs.has(id)) {
      throw new StoreInvariantError(`run id ${id} already exists; a duplicate or cross-tenant create is refused`);
    }
    this.runs.set(id, { ...run, id, status: run.status ?? "queued", costCents: run.costCents ?? 0, metered: run.metered ?? false, costProvider: run.costProvider ?? null });
    return id;
  }

  async updateRunStatus(orgId: string, runId: string, status: RunStatus, patch: RunStatusPatch = {}): Promise<void> {
    const r = this.runs.get(runId);
    if (!r || r.orgId !== orgId) throw new StoreInvariantError("run not found in this org");
    // undefined fields keep the stored value (as Postgres' COALESCE does)
    const set = Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined));
    this.runs.set(runId, { ...r, status, ...set });
  }

  async saveFinding(f: FindingRecord): Promise<string> {
    if (f.state === "confirmed" && !f.exploitArtifact) {
      throw new StoreInvariantError("cannot store a confirmed finding without an exploit artifact");
    }
    const id = f.id || randomUUID();
    this.findings.push({ ...f, id, remediationState: f.remediationState ?? "open" });
    return id;
  }

  async setRemediationState(orgId: string, findingId: string, state: RemediationState): Promise<void> {
    const f = this.findings.find((x) => x.id === findingId && x.orgId === orgId);
    if (!f) throw new StoreInvariantError("finding not found in this org");
    f.remediationState = state;
  }

  async appendAudit(e: AuditRecord): Promise<void> {
    assertLedgerRecord(e);
    // Mirror the DB composite FK (run_id, org_id): an event that references a run
    // must reference one that exists in the SAME org — a tenant cannot attach audit
    // to another org's run (or a non-existent one).
    if (e.runId != null) {
      const r = this.runs.get(e.runId);
      if (!r || r.orgId !== e.orgId) {
        throw new StoreInvariantError(`audit runId ${e.runId} is not a run in org ${e.orgId}`);
      }
    }
    const prev = this.head.get(e.orgId);
    const prevSeq = prev?.seq ?? 0;
    if (e.seq <= prevSeq) {
      throw new StoreInvariantError(`audit seq must strictly increase per org (got ${e.seq}, last ${prevSeq})`);
    }
    // links must be contiguous: a batch sealed onto the head must reference it.
    const expectedPrevHash = prev?.thisHash ?? null;
    if (e.prevHash !== expectedPrevHash) {
      throw new StoreInvariantError(`audit prev_hash does not continue the org chain at seq ${e.seq}`);
    }
    this.head.set(e.orgId, { seq: e.seq, thisHash: e.thisHash });
    this.audit.push({ ...e });
  }

  async auditHead(orgId: string): Promise<ChainHead | null> {
    return this.head.get(orgId) ?? null;
  }

  async saveCorpusEntry(c: CorpusRecord): Promise<string> {
    const id = c.id || randomUUID();
    this.corpus.push({ ...c, id });
    return id;
  }

  async findingsForRun(orgId: string, runId: string): Promise<FindingRecord[]> {
    return this.findings.filter((f) => f.orgId === orgId && f.runId === runId).map((f) => ({ ...f }));
  }

  async corpusForOrg(orgId: string): Promise<CorpusRecord[]> {
    return this.corpus.filter((c) => c.orgId === orgId).map((c) => ({ ...c }));
  }

  async listRuns(orgId: string): Promise<RunRecord[]> {
    return [...this.runs.values()].filter((r) => r.orgId === orgId).map((r) => ({ ...r }));
  }

  async listFindings(orgId: string): Promise<FindingRecord[]> {
    return this.findings.filter((f) => f.orgId === orgId).map((f) => ({ ...f }));
  }

  async listAudit(orgId: string): Promise<AuditRecord[]> {
    return this.audit.filter((a) => a.orgId === orgId).map((a) => ({ ...a })).sort((x, y) => x.seq - y.seq);
  }

  // ---- P1-05b app profiles (0018) ----
  async upsertAppProfile(p: AppProfileDeclaration): Promise<void> {
    if (!p || typeof p.orgId !== "string" || !p.orgId || typeof p.applicationId !== "string" || !p.applicationId) {
      throw new StoreInvariantError("app profile needs orgId and applicationId");
    }
    if (this.knownApps && !this.knownApps.get(p.orgId)?.has(p.applicationId)) {
      throw new StoreInvariantError("app profile: no such application in this org");
    }
    const stack = normaliseTags(p.stack, "stack"), surfaces = normaliseTags(p.surfaces, "surfaces");
    const k = `${p.orgId}/${p.applicationId}`, cur = this.profiles.get(k);
    this.profiles.set(k, {
      orgId: p.orgId, applicationId: p.applicationId, stack, surfaces, learnedSurfaces: cur?.learnedSurfaces ?? [],
      lastScoredTechniqueSetVersion: cur?.lastScoredTechniqueSetVersion ?? null, skip: cur?.skip ?? null,
      updatedAt: this.now().toISOString(),
    });
  }

  async mergeAppProfile(p: AppProfileDeclaration): Promise<void> {
    if (!p || typeof p.orgId !== "string" || !p.orgId || typeof p.applicationId !== "string" || !p.applicationId) {
      throw new StoreInvariantError("app profile needs orgId and applicationId");
    }
    const k = `${p.orgId}/${p.applicationId}`, cur = this.profiles.get(k);
    const union = (a: string[], b: unknown, what: string) => [...new Set([...a, ...normaliseTags(b, what)])].sort().slice(0, 64);
    await this.upsertAppProfile({ orgId: p.orgId, applicationId: p.applicationId,
      stack: union(cur?.stack ?? [], p.stack, "stack"), surfaces: union(cur?.surfaces ?? [], p.surfaces, "surfaces") });
  }

  async setLearnedSurfaces(orgId: string, applicationId: string, surfaces: string[]): Promise<void> {
    const learned = normaliseTags(surfaces, "surfaces");
    const k = `${orgId}/${applicationId}`;
    if (!this.profiles.has(k)) await this.upsertAppProfile({ orgId, applicationId, stack: [], surfaces: [] });
    const p = this.profiles.get(k)!;
    p.learnedSurfaces = learned; p.updatedAt = this.now().toISOString();
  }

  async listAppProfiles(orgId: string): Promise<AppProfileRecord[]> {
    return [...this.profiles.values()].filter((p) => p.orgId === orgId)
      .sort((a, b) => (a.applicationId < b.applicationId ? -1 : a.applicationId > b.applicationId ? 1 : 0))
      .map((p) => structuredClone(p));
  }

  async listAppProfileOrgs(): Promise<string[]> {
    return [...new Set([...this.profiles.values()].map((p) => p.orgId))].sort();
  }

  async markTechniqueScored(orgId: string, applicationId: string, version: string): Promise<boolean> {
    assertTechniqueSetVersion(version);
    const p = this.profiles.get(`${orgId}/${applicationId}`);
    if (!p || p.orgId !== orgId || p.lastScoredTechniqueSetVersion === version) return false;
    p.lastScoredTechniqueSetVersion = version; p.skip = null; p.updatedAt = this.now().toISOString();
    return true;
  }

  async recordTechniqueSkip(orgId: string, applicationId: string, version: string, reason: TechniqueSkipReason): Promise<void> {
    assertTechniqueSetVersion(version);
    if (reason !== "no_live_grant") throw new StoreInvariantError("bad skip reason");
    const p = this.profiles.get(`${orgId}/${applicationId}`);
    if (!p || p.orgId !== orgId) return;
    const at = this.now().toISOString();
    p.skip = { techniqueSetVersion: version, reason, at }; p.updatedAt = at;
  }

  // test/inspection helpers (not part of the port)
  auditFor(orgId: string): AuditRecord[] { return this.audit.filter((a) => a.orgId === orgId); }
}
