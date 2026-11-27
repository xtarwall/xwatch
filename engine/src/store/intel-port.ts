/**
 * IntelPort (tracker P3-03): durable storage for the per-application intelligence
 * profile (engine/src/intel/profile.ts). Two adapters: `intel-memory.ts` (tests, local
 * runs) and `intel-postgres.ts` (migration 0011, RLS, pruned / exported / erased with
 * the org). Every read and write is scoped to ONE org; nothing crosses tenants.
 */
import {
  assertArea, assertCheck, assertFact, IntelValidationError,
  type AppFact, type AreaRecord, type CheckRecord, type IntelProfile,
} from "../intel/profile.ts";

/** One run's changes for one (org, app): facts and areas are upserted, checks appended. */
export interface IntelSave {
  orgId: string;
  applicationId: string;
  facts: AppFact[];
  areas: AreaRecord[];
  checks: CheckRecord[];
}

export interface IntelPort {
  /** the profile (empty lists when nothing is stored). `checks` most recent first. */
  load(orgId: string, applicationId: string): Promise<IntelProfile>;
  /** all-or-nothing: either every row of the save lands or none does. */
  save(s: IntelSave): Promise<void>;
  /** every profile of the org, every check included (the org export). */
  listForOrg(orgId: string): Promise<IntelProfile[]>;
  /** remove one application's profile; returns rows removed. */
  forgetApplication(orgId: string, applicationId: string): Promise<number>;
}

/** Validate a save before any row is written (both adapters call it). */
export function validateSave(s: IntelSave): void {
  if (!s || typeof s.orgId !== "string" || typeof s.applicationId !== "string" || !s.orgId || !s.applicationId) {
    throw new IntelValidationError("save needs orgId and applicationId");
  }
  const own = (r: { orgId: string; applicationId: string }) => {
    if (r.orgId !== s.orgId || r.applicationId !== s.applicationId) throw new IntelValidationError("a row of another org or application is in this save");
  };
  for (const f of s.facts) { own(f); assertFact(f); }
  for (const a of s.areas) { own(a); assertArea(a); }
  for (const c of s.checks) { own(c); assertCheck(c); }
  if (s.facts.length + s.areas.length + s.checks.length > 20000) throw new IntelValidationError("save too large (max 20000 rows)");
}
