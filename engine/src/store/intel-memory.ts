/**
 * In-memory IntelPort (P3-03): tests, local runs and the offline replay harness.
 * Same semantics as the Postgres adapter: upsert facts by (kind, key) keeping the
 * first-seen time, upsert areas by candidate id, append checks; org-scoped.
 */
import type { AppFact, AreaRecord, CheckRecord, IntelProfile } from "../intel/profile.ts";
import { validateSave, type IntelPort, type IntelSave } from "./intel-port.ts";

const k = (...p: string[]) => JSON.stringify(p);
const clone = <T>(x: T): T => structuredClone(x);

export class MemoryIntelStore implements IntelPort {
  private facts = new Map<string, AppFact>();
  private areas = new Map<string, AreaRecord>();
  private checks: CheckRecord[] = [];

  async load(orgId: string, applicationId: string): Promise<IntelProfile> {
    const mine = (r: { orgId: string; applicationId: string }) => r.orgId === orgId && r.applicationId === applicationId;
    return {
      orgId, applicationId,
      facts: [...this.facts.values()].filter(mine).map(clone).sort((a, b) => (a.kind + a.key).localeCompare(b.kind + b.key)),
      areas: [...this.areas.values()].filter(mine).map(clone).sort((a, b) => a.candidateId.localeCompare(b.candidateId)),
      checks: this.checks.filter(mine).map(clone).sort((a, b) => b.at.localeCompare(a.at)),
    };
  }

  async save(s: IntelSave): Promise<void> {
    validateSave(s); // throws before anything is written: all-or-nothing
    for (const f of s.facts) {
      const key = k(f.orgId, f.applicationId, f.kind, f.key);
      const prev = this.facts.get(key);
      this.facts.set(key, prev
        ? { ...prev, value: f.value, lastSeenAt: f.lastSeenAt > prev.lastSeenAt ? f.lastSeenAt : prev.lastSeenAt }
        : clone(f));
    }
    for (const a of s.areas) this.areas.set(k(a.orgId, a.applicationId, a.candidateId), clone(a));
    this.checks.push(...s.checks.map(clone));
  }

  async listForOrg(orgId: string): Promise<IntelProfile[]> {
    const apps = new Set<string>();
    for (const r of [...this.facts.values(), ...this.areas.values(), ...this.checks]) if (r.orgId === orgId) apps.add(r.applicationId);
    return Promise.all([...apps].sort().map((a) => this.load(orgId, a)));
  }

  async forgetApplication(orgId: string, applicationId: string): Promise<number> {
    const hit = (r: { orgId: string; applicationId: string }) => r.orgId === orgId && r.applicationId === applicationId;
    let n = 0;
    for (const [key, f] of this.facts) if (hit(f)) { this.facts.delete(key); n++; }
    for (const [key, a] of this.areas) if (hit(a)) { this.areas.delete(key); n++; }
    const before = this.checks.length;
    this.checks = this.checks.filter((c) => !hit(c));
    return n + before - this.checks.length;
  }

  /** Retention for the memory adapter (Postgres: dh_intel_prune in 0011, same cut). */
  async pruneBefore(orgId: string, cutoff: string): Promise<{ facts: number; areas: number; checks: number }> {
    const out = { facts: 0, areas: 0, checks: 0 };
    for (const [key, f] of this.facts) if (f.orgId === orgId && f.lastSeenAt < cutoff) { this.facts.delete(key); out.facts++; }
    for (const [key, a] of this.areas) if (a.orgId === orgId && a.lastCheckedAt < cutoff) { this.areas.delete(key); out.areas++; }
    const before = this.checks.length;
    this.checks = this.checks.filter((c) => !(c.orgId === orgId && c.at < cutoff));
    out.checks = before - this.checks.length;
    return out;
  }
}
