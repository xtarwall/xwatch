/**
 * P1-05c: the app profile writer. After a successful TRUSTED scan (local Watch; a default-branch scan), IntelSession
 * .commit saves what the run learned through its IntelPort; this decorator wraps that port so the same save also
 * REPLACES the app's LEARNED surfaces (app_profile.learned_surfaces, 0020) and the technique feed has data to match.
 *
 * Trust (security follow-up): a PR head (fork or not) is an untrusted ref: its code can make the scan "learn" any
 * surface. So the hosted PR path never wraps its port with this writer (github/hosted.ts learnsFromEvent), and the
 * learned list is kept APART from the operator-declared one and replaced (not unioned) on each trusted scan.
 * What it writes: only FIXED-VOCABULARY surface tags derived from the app's whole stored auth / sensitivity facts
 * (the port's load after the save, so a scan that observed nothing new does not wipe the list). INVARIANT: wrap only
 * a port whose stored facts ALL come from trusted scans (Watch's own in-memory store does); a store PR scans also
 * write to (the hosted PostgresIntelStore) needs its own port before a default-branch handler may use this writer. Never a route, URL,
 * target, key or any customer string. The learned stack is NOT copied: listAppProfiles folds app_intel_fact kind
 * 'stack' in (0018). A profile write failure never fails the scan.
 */
import type { IntelPort, IntelSave } from "../store/intel-port.ts";
import type { AppFact } from "../intel/profile.ts";
import type { StoragePort } from "../store/port.ts";

/** learned fact (kind:value) → declared surface tag. Anything not listed is dropped. */
export const SURFACE_VOCAB: Readonly<Record<string, string>> = Object.freeze({
  "sensitivity:money": "payments",
  "sensitivity:personal_data": "personal-data",
  "sensitivity:credentials": "credentials",
  "sensitivity:admin": "admin-panel",
  "sensitivity:content": "user-content",
  "auth:api_key": "api-keys",
  "auth:signature": "webhooks",
  "auth:session": "session-auth",
  "auth:admin": "admin-panel",
  "auth:none": "public-endpoints",
});

export function surfacesFromFacts(facts: AppFact[]): string[] {
  const out = new Set<string>();
  for (const f of facts) { const t = SURFACE_VOCAB[`${f.kind}:${f.value}`]; if (t) out.add(t); }
  return [...out].sort();
}

export type ProfileSink = Pick<StoragePort, "setLearnedSurfaces">;

/** wrap an IntelPort: every successful save also replaces the app's learned surfaces (trusted scans only). */
export function withProfileWriter(port: IntelPort, profiles: ProfileSink, log: (l: string) => void = () => {}): IntelPort {
  return {
    load: (o, a) => port.load(o, a),
    listForOrg: (o) => port.listForOrg(o),
    forgetApplication: (o, a) => port.forgetApplication(o, a),
    save: async (s: IntelSave) => {
      await port.save(s); // the scan's own save first: a failure here is the scan's, unchanged
      if (!profiles.setLearnedSurfaces) return;
      try {
        const all = (await port.load(s.orgId, s.applicationId)).facts;
        await profiles.setLearnedSurfaces(s.orgId, s.applicationId, surfacesFromFacts(all.length ? all : s.facts));
      } catch (e) {
        log(`app profile write skipped (${(e instanceof Error ? e.message : String(e)).slice(0, 120)})`);
      }
    },
  };
}
