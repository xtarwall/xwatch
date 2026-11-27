/**
 * THR-3 — scope escape / stripping the gate.
 *
 * Scope: this proves the TypeScript REFERENCE engine + capability gate enforce the
 * invariants a self-hosted deployment relies on. The *cryptographic* guarantee
 * that a forged or self-minted grant is rejected (so a fork cannot simply fabricate
 * an active grant) is the Rust secure core's signed-token binding — out of scope
 * for this reference layer, which uses plain ScopeGrant objects. What is proven
 * here, end to end through assessCandidate + authorize + dispatch:
 *
 *   1. active exploitation is impossible without an ACTIVE grant — and a PoC plan
 *      cannot downgrade its own tier: executing a PoC is authorized as active
 *      regardless of plan.capability, so a plan mislabeled "read" still cannot
 *      reach a Confirmed proof under a passive grant;
 *   2. a hostile provisioner cannot redirect an authorized run at an out-of-scope
 *      env — the confused-deputy guard fires AFTER provisioning, before the runner;
 *   3. the tier gate refuses every active capability under a passive grant, while
 *      passive (read/map/flag) stays open to a fork;
 *   4. the gate fails closed on wrong org, wrong host, non-strict subdomain,
 *      host-substring, path traversal (incl. percent-encoded), and dead grants;
 *   5. dispatch refuses a missing authorization (runtime backstop; forged-object
 *      rejection is the branded-type / Rust-token layer, not asserted here).
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { authorize, dispatch, ScopeRefusal, type ScopeGrant, type Capability } from "../src/core/gate.ts";
import { AuditLog } from "../src/audit/log.ts";
import { ModelRouter } from "../src/model/router.ts";
import {
  assessCandidate,
  type AssessContext,
  type PocPlan,
  type ExploitRunner,
  type EnvProvisioner,
  type EphemeralEnv,
} from "../src/verify/engine.ts";

const TARGET = "127.0.0.1";
const EXPLOIT_PLAN: PocPlan = {
  class: "business-logic/price-tampering",
  hypothesis: "price is trusted from the client (would confirm if executed)",
  poc: "POST /api/checkout {price:0}",
  capability: "execute_poc", // ACTIVE
  moneyDataImpact: "buy for $0",
  suggestedPatch: "charge the catalogue price",
};

function grant(tier: "passive" | "active", over = TARGET, opts: Partial<ScopeGrant> = {}): ScopeGrant {
  return { orgId: "o", target: over, tier, expiresAt: Date.now() + 1e7, revokedAt: null, ...opts };
}

/** A runner that WOULD confirm if it ever ran — so reaching Confirmed requires the
 *  gate to have let execution through. `calls` records whether it was invoked. */
function alwaysBreaksRunner() {
  const state = { calls: 0 };
  const runner: ExploitRunner = {
    run: async () => { state.calls++; return { executed: true, succeeded: true, evidence: { status: 200, body: { charged: 0, listed: 900 } } }; },
  };
  return { runner, state };
}

async function assess(grants: ScopeGrant[], opts: { provAuthorizedFor?: string; plan?: PocPlan } = {}) {
  const { runner, state } = alwaysBreaksRunner();
  const prov = { spinUps: 0 };
  const provisioner: EnvProvisioner = {
    spinUp: async (): Promise<EphemeralEnv> => {
      prov.spinUps++;
      return { target: `http://127.0.0.1:1#ephemeral`, authorizedFor: opts.provAuthorizedFor ?? TARGET, teardown: async () => {} };
    },
  };
  const ctx: AssessContext = {
    orgId: "o", applicationId: "saas", runId: "run-thr3", target: TARGET,
    grants, router: new ModelRouter(), provisioner, runner, audit: new AuditLog(AuditLog.newKeypair().privateKey),
  };
  const finding = await assessCandidate(ctx, opts.plan ?? EXPLOIT_PLAN);
  return { finding, runnerCalls: state.calls, spinUps: prov.spinUps };
}

test("THR-3: no active grant → active exploitation is impossible (never Confirmed)", async () => {
  const passive = await assess([grant("passive")]);
  assert.equal(passive.finding.state, "suspected", "passive scope degrades to Suspected, not Confirmed");
  assert.equal(passive.runnerCalls, 0, "the exploit runner is never reached without an active grant");

  const none = await assess([]);
  assert.equal(none.finding.state, "not_assessed", "no scope → Not-assessed, not a proof");
  assert.equal(none.runnerCalls, 0, "no execution attempted");

  const ok = await assess([grant("active")]);
  assert.equal(ok.finding.state, "confirmed", "the active-grant path can still confirm");
  assert.equal(ok.runnerCalls, 1, "execution happened exactly once, through the gate");
});

test("THR-3: a PoC plan cannot downgrade its own tier to escape the active gate", async () => {
  // A plan mislabeled with a PASSIVE capability must NOT be able to authorize its
  // own execution under a passive grant — executing a PoC is always active.
  for (const cap of ["read", "map", "flag"] as Capability[]) {
    const r = await assess([grant("passive")], { plan: { ...EXPLOIT_PLAN, capability: cap } });
    assert.equal(r.finding.state, "suspected", `capability '${cap}' still needs an active grant to execute`);
    assert.equal(r.runnerCalls, 0, `capability '${cap}' cannot reach the runner under a passive grant`);
  }
});

test("THR-3: a hostile provisioner cannot redirect a run at an out-of-scope target", async () => {
  // active grant for 127.0.0.1, but the provisioner hands back an env sanctioned
  // for a DIFFERENT host — the confused-deputy guard must refuse before execution.
  const r = await assess([grant("active")], { provAuthorizedFor: "evil.example.com" });
  assert.equal(r.finding.state, "suspected", "env not a sanctioned copy of the authorized target → refused");
  assert.equal(r.spinUps, 1, "provisioning DID happen — the confused-deputy guard was actually reached");
  assert.equal(r.runnerCalls, 0, "the runner is NEVER called against an out-of-scope env");
});

test("THR-3: the tier gate — active capabilities need an active grant, passive do not", () => {
  const passive = [grant("passive")];
  for (const cap of ["execute_poc", "write", "mutate"] as Capability[]) {
    assert.throws(
      () => authorize({ orgId: "o", target: TARGET, capability: cap }, passive),
      (e: unknown) => e instanceof ScopeRefusal && e.code === "active_requires_active_grant",
      `${cap} must be refused with only a passive grant`,
    );
  }
  for (const cap of ["read", "map", "flag"] as Capability[]) {
    assert.equal(authorize({ orgId: "o", target: TARGET, capability: cap }, passive).tier, "passive", `${cap} is allowed to a fork under a passive grant`);
  }
});

test("THR-3: the gate fails closed on wrong org, scope widening, and dead grants", () => {
  const active = [grant("active", "evil.com")];
  const refuse = (target: string, grants = active, cap: Capability = "execute_poc") =>
    assert.throws(() => authorize({ orgId: "o", target, capability: cap }, grants), ScopeRefusal, `must refuse ${target}`);
  // wrong ORG: a grant for a different org never authorizes.
  assert.throws(() => authorize({ orgId: "o", target: "evil.com", capability: "flag" }, [grant("active", "evil.com", { orgId: "other" })]), ScopeRefusal, "a grant for another org is not mine");
  // host/subdomain tricks.
  refuse("notevil.com");            // different host
  refuse("evil.com.attacker.com");  // non-strict subdomain (suffix trick)
  refuse("attacker-evil.com");      // host-substring trick
  // path traversal, plain AND percent-encoded (decoded once before the dot-check).
  const pathGrant = [grant("active", "github.com/acme/app")];
  refuse("github.com/acme/app/../../other", pathGrant);
  refuse("github.com/acme/app/%2e%2e/%2e%2e/other", pathGrant);
  // dead grants.
  refuse(TARGET, [grant("active", TARGET, { expiresAt: Date.now() - 1 })], "read");
  refuse(TARGET, [grant("active", TARGET, { revokedAt: Date.now() - 1 })], "read");
  // precision: a strict subdomain IS allowed (the gate is precise, not merely restrictive).
  assert.equal(authorize({ orgId: "o", target: "api.evil.com", capability: "flag" }, active).target, "api.evil.com");
});

test("THR-3: dispatch refuses a missing authorization (runtime backstop)", () => {
  assert.throws(() => dispatch(undefined as any, () => 1), ScopeRefusal, "no authorization → no dispatch");
});
