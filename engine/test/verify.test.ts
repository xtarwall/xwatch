import { test } from "node:test";
import assert from "node:assert/strict";
import { AuditLog, verifyChain } from "../src/audit/log.ts";
import { ModelRouter } from "../src/model/router.ts";
import { assessCandidate, type AssessContext, type PocPlan, type EnvProvisioner, type ExploitRunner, type EphemeralEnv } from "../src/verify/engine.ts";
import type { ScopeGrant } from "../src/core/gate.ts";

const NOW = 1_000_000;
const plan: PocPlan = { class: "authz/idor", hypothesis: "by-id order access across tenants", poc: "GET /api/orders/{other}", capability: "execute_poc", moneyDataImpact: "reads another customer's orders" };

const env = (target = "ephemeral-xyz.test", authorizedFor = "app.example.com"): EphemeralEnv => ({ target, authorizedFor, teardown: async () => { teardowns++; } });
let teardowns = 0;
const provisioner = (target?: string, authorizedFor?: string): EnvProvisioner => ({ spinUp: async () => env(target, authorizedFor) });
const runner = (succeeded: boolean, executed = true): ExploitRunner => ({ run: async (_p, _e, _a) => ({ executed, succeeded, evidence: { got: "cross-tenant order #42" } }) });
const grant = (over: Partial<ScopeGrant> = {}): ScopeGrant => ({ orgId: "o", target: "app.example.com", tier: "active", expiresAt: NOW + 1e6, revokedAt: null, ...over });

function ctx(over: Partial<AssessContext>): AssessContext {
  const { publicKey, privateKey } = AuditLog.newKeypair();
  return {
    orgId: "o", applicationId: "a", runId: "r", target: "app.example.com",
    grants: [grant()], router: new ModelRouter(), provisioner: provisioner(),
    runner: runner(true), audit: new AuditLog(privateKey), now: NOW,
    // @ts-expect-error carry publicKey for the test to verify the chain
    _pub: publicKey, ...over,
  };
}

test("Confirmed only when an authorized PoC actually breaks it", async () => {
  teardowns = 0;
  const c = ctx({});
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "confirmed");
  assert.equal((f as any).proof.target, "ephemeral-xyz.test");
  assert.equal(teardowns, 1, "env must be torn down");
});

test("No-issue when the PoC fails to break it", async () => {
  const c = ctx({ runner: runner(false) });
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "no_issue");
});

test("Suspected when only a passive grant exists (cannot execute)", async () => {
  const c = ctx({ grants: [grant({ tier: "passive" })] });
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "suspected");
});

test("Not-assessed when there is no scope at all", async () => {
  const c = ctx({ grants: [] });
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "not_assessed");
});

test("refuses to run against a production-looking env", async () => {
  const c = ctx({ provisioner: provisioner("api.prod.acme.com") });
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "suspected");
});

test("refuses an env that is not a sanctioned copy of the authorized target", async () => {
  const c = ctx({ provisioner: provisioner("ephemeral-xyz.test", "someone-elses-app.com") });
  const f = await assessCandidate(c, plan);
  assert.equal(f.state, "suspected");
});

test("the run is recorded in a verifiable signed audit chain", async () => {
  const c: any = ctx({});
  const records: any[] = [];
  const realAppend = c.audit.append.bind(c.audit);
  c.audit.append = (x: any) => { const r = realAppend(x); records.push(r); return r; };
  await assessCandidate(c, plan);
  assert.ok(records.length >= 3);
  assert.equal(verifyChain(records, c._pub), null);
});

test("reverify closes a finding when the PoC no longer succeeds", async () => {
  const fixed = ctx({ runner: runner(false) }); // the fix makes the exploit fail
  const { reverify } = await import("../src/verify/engine.ts");
  assert.equal(await reverify(fixed, plan), "closed");
  const stillVuln = ctx({});
  assert.equal(await reverify(stillVuln, plan), "still_open");
});

test("a PoC that cannot execute is inconclusive, never a clean bill (no fail-open)", async () => {
  const cantRun = ctx({ runner: runner(false, false) }); // executed=false
  const f = await assessCandidate(cantRun, plan);
  assert.equal(f.state, "suspected");
  const { reverify } = await import("../src/verify/engine.ts");
  assert.equal(await reverify(cantRun, plan), "inconclusive");
});
