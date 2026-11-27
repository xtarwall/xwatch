/**
 * The verification engine — the IP.
 *
 * Takes a candidate weakness and drives it through the one pipeline that earns a
 * Confirmed finding:
 *
 *   hypothesis (routed model)
 *     → authorize (capability gate: execution is an ACTIVE capability)
 *       → ephemeral stateful env (never production)
 *         → EXECUTE the PoC
 *           → capture proof → deterministic artifact
 *             → four-state finding   (Confirmed ONLY if the PoC actually broke it)
 *
 * Every step is recorded in the signed audit log. The outcome is governed by two
 * independent facts: was execution authorized (an active scope grant), and did the
 * PoC actually succeed. "No exploit, no alert" falls out of the structure: without
 * an authorized, successful, proof-producing execution there is no Confirmed.
 */
import { createHash } from "node:crypto";
import { canonical, AuditLog } from "../audit/log.ts";
import {
  authorize, dispatch, ScopeRefusal,
  type Authorization, type Capability, type ScopeGrant,
} from "../core/gate.ts";
import { ModelRouter } from "../model/router.ts";
import {
  confirmWithProof, suspected, noIssue, notAssessed,
  type Finding, type FindingBase, type ProofArtifact,
} from "../findings/state.ts";

export interface EphemeralEnv {
  /** the ephemeral target to attack — a seeded, authed copy, never production. */
  readonly target: string;
  /**
   * The SCOPED target this env is a sanctioned ephemeral copy of. The engine
   * refuses to attack an env unless this equals the authorized target — so a
   * buggy or hostile provisioner cannot redirect an authorized run at an
   * out-of-scope host (the confused-deputy / gate-vs-action-target mismatch).
   */
  readonly authorizedFor: string;
  teardown(): Promise<void>;
}
export interface EnvProvisioner {
  spinUp(applicationId: string): Promise<EphemeralEnv>;
}

export interface PocPlan {
  class: string;            // CWE / business-logic class
  hypothesis: string;
  poc: string;              // the executable steps
  capability: Capability;   // execution is 'execute_poc' (active)
  moneyDataImpact?: string;
  suggestedPatch?: string;
}
export interface PocOutcome {
  /** did the PoC actually run against the target (reach it, get a response)? A
   *  runner that could not execute — env down, auth/precondition failed — returns
   *  false, so a mere failure-to-run is NEVER read as "the control held". */
  executed: boolean;
  succeeded: boolean;       // given it executed, did we actually break it?
  evidence: Record<string, unknown>;
}
export interface ExploitRunner {
  /** `auth` is the capability that permits this execution; a runner must only
   *  touch `env.target` and may assert the authorization it was handed. */
  run(plan: PocPlan, env: EphemeralEnv, auth: Authorization): Promise<PocOutcome>;
}

export interface AssessContext {
  orgId: string;
  applicationId: string;
  runId: string;
  target: string;
  grants: ScopeGrant[];
  router: ModelRouter;
  provisioner: EnvProvisioner;
  runner: ExploitRunner;
  audit: AuditLog;
  now?: number;
}

/** sha256 over the canonical (poc + evidence); identity + tamper check. */
export function proofDigest(poc: string, evidence: Record<string, unknown>): string {
  return createHash("sha256").update(poc).update(canonical(evidence)).digest("hex");
}
function verifyDigest(p: ProofArtifact): boolean {
  return p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>);
}

/**
 * Assess one candidate and return its four-state finding. `plan` would normally
 * be produced by the routed model from the candidate; it is passed in so the
 * caller can supply either a model-authored plan or a deterministic one.
 */
export async function assessCandidate(ctx: AssessContext, plan: PocPlan): Promise<Finding> {
  const base: FindingBase = {
    orgId: ctx.orgId,
    runId: ctx.runId,
    applicationId: ctx.applicationId,
    hypothesis: plan.hypothesis,
    class: plan.class,
    moneyDataImpact: plan.moneyDataImpact,
    suggestedPatch: plan.suggestedPatch,
  };
  const now = ctx.now ?? Date.now();

  // 1. hypothesis via the routed model (mock by default → zero spend).
  const m = await ctx.router.run({ task: "hard", prompt: `Assess: ${plan.hypothesis}` });
  ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "hypothesis", payload: { class: plan.class, adapter: m.adapter, costCents: m.costCents } });

  // 2. authorize execution. Execution is active; without an active grant we can
  //    reason but not prove → the finding stays Suspected (we never guess Confirmed).
  let auth;
  try {
    // Executing a PoC against the target is ALWAYS active, so the execution gate
    // is authorized with a hardcoded active capability — never `plan.capability`.
    // Otherwise a plan mislabeled `read`/`map`/`flag` could authorize its own
    // execution under a passive grant and reach a Confirmed proof (tier downgrade).
    const EXECUTE: Capability = "execute_poc";
    auth = authorize({ orgId: ctx.orgId, target: ctx.target, capability: EXECUTE }, ctx.grants, now);
  } catch (e) {
    if (e instanceof ScopeRefusal) {
      ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "refused", payload: { code: e.code } });
      // if we hold at least passive scope, this is a reasoned Suspected; if no
      // scope at all, it is honestly Not-assessed.
      const hasAnyScope = ctx.grants.some((g) => g.orgId === ctx.orgId && !g.revokedAt && g.expiresAt > now);
      return hasAnyScope
        ? suspected(base, `needs an active scope grant to execute the PoC (${e.code})`)
        : notAssessed({ orgId: ctx.orgId, runId: ctx.runId, applicationId: ctx.applicationId }, `no scope grant (${e.code})`);
    }
    throw e;
  }
  ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "authorized", payload: { tier: auth.tier } });

  // 3. ephemeral stateful env — never production (SEC / threat T5).
  const env = await ctx.provisioner.spinUp(ctx.applicationId);
  try {
    if (/prod/i.test(env.target)) {
      ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "aborted", payload: { reason: "production-target" } });
      return suspected(base, "refused to execute against a production-looking environment");
    }
    // Bind the env to the authorization: it must be a sanctioned copy of exactly
    // the target we authorized. Otherwise refuse (confused-deputy guard).
    if (env.authorizedFor !== auth.target) {
      ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "aborted", payload: { reason: "env-scope-mismatch", authorizedFor: env.authorizedFor, authTarget: auth.target } });
      return suspected(base, "ephemeral env is not a sanctioned copy of the authorized target");
    }
    // 4. execute the PoC — only reachable through dispatch(auth, …).
    const outcome = await dispatch(auth, () => ctx.runner.run(plan, env, auth));
    ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "executed", payload: { executed: outcome.executed, succeeded: outcome.succeeded } });

    // Positive-evidence rule (no fail-open): a 'control held' verdict requires
    // that the PoC actually executed. A failure to run is inconclusive, never a
    // clean bill of health.
    if (!outcome.executed) {
      return suspected(base, `the PoC could not be executed against ${env.target} (env/auth/precondition); result is inconclusive`);
    }
    if (!outcome.succeeded) {
      return noIssue(base, `executed PoC against ${env.target}; the control held`);
    }
    // 5. capture proof → deterministic artifact → Confirmed (the only path).
    const proof: ProofArtifact = {
      poc: plan.poc,
      evidence: outcome.evidence,
      digest: proofDigest(plan.poc, outcome.evidence),
      target: env.target,
      capturedAt: new Date(now).toISOString(),
    };
    const finding = confirmWithProof(base, proof, verifyDigest);
    ctx.audit.append({ orgId: ctx.orgId, runId: ctx.runId, action: "confirmed", payload: { class: plan.class, digest: proof.digest } });
    return finding;
  } finally {
    await env.teardown();
  }
}

export type RemediationResult = "closed" | "still_open" | "inconclusive";

/**
 * Remediation-verify: re-run the same PoC after a claimed fix. ONLY
 * a re-run where the exploit now FAILS closes the finding — the same discipline
 * as confirmation, in reverse. A still-successful PoC keeps it open; anything we
 * cannot execute is inconclusive (never silently "closed").
 */
export async function reverify(ctx: AssessContext, plan: PocPlan): Promise<RemediationResult> {
  const f = await assessCandidate(ctx, plan);
  if (f.state === "no_issue") return "closed";       // control now holds — fixed.
  if (f.state === "confirmed") return "still_open";  // still exploitable.
  return "inconclusive";                              // suspected / not-assessed.
}
