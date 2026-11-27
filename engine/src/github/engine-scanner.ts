/**
 * Engine-backed Scanner — the REAL verification engine behind the
 * hosted webhook path, not a mock.
 *
 * scan-on-change / handlePullRequest take a `Scanner` (assess a candidate → a
 * four-state Finding). In tests that is a fake. In production it is THIS: a
 * closure over the real `assessCandidate` pipeline (authorize → ephemeral env →
 * execute PoC → capture proof → four-state finding), plus optional persistence
 * so every hosted assessment lands in the store under one org audit chain.
 *
 * A watched candidate carries, beyond its id + watched paths, the plan to test
 * and how to provision + exploit its target. The scanner closes over the org,
 * the scope grants, the model router and the signing key — everything a single
 * assessment needs that is the same across candidates.
 */
import { randomUUID, type KeyObject } from "node:crypto";
import { assessCandidate, type EnvProvisioner, type ExploitRunner, type PocPlan } from "../verify/engine.ts";
import { AuditLog } from "../audit/log.ts";
import { ModelRouter, meterRun, type RunCost } from "../model/router.ts";
import type { ScopeGrant } from "../core/gate.ts";
import type { WatchedCandidate } from "../triggers/change-impact.ts";
import { notAssessed, type Finding } from "../findings/state.ts";
import type { Scanner, AssessContext } from "./scan-on-change.ts";
import type { StoragePort } from "../store/port.ts";
import { recordAssessment } from "../store/persist.ts";

/** A watched candidate plus everything the engine needs to actually assess it. */
export interface EngineCandidate extends WatchedCandidate {
  plan: PocPlan;
  provisioner: EnvProvisioner;
  runner: ExploitRunner;
}

export interface EngineScannerDeps {
  orgId: string;
  applicationId: string;
  /** the scope target (host) the grants authorize; the egress guard + gate check it. */
  target: string;
  grants: ScopeGrant[];
  signingKey: KeyObject;
  router?: ModelRouter;
  /** when set, every assessment is persisted (run + finding + sealed audit + corpus). */
  store?: StoragePort;
  now?: () => number;
  /** N3: told the metered cost of every run (also when nothing is persisted). */
  onRunCost?: (runId: string, cost: RunCost) => void;
}

/** N3: the run-row fields for a metered cost. */
export function costFields(cost: RunCost): { costCents: number; metered: true; costProvider: string } {
  return { costCents: cost.costCents, metered: true, costProvider: cost.provider };
}

function isEngineCandidate(c: WatchedCandidate): c is EngineCandidate {
  const e = c as EngineCandidate;
  return !!e.plan && !!e.provisioner && !!e.runner;
}

export function createEngineScanner(deps: EngineScannerDeps): Scanner {
  const router = deps.router ?? new ModelRouter();
  return {
    async assess(candidate: WatchedCandidate, ctx?: AssessContext): Promise<Finding> {
      if (!isEngineCandidate(candidate)) {
        throw new Error(`engine scanner: candidate "${candidate.id}" is missing plan/provisioner/runner`);
      }
      // a real uuid: `assessment_run.id` is `uuid` in the schema (the RLS core is
      // uuid-native), so a readable prefix would be rejected by a live Postgres.
      // the human-readable candidate id is kept in the audit chain instead.
      const runId = randomUUID();
      const audit = new AuditLog(deps.signingKey);
      // triggerReceivedAt (P1-06): lets measureSlos compute received → verdict freshness
      // from the stored ledger without a schema change. Only a valid ISO time is kept.
      const rec = ctx?.receivedAt && !Number.isNaN(Date.parse(ctx.receivedAt)) ? new Date(ctx.receivedAt).toISOString() : undefined;
      audit.append({ orgId: deps.orgId, runId, action: "candidate.selected", payload: rec ? { candidateId: candidate.id, triggerReceivedAt: rec } : { candidateId: candidate.id } });
      // N3: one run = one meter scope. Every router call made inside (the shared router, or any router the
      // verify engine builds) is charged to THIS run, so concurrent scans on one router never mix.
      const startedAt = new Date().toISOString();
      const metered = await meterRun(() => assessCandidate(
          {
            orgId: deps.orgId, applicationId: deps.applicationId, runId,
            target: deps.target, grants: deps.grants, router,
            provisioner: candidate.provisioner, runner: candidate.runner, audit,
            now: deps.now?.(),
          },
          candidate.plan,
        ));
      try { deps.onRunCost?.(runId, metered.cost); } catch { /* an observer never breaks a scan */ }
      if (!metered.ok) {
        const e = metered.error;
        // never throw out of a scan: an env/infra failure is "not assessed", which
        // the delivery layer leaves alone (no false "fixed"). N3: the run row is kept
        // as `failed` WITH what was spent so far (a crashed run still cost money).
        if (deps.store) {
          try {
            await deps.store.createRun({
              id: runId, orgId: deps.orgId, applicationId: deps.applicationId, trigger: "change",
              status: "failed", startedAt, finishedAt: new Date().toISOString(), ...costFields(metered.cost),
            });
          } catch { /* best effort: the scan result is still delivered */ }
        }
        return notAssessed(
          { orgId: deps.orgId, runId, applicationId: deps.applicationId },
          `assessment failed: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
      const finding: Finding = metered.value;
      if (deps.store) {
        await recordAssessment(deps.store, {
          run: { id: runId, orgId: deps.orgId, applicationId: deps.applicationId, trigger: "change", ...costFields(metered.cost) },
          finding, signingKey: deps.signingKey,
          auditEvents: audit.all().map((r) => ({ runId: r.runId ?? null, action: r.action, payload: r.payload })),
        });
      }
      return finding;
    },
  };
}
