/**
 * Fixture candidates for the MCP tests (not globbed by test/*.test.ts). An in-process
 * fake target: no network, no real system. The runner "succeeds" so an AUTHORISED
 * active run reaches Confirmed through the real engine; a passive run never calls it.
 * Fixture target names avoid the substring that assessCandidate treats as production.
 */
import type { EngineCandidate } from "../src/github/engine-scanner.ts";

export const FIXTURE_TARGET = "fixture.local";
export const runnerCalls = { n: 0 };

const candidates: EngineCandidate[] = [
  {
    id: "orders-idor",
    watches: ["src/api/orders/"],
    plan: {
      class: "CWE-639/IDOR",
      hypothesis: "order by-id lookup is not owner-scoped",
      poc: "GET /api/orders/2002 as alice SECRET-POC-MARKER",
      capability: "execute_poc",
      moneyDataImpact: "read another tenant's order",
      suggestedPatch: "require order.owner === caller",
    },
    provisioner: { spinUp: async () => ({ target: "fixture-copy.local#ephemeral", authorizedFor: FIXTURE_TARGET, teardown: async () => {} }) },
    runner: { run: async () => { runnerCalls.n++; return { executed: true, succeeded: true, evidence: { status: 200, leaked: "EVIDENCE-MARKER" } }; } },
  },
  {
    id: "billing-untouched",
    watches: ["src/billing/"],
    plan: { class: "CWE-284", hypothesis: "billing check", poc: "noop", capability: "execute_poc" },
    provisioner: { spinUp: async () => ({ target: "fixture-copy.local#ephemeral", authorizedFor: FIXTURE_TARGET, teardown: async () => {} }) },
    runner: { run: async () => ({ executed: true, succeeded: false, evidence: {} }) },
  },
  {
    id: "boom",
    watches: ["src/boom/"],
    plan: { class: "CWE-284", hypothesis: "env fails", poc: "noop", capability: "execute_poc" },
    provisioner: { spinUp: async () => { throw new Error("BOOM-INTERNAL-DETAIL /Users/someone/secret/path"); } },
    runner: { run: async () => ({ executed: false, succeeded: false, evidence: {} }) },
  },
];
export default candidates;
