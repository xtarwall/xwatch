import { test } from "node:test";
import assert from "node:assert/strict";
import { affectedCandidates, appsForTechnique, reScoreForTechnique, techniqueByTag, type WatchedCandidate, type AppProfile } from "../src/triggers/change-impact.ts";

const cands: WatchedCandidate[] = [
  { id: "IDOR-orders", watches: ["src/api/orders.ts"] },
  { id: "CREDIT-xfer", watches: ["src/api/credits/"] },
  { id: "AUTHZ-wide", watches: [] }, // no watches -> always re-assessed
];

test("only candidates whose watched paths changed are re-assessed", () => {
  const got = affectedCandidates(["src/api/orders.ts", "README.md"], cands).map((c) => c.id).sort();
  assert.deepEqual(got, ["AUTHZ-wide", "IDOR-orders"]); // CREDIT not touched; AUTHZ always
});

test("directory-prefix watches match files under them", () => {
  const got = affectedCandidates(["src/api/credits/transfer.ts"], cands).map((c) => c.id).sort();
  assert.deepEqual(got, ["AUTHZ-wide", "CREDIT-xfer"]);
});

test("an unrelated change still re-runs only the always-on candidate (cost control)", () => {
  const got = affectedCandidates(["docs/guide.md"], cands).map((c) => c.id);
  assert.deepEqual(got, ["AUTHZ-wide"]);
});

test("a new technique fires only on apps whose profile matches", () => {
  const apps: AppProfile[] = [
    { id: "acme", stack: ["next", "stripe"], surfaces: ["payments", "multi-tenant"] },
    { id: "blog", stack: ["astro"], surfaces: ["content"] },
  ];
  const t = techniqueByTag("T-STRIPE-WEBHOOK", "payment-bypass", "payments");
  assert.deepEqual(appsForTechnique(t, apps).map((a) => a.id), ["acme"]);
});

test("a new technique re-scores the stored apps it matches, and only those (P1-05)", () => {
  const stored: AppProfile[] = [
    { id: "acme", stack: ["next", "stripe"], surfaces: ["payments", "multi-tenant"] },
    { id: "shop", stack: ["next"], surfaces: ["payments"] },
    { id: "blog", stack: ["astro"], surfaces: ["content"] }, // no payments surface → never touched
  ];
  const t = techniqueByTag("T-WEBHOOK-SIGBYPASS", "CWE-345/webhook-sig-bypass", "payments");
  const orders = reScoreForTechnique(t, stored, "tsv-2");
  assert.deepEqual(orders.map((o) => o.appId).sort(), ["acme", "shop"]); // blog skipped
  assert.ok(orders.every((o) => o.trigger === "technique" && o.techniqueSetVersion === "tsv-2"));
  assert.equal(orders[0].techniqueId, "T-WEBHOOK-SIGBYPASS");
});

test("the technique feed is idempotent: an app already scored at the new version is not re-scored (P1-05)", () => {
  const stored: AppProfile[] = [
    { id: "acme", stack: ["stripe"], surfaces: ["payments"], lastScoredTechniqueSetVersion: "tsv-2" }, // current
    { id: "shop", stack: ["stripe"], surfaces: ["payments"], lastScoredTechniqueSetVersion: "tsv-1" }, // stale
  ];
  const t = techniqueByTag("T-WEBHOOK-SIGBYPASS", "CWE-345/webhook-sig-bypass", "payments");
  const orders = reScoreForTechnique(t, stored, "tsv-2");
  assert.deepEqual(orders.map((o) => o.appId), ["shop"]); // acme already at tsv-2 → no-op
  // re-delivering the same publication now re-scores nothing new
  const replay = reScoreForTechnique(t, [{ ...stored[1], lastScoredTechniqueSetVersion: "tsv-2" }], "tsv-2");
  assert.deepEqual(replay, []);
});

test("reScoreForTechnique requires a technique-set version", () => {
  const t = techniqueByTag("T-X", "x", "payments");
  assert.throws(() => reScoreForTechnique(t, [], ""), /technique-set version is required/);
});
