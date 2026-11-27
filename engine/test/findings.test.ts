import { test } from "node:test";
import assert from "node:assert/strict";
import {
  confirmWithProof, suspected, noIssue, notAssessed, isAlertable,
  NoExploitNoAlertError, type FindingBase, type ProofArtifact,
} from "../src/findings/state.ts";
import { proofDigest } from "../src/verify/engine.ts";

const base: FindingBase = { orgId: "o", runId: "r", applicationId: "a", hypothesis: "authz gap" };
const goodProof = (): ProofArtifact => {
  const poc = "POST /api/transfer amount=-100";
  const evidence = { before: 0, after: 100 };
  return { poc, evidence, digest: proofDigest(poc, evidence), target: "ephemeral-123.test", capturedAt: "t" };
};
const verify = (p: ProofArtifact) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>);

test("confirm requires a proof artifact", () => {
  assert.throws(() => confirmWithProof(base, undefined as any, verify), NoExploitNoAlertError);
});

test("confirm rejects a tampered digest", () => {
  const p = { ...goodProof(), digest: "deadbeef" };
  assert.throws(() => confirmWithProof(base, p, verify), NoExploitNoAlertError);
});

test("confirm refuses a production-looking target", () => {
  const p = { ...goodProof(), target: "api.prod.acme.com" };
  // digest still valid, but target blocks it
  assert.throws(() => confirmWithProof(base, p, verify), NoExploitNoAlertError);
});

test("confirm succeeds with a valid proof and is alertable", () => {
  const f = confirmWithProof(base, goodProof(), verify);
  assert.equal(f.state, "confirmed");
  assert.ok(isAlertable(f));
});

test("only Confirmed is alertable", () => {
  assert.equal(isAlertable(suspected(base, "needs active grant")), false);
  assert.equal(isAlertable(noIssue(base, "control held")), false);
  assert.equal(isAlertable(notAssessed(base, "out of scope")), false);
});
