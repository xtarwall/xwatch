import { test } from "node:test";
import assert from "node:assert/strict";
import { scanOnChange, type Scanner, type CommentPoster, type SarifSink } from "../src/github/scan-on-change.ts";
import type { WatchedCandidate } from "../src/triggers/change-impact.ts";
import {
  confirmWithProof, suspected, noIssue,
  type FindingBase, type ProofArtifact, type Finding,
} from "../src/findings/state.ts";
import { proofDigest } from "../src/verify/engine.ts";
import { COMMENT_MARKER } from "../src/report/pr-comment.ts";

const verify = (p: ProofArtifact) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>);
function mkConfirmed(id: string): Finding {
  const base: FindingBase = { orgId: "o", runId: `run-${id}`, applicationId: "acme", hypothesis: `vuln in ${id}`, class: "CWE-639/IDOR", moneyDataImpact: "cross-tenant read" };
  const poc = `exploit ${id}`, evidence = { ok: true };
  const proof: ProofArtifact = { poc, evidence, digest: proofDigest(poc, evidence), target: "http://127.0.0.1#ephemeral", capturedAt: new Date(0).toISOString() };
  return confirmWithProof(base, proof, verify);
}

const candidates: WatchedCandidate[] = [
  { id: "IDOR-orders", watches: ["src/api/orders.ts"] },
  { id: "CREDIT-xfer", watches: ["src/api/credits/"] },
  { id: "AUTHZ-wide", watches: [] }, // always re-assessed
];

// a scanner that confirms IDOR-orders, holds the rest
function scannerFor(confirmIds: Set<string>): Scanner {
  return {
    async assess(c) {
      const base: FindingBase = { orgId: "o", runId: `run-${c.id}`, applicationId: "acme", hypothesis: `check ${c.id}`, class: "CWE-639/IDOR" };
      if (confirmIds.has(c.id)) return mkConfirmed(c.id);
      return noIssue(base, "executed; control held");
    },
  };
}

test("only change-affected candidates are assessed", async () => {
  const seen: string[] = [];
  const scanner: Scanner = { async assess(c) { seen.push(c.id); return suspected({ orgId: "o", runId: "r", applicationId: "acme", hypothesis: c.id }, "x"); } };
  const r = await scanOnChange({ changedPaths: ["src/api/orders.ts"] }, candidates, { scanner });
  assert.deepEqual(seen.sort(), ["AUTHZ-wide", "IDOR-orders"]); // CREDIT untouched
  assert.equal(r.affected, 2);
});

test("an unrelated change still re-runs only the always-on candidate", async () => {
  const r = await scanOnChange({ changedPaths: ["README.md"] }, candidates, { scanner: scannerFor(new Set()) });
  assert.equal(r.affected, 1);
  assert.equal(r.confirmed, 0);
});

test("confirmed findings flow through to comment + SARIF, and are delivered", async () => {
  const posted: { marker: string; body: string }[] = [];
  const written: string[] = [];
  const poster: CommentPoster = { async upsert(marker, body) { posted.push({ marker, body }); } };
  const sarifSink: SarifSink = { async write(s) { written.push(s); } };

  const r = await scanOnChange(
    { changedPaths: ["src/api/orders.ts"], changeRef: "deadbeef" },
    candidates,
    { scanner: scannerFor(new Set(["IDOR-orders"])), poster, sarifSink },
  );

  assert.equal(r.confirmed, 1);
  assert.equal(posted.length, 1);
  assert.equal(posted[0].marker, COMMENT_MARKER);
  assert.match(posted[0].body, /1 confirmed/);
  assert.match(posted[0].body, /deadbeef/);

  // one SARIF per affected candidate (AUTHZ-wide + IDOR-orders), each under its
  // own stable category; only the confirmed one carries a result.
  assert.equal(written.length, 2);
  const runs = written.map((w) => JSON.parse(w).runs[0]);
  const cats = runs.map((r) => r.automationDetails.id).sort();
  assert.deepEqual(cats, ["xtarwall/AUTHZ-wide/", "xtarwall/IDOR-orders/"]);
  const allResults = runs.flatMap((r) => r.results);
  assert.equal(allResults.length, 1, "only the confirmed candidate alerts");
  assert.equal(allResults[0].level, "error");
});

test("with no poster/sink wired, artifacts are still computed and returned", async () => {
  const r = await scanOnChange({ changedPaths: ["src/api/orders.ts"] }, candidates, { scanner: scannerFor(new Set(["IDOR-orders"])) });
  assert.ok(r.comment.startsWith(COMMENT_MARKER));
  assert.ok(r.sarif.includes("\"version\": \"2.1.0\""));
  assert.equal(r.confirmed, 1);
});

test("state gate: a not_assessed candidate uploads NO SARIF (never falsely 'fixed'); a thrown scanner doesn't drop the PR", async () => {
  const written: string[] = [];
  const sarifSink: SarifSink = { async write(s) { written.push(s); } };
  // IDOR-orders throws (env failure); AUTHZ-wide is always-on and confirms.
  const flaky: Scanner = {
    async assess(c) {
      if (c.id === "IDOR-orders") throw new Error("ephemeral env spin-up failed");
      if (c.id === "AUTHZ-wide") return mkConfirmed(c.id);
      const base: FindingBase = { orgId: "o", runId: `run-${c.id}`, applicationId: "acme", hypothesis: c.id, class: "x" };
      return noIssue(base, "held");
    },
  };
  const r = await scanOnChange({ changedPaths: ["src/api/orders.ts"] }, candidates, { scanner: flaky, sarifSink });
  // affected = IDOR-orders (threw → not_assessed) + AUTHZ-wide (confirmed)
  assert.equal(r.affected, 2, "the thrown candidate did not abort the PR");
  const states = r.findings.map((f) => f.state).sort();
  assert.deepEqual(states, ["confirmed", "not_assessed"]);
  // only the confirmed one is uploaded; the not_assessed one is left alone
  assert.equal(written.length, 1, "no SARIF for the un-assessed candidate");
  assert.equal(JSON.parse(written[0]).runs[0].automationDetails.id, "xtarwall/AUTHZ-wide/");
});

test("state gate: a suspected candidate uploads no SARIF either", async () => {
  const written: string[] = [];
  const onlySuspect: Scanner = {
    async assess(c) {
      const base: FindingBase = { orgId: "o", runId: `run-${c.id}`, applicationId: "acme", hypothesis: c.id, class: "x" };
      return suspected(base, "needs a scope grant to prove");
    },
  };
  const r = await scanOnChange({ changedPaths: ["src/api/orders.ts"] }, candidates, { scanner: onlySuspect, sarifSink: { async write(s) { written.push(s); } } });
  assert.ok(r.affected > 0);
  assert.equal(written.length, 0, "suspected is not a conclusion; touch no alert state");
});
