import { test } from "node:test";
import assert from "node:assert/strict";
import {
  confirmWithProof, suspected, noIssue, notAssessed,
  type FindingBase, type ProofArtifact, type Finding,
} from "../src/findings/state.ts";
import { proofDigest } from "../src/verify/engine.ts";
import { sarifCategory, toSarif, toSarifString } from "../src/report/sarif.ts";
import { renderPrComment, COMMENT_MARKER } from "../src/report/pr-comment.ts";
import { mdText } from "../src/report/md-escape.ts";

const base: FindingBase = {
  orgId: "o", runId: "run-1", applicationId: "acme",
  hypothesis: "order by-id is not owner-scoped (cross-tenant read)",
  class: "CWE-639/IDOR", moneyDataImpact: "read another customer's $900 order",
  suggestedPatch: "require order.owner === caller",
};
const verify = (p: ProofArtifact) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>);

function mkConfirmed(over: Partial<FindingBase> = {}) {
  const poc = "GET /api/orders/2002 as alice";
  const evidence = { status: 200, owner: "bob" };
  const proof: ProofArtifact = {
    poc, evidence, digest: proofDigest(poc, evidence),
    target: "http://127.0.0.1:1234#ephemeral", capturedAt: new Date(0).toISOString(),
  };
  return confirmWithProof({ ...base, ...over }, proof, verify);
}

// ---------- SARIF ----------

test("SARIF emits a result ONLY for confirmed findings (no exploit, no alert)", () => {
  const findings: Finding[] = [
    mkConfirmed(),
    suspected(base, "needs an active scope grant"),
    noIssue(base, "executed PoC; control held"),
    notAssessed({ orgId: "o", runId: "run-1", applicationId: "acme" }, "out of scope"),
  ];
  const s = toSarif(findings) as any;
  assert.equal(s.version, "2.1.0");
  assert.equal(s.runs[0].results.length, 1, "only the confirmed one becomes a result");
  assert.equal(s.runs[0].results[0].level, "error");
  assert.equal(s.runs[0].results[0].ruleId, "CWE-639/IDOR");
  assert.equal(s.runs[0].properties.confirmed, 1);
  assert.equal(s.runs[0].properties.assessed, 4);
  assert.equal(s.runs[0].properties.discipline, "no-exploit-no-alert");
});

test("SARIF dedups on a STABLE fingerprint, not the volatile proof digest", () => {
  const f = mkConfirmed();
  const s = toSarif([f]) as any;
  // raw digest kept as a property for traceability...
  assert.equal(s.runs[0].results[0].properties.proofDigest, f.proof.digest);
  // ...but the dedup key is stable across runs even when evidence changes.
  const base1 = mkConfirmed();
  const fp1 = (toSarif([base1]) as any).runs[0].results[0].partialFingerprints.dhStableId;
  // a second run with DIFFERENT volatile evidence but the same weakness
  const poc = "GET /api/orders/2002 as alice";
  const evidence2 = { status: 200, owner: "bob", requestId: "req-" + Date.now() };
  const proof2: ProofArtifact = { poc, evidence: evidence2, digest: proofDigest(poc, evidence2), target: "http://127.0.0.1:9999#ephemeral", capturedAt: new Date().toISOString() };
  const f2 = confirmWithProof(base, proof2, verify);
  const fp2 = (toSarif([f2]) as any).runs[0].results[0].partialFingerprints.dhStableId;
  assert.equal(fp1, fp2, "same weakness → same fingerprint despite changed evidence/digest");
  assert.notEqual(base1.proof.digest, f2.proof.digest, "the raw digests actually differ");
});

test("SARIF always emits a physical location (synthetic by default, real when located)", () => {
  const f = mkConfirmed();
  const dflt = toSarif([f]) as any;
  assert.equal(dflt.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "xtarwall/acme");

  const physical = toSarif([f], {
    locate: () => ({ uri: "src/app/api/orders/[id]/route.ts", startLine: 12 }),
  }) as any;
  const pl = physical.runs[0].results[0].locations[0].physicalLocation;
  assert.equal(pl.artifactLocation.uri, "src/app/api/orders/[id]/route.ts");
  assert.equal(pl.region.startLine, 12);
});

test("SARIF rule declares security-severity and output is valid JSON", () => {
  const s = toSarif([mkConfirmed()]) as any;
  const rule = s.runs[0].tool.driver.rules[0];
  assert.equal(rule.id, "CWE-639/IDOR");
  assert.equal(rule.properties["security-severity"], "8.0");
  assert.doesNotThrow(() => JSON.parse(toSarifString([mkConfirmed()])));
});

test("SARIF with no confirmed findings is still a valid empty run", () => {
  const s = toSarif([suspected(base, "x")]) as any;
  assert.equal(s.runs[0].results.length, 0);
  assert.equal(s.runs[0].tool.driver.rules.length, 0);
  assert.equal(s.runs[0].properties.confirmed, 0);
});

// ---------- PR comment ----------

test("PR comment leads with confirmed findings and their proof", () => {
  const md = renderPrComment([mkConfirmed()], { changeRef: "abc1234", changedPaths: 3 });
  assert.ok(md.startsWith(COMMENT_MARKER), "starts with the hidden upsert marker");
  assert.match(md, /1 confirmed/);
  assert.ok(md.includes(mdText(base.hypothesis)), "hypothesis present (markdown-escaped)");
  assert.match(md, /sha256:/);
  assert.match(md, /abc1234/);
  assert.match(md, /3 path\(s\) changed/);
});

test("PR comment neutralizes markdown/HTML injection in finding text", () => {
  const evil = mkConfirmed({
    hypothesis: "pwn <script>alert(1)</script> [click](http://evil) ping @maintainer visit http://evil.com and <!-- xtarwall:scan --> spoof",
    suggestedPatch: "do `rm -rf` ``` then stuff",
  });
  const md = renderPrComment([evil]);
  assert.doesNotMatch(md, /<script>/, "no raw HTML");
  assert.doesNotMatch(md, /\[click\]\(http:\/\/evil\)/, "no live markdown link");
  assert.doesNotMatch(md, /@maintainer/, "no live @mention ping");
  assert.doesNotMatch(md, /http:\/\/evil\.com/, "no bare autolinking URL");
  // the ONLY marker in the body is our own, on the first line — no injected second one
  const markers = md.split(COMMENT_MARKER).length - 1;
  assert.equal(markers, 1, "exactly one marker, the real one at the top");
  assert.ok(md.startsWith(COMMENT_MARKER));
});

test("PR comment says 'no exploit, no alert' when nothing is confirmed", () => {
  const md = renderPrComment([suspected(base, "needs active grant"), noIssue(base, "held")]);
  assert.match(md, /No exploit, no alert/i);
  assert.doesNotMatch(md, /🔴 \d+ confirmed/);
});

test("PR comment shows suspected/not-assessed as CONTEXT, never as alerts", () => {
  const md = renderPrComment([
    mkConfirmed(),
    suspected(base, "needs grant"),
    notAssessed({ orgId: "o", runId: "run-1", applicationId: "acme" }, "scope"),
  ]);
  assert.match(md, /Context \(not alerts\)/);
  assert.match(md, /1 suspected/);
  assert.match(md, /1 not assessed/);
});

test("SARIF category sets a stable runAutomationDetails.id (and omits it when unset)", () => {
  const f = mkConfirmed();
  const withCat = toSarif([f], { category: sarifCategory("orders-idor") }) as any;
  assert.equal(withCat.runs[0].automationDetails.id, "xtarwall/orders-idor/",
    "category keys the analysis so GitHub resolves fixed alerts and never clobbers another candidate");
  const noCat = toSarif([f]) as any;
  assert.equal(noCat.runs[0].automationDetails, undefined, "no category → no automationDetails");
});

test("public wire identifiers come from brand.ts and read xtarwall, never the internal codename", async () => {
  const { WIRE_PREFIX } = await import("../src/brand.ts");
  const { COMMENT_MARKER } = await import("../src/report/pr-comment.ts");
  const { EVIDENCE_PACK_KIND } = await import("../src/report/evidence-pack.ts");
  assert.equal(WIRE_PREFIX, "xtarwall");
  assert.equal(COMMENT_MARKER, "<!-- xtarwall:scan -->");
  assert.equal(EVIDENCE_PACK_KIND, "xtarwall.evidence-pack");
  assert.equal(sarifCategory("IDOR-orders"), "xtarwall/IDOR-orders/");
});
