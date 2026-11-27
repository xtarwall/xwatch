import { test } from "node:test";
import assert from "node:assert/strict";
import { generalize, toCorpusEntry } from "../src/corpus/corpus.ts";
import { confirmWithProof, type FindingBase, type ProofArtifact } from "../src/findings/state.ts";
import { proofDigest } from "../src/verify/engine.ts";

test("generalize strips tenant-specific ids, uuids and hosts", () => {
  const g = generalize("GET http://127.0.0.1:5051/api/orders/2002 as 11111111-2222-3333-4444-555555555555");
  assert.ok(!g.includes("2002"));
  assert.ok(!g.includes("127.0.0.1:5051"));
  assert.ok(!/[0-9a-f]{8}-/.test(g));
  assert.match(g, /\{id\}|\{host\}|\{uuid\}/);
});

test("a corpus entry is derived only from a Confirmed finding + its proof", () => {
  const base: FindingBase = { orgId: "o", runId: "r", applicationId: "a", hypothesis: "idor", class: "CWE-639", moneyDataImpact: "reads $900 order" };
  const poc = "GET /api/orders/2002";
  const evidence = { leaked: "bob order" };
  const proof: ProofArtifact = { poc, evidence, digest: proofDigest(poc, evidence), target: "ephemeral.test", capturedAt: "t" };
  const f = confirmWithProof(base, proof, (p) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>));
  const entry = toCorpusEntry(f);
  assert.equal(entry.orgId, "o");
  assert.equal(entry.provenance.validatedBy, "executed-poc");
  assert.equal(entry.provenance.digest, proof.digest);
  assert.ok(!entry.pattern.includes("2002")); // generalized
});

// ── PW-04 6a: corpus rows hold no customer data ─────────────────────────────
import { corpusClass, PATTERN_OPAQUE, PATTERN_VERSION } from "../src/corpus/corpus.ts";
import { scoreDescriptor, describe as describeRec } from "../src/corpus/retrieve.ts";

const HOST = "acme-payroll.example";
const DIRTY_POC = `GET https://${HOST}/api/v1/employees/48213/salary?team=acme-finance&email=jo@acme.example HTTP/1.1
Host: ${HOST}
Cookie: session=zq-acme-sess
Authorization: Bearer sk-live-acme-0123456789
X-Acme-Tenant: acme-finance

{"employee":"Jo Bloggs","note":"payroll run"}`;

function confirmed(poc: string, extra: Partial<FindingBase> = {}) {
  const base: FindingBase = { orgId: "o", runId: "r", applicationId: "11111111-2222-3333-4444-555555555555", hypothesis: `idor on ${HOST}`, class: `CWE-639 http://${HOST}/api`, moneyDataImpact: "reads another employee's salary", ...extra };
  const evidence = { status: 200, body: "salary: 123456" };
  const proof: ProofArtifact = { poc, evidence, digest: proofDigest(poc, evidence), target: `https://${HOST}`, capturedAt: "2026-11-27T00:00:00.000Z" };
  return confirmWithProof(base, proof, (p) => p.digest === proofDigest(p.poc, p.evidence as Record<string, unknown>));
}

test("6a: a corpus entry carries no customer identifier (host, cookie, token, path words, query values, app id, impact text)", () => {
  const e = toCorpusEntry(confirmed(DIRTY_POC));
  const all = JSON.stringify(e);
  for (const bad of [HOST, "acme", "zq-acme-sess", "sk-live", "Bearer", "employees", "salary", "48213", "jo@", "Jo Bloggs",
    "payroll", "11111111-2222", "reads another employee", "X-Acme-Tenant", "x-acme-tenant", "http://"]) {
    assert.ok(!all.includes(bad), `leaked: ${bad}`);
  }
  assert.equal(e.pattern, "GET {host}/api/v1/{seg}/{id}/{seg}?{query}\nhost: {value}\ncookie: {value}\nauthorization: {value}\n{body}");
  assert.equal(e.sourceFindingClass, "CWE-639", "class is canonical, never the finding's free text");
  assert.equal((e.provenance as Record<string, unknown>).moneyDataImpact, undefined);
  assert.equal(e.provenance.patternVersion, PATTERN_VERSION);
  assert.ok(!e.provenance.tags.some((t) => t.startsWith("app:")), "no app tag");
  assert.deepEqual(Object.keys(e.provenance).sort(), ["capturedAt", "digest", "patternVersion", "summary", "tags", "validatedBy"]);
});

test("6a: generalize keeps only vocabulary, is idempotent, and makes non-HTTP PoCs opaque", () => {
  const g = generalize(DIRTY_POC);
  assert.equal(generalize(g), g, "idempotent");
  assert.equal(generalize("GET /api/orders/2002 as alice"), "GET /api/orders/{id}");
  assert.equal(generalize("POST /api/vouchers/redeem\nContent-Type: application/json\n\n{\"code\":\"ACME-SECRET\"}"), "POST /api/vouchers/redeem\ncontent-type: {value}\n{body}");
  assert.equal(generalize(`curl -H 'Cookie: s=1' https://${HOST}/x`), PATTERN_OPAQUE);
  assert.equal(generalize(`note about ${HOST}\nGET /api/orders/1`), PATTERN_OPAQUE, "text before the request line is not trusted");
  assert.equal(generalize(""), PATTERN_OPAQUE);
});

test("6a: corpusClass is fixed-vocabulary and retrieval still matches a free-text class", () => {
  assert.equal(corpusClass("CWE-639/IDOR"), "CWE-639");
  assert.equal(corpusClass("bola on acme"), "idor");
  assert.equal(corpusClass(`see https://${HOST}/x`), "unclassified");
  const rec = describeRec({ id: "x", orgId: "o", class: "CWE-639", pattern: "p", provenance: {} }, null);
  assert.ok(scoreDescriptor({ class: "CWE-639/IDOR" }, rec) >= 0.5, "query class is canonicalised too");
  const unk = describeRec({ id: "y", orgId: "o", class: "unclassified", pattern: "p", provenance: {} }, null);
  assert.equal(scoreDescriptor({ class: "foo" }, unk), 0, "two unknown classes never match on 'unclassified'");
});
