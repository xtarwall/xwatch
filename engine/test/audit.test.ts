import { test } from "node:test";
import assert from "node:assert/strict";
import { AuditLog, verifyChain } from "../src/audit/log.ts";

function buildLog() {
  const { publicKey, privateKey } = AuditLog.newKeypair();
  const log = new AuditLog(privateKey);
  const recs = [
    log.append({ orgId: "o", action: "hypothesis", payload: { c: "idor" } }),
    log.append({ orgId: "o", action: "authorized", payload: { tier: "active" } }),
    log.append({ orgId: "o", action: "confirmed", payload: { digest: "abc" } }),
  ];
  return { publicKey, recs };
}

test("an intact chain verifies", () => {
  const { publicKey, recs } = buildLog();
  assert.equal(verifyChain(recs, publicKey), null);
});

test("editing a payload is detected", () => {
  const { publicKey, recs } = buildLog();
  const tampered = recs.map((r, i) => (i === 1 ? { ...r, payload: { tier: "passive" } } : r));
  assert.match(verifyChain(tampered, publicKey)!, /tampered|signature/);
});

test("deleting an event is detected (broken link / seq gap)", () => {
  const { publicKey, recs } = buildLog();
  const missing = [recs[0], recs[2]];
  assert.ok(verifyChain(missing, publicKey));
});

test("reordering is detected", () => {
  const { publicKey, recs } = buildLog();
  const reordered = [recs[0], recs[2], recs[1]];
  assert.ok(verifyChain(reordered, publicKey));
});

test("a forged signature from a different key is rejected", () => {
  const { recs } = buildLog();
  const other = AuditLog.newKeypair();
  assert.match(verifyChain(recs, other.publicKey)!, /signature/);
});
