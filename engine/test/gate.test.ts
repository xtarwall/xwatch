import { test } from "node:test";
import assert from "node:assert/strict";
import { authorize, dispatch, ScopeRefusal, type ScopeGrant } from "../src/core/gate.ts";

const NOW = 1_000_000;
const grant = (over: Partial<ScopeGrant> = {}): ScopeGrant => ({
  orgId: "o", target: "app.example.com", tier: "passive", expiresAt: NOW + 10_000, revokedAt: null, ...over,
});

test("passive capability passes with a passive grant", () => {
  const a = authorize({ orgId: "o", target: "app.example.com", capability: "read" }, [grant()], NOW);
  assert.equal(a.tier, "passive");
});

test("active capability needs an active grant (tier gate)", () => {
  assert.throws(
    () => authorize({ orgId: "o", target: "app.example.com", capability: "execute_poc" }, [grant()], NOW),
    (e: any) => e instanceof ScopeRefusal && e.code === "active_requires_active_grant",
  );
  const a = authorize({ orgId: "o", target: "app.example.com", capability: "execute_poc" }, [grant({ tier: "active" })], NOW);
  assert.equal(a.tier, "active");
});

test("refuses wrong org, expired, revoked, and unknown target", () => {
  const base = { orgId: "o", target: "app.example.com", capability: "read" as const };
  assert.throws(() => authorize({ ...base, orgId: "other" }, [grant()], NOW), ScopeRefusal);
  assert.throws(() => authorize(base, [grant({ expiresAt: NOW - 1 })], NOW), ScopeRefusal);
  assert.throws(() => authorize(base, [grant({ revokedAt: NOW - 1 })], NOW), ScopeRefusal);
  assert.throws(() => authorize({ ...base, target: "evil.com" }, [grant()], NOW), ScopeRefusal);
});

test("subdomain and path-prefix match; loose substring does not", () => {
  assert.doesNotThrow(() => authorize({ orgId: "o", target: "api.app.example.com", capability: "read" }, [grant()], NOW));
  // substring attack: notapp.example.com must NOT match app.example.com
  assert.throws(() => authorize({ orgId: "o", target: "evilapp.example.com", capability: "read" }, [grant()], NOW), ScopeRefusal);
});

test("dispatch runs only with a real authorization", () => {
  const a = authorize({ orgId: "o", target: "app.example.com", capability: "map" }, [grant()], NOW);
  assert.equal(dispatch(a, () => 42), 42);
});

test("path-scope grant: segment prefix matches, traversal and sibling do not", () => {
  const g = (): ScopeGrant => grant({ target: "github.com/acme/app", tier: "active" });
  const req = (target: string) => authorize({ orgId: "o", target, capability: "execute_poc" }, [g()], NOW);
  assert.doesNotThrow(() => req("github.com/acme/app"));
  assert.doesNotThrow(() => req("github.com/acme/app/src/index.ts"));
  // traversal must not climb out of scope
  assert.throws(() => req("github.com/acme/app/../../evil"), ScopeRefusal);
  assert.throws(() => req("github.com/acme/app%2f..%2f..%2fevil"), ScopeRefusal);
  // sibling repo under same owner is NOT in scope
  assert.throws(() => req("github.com/acme/other"), ScopeRefusal);
  // a path-scope grant does not authorize a subdomain of the host
  assert.throws(() => req("api.github.com/acme/app"), ScopeRefusal);
});

test("userinfo trick cannot point at a different real host", () => {
  // the real host of "app.example.com@evil.com" is evil.com → must not match
  assert.throws(
    () => authorize({ orgId: "o", target: "app.example.com@evil.com", capability: "read" }, [grant()], NOW),
    ScopeRefusal,
  );
});

test("host match is case-insensitive", () => {
  assert.doesNotThrow(() => authorize({ orgId: "o", target: "APP.Example.COM", capability: "read" }, [grant()], NOW));
});
