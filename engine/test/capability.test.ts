// F2: scope grant → capability token. Mint only from a live own-repo grant; every refusal path.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  keyringFromBinding, mintCapability, verifyCapability, checkLiveGrant, newCapabilitySecret, grantVersion,
  CapabilityRefusal, CAP_MAX_TTL_MS,
} from "../src/core/capability.ts";
import type { GrantRecord, VerifyExpect } from "../src/core/capability.ts";

const ORG = "11111111-1111-4111-8111-111111111111";
const ORG_B = "22222222-2222-4222-8222-222222222222";
const APP = "44444444-4444-4444-8444-444444444444";
const APP_B = "44444444-4444-4444-8444-000000000009";
const GRANT = "55555555-5555-4555-8555-555555555555";
const RUN = "66666666-6666-4666-8666-666666666666";
const NOW = 1_800_000_000_000;
const S1 = newCapabilitySecret();
const S2 = newCapabilitySecret();

const grant = (o: Partial<GrantRecord> = {}): GrantRecord => ({
  id: GRANT, orgId: ORG, applicationId: APP, target: "github.com/acme/app", tier: "passive",
  authProof: { kind: "own-repo" }, expiresAt: NOW + 24 * 3600_000, revokedAt: null, ...o,
});
const activeGrant = () => grant({ tier: "active", authProof: { kind: "own-repo", activeConsent: "github.com/acme/app" } });
const expect = (o: Partial<VerifyExpect> = {}): VerifyExpect => ({ orgId: ORG, applicationId: APP, runId: RUN, grantId: GRANT, tier: "passive", now: NOW + 1000, ...o });
const mint = async (o: Partial<Parameters<typeof mintCapability>[1]> = {}, keys = [S1]) =>
  mintCapability(await keyringFromBinding(JSON.stringify(keys)), { grant: grant(), orgId: ORG, applicationId: APP, runId: RUN, tier: "passive", now: NOW, ...o });
async function refusedWith(code: string, p: Promise<unknown>) {
  await assert.rejects(p, (e: unknown) => e instanceof CapabilityRefusal && e.code === code, `expected ${code}`);
}

test("F2 happy path: a live own-repo grant mints a passive token that verifies for its run, org, app and target", async () => {
  const kr = await keyringFromBinding(JSON.stringify([S1]));
  const { token, claims } = await mint();
  assert.match(token, /^dhcap1\.[0-9a-f]{16}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  assert.equal(claims.exp - claims.iat, CAP_MAX_TTL_MS);
  assert.deepEqual(claims.tools, ["read", "map", "flag"]);
  const c = await verifyCapability(kr, token, expect({ tier: "passive", tool: "read", target: "github.com/acme/app/src" }));
  assert.equal(c.gv, await grantVersion(grant()));
  await checkLiveGrant(c, grant(), NOW + 1000);
});

test("F2 mint refusals: revoked, expired, no own-repo proof, wrong org/app, active without an active grant or consent, no key", async () => {
  await refusedWith("grant_revoked", mint({ grant: grant({ revokedAt: NOW - 1 }) }));
  await refusedWith("grant_expired", mint({ grant: grant({ expiresAt: NOW }) }));
  await refusedWith("no_own_repo_proof", mint({ grant: grant({ authProof: {} }) }));
  await refusedWith("no_own_repo_proof", mint({ grant: grant({ authProof: null }) }));
  await refusedWith("wrong_org", mint({ orgId: ORG_B }));
  await refusedWith("wrong_app", mint({ applicationId: APP_B }));
  await refusedWith("tier_escalation", mint({ tier: "active" }));
  await refusedWith("no_active_consent", mint({ tier: "active", grant: grant({ tier: "active" }) }));
  await refusedWith("no_active_consent", mint({ tier: "active", grant: grant({ tier: "active", authProof: { kind: "own-repo", activeConsent: "github.com/acme" } }) }));
  await refusedWith("no_signing_key", mint({}, []));
  // the token never outlives its grant, and never 1 h
  const { claims } = await mint({ grant: grant({ expiresAt: NOW + 5000 }), ttlMs: 10 * CAP_MAX_TTL_MS });
  assert.equal(claims.exp, NOW + 5000);
  // active: active grant + exact per-target consent → active tools
  const a = await mint({ tier: "active", grant: activeGrant() });
  assert.ok(a.claims.tools.includes("execute_poc"));
});

test("F2 verify refusals: missing, malformed, unknown kid, bad signature, tampered, expired, from the future, over 1 h", async () => {
  const kr = await keyringFromBinding(JSON.stringify([S1]));
  const { token } = await mint();
  const [p, kid, body, mac] = token.split(".");
  await refusedWith("no_token", verifyCapability(kr, undefined, expect()));
  await refusedWith("no_token", verifyCapability(kr, "", expect()));
  await refusedWith("malformed", verifyCapability(kr, "x".repeat(5000), expect()));
  await refusedWith("malformed", verifyCapability(kr, `${p}.${kid}.${body}`, expect()));
  await refusedWith("malformed", verifyCapability(kr, `dhcap2.${kid}.${body}.${mac}`, expect()));
  await refusedWith("unknown_kid", verifyCapability(kr, `${p}.0123456789abcdef.${body}.${mac}`, expect()));
  await refusedWith("unknown_kid", verifyCapability(await keyringFromBinding(JSON.stringify([S2])), token, expect()));
  // tampered claims: escalate the tier inside the payload; the MAC no longer verifies
  const claims = JSON.parse(Buffer.from(body, "base64url").toString());
  const forged = Buffer.from(JSON.stringify({ ...claims, tier: "active", tools: ["read", "map", "flag", "execute_poc", "write", "mutate"] })).toString("base64url");
  await refusedWith("bad_signature", verifyCapability(kr, `${p}.${kid}.${forged}.${mac}`, expect()));
  const flipped = mac.slice(0, -2) + (mac.at(-2) === "A" ? "B" : "A") + mac.at(-1);
  await refusedWith("bad_signature", verifyCapability(kr, `${p}.${kid}.${body}.${flipped}`, expect()));
  await refusedWith("expired", verifyCapability(kr, token, expect({ now: NOW + CAP_MAX_TTL_MS })));
  await refusedWith("not_yet_valid", verifyCapability(kr, token, expect({ now: NOW - 120_000 })));
  // a token whose lifetime is over 1 h (signed with the right key, as a buggy or hostile minter would) is refused
  const key = kr.key(kid)!;
  const longBody = Buffer.from(JSON.stringify({ ...claims, exp: claims.iat + CAP_MAX_TTL_MS + 1 })).toString("base64url");
  const head = `${p}.${kid}.${longBody}`;
  const sig = Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(head))).toString("base64url");
  await refusedWith("lifetime", verifyCapability(kr, `${head}.${sig}`, expect()));
});

test("F2 verify refusals: wrong org, app, run, grant; tier escalation; out-of-scope target", async () => {
  const kr = await keyringFromBinding(JSON.stringify([S1]));
  const { token } = await mint();
  await refusedWith("wrong_org", verifyCapability(kr, token, expect({ orgId: ORG_B })));
  await refusedWith("wrong_app", verifyCapability(kr, token, expect({ applicationId: APP_B })));
  await refusedWith("wrong_run", verifyCapability(kr, token, expect({ runId: "66666666-6666-4666-8666-000000000001" })));
  await refusedWith("wrong_grant", verifyCapability(kr, token, expect({ grantId: "55555555-5555-4555-8555-000000000001" })));
  await refusedWith("tier_escalation", verifyCapability(kr, token, expect({ tier: "active" })));
  await refusedWith("tier_escalation", verifyCapability(kr, token, expect({ tool: "execute_poc", target: "github.com/acme/app" })));
  await refusedWith("out_of_scope", verifyCapability(kr, token, expect({ tool: "read", target: "github.com/evil/app" })));
  await refusedWith("out_of_scope", verifyCapability(kr, token, expect({ tool: "read", target: "github.com/acme/app/../other" })));
  await refusedWith("out_of_scope", verifyCapability(kr, token, expect({ tool: "read" })));
  await refusedWith("out_of_scope", verifyCapability(kr, token, expect({ tool: "read", target: "" })));
  // a correctly signed token with a badly typed field is still malformed (a buggy or hostile minter)
  const [p, kid, body] = token.split(".");
  const claims = JSON.parse(Buffer.from(body, "base64url").toString());
  for (const bad of [{ org: 7 }, { run: "x" }, { gv: "nothex" }, { tgt: "" }]) {
    const head = `${p}.${kid}.${Buffer.from(JSON.stringify({ ...claims, ...bad })).toString("base64url")}`;
    const sig = Buffer.from(await crypto.subtle.sign("HMAC", kr.key(kid)!, new TextEncoder().encode(head))).toString("base64url");
    await refusedWith("malformed", verifyCapability(kr, `${head}.${sig}`, expect()));
  }
});

test("F2 live-grant re-check: revoked, expired, changed or missing grant; rotation keeps old tokens valid during overlap", async () => {
  const kr = await keyringFromBinding(JSON.stringify([S1]));
  const { token } = await mint();
  const c = await verifyCapability(kr, token, expect());
  await refusedWith("grant_missing", checkLiveGrant(c, null, NOW + 1000));
  await refusedWith("grant_missing", checkLiveGrant(c, grant({ orgId: ORG_B }), NOW + 1000));
  await refusedWith("grant_revoked", checkLiveGrant(c, grant({ revokedAt: NOW + 500 }), NOW + 1000));
  await refusedWith("grant_changed", checkLiveGrant(c, grant({ target: "github.com/acme" }), NOW + 1000));
  await refusedWith("grant_changed", checkLiveGrant(c, grant({ expiresAt: NOW + 48 * 3600_000 }), NOW + 1000));
  // rotation: new key signs, the old key still verifies; retiring it stops old tokens at once
  const both = await keyringFromBinding(JSON.stringify([S2, S1]));
  await verifyCapability(both, token, expect());
  const fresh = await mint({}, [S2, S1]);
  assert.notEqual(fresh.token.split(".")[1], token.split(".")[1]);
  await refusedWith("unknown_kid", verifyCapability(await keyringFromBinding(JSON.stringify([S2])), token, expect()));
});

test("F2 key provider binding fails closed: malformed, short, 3 keys, duplicates", async () => {
  for (const raw of [undefined, "", "nope", "{}", "[]", JSON.stringify(["c2hvcnQ"]), JSON.stringify([S1, S2, newCapabilitySecret()]), JSON.stringify([S1, S1]), JSON.stringify([S1 + "="])]) {
    const kr = await keyringFromBinding(raw);
    assert.equal(kr.signingKid, null, `raw=${raw}`);
  }
});

test("F2 follow-up (Codex): a bogus expected tier is refused, and a tool check needs a known tool class AND a target", async () => {
  const kr = await keyringFromBinding(JSON.stringify([S1]));
  const { token } = await mint();
  // an expected tier that is not a tier is refused, never silently ignored (omitting it is the a2a tier-agnostic path)
  await refusedWith("malformed", verifyCapability(kr, token, expect({ tier: "admin" as unknown as "passive" })));
  await refusedWith("malformed", verifyCapability(kr, token, expect({ tier: null as unknown as "passive" })));
  // an undefined / unknown tool class next to a target must not skip the class check
  await refusedWith("unknown_tool", verifyCapability(kr, token, expect({ tool: undefined, target: "github.com/acme/app" })));
  await refusedWith("unknown_tool", verifyCapability(kr, token, expect({ tool: "rm" as unknown as "read", target: "github.com/acme/app" })));
  await refusedWith("unknown_tool", verifyCapability(kr, token, expect({ tool: null as unknown as "read", target: "github.com/acme/app" })));
  // the plain step check (no tool, no target) and a proper tool check still pass
  await verifyCapability(kr, token, expect());
  await verifyCapability(kr, token, expect({ tool: "read", target: "github.com/acme/app/src" }));
});
