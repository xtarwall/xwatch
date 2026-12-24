/**
 * The shared threat brain switch (Brain API Terms section 8A): `xwatch brain share on | off | status`.
 * Its own yes, default off, never set by `xwatch brain allow`, never without a person at a terminal; the summary carries
 * `share: 1` only while it is on; `off` stops at once and then sends the signed leave.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { chmodSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runBrain } from "../src/cli/brain.ts";
import { runCheck } from "../src/cli/check.ts";
import { runAppCheck } from "../src/app/check-app.ts";
import { SHARE_CLEARED_NOTE, SHARE_LINES, SHARE_OFF_NOTE, SHARE_VERSION, everShared, readConsent, shareStatus, shareText, sharing, writeConsent, writeConsentNoting, writeShare } from "../src/brain/consent.ts";
import { loadOrCreateInstall } from "../src/brain/identity.ts";
import type { FetchLike } from "../src/brain/client.ts";
import { parseSummary, serializeSummary, validateSummary, SchemaError } from "../src/brain/schema-v1.ts";
import { buildSummary, type RawAppFacts } from "../src/brain/payload.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-g2share-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const home = () => join(tmp, `home${++n}`);
const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...a], { encoding: "utf8" });
function repo(): string {
  const r = join(tmp, `repo${++n}`);
  mkdirSync(r, { recursive: true }); writeFileSync(join(r, "README.md"), "x\n");
  g(r, "init", "-q", "-b", "main"); g(r, "add", "."); g(r, "commit", "-q", "-m", "init");
  return r;
}
const FACTS: RawAppFacts = {
  framework: "next-app", frameworkMajor: 15, auth: "session", authProvider: "supabase", dataStore: "supabase", deployHint: "vercel",
  deps: ["stripe"],
  routes: [{ method: "POST", path: "/api/credits/redeem", file: "app/api/credits/redeem/route.ts", line: 12, guard: "none", touches: ["credits"] }],
};
const mapper = () => ({ last: { coverage: [], localChecks: [] }, async map() { return FACTS; } });
const ioOf = () => { const out: string[] = []; const err: string[] = []; return { out, err, io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) } }; };
const yes = { isTTY: true, prompt: async () => "y" };

/** A fake brain: records every call; /v1/install registers, /v1/check refuses (503: the client runs offline), /v1/g2/leave
 *  verifies the install's signature over the exact leave line and answers like the brain. */
function fakeBrain(leaveStatus = 200, leaveReplies: { status: number; text: string }[] = []) {
  const keys = new Map<string, string>();
  const calls: { path: string; body: string; headers: Record<string, string> }[] = [];
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const v = (pub: string, sig: string, msg: string) => edVerify(null, Buffer.from(msg), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: pub }, format: "jwk" }), Buffer.from(sig, "base64url"));
  const fetch: FetchLike = async (url, init) => {
    const path = new URL(url).pathname; calls.push({ path, body: init.body, headers: init.headers });
    const reply = (status: number, text: string) => ({ status, text: async () => text });
    if (path === "/v1/install") { const b = JSON.parse(init.body); const id = sha("xwatch-install-id\n" + b.pub).slice(0, 32); keys.set(id, b.pub); return reply(200, JSON.stringify({ v: 1, installId: id })); }
    if (path === "/v1/check") return reply(503, '{"error":"busy"}');
    if (path === "/v1/g2/leave") {
      const id = init.headers["x-xw-install"]!, ts = init.headers["x-xw-ts"]!, sig = init.headers["x-xw-sig"]!;
      assert.equal(init.body, '{"v":1}', "leave body is exactly {\"v\":1}");
      assert.ok(keys.has(id) && v(keys.get(id)!, sig, `xwatch-g2-leave-v1\n${id}\n${ts}\n${sha(init.body)}`), "leave signed by the install over the leave line");
      const next = leaveReplies.shift(); if (next) return reply(next.status, next.text);
      if (leaveStatus !== 200) return reply(leaveStatus, '{"error":"x"}');
      return reply(200, JSON.stringify({ v: 1, removed: 3, note: "SERVER TEXT <b>never shown</b>" }));
    }
    return reply(404, "{}");
  };
  return { fetch, endpoint: { url: "https://brain.test", pub: "FXMxiAh2kVTLfWOy-vN2kzB7LzJsSekN_q1l0rxfpXw" }, calls, keys };
}

test("schema: `share` is optional, exactly 1, written last; a summary without it keeps its old text", () => {
  const facts = buildSummary(FACTS, { repoTag: "a".repeat(32), randomInt: () => 7 });
  const on = buildSummary(FACTS, { repoTag: "a".repeat(32), share: true, randomInt: () => 7 });
  assert.ok(!facts.body.includes("share"));
  assert.equal(on.body, facts.body.slice(0, -1) + ',"share":1}', "share is the last key");
  assert.deepEqual(parseSummary(on.body).share, 1);
  assert.equal(serializeSummary(parseSummary(on.body)), on.body);
  for (const bad of [0, true, "1", 2, null]) {
    assert.throws(() => validateSummary({ ...JSON.parse(facts.body), share: bad }), SchemaError, `share ${String(bad)} refused`);
  }
  // not canonical: share anywhere but last
  const moved = facts.body.replace('{"v":1,', '{"share":1,"v":1,');
  assert.throws(() => parseSummary(moved), SchemaError);
});

test("the literal wire fixture both sides pin: share:1 parses and re-serializes byte for byte", () => {
  const W = '{"v":1,"client":"0.2.5","repoTag":"0123456789abcdef0123456789abcdef","app":{"framework":"next-app","frameworkMajor":15,"auth":"session","authProvider":"supabase","dataStore":"supabase","deployHint":"vercel"},"routes":[{"h":"r7","method":"POST","shape":["lit:other","param"],"guard":"none","ownerCheck":"unknown","touches":["credits"],"validatesInput":"unknown","rateLimited":"no","idempotency":"unknown","clientOnlyCheck":"unknown"}],"deps":["stripe"],"share":1}';
  assert.equal(serializeSummary(parseSummary(W)), W);
});

test("default off; `brain allow` never sets it; it needs the brain yes first", async () => {
  const h = home(); const { io, err } = ioOf();
  assert.equal(shareStatus(null), "off"); assert.equal(sharing(null), false);
  assert.equal(await runBrain(["share", "on"], { XWATCH_HOME: h }, { ...io, ...yes }), 1, "no brain yes yet");
  assert.match(err.join(""), /xwatch brain allow/);
  assert.equal(await readConsent(h), null, "nothing stored");
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, ...yes }), 0);
  const rec = await readConsent(h);
  assert.equal(rec!.state, "allowed"); assert.equal(rec!.share, undefined, "brain allow never sets share"); assert.equal(shareStatus(rec), "off");
});

test("agent guard: no terminal, no flag and no environment variable can switch it on", async () => {
  const h = home(); await writeConsent(h, "allowed"); const { io, out, err } = ioOf();
  assert.equal(await runBrain(["share", "on"], { XWATCH_HOME: h, XWATCH_SHARE: "1", CI: "1" }, { ...io, isTTY: false, prompt: async () => "y" }), 1);
  assert.match(err.join(""), /interactive terminal; nothing was stored/);
  for (const l of SHARE_LINES) assert.ok(out.join("").includes(l), "section 8A shown word for word");
  assert.equal(await runBrain(["share", "on", "--yes"], { XWATCH_HOME: h }, { ...io, ...yes }), 2, "no flag can grant it");
  assert.equal(await runBrain(["share", "on"], { XWATCH_HOME: h }, { ...io, isTTY: true, prompt: async () => "n" }), 1, "anything but y is no");
  assert.equal(shareStatus(await readConsent(h)), "off");
  assert.equal(await runBrain(["share", "on"], { XWATCH_HOME: h }, { ...io, ...yes }), 0);
  const rec = await readConsent(h);
  assert.equal(rec!.share!.on, true); assert.equal(rec!.share!.version, SHARE_VERSION); assert.equal(rec!.state, "allowed");
  assert.equal(statSync(join(h, "consent.json")).mode & 0o777, 0o600);
});

test("the share yes survives a re-asked brain yes; brain off switches it off and a later allow does not resume it", async () => {
  const h = home(); await writeConsent(h, "allowed"); await writeShare(h, true);
  await writeConsent(h, "allowed"); // e.g. the MCP re-ask of an unchanged yes
  assert.equal(shareStatus(await readConsent(h)), "on");
  const { io, out } = ioOf();
  assert.equal(await runBrain(["off"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 0);
  assert.match(out.join(""), /shared threat brain is off too/);
  assert.equal((await readConsent(h))!.share!.on, false);
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, ...yes }), 0);
  assert.equal(shareStatus(await readConsent(h)), "off", "allow never switches sharing back on");
});

test("stale wording or no brain yes = no flag; a malformed share field is refused", async () => {
  const h = home(); await writeConsent(h, "allowed"); await writeShare(h, true, new Date(), "g2-1999-01-01");
  assert.equal(shareStatus(await readConsent(h)), "stale"); assert.equal(sharing(await readConsent(h)), false);
  const h2 = home(); await writeConsent(h2, "allowed"); await writeShare(h2, true);
  const f = join(h2, "consent.json");
  const rec = JSON.parse(readFileSync(f, "utf8"));
  writeFileSync(f, JSON.stringify({ ...rec, state: "not_now" }), { mode: 0o600 });
  assert.equal(shareStatus(await readConsent(h2)), "needs_brain"); assert.equal(sharing(await readConsent(h2)), false);
  writeFileSync(f, JSON.stringify({ ...rec, share: { on: "yes", version: SHARE_VERSION, at: rec.at } }), { mode: 0o600 });
  await assert.rejects(readConsent(h2), /malformed/);
  writeFileSync(f, JSON.stringify({ ...rec, extra: 1 }), { mode: 0o600 });
  await assert.rejects(readConsent(h2), /malformed/);
});

test("the summary carries share:1 only while it is on (check, sent log, --show-payload)", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed");
  const run = () => runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: mapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: 4 });
  let res = await run();
  let sent = b.calls.filter((c) => c.path === "/v1/check").at(-1)!.body;
  assert.ok(!sent.includes('"share"'), "off: no flag");
  await writeShare(h, true);
  res = await run();
  sent = b.calls.filter((c) => c.path === "/v1/check").at(-1)!.body;
  assert.ok(sent.endsWith(',"share":1}'), "on: the flag rides last");
  assert.equal(readFileSync(res.sentLog!, "utf8").includes('"share":1'), true, "the sent log shows it byte for byte");
  const { io, out } = ioOf();
  assert.equal(await runCheck(["--show-payload"], { XWATCH_HOME: h }, { ...io, cwd: r }, { mapper: mapper() as never, fetch: b.fetch, endpoint: b.endpoint }), 0);
  assert.ok(out.join("").includes('"share":1'), "--show-payload shows exactly what would be sent");
  await writeShare(h, false);
  await run();
  sent = b.calls.filter((c) => c.path === "/v1/check").at(-1)!.body;
  assert.ok(!sent.includes('"share"'), "off again: no flag from the next check");
});

test("share off: off on this machine first, then the signed leave; fixed words, never the server's", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true);
  await runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: mapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: 4 }); // registers the install
  const { io, out } = ioOf();
  assert.equal(await runBrain(["share", "off"], { XWATCH_HOME: h, XWATCH_BRAIN_URL: "https://brain.test" }, { ...io, isTTY: false }, { fetch: b.fetch }), 0);
  assert.equal(b.calls.filter((c) => c.path === "/v1/g2/leave").length, 1, "one signed leave");
  assert.equal((await readConsent(h))!.share!.on, false);
  const text = out.join("");
  assert.match(text, /removed \(3\)/); assert.ok(text.includes(SHARE_OFF_NOTE), "says closed weeks cannot be removed");
  assert.ok(!text.includes("SERVER TEXT"), "the brain's text is never printed");
});

test("share off when the brain cannot be reached: still off here, says to run it again", async () => {
  const b = fakeBrain(503); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true);
  await runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: mapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: 4 });
  const { io, out } = ioOf();
  assert.equal(await runBrain(["share", "off"], { XWATCH_HOME: h, XWATCH_BRAIN_URL: "https://brain.test" }, { ...io, isTTY: false }, { fetch: b.fetch }), 1);
  assert.equal(shareStatus(await readConsent(h)), "off", "off on this machine even though the leave failed");
  assert.match(out.join(""), /could not be removed yet.*again/s);
  assert.ok(out.join("").includes(SHARE_OFF_NOTE));
});

test("share off for an install the brain never saw sends nothing; status words", async () => {
  const b = fakeBrain(); const h = home(); await writeConsent(h, "allowed"); await writeShare(h, true); await loadOrCreateInstall(h);
  const { io, out } = ioOf();
  assert.equal(await runBrain(["share", "status"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 0);
  assert.match(out.join(""), /Shared threat brain: on/);
  assert.equal(await runBrain(["share", "off"], { XWATCH_HOME: h, XWATCH_BRAIN_URL: "https://brain.test" }, { ...io, isTTY: false }, { fetch: b.fetch }), 0);
  assert.equal(b.calls.length, 0, "no install registered: nothing to remove, nothing sent");
  out.length = 0;
  assert.equal(await runBrain(["status"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 0);
  assert.match(out.join(""), /shared threat brain: off/);
});

// ---------------------------------------------------------------- fix round (24 Dec 2026) ----------------------------
const check = (b: ReturnType<typeof fakeBrain>, h: string, r: string, extra: Record<string, unknown> = {}) =>
  runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: mapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: 4, ...extra });
const leaves = (b: ReturnType<typeof fakeBrain>) => b.calls.filter((c) => c.path === "/v1/g2/leave");
const off = (b: ReturnType<typeof fakeBrain>, h: string, io: ReturnType<typeof ioOf>["io"]) =>
  runBrain(["share", "off"], { XWATCH_HOME: h, XWATCH_BRAIN_URL: "https://brain.test" }, { ...io, isTTY: false }, { fetch: b.fetch });

test("L6: the share wording is pinned to its version (any change to section 8A text must bump SHARE_VERSION and this pin)", () => {
  assert.equal(SHARE_VERSION, "g2-2026-12-24");
  assert.equal(createHash("sha256").update(shareText()).digest("hex"), "4633a82d6f39b1f6e0efedf1bda4a530c7a692e9464c491dde4da979106e956b");
});

test("auto 26 + L6: every brain yes other than allowed (not now, off) and a re-allow after a Brain Terms change clear the share yes, and say so", async () => {
  // not now (the brain yes asked again and declined)
  const h = home(); await writeConsent(h, "allowed"); await writeShare(h, true);
  const { io, out } = ioOf();
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, isTTY: true, prompt: async () => "n" }), 1);
  assert.ok(out.join("").includes(SHARE_CLEARED_NOTE), "told");
  assert.equal((await readConsent(h))!.share!.on, false);
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, ...yes }), 0);
  assert.equal(shareStatus(await readConsent(h)), "off", "a later allow does not resume it");
  // a Brain Terms change: the yes goes stale (needs_brain), and the re-allow does NOT resume sharing
  const h2 = home(); await writeConsent(h2, "allowed", new Date(), "1999-01-01"); await writeShare(h2, true);
  assert.equal(shareStatus(await readConsent(h2)), "needs_brain"); assert.equal(sharing(await readConsent(h2)), false);
  const o2 = ioOf();
  assert.equal(await runBrain(["share", "status"], { XWATCH_HOME: h2 }, { ...o2.io, isTTY: false }), 0);
  assert.match(o2.out.join(""), /resumes only after a fresh yes with `xwatch brain share on`/);
  assert.equal((await writeConsentNoting(h2, "allowed")).shareCleared, true);
  assert.equal(shareStatus(await readConsent(h2)), "off");
  // the MCP path tells the person through its notice line
  const h3 = home(); await writeConsent(h3, "allowed", new Date(), "1999-01-01"); await writeShare(h3, true);
  const notices: string[] = [];
  await check(fakeBrain(), h3, repo(), { ask: async () => "allow", onNotice: (l: string) => notices.push(l) });
  assert.ok(notices.includes(SHARE_CLEARED_NOTE)); assert.equal(shareStatus(await readConsent(h3)), "off");
});

test("M3: switched off while a check is in flight = the flag is dropped (sent log and wire the same), never added", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true);
  // the IaC scan runs after the summary was built: `share off` lands there, in the gap before the send
  const res = await check(b, h, r, { iac: async () => { await writeShare(h, false); return null; } });
  const sent = b.calls.filter((c) => c.path === "/v1/check").at(-1)!.body;
  assert.ok(!sent.includes('"share"'), "no flag on the wire");
  assert.equal(readFileSync(res.sentLog!, "utf8").includes('"share"'), false, "nor in the sent log");
  assert.equal(await everShared(h), false, "no flagged send, no marker");
  // the other way round: switched ON mid-check never adds the flag
  await writeShare(h, false);
  await check(b, h, r, { iac: async () => { await writeShare(h, true); return null; } });
  assert.ok(!b.calls.filter((c) => c.path === "/v1/check").at(-1)!.body.includes('"share"'));
});

test("L7: the marker is written before the first flagged send; share off after consent.json was lost and the registration cleared still sends the leave", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true);
  await check(b, h, r);
  assert.equal(await everShared(h), true);
  rmSync(join(h, "consent.json"));
  const st = JSON.parse(readFileSync(join(h, "state.json"), "utf8")); writeFileSync(join(h, "state.json"), JSON.stringify({ ...st, registered: null }), { mode: 0o600 });
  const { io, out } = ioOf();
  assert.equal(await off(b, h, io), 0);
  assert.equal(leaves(b).length, 1, "the signed leave went out anyway");
  assert.match(out.join(""), /removed \(3\)/);
  // a failure says "removal unconfirmed" and exits non-zero; the marker is never cleared
  const b2 = fakeBrain(401); const o2 = ioOf();
  writeFileSync(join(h, "state.json"), JSON.stringify({ ...st, registered: null }), { mode: 0o600 });
  for (const [k, v] of b.keys) b2.keys.set(k, v);
  assert.equal(await off(b2, h, o2.io), 1);
  assert.match(o2.out.join(""), /Removal unconfirmed/);
  assert.equal(await everShared(h), true, "kept after a 401");
  // an unreadable marker = maybe: still sends; no endpoint = unconfirmed
  writeFileSync(join(h, "g2-shared"), "garbage", { mode: 0o600 });
  assert.equal(await everShared(h), null);
  const o3 = ioOf();
  assert.equal(await runBrain(["share", "off"], { XWATCH_HOME: h }, { ...o3.io, isTTY: false }), 1);
  assert.match(o3.out.join(""), /Removal unconfirmed/);
});

test("L8: a 401 stale_week (the brain's actual reply) is re-signed and retried once with a fresh ts; a plain 401 is not retried", async () => {
  const b = fakeBrain(200, [{ status: 401, text: '{"error":"stale_week"}' }]); const h = home(); const r = repo();
  await writeConsent(h, "allowed"); await writeShare(h, true); await check(b, h, r);
  const { io, out } = ioOf();
  assert.equal(await off(b, h, io), 0);
  const l = leaves(b); assert.equal(l.length, 2, "one retry");
  assert.notEqual(l[0]!.headers["x-xw-ts"], l[1]!.headers["x-xw-ts"], "signed again with a fresh ts");
  assert.match(out.join(""), /removed \(3\)/);
  const b2 = fakeBrain(200, [{ status: 401, text: '{"error":"unauthorized"}' }]); const h2 = home(); const r2 = repo();
  await writeConsent(h2, "allowed"); await writeShare(h2, true); await check(b2, h2, r2);
  const o2 = ioOf();
  assert.equal(await off(b2, h2, o2.io), 1);
  assert.equal(leaves(b2).length, 1, "no retry on a plain 401");
  // two stale_week answers in a row: one retry only, then unconfirmed
  const b3 = fakeBrain(200, [{ status: 401, text: '{"error":"stale_week"}' }, { status: 401, text: '{"error":"stale_week"}' }]); const h3 = home();
  await writeConsent(h3, "allowed"); await writeShare(h3, true); await check(b3, h3, repo());
  assert.equal(await off(b3, h3, ioOf().io), 1); assert.equal(leaves(b3).length, 2);
});

test("auto #36: share off with an unreadable consent.json (mode 0644 / malformed) atomically replaces it with a fail-closed record (brain off, share off), sends the leave, exits 0", async () => {
  for (const spoil of [(f: string) => chmodSync(f, 0o644), (f: string) => writeFileSync(f, "{not json", { mode: 0o600 })]) {
    const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true); await check(b, h, r);
    spoil(join(h, "consent.json"));
    const { io, out } = ioOf();
    assert.equal(await off(b, h, io), 0);
    assert.match(out.join(""), /replaced with a record that keeps the brain and the shared threat brain off/);
    assert.equal(leaves(b).length, 1, "the leave was sent"); assert.match(out.join(""), /removed \(3\)/);
    assert.equal(statSync(join(h, "consent.json")).mode & 0o777, 0o600);
    const rec = await readConsent(h); // round-trips the strict key check
    assert.equal(shareStatus(rec), "off"); assert.equal(rec?.share?.on, false); assert.equal(rec?.state, "off");
    assert.equal(sharing(rec), false);
  }
});

test("auto #36: share off when the fail-closed replace itself fails: still sends the leave, says the local switch-off failed, exits 1; a missing file = already off", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed"); await writeShare(h, true); await check(b, h, r);
  const f = join(h, "consent.json"); rmSync(f); mkdirSync(f); writeFileSync(join(f, "x"), "x"); // a non-empty directory: unreadable AND not replaceable
  const { io, out } = ioOf();
  assert.equal(await off(b, h, io), 1);
  assert.match(out.join(""), /Switching off on this machine FAILED/);
  assert.equal(leaves(b).length, 1, "the leave was still sent"); assert.match(out.join(""), /removed \(3\)/);
  rmSync(f, { recursive: true });
  const o2 = ioOf();
  assert.equal(await off(b, h, o2.io), 0, "missing = already off");
  assert.match(o2.out.join(""), /The shared threat brain is off on this machine/);
});
