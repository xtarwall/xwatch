/**
 * The shared threat brain switch (Brain API Terms section 8A): `xwatch brain share on | off | status`.
 * Its own yes, default off, never set by `xwatch brain allow`, never without a person at a terminal; the summary carries
 * `share: 1` only while it is on; `off` stops at once and then sends the signed leave.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runBrain } from "../src/cli/brain.ts";
import { runCheck } from "../src/cli/check.ts";
import { runAppCheck } from "../src/app/check-app.ts";
import { SHARE_LINES, SHARE_OFF_NOTE, SHARE_VERSION, readConsent, shareStatus, sharing, writeConsent, writeShare } from "../src/brain/consent.ts";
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
function fakeBrain(leaveStatus = 200) {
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
  await writeConsent(h, "allowed"); // e.g. the MCP re-ask after a Brain Terms change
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
