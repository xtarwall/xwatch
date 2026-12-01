/**
 * L5: the zero-config app check (`xwatch check`, MCP tool `xtarwall_check_app`, MCP prompt `xwatch`), the one yes
 * (`xwatch brain allow|off|status`, MCP elicitation), the signed brain client against a FAKE brain that speaks the
 * brain-l3 wire format (no real network), the offline fallback and the report.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify, createPublicKey, randomBytes } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { runAppCheck, renderReport, type AppCheckDeps } from "../src/app/check-app.ts";
import { runCheck } from "../src/cli/check.ts";
import { runBrain } from "../src/cli/brain.ts";
import { runSent } from "../src/cli/sent.ts";
import { brainStatus } from "../src/brain/status.ts";
import { CONSENT_FALLBACK, CONSENT_LINES, writeConsent, readConsent } from "../src/brain/consent.ts";
import { brainEndpoint, kidFor, leadingZeroBits, solvePow, POW_BITS, POW_NOTICE, type FetchLike } from "../src/brain/client.ts";
import { SIG_CONTEXT } from "../src/brain/schema-v1.ts";
import type { RawAppFacts } from "../src/brain/payload.ts";
import { createWatchServer } from "../src/mcp/server.ts";
import { XtarwallWatch, loadWatchConfig } from "../src/mcp/watch.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-l5-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...a], { encoding: "utf8" });

function repo(files: Record<string, string> = { "README.md": "x\n" }): string {
  const r = join(tmp, `repo${++n}`);
  for (const [f, body] of Object.entries(files)) { mkdirSync(join(r, f, ".."), { recursive: true }); writeFileSync(join(r, f), body); }
  g(r, "init", "-q", "-b", "main"); g(r, "add", "."); g(r, "commit", "-q", "-m", "init");
  return r;
}
const home = () => join(tmp, `home${++n}`);

const FACTS: RawAppFacts = {
  framework: "next-app", frameworkMajor: 15, auth: "session", authProvider: "supabase", dataStore: "supabase", deployHint: "vercel",
  deps: ["stripe", "@supabase/supabase-js"],
  routes: [
    { method: "POST", path: "/api/credits/redeem", file: "app/api/credits/redeem/route.ts", line: 12, guard: "none", touches: ["credits"], rateLimited: false },
    { method: "GET", path: "/api/admin/users", file: "app/api/admin/users/route.ts", line: 5, guard: "none", touches: ["admin", "personal_data"] },
    { method: "GET", path: "/api/health", file: "app/api/health/route.ts", line: 1, guard: "none", touches: [] },
    { method: "HEAD", path: "/api/ping", file: "app/api/ping/route.ts", line: 2 },
  ],
};
const fakeMapper = () => ({
  last: { coverage: [{ file: "app/api/dyn/route.ts", line: 3, reason: "dynamic_path" as const }, { file: "app/api/health/route.ts", line: 1, reason: "over_route_cap" as const }] },
  async map() { return FACTS; },
});

type Behaviour = "good" | "unsigned" | "wrongkey" | "expired" | "unknownHandle" | "otherReq" | "replay" | "busy" | 401 | 429 | 503 | "throw";

/** A fake brain speaking brain-l3's wire format; it also verifies the client's own signatures and strictly rising ts. */
function fakeBrain(behaviour: Behaviour = "good") {
  const kp = generateKeyPairSync("ed25519");
  const pub = (kp.publicKey.export({ format: "jwk" }) as { x: string }).x;
  const other = generateKeyPairSync("ed25519");
  const keys = new Map<string, string>();
  let lastTs = 0;
  let last: string | null = null;
  const state = { calls: [] as string[], behaviour, lastBody: "", nonces: new Set<string>(), installStatus: 200 };
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const v = (pubB64: string, sig: string, msg: string) => edVerify(null, Buffer.from(msg), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: pubB64 }, format: "jwk" }), Buffer.from(sig, "base64url"));
  const fetch: FetchLike = async (url, init) => {
    state.calls.push(new URL(url).pathname);
    const reply = (status: number, text: string) => ({ status, text: async () => text });
    if (state.behaviour === "throw") throw new Error("ECONNREFUSED");
    if (url.endsWith("/v1/install")) {
      const b = JSON.parse(init.body);
      assert.deepEqual(Object.keys(b), ["v", "pub", "ts", "nonce", "pow", "sig"], "install body keys in contract order");
      assert.match(b.nonce, /^[A-Za-z0-9_-]{22}$/); assert.match(b.pow, /^[0-9a-z]{1,16}$/);
      assert.ok(!state.nonces.has(b.nonce), "a fresh nonce per install attempt"); state.nonces.add(b.nonce);
      const pd = createHash("sha256").update(`xwatch-pow-v1\n${b.pub}\n${b.ts}\n${b.nonce}\n${b.pow}`).digest();
      assert.ok(leadingZeroBits(pd) >= TEST_POW_BITS, "proof-of-work meets the bits");
      assert.ok(v(b.pub, b.sig, `xwatch-install-v2\n${b.pub}\n${b.ts}\n${b.nonce}`), "install signature verifies (v2, with nonce)");
      if (state.installStatus !== 200) return reply(state.installStatus, JSON.stringify({ error: "bad_request" }));
      const id = sha("xwatch-install-id\n" + b.pub).slice(0, 32);
      keys.set(id, b.pub);
      return reply(200, JSON.stringify({ v: 1, installId: id }));
    }
    if (typeof state.behaviour === "number") return reply(state.behaviour, JSON.stringify({ error: "x" }));
    const id = init.headers["x-xw-install"]!, ts = init.headers["x-xw-ts"]!, sig = init.headers["x-xw-sig"]!;
    assert.ok(keys.has(id), "registered before check");
    assert.ok(Number(ts) > lastTs, "x-xw-ts strictly increasing"); lastTs = Number(ts);
    assert.ok(v(keys.get(id)!, sig, `xwatch-check-v1\n${id}\n${ts}\n${sha(init.body)}`), "check signature verifies");
    state.lastBody = init.body;
    if (state.behaviour === "replay" && last) return reply(200, last);
    const s = JSON.parse(init.body);
    const findings = s.routes.filter((r: any) => r.touches.includes("credits")).map((r: any) => ({
      h: state.behaviour === "unknownHandle" ? "r0" : r.h, sev: "high", cwe: "CWE-362",
      title: "Credits can likely be redeemed twice by sending two requests at once. <img src=x> [x](http://e.vil) @team",
      fix: ["Wrap the read and the write in one database transaction.", "Add a unique key on (user, code)."], xguardKind: true,
    }));
    const iat = Math.floor(Date.now() / 1000) - (state.behaviour === "expired" ? 900 : 0);
    const body = {
      v: 1, run: randomBytes(8).toString("hex"), mode: state.behaviour === "busy" ? "busy" : "online", iat, exp: iat + 300, kid: kidFor(pub),
      req: (state.behaviour === "otherReq" ? sha(init.body + " ") : sha(init.body)).slice(0, 32),
      coverage: { areas: 4, routesChecked: s.routes.length }, findings,
      closing: findings.length ? [{ product: "XGuard", text: `${findings.length} of these ${findings.length} are kinds of weak spot XGuard is built to prove <b>.` }, { product: "XShield", text: "XShield (protect, coming): your 1 money route has no rate limit we could see." }] : [],
    };
    const key = state.behaviour === "wrongkey" ? other.privateKey : kp.privateKey;
    let sigOut = edSign(null, Buffer.from(SIG_CONTEXT + JSON.stringify(body)), key).toString("base64url");
    if (state.behaviour === "unsigned") sigOut = "A".repeat(86);
    last = JSON.stringify({ ...body, sig: sigOut });
    return reply(200, last);
  };
  return { fetch, endpoint: { url: "https://brain.test", pub }, state };
}

const TEST_POW_BITS = 8;
async function check(h: string, r: string, extra: Partial<AppCheckDeps> = {}) {
  return runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: fakeMapper(), powBits: TEST_POW_BITS, ...extra });
}

test("offline before any yes: nothing is sent, public checks run, the report says how to allow", async () => {
  const b = fakeBrain(); const h = home(); const r = repo();
  const res = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.equal(b.state.calls.length, 0);
  assert.equal(res.mode, "offline"); assert.equal(res.sentLog, null);
  const text = renderReport(res);
  assert.match(text, /Offline: public checks only\. The free Xtarwall brain checks more\./);
  assert.ok(text.includes(CONSENT_FALLBACK));
  assert.match(text, /\[high\]  POST \/api\/credits\/redeem   app\/api\/credits\/redeem\/route\.ts:12/);
  assert.match(text, /GET \/api\/admin\/users/);
  assert.match(text, /app\/api\/dyn\/route\.ts:3  the path is built at run time/);
  assert.match(text, /HEAD \/api\/ping/);
  assert.ok(!text.includes("over the summary") || !/health/.test(text.split("4. Not assessed")[1]!), "the mapper's own over-cap entry is dropped");
  assert.ok(!/nothing missed/i.test(text) && !/Confirmed/.test(text) && !/What the other Xtarwall/.test(text));
});

test("no call when the yes is off, not-now, or for an older Brain Terms version", async () => {
  for (const [state, terms] of [["off", undefined], ["not_now", undefined], ["allowed", "1999-01-01"]] as const) {
    const b = fakeBrain(); const h = home(); const r = repo();
    await writeConsent(h, state, new Date(), terms);
    const res = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
    assert.equal(b.state.calls.length, 0, state);
    assert.equal(res.mode, "offline");
  }
});

test("no pinned key and a non-https URL never call out; the shipped default is the live brain, and a network failure falls back offline", async () => {
  assert.equal(brainEndpoint({}, ""), "unavailable");
  const live = brainEndpoint({}) as any;
  assert.equal(typeof live, "object"); assert.match(JSON.stringify(live), /xtarwall-brain\.xtarwall\.workers\.dev/);
  assert.equal(brainEndpoint({ XWATCH_BRAIN_URL: "http://brain.example.com" }, "A".repeat(43)), "bad_url");
  assert.notEqual(typeof brainEndpoint({ XWATCH_BRAIN_URL: "http://127.0.0.1:8787" }, "A".repeat(43)), "string");
  const h = home(); const r = repo(); await writeConsent(h, "allowed");
  let called = 0;
  const res = await check(h, r, { fetch: async () => { called++; throw new Error("no"); } });
  assert.ok(called >= 1); assert.equal(res.mode === "online", false); assert.ok(res.offlineWhy);
  assert.doesNotThrow(() => renderReport(res));
});

test("with the yes and a good signed answer: online report, handles re-attached locally, sent log = exact body, one registration", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed");
  const res = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.equal(res.mode, "online");
  assert.deepEqual(b.state.calls, ["/v1/install", "/v1/check"]);
  assert.equal(readFileSync(res.sentLog!, "utf8"), b.state.lastBody);
  assert.equal(statSync(res.sentLog!).mode & 0o777, 0o600);
  assert.ok(!b.state.lastBody.includes("credits/redeem") && !b.state.lastBody.includes("route.ts"));
  const text = renderReport(res);
  assert.match(text, /2\. Picked 4 check areas for this app \(free Xtarwall brain\)/);
  assert.match(text, /\[high\]  POST \/api\/credits\/redeem   app\/api\/credits\/redeem\/route\.ts:12/);
  assert.match(text, /CWE-362/);
  assert.match(text, /What the other Xtarwall products would do for this app/);
  assert.match(text, /XGuard: 1 of these 1 are kinds of weak spot XGuard is built to prove/);
  assert.ok(text.includes("   XShield (protect, coming): your 1 money route") && !text.includes("XShield: XShield"), "a line that already names its product is not prefixed twice");
  assert.match(text, /What was sent to the brain: .*sent\/.*\.json \(no code, no file names, no route names\)/);
  await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.deepEqual(b.state.calls, ["/v1/install", "/v1/check", "/v1/check"], "registered once");
});

test("any bad answer or error falls back to offline checks and says why", async () => {
  const cases: [Behaviour, string][] = [
    ["unsigned", "bad_answer"], ["wrongkey", "bad_answer"], ["expired", "bad_answer"], ["unknownHandle", "bad_answer"],
    ["otherReq", "bad_answer"], ["busy", "busy"], [401, "unauthorized"], [429, "quota"], [503, "busy"], ["throw", "network"],
  ];
  for (const [beh, why] of cases) {
    const b = fakeBrain(beh); const h = home(); const r = repo(); await writeConsent(h, "allowed");
    const res = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
    assert.equal(res.mode, "offline", String(beh)); assert.equal(res.offlineWhy, why, String(beh));
    assert.equal(res.closing.length, 0);
    assert.match(renderReport(res), /Why offline: /);
  }
  // replay: the brain (or someone in the middle) hands back an earlier signed answer for the same body
  const b = fakeBrain("good"); const h = home(); const r = repo(); await writeConsent(h, "allowed");
  assert.equal((await check(h, r, { fetch: b.fetch, endpoint: b.endpoint })).mode, "online");
  b.state.behaviour = "replay";
  const again = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.equal(again.mode, "offline"); assert.equal(again.offlineWhy, "bad_answer");
});

test("xwatch brain allow needs a human at a terminal; off and status", async () => {
  const h = home(); const out: string[] = []; const err: string[] = [];
  const io = { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) };
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 1);
  assert.equal(await readConsent(h), null, "no yes stored without a terminal");
  for (const l of CONSENT_LINES) assert.ok(out.join("").includes(l), "Part B words shown verbatim");
  assert.equal(await runBrain(["allow", "--yes"], { XWATCH_HOME: h }, { ...io, isTTY: true, prompt: async () => "y" }), 2, "no flag can grant it");
  assert.equal(await runBrain(["allow"], { XWATCH_HOME: h }, { ...io, isTTY: true, prompt: async () => "y" }), 0);
  assert.equal((await readConsent(h))!.state, "allowed");
  assert.equal(statSync(join(h, "consent.json")).mode & 0o777, 0o600);
  out.length = 0;
  assert.equal(await runBrain(["status"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 0);
  const st = out.join("");
  assert.match(st, /install id:\s+[0-9a-f]{32}/); assert.match(st, /your yes:\s+allowed/); assert.match(st, /Brain Terms:/); assert.match(st, /20 brain checks a day/);
  assert.equal(await runBrain(["off"], { XWATCH_HOME: h }, { ...io, isTTY: false }), 0);
  assert.equal((await readConsent(h))!.state, "off");
});

test("xwatch check (CLI) prints the same report; --show-payload still sends nothing", async () => {
  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed");
  const out: string[] = [];
  const io = { stdout: (s: string) => out.push(s), stderr: () => {}, cwd: r };
  assert.equal(await runCheck([], { XWATCH_HOME: h }, io, { mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS }), 0);
  assert.match(out.join(""), /XWatch: checking your app \(no attacks are run\)/);
  assert.match(out.join(""), /free Xtarwall brain\)/);
  out.length = 0; b.state.calls.length = 0;
  assert.equal(await runCheck(["--show-payload"], { XWATCH_HOME: h }, io, { mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS }), 0);
  assert.equal(b.state.calls.length, 0); assert.doesNotThrow(() => JSON.parse(out.join("")));
});

test("the real mapper is wired in: a Next.js app is understood", async () => {
  const r = repo({
    "package.json": JSON.stringify({ dependencies: { next: "15.0.0", stripe: "17.0.0" } }),
    "app/api/pay/route.ts": "export async function POST(req: Request) {\n  return Response.json({ ok: true });\n}\n",
  });
  const out: string[] = [];
  assert.equal(await runCheck([], { XWATCH_HOME: home() }, { stdout: (s) => out.push(s), stderr: () => {}, cwd: r }), 0);
  assert.match(out.join(""), /Next\.js \(app router\) 15 · .* · 1 routes/);
});

async function mcp(h: string, b: ReturnType<typeof fakeBrain>, elicit?: (req: any) => any) {
  const watch = new XtarwallWatch(await loadWatchConfig({}));
  const server = createWatchServer(watch, { env: { XWATCH_HOME: h }, mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS });
  const client = new Client({ name: "t", version: "1" }, { capabilities: elicit ? { elicitation: {} } : {} });
  if (elicit) client.setRequestHandler(ElicitRequestSchema, elicit);
  const [a, c] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(c)]);
  return client;
}
const textOf = (res: any) => res.content[0].text as string;

test("MCP: prompt xwatch, tool listed, elicitation asks once with the Part B words, brain text is escaped", async () => {
  const b = fakeBrain(); const h = home(); const r = repo();
  let asked = 0; let msg = "";
  const client = await mcp(h, b, async (req: any) => { asked++; msg = req.params.message; return { action: "accept", content: { allow: true } }; });
  const prompts = await client.listPrompts();
  assert.deepEqual(prompts.prompts.map((p) => p.name), ["xwatch"]);
  const p = await client.getPrompt({ name: "xwatch" });
  assert.match((p.messages[0]!.content as any).text, /Run xtarwall_check_app on this repo, show the report, then offer to apply the fixes one by one\./);
  assert.ok((await client.listTools()).tools.some((t) => t.name === "xtarwall_check_app"));
  const res = await client.callTool({ name: "xtarwall_check_app", arguments: { repoPath: r } });
  assert.equal(asked, 1); assert.ok(CONSENT_LINES.every((l) => msg.includes(l)));
  const t = textOf(res);
  assert.match(t, /free Xtarwall brain\)/);
  assert.ok(!t.includes("<img") && t.includes("&lt;img") && !t.includes("](http") && !t.includes("@team"), "brain text is Markdown-escaped data");
  await client.callTool({ name: "xtarwall_check_app", arguments: { repoPath: r } });
  assert.equal(asked, 1, "asked once");
});

test("MCP: declined or no elicitation = offline with the allow line; arguments can never grant the yes", async () => {
  const b = fakeBrain(); const h = home(); const r = repo();
  const client = await mcp(h, b, async () => ({ action: "decline" }));
  const t = textOf(await client.callTool({ name: "xtarwall_check_app", arguments: { repoPath: r } }));
  assert.match(t, /Offline: public checks only/); assert.equal(b.state.calls.length, 0);
  assert.equal((await readConsent(h))!.state, "not_now");
  const h2 = home(); const plain = await mcp(h2, b);
  const t2 = textOf(await plain.callTool({ name: "xtarwall_check_app", arguments: { repoPath: r } }));
  assert.ok(t2.includes("xwatch brain allow")); assert.equal(b.state.calls.length, 0);
  const bad = await plain.callTool({ name: "xtarwall_check_app", arguments: { repoPath: r, consent: true } });
  assert.equal(bad.isError, true); assert.match(textOf(bad), /bad_arg/);
  assert.equal(await readConsent(h2), null); assert.ok(!existsSync(join(h2, "sent")));
});

test("MCP: with DH_MCP_ALLOWED_ROOTS set to a subfolder, the app check refuses a repo whose work tree is wider", async () => {
  const b = fakeBrain(); const h = home(); const r = repo({ "README.md": "x\n", "sub/a.txt": "y\n" });
  const sub = join(r, "sub");
  const watch = new XtarwallWatch(await loadWatchConfig({ DH_MCP_ALLOWED_ROOTS: sub }));
  const server = createWatchServer(watch, { env: { XWATCH_HOME: h }, mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS });
  const client = new Client({ name: "t", version: "1" }, { capabilities: {} });
  const [a, c] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(c)]);
  const res: any = await client.callTool({ name: "xtarwall_check_app", arguments: { repoPath: sub } });
  assert.match(JSON.stringify(res), /outside_allowed_roots/);
});

test("install v2: 20-bit proof-of-work + fresh nonce, notice shown off stdout; a refused install retries with a new nonce", async () => {
  // the real 20 bits once (the brain's number), to keep the cost honest
  const t0 = Date.now();
  const nonce = randomBytes(16).toString("base64url");
  const pow = solvePow("A".repeat(43), 1764590000000, nonce);
  assert.equal(POW_BITS, 20);
  assert.ok(leadingZeroBits(createHash("sha256").update(`xwatch-pow-v1\n${"A".repeat(43)}\n1764590000000\n${nonce}\n${pow}`).digest()) >= 20);
  assert.ok(Date.now() - t0 < 30_000);
  assert.equal(leadingZeroBits(Uint8Array.from([0, 0, 0x0f, 0xff])), 20);
  assert.equal(leadingZeroBits(Uint8Array.from([0x80])), 0);

  const b = fakeBrain(); const h = home(); const r = repo(); await writeConsent(h, "allowed");
  b.state.installStatus = 400; // e.g. the brain saw this body before (replay) or is over a mint cap
  const notices: string[] = [];
  const out: string[] = []; const err: string[] = [];
  const io = { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), cwd: r };
  assert.equal(await runCheck([], { XWATCH_HOME: h }, io, { mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS }), 0);
  assert.match(out.join(""), /Offline/); assert.ok(!out.join("").includes(POW_NOTICE), "the notice never reaches stdout");
  assert.ok(err.join("").includes(POW_NOTICE), "the notice goes to stderr");
  b.state.installStatus = 200;
  const res = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint, onNotice: (l) => notices.push(l) });
  assert.equal(res.mode, "online"); assert.deepEqual(notices, [POW_NOTICE]);
  assert.equal(b.state.nonces.size, 2, "two install attempts, two different nonces");
  const again = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint, onNotice: (l) => notices.push(l) });
  assert.equal(again.mode, "online"); assert.equal(notices.length, 1, "registered once: no second proof-of-work");
});

test("brain off works and holds; status carries consent, install id, terms version and today's limits; sent --last prints the last body", async () => {
  const b = fakeBrain(); const h = home(); const r = repo();
  // before anything: status creates nothing
  const s0 = await brainStatus({ XWATCH_HOME: h });
  assert.equal(s0.consent, "not_asked"); assert.equal(s0.installId, null); assert.equal(s0.today.brainChecksSent, 0);
  assert.ok(!existsSync(join(h, "install.json")), "status never creates the install key");
  const err: string[] = []; const out: string[] = [];
  const sio = { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) };
  assert.equal(await runSent(["--last"], { XWATCH_HOME: h }, sio), 1);
  assert.equal(await runSent([], { XWATCH_HOME: h }, sio), 2);
  await writeConsent(h, "allowed");
  const on = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.equal(on.mode, "online");
  out.length = 0;
  assert.equal(await runSent(["--last"], { XWATCH_HOME: h }, sio), 0);
  assert.equal(out.join(""), b.state.lastBody, "byte for byte what the brain received");
  assert.equal(out.join(""), readFileSync(on.sentLog!, "utf8"));
  const s1 = await brainStatus({ XWATCH_HOME: h });
  assert.equal(s1.consent, "allowed"); assert.match(s1.installId!, /^[0-9a-f]{32}$/); assert.equal(s1.today.brainChecksSent, 1);
  assert.deepEqual(s1.today.limits, { checksPerRepoPerDay: 20, reposPerInstallPerDay: 3 }); assert.equal(s1.termsVersion, s1.consentGiven!.terms);
  // off: nothing more is sent, the report says why
  const bio = { stdout: () => {}, stderr: () => {}, isTTY: false };
  assert.equal(await runBrain(["off"], { XWATCH_HOME: h }, bio), 0);
  b.state.calls.length = 0;
  const off = await check(h, r, { fetch: b.fetch, endpoint: b.endpoint });
  assert.equal(off.mode, "offline"); assert.equal(off.consent, "off"); assert.equal(b.state.calls.length, 0);
  assert.match(renderReport(off), /brain is off on this machine/);
  assert.equal((await brainStatus({ XWATCH_HOME: h })).consent, "off");
  // the MCP tool carries the same brain block
  const watch = new XtarwallWatch(await loadWatchConfig({}));
  const server = createWatchServer(watch, { env: { XWATCH_HOME: h }, mapper: fakeMapper(), fetch: b.fetch, endpoint: b.endpoint, powBits: TEST_POW_BITS });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "t", version: "1" });
  await server.connect(st); await client.connect(ct);
  const res = await client.callTool({ name: "xtarwall_status", arguments: {} }) as { content: { text: string }[] };
  const j = JSON.parse(res.content[0]!.text);
  assert.equal(j.brain.consent, "off"); assert.equal(j.brain.installId, s1.installId); assert.equal(j.brain.termsVersion, s1.termsVersion);
  assert.equal(j.brain.today.brainChecksSent, 1); assert.deepEqual(j.brain.today.limits, { checksPerRepoPerDay: 20, reposPerInstallPerDay: 3 });
  await client.close();
});
