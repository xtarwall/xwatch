/**
 * P2-05: Xtarwall Watch over A2A 1.0, driven by a spec-shaped JSON-RPC client (fetch + `A2A-Version: 1.0`):
 * the real `dh a2a serve` for the card / auth / start refusals, and the same server in-process (port 0) where the
 * test must see the fixture runner's call counter.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { request as httpRequest } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadWatchConfig } from "../src/mcp/watch.ts";
import { startA2aServer } from "../src/a2a/server.ts";
import { loadAuth } from "../src/a2a/auth.ts";
import { mintCapability, newCapabilitySecret, keyringFromBinding, type GrantRecord } from "../src/core/capability.ts";
import fixtureCandidates, { FIXTURE_TARGET, runnerCalls } from "./mcp-candidates.fixture.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const DH = join(HERE, "..", "..", "bin", "dh.ts");
const FAKE_KEY = "sk-test-NOT-A-REAL-KEY-a2a-41c9";
const TOKEN = "tok-" + randomUUID() + "-" + randomUUID();
const OTHER_TOKEN = "tok-" + randomUUID() + "-other-" + randomUUID();

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xtarwall-a2a-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
const tokenFile = join(tmp, "tokens.sha256");
writeFileSync(tokenFile, [TOKEN, OTHER_TOKEN].map((t) => "sha256:" + createHash("sha256").update(t).digest("hex")).join("\n") + "\n", { mode: 0o600 });

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}
function makeRepo(name: string): string {
  const r = join(tmp, name);
  mkdirSync(join(r, "src", "api", "orders"), { recursive: true });
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 1;\n");
  g(r, "init", "-q", "-b", "main"); g(r, "add", "."); g(r, "commit", "-q", "-m", "init");
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 2;\n");
  return r;
}
const repo = makeRepo("repo");
const outside = join(tmp, "outside");
mkdirSync(outside);
symlinkSync(outside, join(repo, "escape-link"));

const transcript: string[] = [];
type Srv = { url: string; close: () => Promise<void> };

async function rpc(s: Srv, method: string, params: unknown, o: { token?: string | null; version?: string | null; raw?: string } = {}) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  const tok = o.token === undefined ? TOKEN : o.token;
  if (tok) headers.authorization = `Bearer ${tok}`;
  const v = o.version === undefined ? "1.0" : o.version;
  if (v) headers["A2A-Version"] = v;
  const r = await fetch(s.url + "/a2a/v1", { method: "POST", headers, body: o.raw ?? JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const text = await r.text();
  transcript.push(text);
  return { status: r.status, headers: r.headers, body: text ? JSON.parse(text) : null };
}
const msg = (data: Record<string, unknown>) => ({ message: { messageId: randomUUID(), role: "ROLE_USER", parts: [{ data }] } });

async function untilDone(s: Srv, id: string, token = TOKEN) {
  for (let i = 0; i < 100; i++) {
    const r = await rpc(s, "GetTask", { id }, { token });
    const st = r.body.result?.status?.state;
    if (["TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_REJECTED"].includes(st)) return r.body.result;
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error("task did not finish");
}

async function inProc(env: Record<string, string>, seams: { candidates?: boolean; grants?: unknown[] } = {}, extra: { maxBodyBytes?: number } = {}): Promise<Srv> {
  const full = { DH_A2A_TOKEN_SHA256_FILE: tokenFile, OPENAI_API_KEY: FAKE_KEY, ...env };
  const cfg = await loadWatchConfig(full, { candidates: seams.candidates ? fixtureCandidates : [], grants: (seams.grants ?? []) as never });
  const { auth } = await loadAuth(full, cfg);
  return startA2aServer({ watchCfg: cfg, auth, port: 0, waitMs: 20, ...extra });
}

function serveChild(env: Record<string, string>, args: string[] = []): Promise<{ url?: string; code?: number | null; err: string; kill: () => void }> {
  const p = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, "a2a", "serve", "--port", "0", ...args], {
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: process.env.HOME ?? tmp, ...env }, stdio: ["ignore", "pipe", "pipe"],
  });
  let err = "";
  return new Promise((resolve) => {
    p.stderr.on("data", (d) => { err += d; const m = /A2A agent on (http:\/\/\S+)/.exec(err); if (m) resolve({ url: m[1], err, kill: () => p.kill() }); });
    p.on("exit", (code) => resolve({ code, err, kill: () => {} }));
  });
}

test("dh a2a serve: public Agent Card (A2A 1.0 shape, nothing private), then bearer auth on every RPC", async () => {
  const c = await serveChild({ DH_A2A_TOKEN_SHA256_FILE: tokenFile, DH_TARGET: "secret-target.example", OPENAI_API_KEY: FAKE_KEY });
  assert.ok(c.url, c.err);
  try {
    const r = await fetch(c.url + "/.well-known/agent-card.json");
    assert.equal(r.status, 200);
    const text = await r.text();
    const card = JSON.parse(text);
    for (const k of ["name", "description", "supportedInterfaces", "version", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"]) assert.ok(k in card, k);
    assert.equal(card.supportedInterfaces[0].protocolVersion, "1.0");
    assert.equal(card.supportedInterfaces[0].protocolBinding, "JSONRPC");
    assert.equal(card.supportedInterfaces[0].url, c.url + "/a2a/v1");
    assert.deepEqual(card.skills.map((s: { id: string }) => s.id), ["scan_changes", "get_findings", "explain_finding", "status"]);
    for (const s of card.skills) for (const k of ["id", "name", "description", "tags"]) assert.ok(k in s);
    assert.equal(card.capabilities.streaming, false);
    assert.equal(card.securitySchemes.bearer.httpAuthSecurityScheme.scheme, "Bearer");
    assert.ok(!text.includes("secret-target") && !text.includes(FAKE_KEY) && !text.includes(tmp));
    const s = { url: c.url!, close: async () => {} };
    const none = await rpc(s, "GetTask", { id: "x" }, { token: null });
    assert.equal(none.status, 401);
    assert.match(none.headers.get("www-authenticate") ?? "", /^Bearer/);
    assert.equal((await rpc(s, "GetTask", { id: "x" }, { token: "wrong-" + TOKEN })).status, 401);
    const u = new URL(c.url!);
    const badStatus = await new Promise<number | undefined>((res, rej) => {
      const q = httpRequest({ host: u.hostname, port: u.port, path: "/a2a/v1", method: "POST", headers: { host: "evil.example", authorization: `Bearer ${TOKEN}` } }, (r) => { r.resume(); res(r.statusCode); });
      q.on("error", rej); q.end();
    });
    assert.equal(badStatus, 421, "DNS-rebinding Host refused");
    const ok = await rpc(s, "SendMessage", msg({ skill: "status" }));
    assert.equal(ok.status, 200);
    const done = await untilDone(s, ok.body.result.task.id);
    assert.equal(done.artifacts[0].parts[0].data.model.keyPresent, true);
    assert.ok(!JSON.stringify(done).includes(FAKE_KEY));
  } finally { c.kill(); }
});

test("start refusals: no auth configured; non-loopback without --allow-remote; non-loopback without allowed roots", async () => {
  const a = await serveChild({});
  assert.equal(a.code, 1); assert.match(a.err, /no auth configured/);
  const b = await serveChild({ DH_A2A_TOKEN_SHA256_FILE: tokenFile }, ["--host", "0.0.0.0"]);
  assert.equal(b.code, 1); assert.match(b.err, /--allow-remote/);
  const c = await serveChild({ DH_A2A_TOKEN_SHA256_FILE: tokenFile }, ["--host", "0.0.0.0", "--allow-remote"]);
  assert.equal(c.code, 1); assert.match(c.err, /DH_MCP_ALLOWED_ROOTS/);
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, "a2a", "serve", "--bogus"], { encoding: "utf8" });
  assert.equal(r.status, 1);
});

test("send a message, get the task to completion: scan result is the same redacted view as MCP, ledger verifies", async () => {
  const s = await inProc({});
  try {
    const sent = await rpc(s, "SendMessage", msg({ skill: "scan_changes", repoPath: repo }));
    assert.equal(sent.body.jsonrpc, "2.0");
    const task = sent.body.result.task;
    assert.match(task.id, /^[0-9a-f-]{36}$/);
    assert.ok(task.contextId);
    const done = await untilDone(s, task.id);
    assert.equal(done.status.state, "TASK_STATE_COMPLETED");
    assert.equal(done.status.message.role, "ROLE_AGENT");
    const r = done.artifacts[0].parts[0].data;
    assert.equal(r.mode, "static");
    assert.deepEqual(r.changed.files, ["src/api/orders/get.ts"]);
    assert.equal(r.ledger.valid, true);
    const f = await rpc(s, "SendMessage", msg({ skill: "get_findings" }));
    assert.equal((await untilDone(s, f.body.result.task.id)).artifacts[0].parts[0].data.runId, r.runId);
    const list = await rpc(s, "ListTasks", {});
    assert.ok(list.body.result.tasks.length >= 2);
    // protocol edges
    assert.equal((await rpc(s, "GetTask", { id: task.id }, { version: null })).body.error.code, -32009);
    assert.equal((await rpc(s, "GetTask", { id: task.id }, { version: "0.3" })).body.error.code, -32009);
    assert.equal((await rpc(s, "message/send", {})).body.error.code, -32601);
    assert.equal((await rpc(s, "SendStreamingMessage", {})).body.error.code, -32004);
    assert.equal((await rpc(s, "CreateTaskPushNotificationConfig", {})).body.error.code, -32003);
    assert.equal((await rpc(s, "CancelTask", { id: task.id })).body.error.code, -32002);
    assert.equal((await rpc(s, "x", null, { raw: "[{}]" })).body.error.code, -32600);
    assert.equal((await rpc(s, "x", null, { raw: "{not json" })).body.error.code, -32700);
    assert.equal((await rpc(s, "SendMessage", msg({ skill: "scan_changes", repoPath: repo, evil: 1 }))).body.error.code, -32602);
    assert.equal((await rpc(s, "SendMessage", { message: { messageId: "m", role: "ROLE_USER", parts: [{ text: "scan please" }] } })).body.error.code, -32005);
    // another caller cannot read this caller's task: indistinguishable from a missing one
    assert.equal((await rpc(s, "GetTask", { id: task.id }, { token: OTHER_TOKEN })).body.error.code, -32001);
    assert.equal((await rpc(s, "GetTask", { id: randomUUID() })).body.error.code, -32001);
    // and its findings are its own (empty)
    const of = await rpc(s, "SendMessage", msg({ skill: "get_findings" }), { token: OTHER_TOKEN });
    assert.equal((await untilDone(s, of.body.result.task.id, OTHER_TOKEN)).artifacts[0].parts[0].data.runId, null);
  } finally { await s.close(); }
});

test("active refused without the user's consent: runs passive, no PoC executed, findings Suspected", async () => {
  const org = "local";
  const s = await inProc({ DH_TARGET: FIXTURE_TARGET }, { candidates: true, grants: [{ orgId: org, target: FIXTURE_TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }] });
  try {
    const before = runnerCalls.n;
    const sent = await rpc(s, "SendMessage", msg({ skill: "scan_changes", repoPath: repo, active: true }));
    const r = (await untilDone(s, sent.body.result.task.id)).artifacts[0].parts[0].data;
    assert.equal(r.mode, "passive");
    assert.ok(r.notes.some((n: string) => /active test refused/.test(n)));
    assert.equal(runnerCalls.n, before, "no PoC executed");
    assert.equal(r.counts.confirmed, 0);
    assert.ok(r.findings.every((f: { state: string }) => f.state === "suspected"));
  } finally { await s.close(); }
});

test("F2 capability token: org-scoped auth; a passive token never unlocks active even with consent; revoked = 401", async () => {
  const org = randomUUID(), app = randomUUID(), grantId = randomUUID();
  const keys = JSON.stringify([newCapabilitySecret()]);
  const rec: GrantRecord = { id: grantId, orgId: org, applicationId: app, target: FIXTURE_TARGET, tier: "active", authProof: { kind: "own-repo", activeConsent: FIXTURE_TARGET }, expiresAt: Date.now() + 3_600_000, revokedAt: null };
  const recFile = join(tmp, "grant-records.json");
  writeFileSync(recFile, JSON.stringify([rec]));
  const { token } = await mintCapability(await keyringFromBinding(keys), { grant: rec, orgId: org, applicationId: app, runId: randomUUID(), tier: "passive", now: Date.now() });
  const env = { DH_A2A_TOKEN_SHA256_FILE: "", DH_A2A_CAP_KEYS: keys, DH_A2A_GRANT_RECORDS: recFile, DH_ORG_ID: org, DH_APPLICATION_ID: app, DH_TARGET: FIXTURE_TARGET, DH_MCP_ACTIVE_CONSENT: FIXTURE_TARGET };
  const s = await inProc(env, { candidates: true, grants: [{ orgId: org, target: FIXTURE_TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }] });
  try {
    const before = runnerCalls.n;
    assert.equal((await rpc(s, "ListTasks", {})).status, 401, "a hashed-file token is not accepted in capability mode");
    const sent = await rpc(s, "SendMessage", msg({ skill: "scan_changes", repoPath: repo, active: true }), { token });
    assert.equal(sent.status, 200);
    const r = (await untilDone(s, sent.body.result.task.id, token)).artifacts[0].parts[0].data;
    assert.equal(r.mode, "passive");
    assert.ok(r.notes.some((n: string) => /passive-tier/.test(n)));
    assert.equal(runnerCalls.n, before);
    writeFileSync(recFile, JSON.stringify([{ ...rec, revokedAt: Date.now() }]));
    assert.equal((await rpc(s, "ListTasks", {}, { token })).status, 401, "revocation takes effect at once");
  } finally { await s.close(); }
});

test("path escape refused: .., relative, symlink out of the root, remote URL, outside allowed roots", async () => {
  const s = await inProc({ DH_MCP_ALLOWED_ROOTS: tmp });
  try {
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ repoPath: repo, paths: ["../outside"] }, /path/],
      [{ repoPath: repo, paths: ["escape-link"] }, /path|outside/],
      [{ repoPath: "relative/repo" }, /bad_path/],
      [{ repoPath: "https://github.com/x/y.git" }, /remote_target/],
      [{ repoPath: "/" }, /outside_allowed_roots/],
    ];
    for (const [args, code] of cases) {
      const sent = await rpc(s, "SendMessage", msg({ skill: "scan_changes", ...args }));
      const t = await untilDone(s, sent.body.result.task.id);
      assert.equal(t.status.state, "TASK_STATE_FAILED", JSON.stringify(args));
      assert.match(t.status.message.parts[0].data.error, code, JSON.stringify(t.status.message.parts[0].data));
      assert.equal(t.artifacts, undefined);
    }
  } finally { await s.close(); }
});

test("oversize body refused with 413 (declared and streamed)", async () => {
  const s = await inProc({}, {}, { maxBodyBytes: 2048 });
  try {
    const big = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "SendMessage", params: msg({ skill: "status", pad: "x".repeat(5000) }) });
    assert.equal((await rpc(s, "SendMessage", null, { raw: big })).status, 413);
    const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(big)); c.close(); } });
    const r = await fetch(s.url + "/a2a/v1", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}`, "A2A-Version": "1.0" }, body: stream, duplex: "half" } as RequestInit);
    assert.equal(r.status, 413);
    assert.equal((await rpc(s, "ListTasks", {})).status, 200, "server still serves after a refusal");
  } finally { await s.close(); }
});

test("no secrets in any output: tokens, model key, PoC/evidence markers, target, exception text", () => {
  const all = transcript.join("\n");
  for (const bad of [TOKEN, OTHER_TOKEN, FAKE_KEY, "SECRET-POC-MARKER", "EVIDENCE-MARKER", "fixture-copy.local", "secret-target", "at file://", "Error:"]) {
    assert.ok(!all.includes(bad), `leaked: ${bad}`);
  }
  assert.ok(transcript.length > 20);
});
