// `xwatch save`: nothing is sent without a yes, what is sent is what was shown, and the link is the console's own.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { CONSOLE_OPEN, runSave, saveHint, SAVE_HINT } from "../src/cli/save.ts";

const repo = mkdtempSync(join(tmpdir(), "xw-save-repo-")); execFileSync("git", ["init", "-q", repo]);
const R = { mode: "offline", offlineWhy: "consent", consent: { allowed: false, state: "none" }, picture: { framework: "Express", signIn: "none found", routes: 2, money: 0, ai: 0, customerData: 0, admin: 1 }, checked: 2, areas: null, closing: [], tips: [], sentLog: null,
  findings: [{ sev: "high", cwe: "CWE-862", title: "Anyone can change a role", fix: ["SECRET-FIX"], xguardKind: false, method: "POST", path: "/admin/role", file: "app.js", line: 9 }], notAssessed: [{ method: "GET", path: "/x", file: "b.js", line: 1, reason: "could not read it" }] };
const LINK = `https://console.test/free#xwl_${"a".repeat(43)}`;
function run(o: { args?: string[]; env?: Record<string, string>; say?: string | null; home?: string; answer?: (url: string) => [number, unknown] } = {}) {
  const calls: { url: string; body: any; auth?: string }[] = [], home = o.home ?? mkdtempSync(join(tmpdir(), "xw-save-home-")); let out = "";
  const io = { stdout: (s: string) => { out += s; }, stderr: (s: string) => { out += s; }, cwd: repo, ...(o.say === undefined ? {} : { ask: async () => o.say! }) };
  const fetch = (async (url: string, i: any) => { calls.push({ url, body: JSON.parse(i.body), auth: i.headers.authorization }); const [status, j] = (o.answer ?? (() => [201, { link: LINK }]))(url); return new Response(JSON.stringify(j), { status }); }) as never;
  return runSave(o.args ?? [], { XWATCH_HOME: home, XWATCH_CONSOLE_URL: "https://console.test", ...o.env }, io, { check: async () => R as never, fetch }).then((code) => ({ code, out, calls, home }));
}
test("no, no answer and no terminal send nothing", async () => {
  for (const say of ["n", "", "maybe", null, undefined]) { const r = await run({ say }); assert.equal(r.code, 1); assert.equal(r.calls.length, 0); assert.match(r.out, /Nothing was sent to the console/); assert.match(r.out, /Anyone can change a role/, "the complete result is shown first"); }
});
test("yes: what is sent is what was shown; no fix, no host, no user; only the key's hash leaves", async () => {
  const r = await run({ say: "y", args: ["--app", "shop"] }); assert.equal(r.code, 0); assert.equal(r.calls.length, 1); assert.equal(r.calls[0].url, "https://console.test/api/free/link");
  const b = r.calls[0].body; assert.ok(r.out.includes(JSON.stringify(b.result, null, 2))); assert.deepEqual(Object.keys(b).sort(), ["keySha256", "result"]); assert.ok(r.out.includes(`"keySha256": "${b.keySha256}"`), "the fingerprint is shown too"); assert.match(r.out, /fingerprint \(SHA-256\) of a new save key/); assert.doesNotMatch(r.out, /nothing else/); assert.deepEqual(Object.keys(b.result).sort(), ["app", "complete", "findings", "product", "routes", "runId", "toolVersion"]);
  assert.deepEqual(b.result.findings[0], { state: "suspected", class: "cwe-862", route: "POST /admin/role", file: "app.js", line: 9, summary: "Anyone can change a role" }); assert.ok(!JSON.stringify(b).includes("SECRET-FIX"));
  const key = readFileSync(join(r.home, "save-key"), "utf8").trim().split(" ")[1]; assert.equal(b.keySha256, createHash("sha256").update(key).digest("hex")); assert.ok(!JSON.stringify(b).includes(key)); assert.equal(statSync(join(r.home, "save-key")).mode & 0o777, 0o600); assert.ok(r.out.includes(LINK));
});
test("an allowed terminal sends with its key; a key that was removed gives a link again", async () => {
  const a = await run({ say: "y" }), b = await run({ say: "y", home: a.home, answer: () => [201, { saved: true }] }); assert.equal(b.code, 0); assert.match(b.calls[0].url, /\/send$/); assert.match(b.calls[0].auth!, /^Bearer xws_/);
  const c = await run({ say: "y", home: a.home, answer: (u) => (u.endsWith("/send") ? [401, {}] : [201, { link: LINK }]) }); assert.equal(c.calls.length, 2); assert.ok(c.out.includes(c.calls[1].body.keySha256)); assert.match(b.out, /Sent with it: the save key of this terminal/); assert.ok(c.out.includes(LINK));
});
test("CI sends with the own key only; a wrong one sends nothing; an answer can not lead anywhere else", async () => {
  const k = `xws_${"b".repeat(43)}`, r = await run({ env: { XWATCH_SAVE_KEY: k } }); assert.equal(r.code, 0); assert.equal(r.calls[0].auth, `Bearer ${k}`);
  const w = await run({ env: { XWATCH_SAVE_KEY: "nope" } }); assert.equal(w.code, 2); assert.equal(w.calls.length, 0);
  for (const link of ["https://evil.test/free#xwl_" + "a".repeat(43), LINK + "\u001b[2J", "javascript:alert(1)"]) { const e = await run({ say: "y", answer: () => [201, { link }] }); assert.equal(e.code, 2); assert.ok(!e.out.includes("evil.test")); }
  const off = await run({ say: "y", answer: () => [404, {}] }); assert.equal(off.code, 2); assert.match(off.out, /not open yet/);
});
test("the line below a report: a person at a terminal, once a day, off with one setting", async () => {
  const home = mkdtempSync(join(tmpdir(), "xw-hint-")), t = 1_800_000_000_000, hint = (e: Record<string, string>, tty: boolean, h: string, now: number) => saveHint(e, tty, h, now, true);
  assert.equal(await hint({}, false, home, t), null); assert.equal(await hint({ CI: "true" }, true, home, t), null); assert.equal(await hint({ XWATCH_NO_SAVE_HINT: "1" }, true, home, t), null);
  assert.equal(await hint({}, true, home, t), SAVE_HINT); assert.equal(await hint({}, true, home, t + 3_600_000), null); assert.equal(await hint({}, true, home, t + 86_400_001), SAVE_HINT);
});
test("while the console is not open: no offer after a check, and save says so, checks nothing and sends nothing", async () => {
  assert.equal(CONSOLE_OPEN, false); const home = mkdtempSync(join(tmpdir(), "xw-shut-")); assert.equal(await saveHint({}, true, home), null);
  let out = "", ran = 0; const io = { stdout: (s: string) => { out += s; }, stderr: (s: string) => { out += s; }, cwd: repo, ask: async () => "y" }, never = (async () => { ran++; throw new Error("called"); }) as never;
  assert.equal(await runSave([], { XWATCH_HOME: home }, io, { check: never, fetch: never }), 1); assert.equal(ran, 0); assert.match(out, /not available yet/);
  assert.match(readFileSync(new URL("../../CHANGELOG.md", import.meta.url), "utf8"), /`xwatch save` is in the code but \*\*not available yet\*\*/);
});
test("the key of one address is never sent to another one; a key without an address counts as unknown", async () => {
  const A = "https://console.test", B = "https://other.test", linkOf = (url: string) => `${new URL(url).origin}/free#xwl_${"a".repeat(43)}`, answer = (url: string): [number, unknown] => [201, url.endsWith("/link") ? { link: linkOf(url) } : { saved: true }];
  const a = await run({ say: "y", answer }), file = readFileSync(join(a.home, "save-key"), "utf8").trim(), key = file.split(" ").pop()!; assert.equal(file, `${A} ${key}`);
  const b = await run({ say: "y", home: a.home, env: { XWATCH_CONSOLE_URL: B }, answer }); assert.equal(b.code, 0); assert.deepEqual(b.calls.map((c) => c.url), [`${B}/api/free/link`]); assert.ok(!JSON.stringify(b.calls).includes(key)); assert.equal(b.calls[0].auth, undefined); assert.ok(!b.out.includes(key));
  for (const old of [key, `${A}.evil.test ${key}`, `${A} ${key} x`]) { const home = mkdtempSync(join(tmpdir(), "xw-old-")); writeFileSync(join(home, "save-key"), old + "\n"); const r = await run({ say: "y", home, answer }); assert.deepEqual(r.calls.map((c) => c.url), [`${A}/api/free/link`], old); assert.ok(!JSON.stringify(r.calls).includes(key)); }
  for (const url of ["http://console.test", "http://10.0.0.1:8080", "ftp://console.test"]) { const r = await run({ say: "y", home: a.home, env: { XWATCH_CONSOLE_URL: url }, answer }); assert.equal(r.code, 2); assert.equal(r.calls.length, 0); }
});
