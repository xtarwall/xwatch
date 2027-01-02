/**
 * "Add XDefend to this app" (MCP tool `xtarwall_add_xdefend`, CLI `xwatch defend`): per-framework snippets from the
 * mapper fixtures, an honest fallback for an unknown framework, decoys that never shadow a real route, no network,
 * and every name a snippet uses checked against XDefend's own index.d.ts (copied as a fixture).
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync, readdirSync, statSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { planXdefend, addXdefend, renderXdefendPlan, collides, pickDecoyRoutes, XDEFEND_OFFER, type XdefendPlan } from "../src/defend/add-xdefend.ts";
import { mapFiles } from "../src/mapper/map.ts";
import type { RepoFile } from "../src/mapper/files.ts";
import { renderReport, PLAIN, type AppCheckResult } from "../src/app/check-app.ts";
import { runDefend } from "../src/cli/defend.ts";
import { createWatchServer, XWATCH_PROMPT_TEXT } from "../src/mcp/server.ts";
import { XtarwallWatch, loadWatchConfig } from "../src/mcp/watch.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "mapper");
const DTS = readFileSync(join(HERE, "fixtures", "xdefend", "index.d.ts"), "utf8");
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-xdefend-")));

// No network, for the whole file: any fetch fails the test that caused it.
const realFetch = globalThis.fetch;
let fetchCalls = 0;
before(() => { globalThis.fetch = (async () => { fetchCalls++; throw new Error("network is not allowed here"); }) as typeof fetch; });
after(() => { globalThis.fetch = realFetch; rmSync(tmp, { recursive: true, force: true }); assert.equal(fetchCalls, 0, "a network call was made"); });

function walk(base: string, d = base, out: string[] = []): string[] {
  for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(base, p, out); else out.push(relative(base, p)); }
  return out.sort();
}
const fixtureFiles = (name: string): RepoFile[] => walk(join(FIX, name)).map((p) => ({ path: p, text: readFileSync(join(FIX, name, p), "utf8") }));
const plan = (files: RepoFile[]) => planXdefend(files, mapFiles(files));
const pkg = (deps: Record<string, string>) => ({ path: "package.json", text: JSON.stringify({ name: "x", dependencies: deps }) });

// ---- XDefend's real API, from its own type declarations ----
const EXPORTS = new Set([...DTS.matchAll(/export declare (?:const|function) (\w+)/g)].map((m) => m[1]!));
const members = (iface: string) => {
  const body = new RegExp(`export interface ${iface}(?: extends [^{]+)? \\{([\\s\\S]*?)\\n\\}`).exec(DTS);
  assert.ok(body, `interface ${iface} not found in index.d.ts`);
  return new Set([...body[1]!.matchAll(/^\s+(?:readonly\s+)?(\w+)\??\s*[:(]/gm)].map((m) => m[1]!));
};
const LIVE = members("LiveGuard"), DECOY = members("DecoyGuard"), LIVE_OPTS = members("LiveGuardBaseOptions"), DECOY_OPTS = members("DecoyGuardOptions");
const REQ = members("RequestInfo"), DECISION = members("Decision");

function assertRealApi(p: XdefendPlan) {
  for (const code of [p.code, p.decoyCode]) {
    if (!code) continue;
    for (const m of code.matchAll(/(?:import|const)\s*\{([^}]*)\}\s*(?:from|=\s*require\()\s*["']@xtarwall\/xdefend["']/g)) {
      for (const n of m[1]!.split(",").map((s) => s.trim()).filter(Boolean)) assert.ok(EXPORTS.has(n), `${p.target}: "${n}" is not exported by @xtarwall/xdefend`);
    }
    for (const m of code.matchAll(/\bxdefend\.(\w+)/g)) assert.ok(LIVE.has(m[1]!), `${p.target}: LiveGuard has no "${m[1]}"`);
    for (const m of code.matchAll(/\bdecoys\.(\w+)/g)) assert.ok(DECOY.has(m[1]!), `${p.target}: DecoyGuard has no "${m[1]}"`);
    for (const m of code.matchAll(/createLiveGuard\(\{([^}]*)\}\)/g)) for (const k of m[1]!.matchAll(/(\w+)\s*[:,}]|(\w+)\s*$/g)) {
      const key = k[1] ?? k[2]; if (key && !/^(observe|block)$/.test(key)) assert.ok(LIVE_OPTS.has(key) || key === "reporter", `${p.target}: no createLiveGuard option "${key}"`);
    }
    for (const m of code.matchAll(/createDecoyGuard\(\{\n([\s\S]*?)\n\}\)/g)) for (const k of m[1]!.matchAll(/^\s{2}(\w+):/gm)) assert.ok(DECOY_OPTS.has(k[1]!), `${p.target}: no createDecoyGuard option "${k[1]}"`);
    for (const m of code.matchAll(/xdefend\.decide\(\{([^}]*)\}\)|const info = \{([^}]*)\}/g)) {
      for (const k of (m[1] ?? m[2])!.matchAll(/(?:^|,)\s*(\w+):/g)) assert.ok(REQ.has(k[1]!), `${p.target}: RequestInfo has no "${k[1]}"`);
    }
    for (const m of code.matchAll(/\bd\.(\w+)/g)) assert.ok(DECISION.has(m[1]!), `${p.target}: Decision has no "${m[1]}"`);
    for (const m of code.matchAll(/d\.respond\.(\w+)/g)) assert.ok(["status", "text", "headers"].includes(m[1]!), `${p.target}: respond has no "${m[1]}"`);
  }
}
function assertObserve(p: XdefendPlan) {
  assert.match(p.code, /createLiveGuard\(\{ mode: "observe" \}\)/);
  assert.doesNotMatch(p.code + p.decoyCode, /mode: "block"/, "a snippet must never start in block mode");
  assert.match(p.code, /console\.warn\(`\[xdefend\]/, "observe mode must log what it would have blocked");
  const log = /console\.warn\(.*$/m.exec(p.code)![0];
  assert.match(log, /\$\{(req\.path|request\.nextUrl\.pathname|c\.req\.path|new URL\(request\.url\)\.pathname|request\.url\.split\("\?"\)\[0\]|\(req\.url \|\| "\/"\)\.split\("\?"\)\[0\])\}`\);$/, "the logged path never carries the query");
  assert.doesNotMatch(log, /body|query|search|originalUrl|headers/, "the log line carries the method and the path without its query, never the body");
}

test("Express: guard after the body parser in the entry file, observe mode, real API", () => {
  const p = plan(fixtureFiles("express"));
  assert.equal(p.target, "express"); assert.equal(p.support, "documented"); assert.equal(p.file, "src/server.js"); assert.equal(p.createFile, false);
  assert.equal(p.where.at, "src/server.js:12"); assert.equal(p.where.after, "app.use(express.json());");
  assert.match(p.code, /^import \{ createLiveGuard \} from "@xtarwall\/xdefend";/);
  assert.match(p.code, /\napp\.use\(\(req, res, next\) => \{/);
  assert.match(p.code, /body: req\.body/);
  assert.equal(p.install, "npm install @xtarwall/xdefend");
  assert.ok(p.blockLater.some((s) => s.includes("trust proxy")));
  assert.ok(p.blockLater.some((s) => s.includes("money.negative-amount")), "an app that moves money is told about the signed-amount rule");
  assertObserve(p); assertRealApi(p);
});

test("Fastify: an onRequest hook right after Fastify(), body honestly not checked", () => {
  const p = plan(fixtureFiles("fastify"));
  assert.equal(p.target, "fastify"); assert.equal(p.support, "documented"); assert.equal(p.file, "src/app.ts");
  assert.match(p.code, /fastify\.addHook\("onRequest", async \(request, reply\) => \{/);
  assert.match(p.code, /return reply\.code\(d\.respond\.status\)/);
  assert.match(p.code, /before the body is parsed/);
  assertObserve(p); assertRealApi(p);
});

test("Hono on Workers: the root app (not a mounted sub-app), cf-connecting-ip, returns a Response", () => {
  const p = plan(fixtureFiles("hono"));
  assert.equal(p.target, "hono-workers"); assert.equal(p.support, "documented"); assert.equal(p.file, "src/index.ts");
  assert.equal(p.frameworkName, "Hono 4 on Cloudflare Workers");
  assert.match(p.code, /app\.use\("\*", async \(c, next\) => \{/);
  assert.match(p.code, /c\.req\.header\("cf-connecting-ip"\)/);
  assertObserve(p); assertRealApi(p);
});

test("Hono off Workers: conninfo only when @hono/node-server is a dependency, else no IP and says so", () => {
  const files = fixtureFiles("hono").filter((f) => f.path !== "wrangler.toml");
  const p = plan(files);
  assert.equal(p.target, "hono"); assert.equal(p.frameworkName, "Hono 4");
  assert.doesNotMatch(p.code, /getConnInfo|node-server|\bip:/);
  assert.match(p.supportNote, /429 limits and the blocklist/);
  assertObserve(p); assertRealApi(p);
  const withNode = files.map((f) => (f.path === "package.json" ? pkg({ hono: "^4.6.0", "@hono/node-server": "^1.13.0" }) : f));
  const q = plan(withNode);
  assert.equal(q.target, "hono-node"); assert.equal(q.frameworkName, "Hono 4 on Node");
  assert.match(q.code, /import \{ getConnInfo \} from "@hono\/node-server\/conninfo";/);
  assert.match(q.code, /ip: getConnInfo\(c\)\.remote\.address/);
  assertObserve(q); assertRealApi(q);
});

test("Next.js in plain JavaScript: middleware.js with no TypeScript syntax", () => {
  const p = plan([pkg({ next: "^15.0.0", react: "^19.0.0" }), { path: "app/page.jsx", text: "export default function P() { return null; }\n" }]);
  assert.equal(p.file, "middleware.js"); assert.equal(p.createFile, true);
  assert.doesNotMatch(p.code, /\btype |: NextRequest/);
  assert.match(renderXdefendPlan(p, PLAIN), /```js\nimport \{ NextResponse \} from "next\/server";/);
  assertObserve(p); assertRealApi(p);
});

test("Next.js: labelled untested (not a documented XDefend runtime), new middleware.ts, caveats stated", () => {
  for (const name of ["next-app", "next-pages"]) {
    const p = plan(fixtureFiles(name));
    assert.equal(p.target, "next"); assert.equal(p.support, "untested");
    assert.match(p.supportNote, /does not document Next\.js/);
    assert.match(p.supportNote, /only paths your matcher covers/); assert.match(p.supportNote, /no request body is checked/); assert.match(p.supportNote, /do not persist/);
    assert.equal(p.file, "middleware.ts"); assert.equal(p.createFile, true);
    assert.match(p.code, /export async function middleware\(request: NextRequest\)/);
    assertObserve(p); assertRealApi(p);
  }
});

test("Next.js 16: proxy.ts; an existing middleware file is extended, never duplicated", () => {
  const files = fixtureFiles("next-app").map((f) => (f.path === "package.json" ? pkg({ next: "^16.0.0", react: "^19.0.0" }) : f));
  const p16 = plan(files);
  assert.equal(p16.file, "proxy.ts"); assert.match(p16.code, /export async function proxy\(/);
  const withMw = [...fixtureFiles("next-app"), { path: "src/middleware.ts", text: "export function middleware() {}\n" }];
  const p = plan(withMw);
  assert.equal(p.file, "src/middleware.ts"); assert.equal(p.createFile, false);
  assert.match(p.placement, /already exists: do not create a second one/);
});

for (const [version, name] of [["^15.0.0", "middleware"], ["^16.0.0", "proxy"]]) {
  for (const base of ["", "src/"]) for (const extension of ["js", "mjs", "ts"]) {
    test(`Next.js ${version}: existing ${base}${name}.${extension} determines the snippet syntax`, () => {
      const file = `${base}${name}.${extension}`;
      const p = plan([
        pkg({ next: version!, react: "^19.0.0" }),
        { path: "tsconfig.json", text: "{}" },
        { path: file, text: `export function ${name}(request) {}\n` },
      ]);
      assert.equal(p.target, "next");
      assert.equal(p.file, file);
      assert.equal(p.createFile, false);
      assert.match(p.placement, /already exists: do not create a second one/);
      if (extension === "ts") {
        assert.match(p.code, /type NextRequest/);
        assert.match(p.code, /request: NextRequest/);
      } else {
        assert.doesNotMatch(p.code, /type NextRequest|request: NextRequest/);
        execFileSync(process.execPath, ["--check", "--input-type=module"], { input: p.code, stdio: ["pipe", "pipe", "pipe"] });
      }
      assertObserve(p); assertRealApi(p);
    });
  }
}

test("Next.js: new files still follow the project's TypeScript setting", () => {
  for (const usesTs of [false, true]) {
    const files = [pkg({ next: "^16.0.0", react: "^19.0.0" })];
    if (usesTs) files.push({ path: "tsconfig.json", text: "{}" });
    const p = plan(files);
    assert.equal(p.file, `proxy.${usesTs ? "ts" : "js"}`);
    assert.equal(p.createFile, true);
    assert.equal(p.code.includes("request: NextRequest"), usesTs);
  }
});

test("Cloudflare Worker and node:http: documented setups, wrapper around the existing handler", () => {
  const w = plan([pkg({}), { path: "wrangler.toml", text: 'name = "w"\nmain = "src/worker.js"\n' }, { path: "src/worker.js", text: "export default {\n  async fetch(request) { return new Response('hi'); },\n};\n" }]);
  assert.equal(w.target, "workers"); assert.equal(w.support, "documented"); assert.equal(w.file, "src/worker.js");
  assert.match(w.code, /async function withXdefend\(request, env, ctx, handler\)/);
  assertObserve(w); assertRealApi(w);
  const h = plan([pkg({}), { path: "server.js", text: 'const http = require("node:http");\nhttp.createServer((req, res) => res.end("ok")).listen(3000);\n' }]);
  assert.equal(h.target, "node-http"); assert.equal(h.file, "server.js");
  assert.match(h.code, /^const \{ createLiveGuard \} = require\("@xtarwall\/xdefend"\);/);
  assert.match(h.supportNote, /Node 20\.19\+ or 22\.12\+/);
  assertObserve(h); assertRealApi(h);
});

test("unknown framework: an honest fallback, no snippet we cannot place, no decoys", () => {
  const p = plan([pkg({ koa: "^2.0.0" }), { path: "index.js", text: "console.log('hi')\n" }]);
  assert.equal(p.target, "unknown"); assert.equal(p.support, "none");
  assert.equal(p.code, ""); assert.equal(p.decoyCode, ""); assert.deepEqual(p.decoys, []); assert.equal(p.file, null);
  assert.match(p.supportNote, /could not recognise/); assert.match(p.supportNote, /did not write a snippet we cannot place/);
  const t = renderXdefendPlan(p, PLAIN);
  assert.match(t, /XDefend support: none/); assert.match(t, /What XDefend does not cover/); assert.doesNotMatch(t, /Switch to block later/);
});

test("decoys: 2-3 suggestions from the map, never a path the app serves, canary only by sha256", () => {
  for (const name of ["express", "fastify", "hono", "next-app", "next-pages"]) {
    const files = fixtureFiles(name);
    const m = mapFiles(files);
    const p = planXdefend(files, m);
    assert.ok(p.decoys.length >= 2 && p.decoys.length <= 3, `${name}: ${p.decoys.length} decoys`);
    assert.ok(p.decoys.some((d) => d.kind === "canary"));
    for (const d of p.decoys.filter((x) => x.kind === "route")) {
      const path = /path: "([^"]+)"/.exec(d.steps[0]!)![1]!;
      for (const r of m.allRoutes) assert.ok(!collides(path, r.path), `${name}: decoy ${path} shadows ${r.path}`);
      assert.ok(!path.split("/").some((s) => s.startsWith(".")), "dot-paths are already covered by probe.secret-file");
    }
    assert.match(p.decoyCode, /sha256: "<sha256 of your canary value>"/);
    assert.doesNotMatch(p.decoyCode, /ak_live_[0-9a-f]/, "no fixed canary value is ever printed");
    assertRealApi(p);
  }
  // a record decoy points at a real customer-data route (Express fixture: GET /account/profile)
  const ex = plan(fixtureFiles("express"));
  // the Express fixture has a route whose path is built at run time: each route decoy says so instead of claiming a full check
  for (const d of ex.decoys.filter((x) => x.kind === "route")) assert.ok(d.steps.some((s) => /could not read the path of \d+ route/.test(s)));
  const rec = ex.decoys.find((d) => d.kind === "record")!;
  assert.equal(rec.where?.route, "GET /account/profile"); assert.match(ex.decoyCode, /records: \[/);
  // collisions: exact, params, catch-alls
  assert.equal(collides("/admin-old", "/admin-old"), true);
  assert.equal(collides("/admin-old", "/:slug"), true);
  assert.equal(collides("/admin-old", "/[...slug]"), true);
  assert.equal(collides("/api/internal/export-users", "/api/*"), true);
  assert.equal(collides("/admin-old", "/admin"), false);
  assert.equal(collides("/api/internal/export-users", "/api"), false);
  assert.deepEqual(pickDecoyRoutes(["/admin-old", "/api/internal/export-users"], 1, false), ["/api/v0/admin/backup"]);
  assert.deepEqual(pickDecoyRoutes(["/[slug]"], 2, false), ["/api/internal/export-users", "/api/v0/admin/backup"], "a one-segment param route rules out one-segment decoys only");
  assert.deepEqual(pickDecoyRoutes(["/[[...slug]]"], 2, false), [], "an optional catch-all at the root leaves no safe decoy route");
});

test("rendering: repo text is data (escaped as code), nothing is said to be sent", () => {
  const p = plan(fixtureFiles("express"));
  const evil = { ...p, where: { ...p.where, after: "app.use(x) `<img src=x onerror=alert(1)>`" } };
  const md = renderXdefendPlan(evil, { text: (s) => s, code: (s) => `[[${s}]]` });
  assert.match(md, /\[\[app\.use\(x\) `<img/); // the user's line only ever appears inside the code escaper
  const t = renderXdefendPlan(p, PLAIN);
  assert.match(t, /XWatch did not change any file/);
  assert.match(t, /made no network call/);
  assert.match(t, /npm install @xtarwall\/xdefend/);
});

test("the check report and the xwatch prompt carry the one soft offer, nothing more", () => {
  const r: AppCheckResult = { mode: "offline", offlineWhy: null, consent: "allowed", picture: { framework: "Express", signIn: "custom sign-in", routes: 1, money: 0, ai: 0, customerData: 0, admin: 0 }, checked: 1, areas: null, findings: [], notAssessed: [], closing: [], tips: [], sentLog: null };
  const text = renderReport(r, PLAIN);
  assert.equal(text.split(XDEFEND_OFFER).length - 1, 1);
  assert.equal(XDEFEND_OFFER, "Add XDefend (free, open source) to guard this app in observe mode: ask me to add it.");
  assert.ok(XWATCH_PROMPT_TEXT.includes(XDEFEND_OFFER));
  assert.match(XWATCH_PROMPT_TEXT, /If the user says yes, run xtarwall_add_xdefend/);
});

// ---- the front doors, on a real git repo ----
let n = 0;
function gitRepo(fixture: string): string {
  const r = join(tmp, `repo${++n}`);
  mkdirSync(r, { recursive: true });
  cpSync(join(FIX, fixture), r, { recursive: true });
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", r, ...a], { encoding: "utf8" });
  g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "init");
  return r;
}

test("addXdefend + CLI `xwatch defend`: same plan, exit codes, no network", async () => {
  const r = gitRepo("express");
  const p = await addXdefend(r);
  assert.equal(p.target, "express"); assert.equal(p.file, "src/server.js");
  let out = "", err = "";
  const io = { stdout: (s: string) => { out += s; }, stderr: (s: string) => { err += s; }, cwd: r };
  assert.equal(await runDefend([], io), 0);
  assert.match(out, /App: Express 4 · XDefend support: documented/); assert.equal(err, "");
  assert.equal(await runDefend(["--bogus"], io), 2); assert.match(err, /usage: xwatch defend/);
});

test("MCP: xtarwall_add_xdefend is listed read-only and closed-world, returns the steps, refuses unknown args", async () => {
  const r = gitRepo("hono");
  const server = createWatchServer(new XtarwallWatch(await loadWatchConfig({})));
  const client = new Client({ name: "t", version: "1" }, { capabilities: {} });
  const [a, c] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(c)]);
  const tool = (await client.listTools()).tools.find((t) => t.name === "xtarwall_add_xdefend");
  assert.ok(tool); assert.equal(tool.annotations?.readOnlyHint, true); assert.equal(tool.annotations?.openWorldHint, false);
  const res = await client.callTool({ name: "xtarwall_add_xdefend", arguments: { repoPath: r } }) as { content: { text: string }[]; isError?: boolean };
  assert.ok(!res.isError);
  assert.match(res.content[0]!.text, /App: Hono 4 on Cloudflare Workers/);
  assert.match(res.content[0]!.text, /`src\/index\.ts`/);
  const bad = await client.callTool({ name: "xtarwall_add_xdefend", arguments: { repoPath: r, write: true } }) as { isError?: boolean };
  assert.equal(bad.isError, true);
  const p = await client.getPrompt({ name: "xwatch" });
  assert.match((p.messages[0]!.content as any).text, /xtarwall_add_xdefend/);
  await client.close();
});

test("the planner imports nothing that can reach the network or the brain", () => {
  const src = readFileSync(join(HERE, "..", "src", "defend", "add-xdefend.ts"), "utf8");
  const imports = [...src.matchAll(/^import .* from "([^"]+)";$/gm)].map((m) => m[1]!);
  assert.deepEqual(imports.sort(), ["../mapper/files.ts", "../mapper/map.ts", "../mcp/repo.ts"]);
});
