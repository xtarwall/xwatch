/**
 * Lane L2: the open-source app mapper. Fixture apps per framework (engine/test/fixtures/mapper/<name>/) are copied
 * into a temp git repo and mapped through the real confinement path (resolveRepo + hardened git).
 *
 *   • golden: the summary, handle map and coverage list match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `@route` in a fixture is either a summarised route or a
 *     not-understood entry, and nothing else is;
 *   • canary: planted secrets, customer-like names, comments and identifiers never reach the summary or the
 *     L1 payload body; every summary string is an enum member or a handle;
 *   • the L1 payload builder accepts the mapper's output (strict validator, fail-closed).
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { mapRepo, mapFiles } from "../src/mapper/map.ts";
import { toRawAppFacts, createAppMapper } from "../src/mapper/adapter.ts";
import { prepare } from "../src/mapper/source.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, summaryEnumStrings } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "mapper");
const NAMES = ["next-app", "next-pages", "express", "hono", "fastify"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-")));
after(() => rmSync(tmp, { recursive: true, force: true }));

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}
function repoFrom(name: string, fixture: string | null, write?: (dir: string) => void): string {
  const dir = join(tmp, name);
  if (fixture) cpSync(join(FIX, fixture), dir, { recursive: true });
  else mkdirSync(dir, { recursive: true });
  write?.(dir);
  g(dir, "init", "-q", "-b", "main");
  g(dir, "add", "-A");
  g(dir, "commit", "-qm", "fixture");
  return dir;
}
function walk(base: string, d = base, out: string[] = []): string[] {
  for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(base, p, out); else out.push(relative(base, p)); }
  return out;
}
const local = (r: MapResult) => ({
  summary: r.summary,
  handles: Object.fromEntries(r.handles),
  coverage: r.coverage,
});

/** Strict allow-list walk: the only keys are the schema's, the only strings are enum members or handles. */
function assertCodedOnly(x: unknown, where = "summary"): void {
  const ok = new Set<string>([...FRAMEWORKS, ...AUTH_KINDS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...METHODS,
    ...TOUCHES, ...TRI, ...DEPS, "param", ...SEGMENT_TAGS.map((t) => `lit:${t}`)]);
  const keys = new Set(["app", "routes", "deps", "framework", "frameworkMajor", "auth", "authProvider", "dataStore", "deployHint",
    "h", "method", "shape", "guard", "ownerCheck", "touches", "validatesInput", "rateLimited", "idempotency", "clientOnlyCheck"]);
  const visit = (v: unknown, path: string) => {
    if (typeof v === "string") { assert.ok(ok.has(v) || HANDLE_RE.test(v), `${path}: "${v}" is not a coded value`); return; }
    if (typeof v === "number") { assert.ok(Number.isInteger(v) && v >= 0 && v <= 99, `${path}: number out of range`); return; }
    if (Array.isArray(v)) { v.forEach((e, i) => visit(e, `${path}[${i}]`)); return; }
    assert.ok(v && typeof v === "object", `${path}: unexpected ${typeof v}`);
    for (const [k, e] of Object.entries(v as object)) { assert.ok(keys.has(k), `${path}: key "${k}" is not in the schema`); visit(e, `${path}.${k}`); }
  };
  visit(x, where);
}

for (const name of NAMES) {
  test(`mapper golden: ${name}`, async () => {
    const r = await mapRepo(repoFrom(`golden-${name}`, name));
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
  });

  test(`mapper: every route accounted for (${name})`, async () => {
    const r = await mapRepo(repoFrom(`acct-${name}`, name));
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (l.includes("@route")) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`mapper → L1 payload builder: strict validator accepts it (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    validateSummary(JSON.parse(built.body));
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    assert.equal(built.notAssessed.length, 0);
    const enums = summaryEnumStrings();
    for (const r of built.summary.routes) for (const s of r.shape) assert.ok(enums.has(s));
  });
}

test("mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = [
    "sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3",
    "AKIA" + "QZ7X2M8V4B6N1K9J",
    "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z",
    "acme-corp-internal", "zebracanary", "wombat-canary", "quokkaCanaryHandler", "CANARY_COMMENT_ZQX", "globex-billing-team",
  ];
  const dir = repoFrom("canary", null, (d) => {
    writeFileSync(join(d, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0", express: "4.21.0", stripe: "17.0.0", "acme-corp-internal": "1.0.0" } }));
    mkdirSync(join(d, "app/api/acme-corp-internal/zebracanary"), { recursive: true });
    writeFileSync(join(d, "app/api/acme-corp-internal/zebracanary/route.ts"),
      `// CANARY_COMMENT_ZQX ${planted[0]}\nconst KEY = "${planted[1]}";\nexport async function POST(req: Request) {\n  const quokkaCanaryHandler = "${planted[2]}";\n  return Response.json({ k: KEY, q: quokkaCanaryHandler, who: "globex-billing-team" });\n}\n`);
    mkdirSync(join(d, "src"), { recursive: true });
    writeFileSync(join(d, "src/server.js"),
      `import express from "express";\nconst app = express();\n/* CANARY_COMMENT_ZQX */\napp.get("/acme-corp/wombat-canary/:id", function quokkaCanaryHandler(req, res) { res.send("${planted[0]}"); });\n`);
  });
  const r = await mapRepo(dir);
  assert.ok(r.summary.routes.length >= 2, "both planted routes are mapped");
  const json = JSON.stringify(r.summary);
  for (const p of planted) assert.ok(!json.includes(p), `planted "${p}" leaked into the summary`);
  assertCodedOnly(r.summary);
  // second wall: the existing secret-shape guard, per chunk (it caps bodies at 2,000 chars)
  assertSummaryBody(JSON.stringify(r.summary.app));
  for (const route of r.summary.routes) assertSummaryBody(JSON.stringify(route));
  // the L1 payload body built from the mapper's raw facts carries none of it either
  const built = buildSummary(toRawAppFacts(r), { repoTag: "b".repeat(32) });
  for (const p of planted) assert.ok(!built.body.includes(p), `planted "${p}" leaked into the payload body`);
  // ...while the local handle map still knows where each route lives
  assert.ok([...r.handles.values()].some((h) => h.path.includes("wombat-canary")));
});

test("mapper confinement: a symlinked source file is never followed; a relative path is refused", async () => {
  const outside = join(tmp, "outside.ts");
  writeFileSync(outside, `export async function POST() { return new Response("outside"); }\n`);
  const dir = repoFrom("symlink", null, (d) => {
    writeFileSync(join(d, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } }));
    mkdirSync(join(d, "app/api/x"), { recursive: true });
    symlinkSync(outside, join(d, "app/api/x/route.ts"));
  });
  const r = await mapRepo(dir);
  assert.equal(r.summary.routes.length, 0);
  assert.deepEqual(r.coverage.map((c) => c.reason), ["symlink"]);
  await assert.rejects(mapRepo("relative/path"), /absolute/);
});

test("mapper: a router mounted by a relative import resolves through forward-slash repo paths", () => {
  // The spec and the file list come from git, so both use `/`: joining them with the OS `path` would build
  // `src\routes\users` on Windows, miss the file and leave the mount unresolved.
  const r = mapFiles([
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.0.0" } }) },
    { path: "src/app.js", text: ['import express from "express";', 'import users from "./routes/users";', "const app = express();", 'app.use("/api", users);'].join("\n") },
    { path: "src/routes/users.js", text: ['import express from "express";', "const router = express.Router();", 'router.get("/users", (req, res) => res.end());', "export default router;"].join("\n") },
  ]);
  const paths = [...r.handles.values()].map((h) => `${h.method} ${h.path}`);
  assert.deepEqual(paths, ["GET /api/users"]);
  assert.deepEqual(r.coverage, []);
});

test("mapper caps: over 500 routes keeps the most sensitive 500 and lists the rest; accounting holds", () => {
  const lines = ['import express from "express";', "const app = express();"];
  for (let i = 0; i < 600; i++) lines.push(i % 3 === 0 ? `app.post("/pay/${i}", async (req, res) => { await stripe.charges.create({}); });` : `app.get("/p/${i}", (req, res) => res.end());`);
  const r = mapFiles([{ path: "package.json", text: JSON.stringify({ dependencies: { express: "4.0.0" } }) }, { path: "src/app.js", text: lines.join("\n") }]);
  // the route cap bites first; the 128 KB size cap may bite second: both drops are listed, never silent
  const kept = r.summary.routes.length;
  assert.ok(kept > 0 && kept <= 500);
  assert.equal(r.coverage.filter((c) => c.reason === "over_route_cap").length, 100);
  assert.equal(r.coverage.filter((c) => c.reason === "over_size_cap").length, 500 - kept);
  assert.equal(r.summary.routes.filter((x) => x.touches.includes("money")).length, 200);
  assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
  assert.ok(Buffer.byteLength(JSON.stringify(r.summary)) <= 128 * 1024);
});

test("mapper is deterministic: the same repo maps to the same summary and handles", async () => {
  const dir = repoFrom("det", "express");
  assert.deepEqual(local(await mapRepo(dir)), local(await mapRepo(dir)));
});

test("source masking: comments and strings never drive route discovery", () => {
  const s = prepare(`// app.get("/old", h)\nconst x = "app.post('/fake', h)";\nconst t = \`a\${b}c\`;\napp.get("/real", h);\n`);
  assert.ok(!/app\.get\("\/old/.test(s.masked) && !/\/fake/.test(s.masked));
  assert.equal(s.masked.length, s.code.length);
  assert.ok(s.literals.some((l) => l.value === "/real") && s.literals.some((l) => l.hasExpr));
});

test("mapper confinement: an indexed file under a parent directory swapped for a symlink is never read", async () => {
  const outsideDir = join(tmp, "outside-dir");
  mkdirSync(join(outsideDir, "x"), { recursive: true });
  writeFileSync(join(outsideDir, "x", "route.ts"), `export async function POST() { return new Response("outside-parent"); }\n`);
  const dir = repoFrom("symlink-parent", null, (d) => {
    writeFileSync(join(d, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } }));
    mkdirSync(join(d, "app/api/x"), { recursive: true });
    writeFileSync(join(d, "app/api/x/route.ts"), `export async function GET() { return new Response("inside"); }\n`);
  });
  // after the commit the index still lists app/api/x/route.ts; the work tree's app/api now points outside
  rmSync(join(dir, "app/api"), { recursive: true, force: true });
  symlinkSync(outsideDir, join(dir, "app/api"));
  const r = await mapRepo(dir);
  assert.equal(r.summary.routes.length, 0, "a route was read through a symlinked parent directory");
  assert.deepEqual(r.coverage.map((c) => c.reason), ["symlink"]);
});

test("mapper mounts: combinatorial mount prefixes are deduped, capped and listed, never exploded", () => {
  // 7 router levels, each mounted under 8 prefixes (twice, to force duplicates): 8^7 ≈ 2M combinations uncapped
  const lines = ['import express from "express";', "const app = express();"];
  for (let l = 1; l <= 7; l++) lines.push(`const r${l} = express.Router();`);
  for (let l = 1; l <= 7; l++) {
    const owner = l === 1 ? "app" : `r${l - 1}`;
    for (let k = 0; k < 8; k++) { lines.push(`${owner}.use("/l${l}k${k}", r${l});`); lines.push(`${owner}.use("/l${l}k${k}", r${l});`); }
  }
  lines.push('r1.get("/one", (req, res) => res.end());'); // ranked first (earlier line) so the 500-cap keeps it
  lines.push('r7.get("/leaf", (req, res) => res.end());');
  const t0 = Date.now();
  const r = mapFiles([{ path: "package.json", text: JSON.stringify({ dependencies: { express: "4.0.0" } }) }, { path: "src/app.js", text: lines.join("\n") }]);
  assert.ok(Date.now() - t0 < 5000, `mount expansion took ${Date.now() - t0} ms`);
  const paths = [...r.handles.values()].map((h) => `${h.method} ${h.path}`);
  assert.equal(new Set(paths).size, paths.length, "duplicate mount combinations were emitted");
  assert.ok(r.summary.routes.length <= 500);
  // r1 sits under 8 distinct prefixes: all 8, each once
  assert.equal(paths.filter((p) => p.endsWith("/one")).length, 8);
  assert.ok(r.coverage.some((c) => c.reason === "mount_unresolved"), "the capped leaf route must be listed");
  assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
});

test("mapper ReDoS: a hostile 200 KB line of '():' does not stall the parameter scan", { timeout: 20_000 }, () => {
  const hostile = "():".repeat(70_000);
  // no '=' after the hostile run, so an unbounded `(?::[^=]*)?=>` scans to the end from every '(' (quadratic)
  const text = ['import express from "express";', "const app = express();", 'app.get("/x", (req, res) => res.end());', `z${hostile};`].join("\n");
  const t0 = Date.now();
  const r = mapFiles([{ path: "package.json", text: JSON.stringify({ dependencies: { express: "4.0.0" } }) }, { path: "src/app.js", text }]);
  const ms = Date.now() - t0;
  assert.ok(ms < 2000, `mapping a hostile line took ${ms} ms`);
  assert.equal(r.summary.routes.length, 1);
});

test("mapper ReDoS: hostile 200 KB lines for the function-keyword, instance and handler-body scans stay fast", { timeout: 60_000 }, () => {
  const pkg = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.0.0" } }) };
  const head = ['import express from "express";', "const app = express();", 'app.get("/x", h);'];
  const cases: Record<string, string> = {
    "function + whitespace runs": ("function" + " ".repeat(4000) + "x").repeat(50),
    "const x: with no = or ;": "const a:b ".repeat(20_000),
    "handler const h: with no = or ;": "const h:b ".repeat(20_000),
  };
  for (const [name, hostile] of Object.entries(cases)) {
    const t0 = Date.now();
    const r = mapFiles([pkg, { path: "src/app.js", text: [...head, hostile].join("\n") }]);
    const ms = Date.now() - t0;
    assert.ok(ms < 2000, `${name}: ${ms} ms`);
    assert.ok(r.stats.candidates >= 1, name);
  }
});
