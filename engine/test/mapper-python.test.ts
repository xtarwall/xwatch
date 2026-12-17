/**
 * The Python language pack (engine/src/mapper/lang/python): FastAPI, Flask and Django fixture apps
 * (engine/test/fixtures/python/<name>/) are copied into a temp git repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `@route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked here on the facts, which are public; the rules themselves live in the brain);
 *   • the summary still validates under schema v1 (framework "unknown"), and only coded values leave: planted secrets,
 *     names, comments and identifiers never reach the summary or the payload body;
 *   • the lexer: docstrings, comments and f-strings never drive discovery; hostile input stays fast;
 *   • virtual environments, caches, migrations and tests are never read.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { mapRepo, mapFiles } from "../src/mapper/map.ts";
import { toRawAppFacts, createAppMapper } from "../src/mapper/adapter.ts";
import { preparePy } from "../src/mapper/lang/python/source.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "python");
const NAMES = ["fastapi", "flask", "django"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-py-")));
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
  g(dir, "add", "-A", "-f");
  g(dir, "commit", "-qm", "fixture");
  return dir;
}
function walk(base: string, d = base, out: string[] = []): string[] {
  for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(base, p, out); else out.push(relative(base, p)); }
  return out;
}
const local = (r: MapResult) => ({ summary: r.summary, handles: Object.fromEntries(r.handles), coverage: r.coverage });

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

/** every coded value as one string: a path word that is also an enum member (admin, stripe) may appear as that member. */
const CODED = JSON.stringify([...FRAMEWORKS, ...AUTH_KINDS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...TOUCHES, ...DEPS, ...SEGMENT_TAGS, "webhooks"]);
const mapped = new Map<string, MapResult>();
async function mapFixture(name: string): Promise<MapResult> {
  let r = mapped.get(name);
  if (!r) { r = await mapRepo(repoFrom(`py-${name}`, name)); mapped.set(name, r); }
  return r;
}
/** facts of the route `METHOD /path` (local handle map -> summary). */
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`python mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no Python framework names");
  });

  test(`python mapper: every route accounted for (${name})`, async () => {
    const r = await mapFixture(name);
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (/#\s*@route\b/.test(l)) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`python mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`py-l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    const parsed = JSON.parse(built.body);
    validateSummary(parsed);
    assert.equal(parsed.v, SCHEMA_VERSION);
    assert.equal(parsed.app.framework, "unknown");
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    assert.equal(built.notAssessed.length, 0);
    // no file, path, line or source text in the body: only the handle map (local) knows where a route lives
    for (const t of built.handles.values()) {
      assert.ok(!built.body.includes(t.file), `file ${t.file} leaked`);
      for (const seg of t.path.split("/").filter((s) => s.length > 3 && !CODED.includes(s))) assert.ok(!built.body.includes(seg), `path segment ${seg} leaked`);
    }
    assert.ok(!/def |import |\.py\b|request\./.test(built.body));
  });
}

/* The facts each planted weak spot and its safe twin carry: the brain's rules fire on these facts (guard, owner check,
 * touches, validation, rate limit, idempotency), so a wrong fact here would be a missed or a false finding. */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // FastAPI
  ["fastapi", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["fastapi", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["fastapi", "POST", "/api/billing/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["fastapi", "POST", "/api/billing/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["fastapi", "GET", "/api/customers/:customer_id", { guard: "session", ownerCheck: "no", touches: ["personal_data"] }],
  ["fastapi", "GET", "/api/customers/:customer_id/profile", { guard: "session", ownerCheck: "yes" }],
  ["fastapi", "POST", "/api/customers/assist", { guard: "session", touches: ["ai_call"], rateLimited: "no" }],
  ["fastapi", "POST", "/auth/login", { touches: ["personal_data", "credentials"], rateLimited: "no" }],
  ["fastapi", "DELETE", "/admin/users/:user_id", { guard: "none" }],
  ["fastapi", "DELETE", "/admin/sessions/:sid", { guard: "admin" }],
  ["fastapi", "GET", "/health", { guard: "none", touches: [] }],
  // Flask
  ["flask", "POST", "/api/ask", { guard: "none", touches: ["ai_call"] }],
  ["flask", "POST", "/api/ask-member", { guard: "session", touches: ["ai_call"], rateLimited: "yes" }],
  ["flask", "POST", "/api/orders/:order_id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["flask", "POST", "/api/orders/:order_id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["flask", "GET", "/api/profiles/:pid", { guard: "none", touches: ["personal_data"] }],
  ["flask", "GET", "/api/me", { guard: "session" }],
  ["flask", "POST", "/admin/users/:uid/ban", { guard: "admin" }],
  ["flask", "GET", "/", { guard: "none", touches: [] }],
  // Django
  ["django", "POST", "/shop/orders/:pk/pay", { guard: "none", touches: ["money"], idempotency: "no" }],
  ["django", "GET", "/shop/orders/:pk", { guard: "session", ownerCheck: "yes" }],
  ["django", "POST", "/shop/account", { guard: "session", validatesInput: "yes" }],
  ["django", "POST", "/shop/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["django", "GET", "/api/invoices/:pk", { guard: "session", ownerCheck: "no", touches: ["money"] }],
  ["django", "DELETE", "/api/invoices/:pk", { guard: "session", ownerCheck: "no" }],
  ["django", "GET", "/api/customers", { guard: "none", touches: ["personal_data"] }],
  ["django", "GET", "/api/customers/:pk", { guard: "none", touches: ["personal_data"] }],
  ["django", "GET", "/api/profiles/:pk", { guard: "session", ownerCheck: "yes", touches: ["personal_data"] }],
  ["django", "PATCH", "/api/profiles/:pk", { guard: "session", ownerCheck: "yes", validatesInput: "yes" }],
  ["django", "POST", "/api/profiles/export", { guard: "session", ownerCheck: "yes" }],
];
test("python mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("python mapper: coverage says why (websocket, HEAD, run-time path / methods, unfollowed registration, admin site, any method)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("fastapi")), ["app/main.py:unsupported_method:WEBSOCKET", "app/routers/billing.py:unsupported_method:HEAD", "app/routers/customers.py:dynamic_path"]);
  assert.deepEqual(why(await mapFixture("flask")), ["shop/app.py:dynamic_method", "shop/app.py:unparsed_export"]);
  assert.deepEqual(why(await mapFixture("django")), ["proj/urls.py:any_method", "proj/urls.py:framework_owned"]);
});

test("python mapper: dependency tags only (never package names or versions); app facts from manifests", async () => {
  const fa = await mapFixture("fastapi");
  assert.deepEqual(fa.summary.deps, ["stripe", "openai", "pg"]); // psycopg -> the pg tag (L1)
  assert.deepEqual(fa.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
  const built = buildSummary(toRawAppFacts(fa), { repoTag: "c".repeat(32) });
  assert.deepEqual(built.summary.deps, ["stripe", "openai"]); // pg is a local-only tag: never on the wire
  assert.ok(!/fastapi|sqlalchemy|psycopg|passlib|uvicorn|0\.115/.test(built.body));
  const dj = await mapFixture("django");
  assert.equal(dj.summary.app.dataStore, "postgres");
});

test("python mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = [
    "sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3",
    "AKIA" + "QZ7X2M8V4B6N1K9J",
    "acme-corp-internal", "zebracanary", "wombat-canary", "quokka_canary_handler", "CANARY_COMMENT_ZQX", "globex-billing-team",
  ];
  const dir = repoFrom("py-canary", null, (d) => {
    writeFileSync(join(d, "requirements.txt"), "fastapi==0.115.0\nacme-corp-internal==1.0.0\nstripe\n");
    writeFileSync(join(d, "main.py"), [
      `# CANARY_COMMENT_ZQX ${planted[0]}`,
      `from fastapi import FastAPI`,
      `app = FastAPI()`,
      `KEY = "${planted[1]}"`,
      `@app.post("/acme-corp-internal/zebracanary/{id}")`,
      `def quokka_canary_handler(id: int):`,
      `    """globex-billing-team"""`,
      `    return {"k": KEY, "who": "globex-billing-team"}`,
      `@app.get("/acme-corp/wombat-canary")`,
      `def other():`,
      `    return "${planted[0]}"`,
      ``,
    ].join("\n"));
  });
  const r = await mapRepo(dir);
  assert.equal(r.summary.routes.length, 2);
  const json = JSON.stringify(r.summary);
  for (const p of planted) assert.ok(!json.includes(p), `planted "${p}" leaked into the summary`);
  assertCodedOnly(r.summary);
  assertSummaryBody(JSON.stringify(r.summary.app));
  for (const route of r.summary.routes) assertSummaryBody(JSON.stringify(route));
  const built = buildSummary(toRawAppFacts(r), { repoTag: "b".repeat(32) });
  for (const p of planted) assert.ok(!built.body.includes(p), `planted "${p}" leaked into the payload body`);
  assert.ok([...r.handles.values()].some((h) => h.path.includes("wombat-canary")), "the local handle map still knows the route");
});

test("python mapper: virtual environments, caches, migrations and tests are never read", async () => {
  const route = (p: string) => `from flask import Flask\napp = Flask(__name__)\n@app.post("${p}")\ndef h():\n    return "x"\n`;
  const dir = repoFrom("py-deny", null, (d) => {
    writeFileSync(join(d, "app.py"), route("/real"));
    for (const p of [".venv/lib/python3.12/site-packages/evil/app.py", "venv/x.py", "pkg/__pycache__/m.py", "shop/migrations/0001_initial.py",
      "tests/test_api.py", "shop/test_views.py", "shop/tests.py", "conftest.py", "build/lib/app.py"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), route("/never"));
    }
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`), ["POST /real app.py"]);
  assert.equal(r.coverage.length, 0);
});

test("python lexer: docstrings, comments and f-strings never drive discovery", async () => {
  const fa = await mapFixture("fastapi");
  const paths = [...fa.handles.values()].map((h) => h.path);
  assert.ok(!paths.some((p) => /docstring-fake|commented-out/.test(p)));
  const s = preparePy(`x = f"{a['b']}" # @app.get("/c")\ny = r'\\'' + """\n@app.get("/d")\n"""\nz = 1\n`);
  assert.ok(!/@app/.test(s.masked), "comment and triple-quoted text are blanked");
  assert.equal(s.masked.length, s.code.length);
  assert.equal(s.code.split("\n").length, 6);
  assert.ok(s.literals[0].hasExpr, "an f-string is never a plain path");
  assert.ok(s.contLines.has(4), "line 4 starts inside a triple-quoted string");
});

test("python mapper: hostile 200 KB lines stay fast", { timeout: 30_000 }, () => {
  const big = "(".repeat(100_000) + "@app.get(" + "'x".repeat(50_000);
  const deep = "def f(" + "a,".repeat(60_000) + "):\n    pass\n";
  const t0 = Date.now();
  const r = mapFiles([
    { path: "requirements.txt", text: "flask\ndjango\n" },
    { path: "a.py", text: `from flask import Flask\napp = Flask(__name__)\n${big}\n` },
    { path: "b.py", text: deep },
    { path: "c.py", text: `"""${"\\".repeat(200_000)}` },
    { path: "urls.py", text: `urlpatterns = [${"path('a/', v),".repeat(20_000)}]` },
  ]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.equal(r.summary.routes.length, 0);
});

test("JS apps are unchanged by the Python pack (no Python files: no Python facts)", () => {
  const r = mapFiles([
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", stripe: "17.0.0" } }) },
    { path: "server.js", text: `import express from "express";\nconst app = express();\napp.get("/x", (req, res) => res.send("ok"));\n` },
  ]);
  assert.equal(r.summary.app.framework, "express");
  assert.deepEqual(r.rawDeps, ["express", "stripe"]);
  assert.deepEqual(r.summary.deps, ["stripe"]);
});

test("mixed repo: a JS app next to a Python backend keeps its own facts; each route is found once", () => {
  const js = [
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", openai: "4.0.0" } }) },
    { path: "server.js", text: `import express from "express";\nimport OpenAI from "openai";\nconst app = express();\nconst openai = new OpenAI();\napp.post("/api/chat", requireAuth, async (req, res) => {\n  const out = await openai.chat.completions.create({ model: "m", messages: [] });\n  res.json(out);\n});\n` },
  ];
  const py = [
    { path: "requirements.txt", text: "flask\nflask-limiter\n" },
    { path: "py/app.py", text: `from flask import Flask\napp = Flask(__name__)\nlimiter = None\n@app.post("/py/ask")\ndef ask():\n    return "x"\n` },
  ];
  const alone = mapFiles(js);
  const mixed = mapFiles([...js, ...py]);
  const jsRoute = (r: MapResult) => { const [h] = [...r.handles].find(([, t]) => t.path === "/api/chat")!; return r.summary.routes.find((x) => x.h === h)!; };
  const { h: _a, ...a } = jsRoute(alone);
  const { h: _b, ...b } = jsRoute(mixed);
  assert.deepEqual(b, a);
  assert.equal(a.rateLimited, "no");
  assert.equal(mixed.summary.app.framework, "express");
  assert.equal([...mixed.handles.values()].filter((t) => t.path === "/py/ask").length, 1);
  assert.equal(mixed.stats.filesRead, 4);
});
