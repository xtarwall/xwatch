/**
 * The Rust language pack (engine/src/mapper/lang/rust): axum and actix-web fixture apps (engine/test/fixtures/rust/<name>/)
 * are copied into a temp git repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `@route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked on the facts, which are public; the rules themselves live in the brain);
 *   • layer order: axum `.layer` covers only routes added before it; actix `.wrap` covers the whole scope;
 *   • the summary validates under schema v1 (framework "unknown"); planted secrets, names and comments never leave;
 *   • the lexer (raw strings, nested comments, chars vs lifetimes, cfg(test) modules) and hostile input stay fast;
 *   • target/, tests/ and benches/ Rust files are never read.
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
import { prepareRust } from "../src/mapper/lang/rust/source.ts";
import { RS_DEP_TAGS } from "../src/mapper/lang/rust/manifest.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "rust");
const NAMES = ["axum", "actix"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-rs-")));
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
const CODED = JSON.stringify([...FRAMEWORKS, ...AUTH_KINDS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...TOUCHES, ...DEPS, ...SEGMENT_TAGS, "webhooks"]);
const mapped = new Map<string, MapResult>();
async function mapFixture(name: string): Promise<MapResult> {
  let r = mapped.get(name);
  if (!r) { r = await mapRepo(repoFrom(`rs-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}
function timed<T>(budgetMs: number, what: string, fn: () => T): T {
  const t0 = performance.now();
  const out = fn();
  const ms = performance.now() - t0;
  assert.ok(ms < budgetMs, `${what} took ${ms.toFixed(0)} ms (budget ${budgetMs} ms)`);
  return out;
}

for (const name of NAMES) {
  test(`rust mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no Rust framework names");
  });

  test(`rust mapper: every route accounted for (${name})`, async () => {
    const r = await mapFixture(name);
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (/\/\/\s*@route\b/.test(l)) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`rust mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`rs-l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    const parsed = JSON.parse(built.body);
    validateSummary(parsed);
    assert.equal(parsed.v, SCHEMA_VERSION);
    assert.equal(parsed.app.framework, "unknown");
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    for (const t of built.handles.values()) {
      assert.ok(!built.body.includes(t.file), `file ${t.file} leaked`);
      for (const seg of t.path.split("/").filter((s) => s.length > 3 && !CODED.includes(s))) assert.ok(!built.body.includes(seg), `path segment ${seg} leaked`);
    }
    assert.ok(!/fn |async |\.rs\b|Router|HttpResponse|sqlx/.test(built.body));
  });
}

/* Planted weak spots and their safe twins. Run against the brain's rules (brain/src/rules.ts) on 17 Dec 2026: every planted
 * spot fires its rule, every twin is silent. */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // axum
  ["axum", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["axum", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["axum", "POST", "/api/billing/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["axum", "POST", "/api/billing/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["axum", "GET", "/api/customers/:id", { guard: "session", ownerCheck: "no", touches: ["personal_data"] }],
  ["axum", "GET", "/api/customers/:id/profile", { guard: "session", ownerCheck: "yes" }],
  ["axum", "POST", "/api/customers/assist", { guard: "session", touches: ["ai_call"], rateLimited: "yes" }],
  ["axum", "POST", "/api/customers/assist-public", { guard: "none", touches: ["ai_call"] }], // added after the layer
  ["axum", "GET", "/api/customers/feed", { guard: "unknown" }], // Option<AuthUser>: neither a guard nor "none"
  ["axum", "DELETE", "/admin/users/:id", { guard: "none", touches: ["admin"] }],
  ["axum", "DELETE", "/admin/sessions/:id", { guard: "admin" }],
  ["axum", "GET", "/admin/reports", { guard: "admin" }], // route_layer(from_fn(require_admin))
  ["axum", "GET", "/health", { guard: "none", touches: [] }],
  // actix-web
  ["actix", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["actix", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["actix", "GET", "/api/orders/{id}", { guard: "session", ownerCheck: "no" }], // scope .wrap() written after the routes
  ["actix", "POST", "/api/orders/{id}/cancel", { guard: "session", ownerCheck: "yes", idempotency: "yes" }],
  ["actix", "GET", "/api/profiles/{id}", { guard: "none", touches: ["personal_data"] }],
  ["actix", "POST", "/api/ask", { guard: "none", touches: ["ai_call"], rateLimited: "no" }],
  ["actix", "POST", "/admin/users/{id}/ban", { guard: "admin" }], // #[protect("ADMIN")], registered through .configure()
  ["actix", "GET", "/admin/stats", { guard: "none", touches: ["admin"] }],
  ["actix", "POST", "/api/items", { guard: "session", validatesInput: "yes" }],
  ["actix", "GET", "/", { guard: "none", touches: [] }],
];
test("rust mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("rust mapper: coverage says why (HEAD, any(), const path, static files, unregistered macro handler)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("axum")), ["src/main.rs:dynamic_path:GET", "src/main.rs:framework_owned", "src/main.rs:unsupported_method:HEAD"]);
  assert.deepEqual(why(await mapFixture("actix")), ["src/main.rs:framework_owned", "src/main.rs:mount_unresolved", "src/main.rs:unsupported_method:HEAD"]);
  const paths = [...(await mapFixture("actix")).handles.values()].map((h) => h.path);
  assert.ok(!paths.includes("/orphan"), "an unregistered macro handler is never guessed as a bare path");
});

test("rust mapper: dependency tags only (never crate names or versions); app facts from Cargo.toml", async () => {
  const ax = await mapFixture("axum");
  assert.deepEqual(ax.summary.deps, ["stripe", "openai", "jsonwebtoken", "pg"]); // async-stripe (renamed) -> stripe; sqlx postgres feature -> pg
  assert.deepEqual(ax.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
  const built = buildSummary(toRawAppFacts(ax), { repoTag: "c".repeat(32) });
  assert.ok(!/axum|sqlx|tokio|async-stripe|acme-corp-internal|0\.7/.test(built.body));
  assert.ok(!ax.summary.deps.includes("anthropic" as never), "dev-dependencies are not the app");
  const ac = await mapFixture("actix");
  assert.equal(ac.summary.app.deployHint, "docker");
  for (const t of new Set(Object.values(RS_DEP_TAGS))) assert.ok((WIRE_DEPS as readonly string[]).includes(t) || (DEPS as readonly string[]).includes(t), `tag ${t} is on no list`);
});

test("rust mapper: a CRLF Cargo.toml reads the same as an LF one", () => {
  const manifest = ["[package]", 'name = "app"', 'version = "0.1.0"', "", "[dependencies]", 'axum = "0.7"', 'jsonwebtoken = "9"',
    'sqlx = { version = "0.8", features = ["runtime-tokio", "postgres"] }', 'async-stripe = { version = "0.30", package = "async-stripe" }', ""].join("\n");
  const read = (text: string) => mapFiles([{ path: "Cargo.toml", text }, { path: "src/main.rs", text: "fn main() {}\n" }]);
  const lf = read(manifest);
  const crlf = read(manifest.replace(/\n/g, "\r\n"));
  assert.deepEqual(crlf.summary, lf.summary);
  assert.deepEqual(crlf.coverage, lf.coverage);
  assert.deepEqual([...lf.summary.deps].sort(), ["jsonwebtoken", "pg", "stripe"]);
  assert.equal(lf.summary.app.dataStore, "postgres");
});

test("rust mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = ["sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3", "AKIA" + "QZ7X2M8V4B6N1K9J", "acme-corp-internal", "zebracanary", "wombat-canary", "quokka_canary_handler", "CANARY_COMMENT_ZQX"];
  const dir = repoFrom("rs-canary", null, (d) => {
    writeFileSync(join(d, "Cargo.toml"), "[dependencies]\naxum = \"0.7\"\nacme-corp-internal = \"1\"\n");
    mkdirSync(join(d, "src"));
    writeFileSync(join(d, "src", "main.rs"), [
      `// CANARY_COMMENT_ZQX ${planted[0]}`,
      `use axum::{routing::{get, post}, Router};`,
      `const KEY: &str = "${planted[1]}";`,
      `fn app() -> Router {`,
      `    Router::new()`,
      `        .route("/acme-corp-internal/zebracanary/:id", post(quokka_canary_handler))`,
      `        .route("/acme/wombat-canary", get(|| async { r#"${planted[0]}"# }))`,
      `}`,
      `async fn quokka_canary_handler() -> &'static str { KEY }`,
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
});

test("rust mapper: target/, tests/ and benches/ are never read; cfg(test) modules and strings never drive discovery", async () => {
  const ax = await mapFixture("axum");
  const paths = [...ax.handles.values()].map((h) => h.path).join(" ");
  for (const p of ["/test-only", "/integration-test-only", "/target-only", "/decoy", "/decoy2", "/nested-comment"]) assert.ok(!paths.split(" ").includes(p), `${p} was mapped`);
  assert.ok(![...ax.handles.values(), ...ax.coverage].some((x) => /^(tests|target)\//.test(x.file)));
  const ac = await mapFixture("actix");
  assert.ok(![...ac.handles.values(), ...ac.coverage].some((x) => x.file.startsWith("benches/")));
});

test("rust lexer: raw strings with hashes, byte strings, chars vs lifetimes, nested comments", () => {
  const src = prepareRust([
    `let a = r##"has "# and "quotes" inside"##; let b = br#"x"#; let r#type = 1;`,
    `fn f<'a>(x: &'a str) -> char { let q = '"'; let e = '\\''; let u = '\\u{1F600}'; 'outer: loop { break 'outer; } }`,
    `/* outer /* inner */ still comment "not a string */ let after = "ok";`,
    `let s = "esc \\" quote";`,
  ].join("\n"));
  assert.deepEqual(src.literals.map((l) => l.value), [`has "# and "quotes" inside`, "x", "ok", `esc " quote`]);
  assert.ok(src.masked.includes("r#type"), "a raw identifier is not a string");
  assert.ok(src.masked.includes("'a str") && src.masked.includes("'outer"), "lifetimes and labels are kept");
  assert.ok(!src.masked.includes("still comment"), "nested block comments are blanked to their real end");
  assert.ok(src.masked.includes("let after"));
  assert.equal(src.masked.length, src.code.length);
});

test("rust layer order: axum .layer covers earlier routes only; actix .wrap covers the whole scope in any order", () => {
  const files = [
    { path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\n" },
    { path: "src/main.rs", text: [
      "use axum::{middleware, routing::post, Router};",
      "fn app() -> Router {",
      "    let r = Router::new().route(\"/a\", post(h));",
      "    let r = r.layer(middleware::from_fn(guard));",
      "    r.route(\"/b\", post(h))",
      "}",
      "async fn h() -> &'static str { \"x\" }",
      "async fn guard(req: axum::extract::Request, next: axum::middleware::Next) -> Result<axum::response::Response, axum::http::StatusCode> {",
      "    let t = req.headers().get(\"authorization\").ok_or(axum::http::StatusCode::UNAUTHORIZED)?;",
      "    if !verify_token(t) { return Err(axum::http::StatusCode::UNAUTHORIZED); }",
      "    Ok(next.run(req).await)",
      "}",
    ].join("\n") },
  ];
  const r = mapFiles(files);
  assert.equal(factsOf(r, "POST", "/a").guard, "session");
  assert.equal(factsOf(r, "POST", "/b").guard, "none");
});

test("rust hostile input: long chains, deep nesting, many hashes and unterminated literals stay fast", () => {
  const many = "use axum::{routing::get, Router};\nfn app() -> Router {\n    Router::new()\n" + Array.from({ length: 3000 }, (_, i) => `        .route("/r${i}", get(h))\n`).join("") + "}\nasync fn h() {}\n";
  const r = timed(3000, "3000-route chain", () => mapFiles([{ path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\n" }, { path: "src/main.rs", text: many }]));
  assert.equal(r.summary.routes.length + r.coverage.length >= 3000, true, "every route summarised or listed");
  const self = "use axum::Router;\nfn a() -> Router { Router::new().merge(b()).nest(\"/x\", a()) }\nfn b() -> Router { Router::new().merge(a()) }\n".repeat(50);
  timed(2000, "self-nesting routers", () => mapFiles([{ path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\n" }, { path: "src/main.rs", text: self }]));
  const hostile = [
    "use axum::Router;",
    "r" + "#".repeat(300) + "\"" + "x".repeat(20000),
    "/*".repeat(20000),
    "'".repeat(50000),
    "fn ".repeat(20000) + "<".repeat(20000),
    "#[" + "(".repeat(20000),
    ".route(".repeat(10000),
    "impl ".repeat(10000) + "FromRequest for ".repeat(5000),
    "Router::new()" + ".layer(".repeat(5000),
  ];
  for (const h of hostile) timed(2000, `hostile ${h.slice(0, 20)}`, () => mapFiles([{ path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\nactix-web = \"4\"\n" }, { path: "src/main.rs", text: "use actix_web::web;\n" + h }]));
});

test("rust guards need an auth read AND a 401 / 403: a balance check, base64 decode or content-type middleware is not sign-in", () => {
  const cargo = { path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\n" };
  const r = mapFiles([cargo, { path: "src/main.rs", text: [
    "use axum::{middleware, routing::post, Router, http::StatusCode};",
    "fn app() -> Router {",
    "    Router::new().route(\"/charge\", post(charge)).route(\"/json\", post(h)).layer(middleware::from_fn(require_json))",
    "}",
    "async fn charge() -> Result<&'static str, AppError> {",
    "    let user = load(1);",
    "    let raw = base64::decode(\"x\")?;",
    "    if user.balance < 10 { return Err(AppError::Insufficient); }",
    "    Ok(\"ok\")",
    "}",
    "async fn h() -> &'static str { \"x\" }",
    "async fn require_json(req: axum::extract::Request, next: axum::middleware::Next) -> Result<axum::response::Response, StatusCode> {",
    "    if req.headers().get(\"content-type\").is_none() { return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE); }",
    "    Ok(next.run(req).await)",
    "}",
  ].join("\n") }]);
  assert.equal(factsOf(r, "POST", "/charge").guard, "unknown"); // the content-type layer may refuse: blocks "none", never a guard
  assert.equal(factsOf(r, "POST", "/json").guard, "unknown");
  const bare = mapFiles([cargo, { path: "src/main.rs", text: "use axum::{routing::post, Router};\nfn app() -> Router { Router::new().route(\"/charge\", post(charge)) }\nasync fn charge() -> Result<&'static str, AppError> {\n    let user = load(1);\n    let raw = base64::decode(\"x\")?;\n    if user.balance < 10 { return Err(AppError::Insufficient); }\n    Ok(\"ok\")\n}\n" }]);
  assert.equal(factsOf(bare, "POST", "/charge").guard, "none");
});

test("rust actix: a macro handler registered only by an unused ServiceConfig fn is listed, never dropped", () => {
  const r = mapFiles([{ path: "Cargo.toml", text: "[dependencies]\nactix-web = \"4\"\n" }, { path: "src/main.rs", text: [
    "use actix_web::{get, web, App, HttpResponse};",
    "fn main() { let _ = App::new(); }",
    "fn legacy(cfg: &mut web::ServiceConfig) { cfg.service(old); }",
    "#[get(\"/old\")]",
    "async fn old() -> HttpResponse { HttpResponse::Ok().finish() }",
  ].join("\n") }]);
  assert.equal(r.summary.routes.length, 0);
  assert.deepEqual(r.coverage.map((c) => `${c.line}:${c.reason}`), ["4:mount_unresolved"]);
});

test("rust hostile input: many functions and many router-returning functions stay fast", () => {
  const cargo = { path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\nactix-web = \"4\"\n" };
  const fns = "use axum::{routing::get, Router};\n" + Array.from({ length: 20000 }, (_, i) => `fn f${i}() {}\n`).join("") + "fn app() -> Router { Router::new().route(\"/x\", get(f1)) }\n";
  timed(2000, "20,000 functions", () => mapFiles([cargo, { path: "src/main.rs", text: fns }]));
  const routers = "use axum::{routing::get, Router};\n" + Array.from({ length: 2000 }, (_, i) => `fn r${i}() -> Router { Router::new().route("/r${i}", get(h)) }\n`).join("") + "async fn h() {}\n";
  const out = timed(4000, "2,000 router functions", () => mapFiles([cargo, { path: "src/main.rs", text: routers }]));
  assert.equal(out.summary.routes.length + out.coverage.length >= 2000, true);
});
