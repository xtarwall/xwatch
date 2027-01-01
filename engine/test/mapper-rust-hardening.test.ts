/**
 * Rust pack fix round (review of PR #19, 17 Dec 2026): one test per review item (REVIEW-XWRUST.md findings 1-16).
 *
 *   • hostile input: every reader is linear (each case finishes in < 1 s), recursion is capped, expansion is charged
 *     before it copies, and nothing throws out of the pack;
 *   • false "none": a router that flows through a helper, closure, macro or an unreadable return keeps a "maybe";
 *   • false "guarded": conditional layers and optional / presence-only checks are never a certain guard;
 *   • accounting: every route is a route or a coverage row (lexer, per-crate gate, route cap, user macros, fallback).
 * Handler names are neutral (`page`): an auth-like name would hide a false "none" behind the body heuristic.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { mapRust } from "../src/mapper/lang/rust/index.ts";
import { prepareRust } from "../src/mapper/lang/rust/source.ts";
import type { RepoFile } from "../src/mapper/files.ts";

const AX = { path: "Cargo.toml", text: "[dependencies]\naxum = \"0.7\"\ntower = \"0.5\"\n" };
const AC = { path: "Cargo.toml", text: "[dependencies]\nactix-web = \"4\"\nactix-web-httpauth = \"0.8\"\n" };
const AUTH = `
async fn require_auth(req: Request, next: Next) -> Result<Response, StatusCode> {
    let token = req.headers().get(AUTHORIZATION).ok_or(StatusCode::UNAUTHORIZED)?;
    if !valid(token) { return Err(StatusCode::UNAUTHORIZED); }
    Ok(next.run(req).await)
}
async fn page() -> &'static str { "hi" }
`;
const VALIDATOR = `
async fn validator(req: ServiceRequest, c: BearerAuth) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    if !verify(c.token()) { return Err((ErrorUnauthorized("no"), req)); }
    Ok(req)
}
async fn page() -> HttpResponse { HttpResponse::Ok().finish() }
`;
const ax = (body: string, extra: RepoFile[] = []): RepoFile[] => [AX, { path: "src/main.rs", text: `use axum::{middleware, routing::{get, post}, Router};\n${body}\n${AUTH}` }, ...extra];
const ac = (body: string): RepoFile[] => [AC, { path: "src/main.rs", text: `use actix_web::{web, App, HttpServer, HttpResponse, Scope};\n${body}\n${VALIDATOR}` }];

const POSITIVE = new Set(["admin", "session", "api_key", "signature"]);
function routes(files: RepoFile[]) {
  const r = mapRust(files);
  return { r, list: r.found.map((f) => ({ key: `${f.method} /${f.segments.join("/")}`, guard: f.facts.guard })) };
}
function guardOf(files: RepoFile[], key: string): string {
  const { list } = routes(files);
  const hit = list.find((x) => x.key === key);
  assert.ok(hit, `${key} not mapped; have ${list.map((x) => x.key).join(", ")}`);
  return hit.guard;
}
function notNone(files: RepoFile[], key: string, why: string) {
  const { r, list } = routes(files);
  const hit = list.find((x) => x.key === key);
  if (!hit) { assert.ok(r.uncovered.length > 0, `${why}: ${key} neither mapped nor listed`); return; }
  assert.notEqual(hit.guard, "none", `${why}: ${key} read as "none", but a guard may cover it`);
}
function notPositive(files: RepoFile[], key: string, why: string) {
  const g = guardOf(files, key);
  assert.ok(!POSITIVE.has(g), `${why}: ${key} read as ${g}, but it is public when the condition is off`);
}
function timed<T>(what: string, fn: () => T, budgetMs = 1000): T {
  const t0 = performance.now();
  const out = fn();
  const ms = performance.now() - t0;
  assert.ok(ms < budgetMs, `${what} took ${ms.toFixed(0)} ms (budget ${budgetMs} ms)`);
  return out;
}

/* ---------------- silent drops (findings 1-3) ---------------- */

test("lexer: '\\'' and other escapes keep the lexer's place; both routes are found (finding 1)", () => {
  const src = prepareRust(`const Q: [char; 4] = ['\\'', '"', '\\\\', '\\x41'];\nlet r = Router::new();`);
  assert.equal(src.masked.split("\n")[0], `const Q: [char; 4] = ['xx', 'x', 'xx', 'xxxx'];`);
  assert.equal(src.lost, false);
  const { list } = routes(ax(`const Q: [char; 2] = ['\\'','"'];\nfn app() -> Router { Router::new().route("/a", get(page)).route("/b", get(page)) }`));
  assert.deepEqual(list.map((x) => x.key).sort(), ["GET /a", "GET /b"]);
});

test("lexer: a string that runs to the end of the file is one file-level coverage row", () => {
  const { r } = routes(ax(`fn app() -> Router { Router::new().route("/a", get(page)) }\nconst S: &str = "never closed`));
  assert.ok(r.uncovered.some((u) => u.file === "src/main.rs" && u.line === 1 && u.reason === "unparsed_export"));
});

test("gate: a file that never spells axum (prelude / re-export) still gets its routes (finding 2)", () => {
  const files: RepoFile[] = [AX,
    { path: "src/main.rs", text: "use axum::Router;\nmod app;\nmod prelude;\nasync fn main() { let a = app::build(); axum::serve(l, a).await; }\n" },
    { path: "src/app.rs", text: "use crate::prelude::*;\npub fn build() -> Router {\n    Router::new().route(\"/users\", get(list)).route(\"/admin/delete\", post(del))\n}\nasync fn list() -> &'static str { \"x\" }\nasync fn del() -> &'static str { \"x\" }\n" }];
  const { list } = routes(files);
  assert.deepEqual(list.map((x) => x.key).sort(), ["GET /users", "POST /admin/delete"]);
});

test("route cap: charged once per emitted route, not per nest level (finding 3)", () => {
  const leaf = Array.from({ length: 400 }, (_, i) => `        .route("/r${i}", get(page))`).join("\n");
  const body = `fn l3() -> Router {\n    Router::new()\n${leaf}\n}\nfn l2() -> Router { Router::new().nest("/c", l3()) }\nfn l1() -> Router { Router::new().nest("/b", l2()) }\nfn app() -> Router { Router::new().nest("/a", l1()) }`;
  const { list } = timed("400 routes nested 3 deep", () => routes(ax(body)));
  assert.equal(list.length, 400);
  assert.ok(list.every((x) => x.key.startsWith("GET /a/b/c/r")));
});

/* ---------------- hang or crash (findings 4-7) ---------------- */

test("ServiceBuilder: 26 nested builders stay linear and read maybe, not clear (finding 4)", () => {
  let inner = "ServiceBuilder::new().layer(x)";
  for (let i = 0; i < 26; i++) inner = `a.layer(${i % 2 ? "ServiceBuilder::new().layer(" + inner + ")" : inner})`;
  const body = `fn app() -> Router { Router::new().route("/zone", get(page)).layer(ServiceBuilder::new().layer(${inner})) }`;
  const g = timed("26-level builder", () => guardOf(ax(body), "GET /zone"));
  assert.notEqual(g, "none");
});

test("brackets: unclosed openers repeated across ~500 KB stay linear (finding 5)", () => {
  for (const [what, unit, n] of [["#[a(", "#[a(", 120_000], ["fn a(", "fn a(", 100_000], ["web::scope(", "web::scope(", 45_000], ["impl FromRequest for X {", "impl FromRequest for X {", 20_000]] as const) {
    const text = `fn app() -> Router { Router::new().route("/ok", get(page)) }\n` + unit.repeat(n);
    for (const files of [ax(text), ac(text)]) timed(`${what} x ${n}`, () => mapRust(files));
  }
});

test("recursion: a 8,000-line let-chain neither throws nor drops routes (finding 6)", () => {
  const lines = ["fn app() -> Router {", `    let a0 = Router::new().route("/x", get(page));`];
  for (let i = 1; i <= 8000; i++) lines.push(`    let a${i} = a${i - 1}.layer(TraceLayer::new_for_http());`);
  lines.push("    a8000", "}");
  const { r, list } = timed("8,000 let layers", () => routes(ax(lines.join("\n"))));
  assert.ok(list.some((x) => x.key === "GET /x") || r.uncovered.some((u) => u.reason === "mount_unresolved"), "the route is mapped or listed");
  // and through the whole mapper, with a JS app beside it
  const all = mapFiles([...ax(lines.join("\n")), { path: "package.json", text: `{"dependencies":{"express":"4.19.2"}}` }, { path: "server.js", text: `const app = require("express")();\napp.get("/js", (req, res) => res.send("x"));\n` }]);
  assert.ok(all.summary.routes.length >= 1, "the JS route survives");
});

test("memory: 500 routes x 500 layers is charged before it copies (bounded; finding 7)", () => {
  const routesTxt = Array.from({ length: 500 }, (_, i) => `.route("/r${i}", get(page))`).join("\n        ");
  const lines = ["fn app() -> Router {", `    let a0 = Router::new()\n        ${routesTxt};`];
  for (let i = 1; i <= 500; i++) lines.push(`    let a${i} = a${i - 1}.layer(from_fn(require_auth));`);
  lines.push("    a500", "}");
  const before = process.memoryUsage().heapUsed;
  const { r, list } = timed("500 x 500", () => routes(ax(lines.join("\n"))), 3000);
  assert.ok(process.memoryUsage().heapUsed - before < 400 * 1024 * 1024, "heap stays bounded");
  assert.equal(list.length + r.uncovered.filter((u) => u.reason === "mount_unresolved").length >= 500, true, "every route is mapped or listed");
  for (const x of list) assert.notEqual(x.guard, "none", "a half-expanded node is never emitted without its layers");
});

/* ---------------- false "none" (findings 8-10) ---------------- */

test("taint: a router passed through a helper, closure, macro or an unreadable return is never 'none' (finding 8)", () => {
  notNone(ax(`fn with_auth(r: Router) -> Router { r.layer(middleware::from_fn(require_auth)) }\npub fn app() -> Router { with_auth(Router::new().route("/zone", get(page))) }`), "GET /zone", "helper fn");
  notNone(ax(`fn main() { let mk = |r: Router| r.layer(middleware::from_fn(require_auth)); let app = mk(Router::new().route("/zone", get(page))); axum::serve(l, app); }`), "GET /zone", "closure");
  notNone(ax(`fn main() { let r = Router::new().route("/zone", get(page)); let app = wrap_it(r); axum::serve(l, app); }\nfn wrap_it(r: Router) -> Router { r.layer(middleware::from_fn(require_auth)) }`), "GET /zone", "variable into a helper");
  notNone(ax(`fn base() -> Router { Router::new().route("/zone", get(page)) }\nfn main() { let app = protect(base()); axum::serve(l, app); }\nfn protect(r: Router) -> Router { r.layer(middleware::from_fn(require_auth)) }`), "GET /zone", "fn result into a helper");
  notNone(ax(`fn api(admin: bool) -> Router { let r = Router::new().route("/zone", get(page)); if admin { r.merge(other()) } else { r } }\nfn other() -> Router { Router::new() }\nfn main() { let app = api(true).layer(middleware::from_fn(require_auth)); axum::serve(l, app); }`), "GET /zone", "fn returning an if");
  notNone(ax(`fn main() { let app = routes!(Router::new().route("/zone", get(page))).layer(middleware::from_fn(require_auth)); axum::serve(l, app); }`), "GET /zone", "macro wrapper");
  notNone(ac(`fn protect(s: Scope) -> Scope { s.wrap(HttpAuthentication::bearer(validator)) }\n#[actix_web::main]\nasync fn main() { HttpServer::new(|| App::new().service(protect(web::scope("/zone").route("/x", web::get().to(page))))).run().await; }`), "GET /zone/x", "actix scope helper");
  // the served app itself stays exact: a plain public route is still "none"
  assert.equal(guardOf(ax(`fn main() { let app = Router::new().route("/open", get(page)); axum::serve(l, app); }`), "GET /open"), "none");
});

test("ServiceBuilder: option_layer, filter_async, map_request and unknown ops read maybe (finding 9)", () => {
  notNone(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()).option_layer(auth_layer)) }`), "GET /zone", "option_layer");
  notNone(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()).map_request(attach_user).filter_async(check_auth)) }`), "GET /zone", "filter_async");
  notNone(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()).some_custom_op(x)) }`), "GET /zone", "unknown op");
  assert.equal(guardOf(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()).timeout(d)) }`), "GET /zone"), "none");
});

test("names: a qualified reference binds only in its module, never to a same-file fn (finding 10)", () => {
  const body = `fn app() -> Router { Router::new().route("/zone", get(users::list)).route_layer(middleware::from_fn(auth::check)) }\nasync fn list() -> &'static str { "x" }\nasync fn check(req: Request, next: Next) -> Response { next.run(req).await }`;
  notNone(ax(body), "GET /zone", "auth::check / users::list");
});

/* ---------------- false "guarded" (findings 11-12) ---------------- */

test("conditional layers: if / if-assign / #[cfg] / actix Condition are never a certain guard (finding 11)", () => {
  notPositive(ax(`fn main() { let app = Router::new().route("/zone", get(page));\n  let app = if cfg.auth { app.layer(middleware::from_fn(require_auth)) } else { app };\n  axum::serve(l, app); }`), "GET /zone", "if-expression");
  notPositive(ax(`fn main() { let mut app = Router::new().route("/zone", get(page));\n  if cfg.auth { app = app.layer(middleware::from_fn(require_auth)); }\n  axum::serve(l, app); }`), "GET /zone", "if-assignment");
  notPositive(ax(`fn main() { let app = Router::new().route("/zone", get(page));\n  #[cfg(feature = "auth")]\n  let app = app.layer(middleware::from_fn(require_auth));\n  axum::serve(l, app); }`), "GET /zone", "cfg attribute");
  notPositive(ac(`#[actix_web::main]\nasync fn main() { HttpServer::new(|| App::new().wrap(Condition::new(cfg.auth, HttpAuthentication::bearer(validator))).route("/zone", web::get().to(page))).run().await; }`), "GET /zone", "actix Condition");
  // unconditional stays a guard
  assert.equal(guardOf(ax(`fn main() { let app = Router::new().route("/zone", get(page)).layer(middleware::from_fn(require_auth)); axum::serve(l, app); }`), "GET /zone"), "session");
});

test("optional auth and presence-only checks are not 'session' (finding 12)", () => {
  const opt = `fn app() -> Router { Router::new().route("/zone", get(page)).layer(middleware::from_fn(soft)) }\nasync fn soft(req: Request, next: Next) -> Result<Response, StatusCode> {\n    if let Some(token) = req.headers().get(AUTHORIZATION) { if !valid(token) { return Err(StatusCode::UNAUTHORIZED); } }\n    Ok(next.run(req).await)\n}`;
  notPositive(ax(opt), "GET /zone", "optional-auth middleware");
  const presence = `fn app() -> Router { Router::new().route("/zone", get(secret_page)) }\nasync fn secret_page(headers: HeaderMap) -> Result<String, StatusCode> {\n    let token = headers.get("authorization");\n    if token.is_none() { return Err(StatusCode::UNAUTHORIZED); }\n    Ok(secret())\n}`;
  notPositive(ax(presence), "GET /zone", "presence-only handler");
});

/* ---------------- medium / low (findings 13-16) ---------------- */

test("test code: #[cfg(test)] items and the files a cfg(test) mod declares are not the app (finding 13)", () => {
  const files: RepoFile[] = [AX,
    { path: "src/main.rs", text: `use axum::{routing::get, Router};\n#[cfg(test)]\nmod tests;\nfn app() -> Router { Router::new().route("/real", get(page)) }\n#[cfg(test)]\nfn test_app() -> Router { Router::new().route("/test-only", get(page)) }\nasync fn page() -> &'static str { "x" }\n` },
    { path: "src/tests.rs", text: `use axum::{routing::get, Router};\nfn t() -> Router { Router::new().route("/from-tests-rs", get(p)) }\nasync fn p() -> &'static str { "x" }\n` }];
  const { r, list } = routes(files);
  assert.deepEqual(list.map((x) => x.key), ["GET /real"]);
  assert.ok(!r.uncovered.some((u) => u.file === "src/tests.rs"));
});

test("#[protect(any(\"ROLE_ADMIN\", \"ROLE_USER\"))] is a sign-in guard, not admin (finding 14)", () => {
  const body = (roles: string) => `#[actix_web::main]\nasync fn main() { HttpServer::new(|| App::new().service(zone)).run().await; }\n#[get("/zone")]\n#[protect(${roles})]\nasync fn zone() -> HttpResponse { HttpResponse::Ok().finish() }`;
  assert.equal(guardOf(ac(body(`any("ROLE_ADMIN", "ROLE_USER")`)), "GET /zone"), "session");
  assert.equal(guardOf(ac(body(`"ROLE_ADMIN"`)), "GET /zone"), "admin");
});

test("routes inside a user macro are a coverage row; a bare .fallback(h) is listed (findings 15-16)", () => {
  const { r } = routes(ax(`fn app() -> Router { my_routes![("/hidden", get(ok))] }\nasync fn ok() -> &'static str { "x" }`));
  assert.ok(r.uncovered.some((u) => u.reason === "unparsed_export"), "the macro is listed");
  const fb = routes(ax(`fn app() -> Router { Router::new().route("/a", get(page)).fallback(page) }`));
  assert.ok(fb.r.uncovered.some((u) => u.reason === "any_method"), "the fallback is listed");
});

/* ---------------- second pass (advisor checks on the fix round) ---------------- */

test("HttpAuthentication with a delegating or empty validator is never 'clear' (the middleware rejects without credentials)", () => {
  for (const v of ["{ auth::check(req, c).await }", "{ Ok(req) }"]) {
    const files: RepoFile[] = [AC, { path: "src/main.rs", text: `use actix_web::{web, App, HttpServer, HttpResponse};\n#[actix_web::main]\nasync fn main() { HttpServer::new(|| App::new().wrap(HttpAuthentication::bearer(validator)).route("/zone", web::get().to(page))).run().await; }\nasync fn validator(req: ServiceRequest, c: BearerAuth) -> Result<ServiceRequest, (Error, ServiceRequest)> ${v}\nasync fn page() -> HttpResponse { HttpResponse::Ok().finish() }\n` }];
    assert.notEqual(guardOf(files, "GET /zone"), "none", `validator ${v}`);
  }
});

test("per-handler memo: 1,000 routes on one ~400 KB handler stay fast", () => {
  const rs = Array.from({ length: 1000 }, (_, i) => `.route("/r${i}", get(h))`).join("\n        ");
  const body = `fn app() -> Router {\n    Router::new()\n        ${rs}\n}\nasync fn h() -> &'static str {\n${"    let v = a + b;\n".repeat(22_000)}    "x"\n}`;
  const { r, list } = timed("1,000 routes x 400 KB handler", () => routes(ax(body)), 2000);
  // one chain reads at most 500 ops; the rest are listed (receiver walk-back cap), never dropped
  assert.ok(list.length >= 500);
  assert.equal(list.length + r.uncovered.filter((u) => u.reason === "mount_unresolved" || u.reason === "unparsed_export").length, 1000);
});

test("guard bodies: 20,000 `if let Some(..)` blocks stay linear", () => {
  const guard = `async fn soft(req: Request, next: Next) -> Result<Response, StatusCode> {\n${"    if let Some(a) = b { if !valid(a) { return Err(StatusCode::UNAUTHORIZED); } }\n".repeat(20_000)}    Ok(next.run(req).await)\n}`;
  const g = timed("20k if-let", () => guardOf(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(middleware::from_fn(soft)) }\n${guard}`), "GET /zone"));
  assert.ok(!POSITIVE.has(g), `optional-only guard read as ${g}`);
});

test("nested layer arguments 20,000 deep stay linear and never 'none'", () => {
  const n = 20_000;
  const inner = "a.layer(from_fn(".repeat(n) + "x" + "))".repeat(n);
  const g = timed("20k nested layer args", () => guardOf(ax(`fn app() -> Router { Router::new().route("/zone", get(page)).layer(from_fn(${inner})) }`), "GET /zone"));
  assert.notEqual(g, "none");
});

test("a named result with a long chain of calls and no end is read in linear time (one pattern for the chain hung on it)", async () => {
  const { bodyChecks } = await import("../src/mapper/lang/rust/facts.ts");
  for (const tail of [".a(b)".repeat(40) + ".a()".repeat(40), ".map_err(f())".repeat(60), ".x(" + "(".repeat(3_000)]) {
    const body = `{ let checked = decode::<Claims>(token, &key, &v);\n checked${tail} x;\n next.run(req).await }`, t = performance.now();
    bodyChecks(body, body); assert.ok(performance.now() - t < 1_000, `${tail.slice(0, 30)}: ${Math.round(performance.now() - t)} ms`);
  }
});
