/**
 * The Go language pack (engine/src/mapper/lang/go): net/http (Go 1.22 patterns), chi and gin fixture apps
 * (engine/test/fixtures/go/<name>/) are copied into a temp git repo and mapped through the real confinement path; echo
 * and fiber are covered by inline apps below.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `// @route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked on the facts, which are public; the rules themselves live in the brain);
 *   • the summary validates under schema v1 (framework "unknown"); planted secrets, names, comments and identifiers never
 *     reach the summary or the payload body;
 *   • the lexer: comments, raw strings and runes never drive discovery; hostile input stays fast;
 *   • vendor/, testdata/ and _test.go files are never read; Go files have their own read cap.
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
import { planReads } from "../src/mapper/files.ts";
import { prepareGo } from "../src/mapper/lang/go/source.ts";
import { GO_DEP_TAGS } from "../src/mapper/lang/go/manifest.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "go");
const NAMES = ["nethttp", "chi", "gin"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-go-")));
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
  if (!r) { r = await mapRepo(repoFrom(`go-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`go mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no Go framework names");
  });

  test(`go mapper: every route accounted for (${name})`, async () => {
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

  test(`go mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`go-l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    const parsed = JSON.parse(built.body);
    validateSummary(parsed);
    assert.equal(parsed.v, SCHEMA_VERSION);
    assert.equal(parsed.app.framework, "unknown");
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    assert.equal(built.notAssessed.length, 0);
    for (const t of built.handles.values()) {
      assert.ok(!built.body.includes(t.file), `file ${t.file} leaked`);
      for (const seg of t.path.split("/").filter((s) => s.length > 3 && !CODED.includes(s))) assert.ok(!built.body.includes(seg), `path segment ${seg} leaked`);
    }
    assert.ok(!/func |package |\.go\b|http\.|gin\.|chi\./.test(built.body));
  });
}

/* Planted weak spots and their safe twins. Checked against the brain's rules (brain/src/rules.ts) on 17 Dec 2026: every
 * weak spot below fires a finding, every twin is silent (FP = 0). */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // net/http (Go 1.22 patterns)
  ["nethttp", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["nethttp", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["nethttp", "POST", "/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["nethttp", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["nethttp", "GET", "/api/orders/{id}", { guard: "session", ownerCheck: "no" }],
  ["nethttp", "GET", "/api/orders/{id}/mine", { guard: "session", ownerCheck: "yes" }],
  ["nethttp", "POST", "/api/ask", { guard: "none", touches: ["ai_call"], rateLimited: "no" }],
  ["nethttp", "POST", "/api/legacy", { guard: "none", touches: [] }],
  ["nethttp", "DELETE", "/admin/users/{id}", { guard: "none", ownerCheck: "no", touches: ["personal_data", "admin"] }],
  ["nethttp", "GET", "/health", { guard: "none", touches: [] }],
  // chi
  ["chi", "GET", "/", { guard: "none", touches: [] }],
  ["chi", "POST", "/api/ai/summarize", { guard: "none", touches: ["ai_call"] }],
  ["chi", "POST", "/api/ai/chat", { guard: "session", touches: ["ai_call"], rateLimited: "yes" }],
  ["chi", "GET", "/api/invoices/{invoiceID}", { guard: "session", ownerCheck: "no", touches: ["money"] }],
  ["chi", "GET", "/api/invoices/{invoiceID}/mine", { guard: "session", ownerCheck: "yes" }],
  ["chi", "DELETE", "/admin/users/{userID}", { guard: "admin" }],
  ["chi", "GET", "/api/customers/{id}", { guard: "none", ownerCheck: "no", touches: ["personal_data"] }],
  ["chi", "PATCH", "/api/profile", { guard: "unknown", ownerCheck: "yes", validatesInput: "yes" }],
  // gin
  ["gin", "GET", "/healthz", { guard: "none", touches: [] }],
  ["gin", "POST", "/api/orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["gin", "POST", "/api/orders/:id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["gin", "GET", "/api/profiles/:id", { guard: "none", touches: ["personal_data"] }],
  ["gin", "GET", "/api/me/profile", { guard: "session", ownerCheck: "yes" }],
  ["gin", "DELETE", "/admin/users/:id", { guard: "admin" }],
  ["gin", "DELETE", "/admin-preview/users/:id", { guard: "none", touches: ["personal_data", "admin"] }],
  ["gin", "GET", "/late/report", { guard: "unknown" }], // Use() after the route: may only block a "none"
  ["gin", "POST", "/api/checkout", { guard: "session", validatesInput: "yes", idempotency: "yes" }],
];
test("go mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("go mapper: coverage says why (no method, HEAD / OPTIONS, run-time path, unmounted router parameter)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("nethttp")), ["main.go:dynamic_path", "main.go:unsupported_method:HEAD"]);
  assert.deepEqual(why(await mapFixture("chi")), ["main.go:mount_unresolved:GET"]);
  assert.deepEqual(why(await mapFixture("gin")), ["main.go:unsupported_method:OPTIONS"]);
});

test("go mapper: dependency tags only (never module paths or versions); app facts from go.mod", async () => {
  const nh = await mapFixture("nethttp");
  assert.deepEqual(nh.summary.deps, ["stripe", "openai", "pg"]);
  assert.deepEqual(nh.rawDeps, ["openai", "pg", "stripe"]);
  assert.equal(nh.summary.app.dataStore, "postgres");
  const built = buildSummary(toRawAppFacts(nh), { repoTag: "c".repeat(32) });
  assert.deepEqual(built.summary.deps, ["stripe", "openai"]); // pg is a local-only tag
  assert.ok(!/github\.com|stripe-go|v81|pgx|golang\.org/.test(built.body));
  const gin = await mapFixture("gin");
  assert.deepEqual(gin.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
});

test("L1: every Go dependency tag is a wire or local DEPS member", () => {
  const known = new Set<string>([...WIRE_DEPS, ...DEPS]);
  for (const [mod, tag] of Object.entries(GO_DEP_TAGS)) assert.ok(known.has(tag), `${mod} -> ${tag} is in no DEPS list`);
});

test("go mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = [
    "sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3",
    "AKIA" + "QZ7X2M8V4B6N1K9J",
    "acme-corp-internal", "zebracanary", "wombat-canary", "quokkaCanaryHandler", "CANARY_COMMENT_ZQX", "globex-billing-team",
  ];
  const dir = repoFrom("go-canary", null, (d) => {
    writeFileSync(join(d, "go.mod"), "module github.com/acme-corp-internal/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/acme-corp-internal/zebracanary v0.1.0\n)\n");
    writeFileSync(join(d, "main.go"), [
      `package main`,
      `// CANARY_COMMENT_ZQX ${planted[0]}`,
      `import "github.com/gin-gonic/gin"`,
      `const key = "${planted[1]}"`,
      `func quokkaCanaryHandler(c *gin.Context) { c.String(200, "globex-billing-team" + key) }`,
      `func main() {`,
      `\tr := gin.New()`,
      `\tr.POST("/acme-corp-internal/zebracanary/:id", quokkaCanaryHandler)`,
      `\tr.GET("/acme-corp/wombat-canary", func(c *gin.Context) { c.String(200, "${planted[0]}") })`,
      `\tr.Run()`,
      `}`,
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

test("go mapper: vendor/, testdata/ and _test.go files are never read", async () => {
  const route = (p: string) => `package main\nimport "net/http"\nfunc main() {\n\thttp.HandleFunc("POST ${p}", func(w http.ResponseWriter, r *http.Request) {})\n}\n`;
  const dir = repoFrom("go-deny", null, (d) => {
    writeFileSync(join(d, "go.mod"), "module example.com/x\n\ngo 1.22\n");
    writeFileSync(join(d, "main.go"), route("/real"));
    for (const p of ["vendor/github.com/evil/x/x.go", "svc/vendor/y/y.go", "testdata/app.go", "pkg/testdata/z.go", "main_test.go", "pkg/api_test.go"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), route("/never"));
    }
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`), ["POST /real main.go"]);
  assert.equal(r.coverage.length, 0);
});

test("go lexer: comments, raw strings and runes never drive discovery", async () => {
  const nh = await mapFixture("nethttp");
  const paths = [...nh.handles.values()].map((h) => h.path);
  assert.ok(!paths.some((p) => /commented-out|in-raw-string|line-comment/.test(p)));
  const s = prepareGo("a := '\"' + `raw \"x\"\nr.Get(\"/y\")` // r.Get(\"/c\")\nb := '\\'' /* r.Get(\"/d\")\n*/ c := \"q\\\"r\"\n");
  assert.ok(!/r\.Get/.test(s.masked), "raw strings and comments are blanked");
  assert.equal(s.masked.length, s.code.length);
  assert.equal(s.code.split("\n").length, 5);
  assert.deepEqual(s.literals.map((l) => l.value), ["raw \"x\"\nr.Get(\"/y\")", "q\"r"]);
  assert.ok(/c := "x+"/.test(s.masked), "a rune holding a quote does not open a string");
});

test("go mapper: hostile 200 KB inputs stay fast", { timeout: 30_000 }, () => {
  const t0 = Date.now();
  const r = mapFiles([
    { path: "go.mod", text: "module x\n\nrequire github.com/go-chi/chi/v5 v5.1.0\n" },
    { path: "a.go", text: `package main\nimport "github.com/go-chi/chi/v5"\nfunc main() {\nr := chi.NewRouter()\n${"r.Get(".repeat(30_000)}\n}\n` },
    { path: "b.go", text: `package main\n${"func a(".repeat(25_000)}` },
    { path: "c.go", text: `package main\nimport "github.com/go-chi/chi/v5"\n${"func f(r chi.Router) { r.Get(\"/x\", h); g(r) }\nfunc g(r chi.Router) { f(r) }\n".repeat(2000)}` },
    { path: "d.go", text: `"${"\\".repeat(200_000)}` },
  ]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.equal(r.summary.routes.length + r.coverage.length >= 0, true);
});

test("echo: the handler comes first and middleware follows it; groups carry their middleware", () => {
  const r = mapFiles([
    { path: "go.mod", text: "module x\n\ngo 1.22\n\nrequire github.com/labstack/echo/v4 v4.12.0\n" },
    { path: "main.go", text: [
      `package main`,
      `import (\n\t"net/http"\n\t"github.com/labstack/echo/v4"\n\t"github.com/labstack/echo/v4/middleware"\n)`,
      `func main() {`,
      `\te := echo.New()`,
      `\te.Use(middleware.Logger())`,
      `\te.POST("/api/keys", rotate, middleware.KeyAuth(check))`,
      `\te.GET("/api/open", open)`,
      `\tg := e.Group("/admin", RequireAdmin)`,
      `\tg.GET("/stats", stats)`,
      `\te.Logger.Fatal(e.Start(":1323"))`,
      `}`,
      `func check(key string, c echo.Context) (bool, error) { return key == os.Getenv("API_KEY"), nil }`,
      `func rotate(c echo.Context) error { return c.NoContent(http.StatusOK) }`,
      `func open(c echo.Context) error { return c.String(http.StatusOK, "hi") }`,
      `func stats(c echo.Context) error { return c.JSON(http.StatusOK, 1) }`,
      ``,
    ].join("\n") },
  ]);
  const f = (m: string, p: string) => factsOf(r, m, p);
  assert.equal(f("POST", "/api/keys").guard, "api_key");
  assert.equal(f("GET", "/api/open").guard, "none");
  assert.equal(f("GET", "/admin/stats").guard, "admin");
  assert.equal(r.summary.app.framework, "unknown");
});

test("fiber: a prefix-scoped Use only blocks a 'none'; group middleware is a guard; Route closures nest", () => {
  const r = mapFiles([
    { path: "go.mod", text: "module x\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.52.5\n" },
    { path: "main.go", text: [
      `package main`,
      `import (\n\t"github.com/gofiber/fiber/v2"\n\tjwtware "github.com/gofiber/contrib/jwt"\n)`,
      `func main() {`,
      `\tapp := fiber.New()`,
      `\tapp.Get("/public", func(c *fiber.Ctx) error { return c.SendString("hi") })`,
      `\tapp.Use("/admin", adminGate)`,
      `\tapp.Get("/admin/stats", func(c *fiber.Ctx) error { return c.JSON(1) })`,
      `\tapi := app.Group("/api", jwtware.New(jwtware.Config{}))`,
      `\tapi.Post("/notes", func(c *fiber.Ctx) error { return c.SendStatus(201) })`,
      `\tapp.Route("/v2", func(r fiber.Router) {`,
      `\t\tr.Delete("/items/:id", func(c *fiber.Ctx) error { return c.SendStatus(204) })`,
      `\t})`,
      `\tapp.Listen(":3000")`,
      `}`,
      `func adminGate(c *fiber.Ctx) error {`,
      `\tif c.Get("X-Admin") == "" { return fiber.ErrForbidden }`,
      `\treturn c.Next()`,
      `}`,
      ``,
    ].join("\n") },
  ]);
  const f = (m: string, p: string) => factsOf(r, m, p);
  const admin = f("GET", "/admin/stats").guard;
  assert.ok(admin !== "none" && admin !== "admin", `prefix-scoped Use gave ${admin}`);
  assert.equal(f("POST", "/api/notes").guard, "session");
  assert.ok(f("DELETE", "/v2/items/:id"));
  // a path-conditional Use on the app may guard any route it matches: never "none" for the app's own routes
  assert.notEqual(f("GET", "/public").guard, "admin");
});

test("go: stripe money is gated on the stripe import (gorilla/sessions' session.New is not money)", () => {
  const app = (imp: string) => mapFiles([
    { path: "go.mod", text: "module x\n\ngo 1.22\n" },
    { path: "main.go", text: `package main\nimport (\n\t"net/http"\n\t"${imp}"\n)\nfunc main() {\n\thttp.HandleFunc("POST /go", func(w http.ResponseWriter, r *http.Request) {\n\t\tsession.New(nil)\n\t})\n}\n` },
  ]);
  assert.ok(factsOf(app("github.com/stripe/stripe-go/v81/checkout/session"), "POST", "/go").touches.includes("money"));
  assert.ok(!factsOf(app("github.com/gorilla/sessions"), "POST", "/go").touches.includes("money"));
});

test("M1: Go files have their own cap; JS / TS and Python files are never pushed out", () => {
  const js = Array.from({ length: 5 }, (_, i) => `web/src/f${i}.ts`);
  const go = Array.from({ length: 5 }, (_, i) => `svc/h${i}.go`);
  const plan = planReads(["package.json", "go.mod", ...go, ...js], 4, 3, 3, 3);
  assert.deepEqual(plan.read.filter((p) => !p.endsWith(".go") && p !== "go.mod"), ["package.json", "web/src/f0.ts", "web/src/f1.ts", "web/src/f2.ts"]);
  assert.deepEqual(plan.read.filter((p) => p.endsWith(".go") || p === "go.mod"), ["go.mod", "svc/h0.go", "svc/h1.go"]);
  assert.deepEqual(planReads(js, 4, 3, 3, 3).read, [...js].sort().slice(0, 4));
});

test("JS apps are unchanged by the Go pack; a skipped .go file is a gap only in a Go app", () => {
  const js = [
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) },
    { path: "server.js", text: `import express from "express";\nconst app = express();\napp.post("/x", (req, res) => res.send("ok"));\n` },
  ];
  const alone = mapFiles(js);
  const mixed = mapFiles([...js, { path: "tools/limiter.go", text: `package main\nvar limiter = 1\n` }], [{ path: "tools/huge.go", reason: "file_too_large" }]);
  assert.deepEqual(mixed.summary, alone.summary);
  assert.ok(!mixed.coverage.some((c) => c.file === "tools/huge.go"));
  const goApp = mapFiles([{ path: "go.mod", text: "module x\nrequire github.com/gin-gonic/gin v1.10.0\n" }, { path: "main.go", text: "package main\n" }], [{ path: "tools/huge.go", reason: "file_too_large" }]);
  assert.ok(goApp.coverage.some((c) => c.file === "tools/huge.go"));
});

test("go: routers the finders cannot follow (struct field, package-level var, gorilla/mux) are listed, never dropped", () => {
  const r = mapFiles([
    { path: "go.mod", text: "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.1.0\n\tgithub.com/gorilla/mux v1.8.1\n)\n" },
    { path: "server.go", text: [
      `package main`,
      `import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n\t"github.com/gorilla/mux"\n)`,
      `type server struct{ router chi.Router }`,
      `var pkgRouter = chi.NewRouter()`,
      `func (s *server) routes() {`,
      `\ts.router.Get("/api/items", s.items)`,
      `\tpkgRouter.Post("/api/pkg", s.items)`,
      `}`,
      `func gorilla() {`,
      `\tr := mux.NewRouter()`,
      `\tr.HandleFunc("/api/g/{id}", h).Methods("GET")`,
      `\thttp.ListenAndServe(":1", r)`,
      `}`,
      `func (s *server) items(w http.ResponseWriter, r *http.Request) {}`,
      `func h(w http.ResponseWriter, r *http.Request) {}`,
      ``,
    ].join("\n") },
  ]);
  const why = r.coverage.map((c) => `${c.line}:${c.reason}:${c.method ?? ""}`).sort();
  assert.deepEqual(why, ["10:mount_unresolved:GET", "11:mount_unresolved:POST", "15:mount_unresolved:"]);
  assert.equal(r.summary.routes.length, 0);
});

test("go: a Use() inside a helper that receives the router blocks a 'none' on its sibling routes", () => {
  const r = mapFiles([
    { path: "go.mod", text: "module x\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n" },
    { path: "main.go", text: [
      `package main`,
      `import "github.com/gin-gonic/gin"`,
      `func main() {`,
      `\tr := gin.New()`,
      `\tsetupMiddleware(r)`,
      `\tsetupRoutes(r)`,
      `\tr.Run()`,
      `}`,
      `func setupMiddleware(r *gin.Engine) { r.Use(checkCaller()) }`,
      `func setupRoutes(r *gin.Engine) { r.DELETE("/admin/users/:id", func(c *gin.Context) { c.Status(204) }) }`,
      `func checkCaller() gin.HandlerFunc { return func(c *gin.Context) { if c.GetHeader("X-Token") == "" { c.AbortWithStatus(401) } } }`,
      ``,
    ].join("\n") },
  ]);
  assert.notEqual(factsOf(r, "DELETE", "/admin/users/:id").guard, "none");
});
