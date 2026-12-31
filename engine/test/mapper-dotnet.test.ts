/**
 * The .NET language pack (engine/src/mapper/lang/dotnet): an ASP.NET Core minimal-API app and an MVC controller app
 * (engine/test/fixtures/dotnet/<name>/) are copied into a temp git repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `// @route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked here on the facts, which are public; the rules themselves live in the brain);
 *   • the summary still validates under schema v1 (framework "unknown"), and only coded values leave: planted secrets,
 *     names, comments and identifiers never reach the summary or the payload body;
 *   • the lexer: comments, regular / verbatim / raw / interpolated strings and chars never drive discovery; hostile input
 *     stays fast;
 *   • build output (bin/, obj/), generated code, EF migrations and test projects are never read.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { mapRepo, mapFiles } from "../src/mapper/map.ts";
import { planReads } from "../src/mapper/files.ts";
import { toRawAppFacts, createAppMapper } from "../src/mapper/adapter.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";
import { NET_DEP_TAGS } from "../src/mapper/lang/dotnet/manifest.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "dotnet");
const NAMES = ["minimal", "mvc"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-net-")));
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
  if (!r) { r = await mapRepo(repoFrom(`net-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`dotnet mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no .NET framework names");
  });

  test(`dotnet mapper: every route accounted for (${name})`, async () => {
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

  test(`dotnet mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`net-l1-${name}`, name));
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
    assert.ok(!/\.cs\b|\.csproj|using |namespace |Results\.|HttpContext|Microsoft\.|Stripe\.net/.test(built.body));
  });
}

/* The facts each planted weak spot and its safe twin carry. Run locally against the brain's rules
 * (Xtarvrse/anywhere-2026-12-17/xw-net-brain-probe.ts): every weak spot fires, every twin is silent. */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // minimal APIs
  ["minimal", "GET", "/health", { guard: "none", touches: [] }],
  ["minimal", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["minimal", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["minimal", "POST", "/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["minimal", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["minimal", "GET", "/api/customers/:id", { guard: "session", ownerCheck: "no", touches: ["personal_data"] }],
  ["minimal", "GET", "/api/customers/:id/profile", { guard: "session", ownerCheck: "yes" }],
  ["minimal", "POST", "/api/customers/assist", { guard: "session", touches: ["ai_call"], rateLimited: "no" }],
  ["minimal", "POST", "/api/orders/:orderId/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["minimal", "POST", "/api/orders/:orderId/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["minimal", "DELETE", "/admin/users/:userId", { guard: "none" }],
  ["minimal", "DELETE", "/admin/sessions/:sid", { guard: "admin" }],
  // controllers
  ["mvc", "POST", "/api/Orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["mvc", "POST", "/api/Orders/:id/cancel", { guard: "session", ownerCheck: "yes", idempotency: "yes" }],
  ["mvc", "PUT", "/api/Orders/:id", { guard: "session", ownerCheck: "yes", validatesInput: "yes" }],
  ["mvc", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["mvc", "POST", "/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["mvc", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["mvc", "POST", "/api/Ai/Ask", { guard: "none", touches: ["ai_call"] }],
  ["mvc", "POST", "/api/Ai/AskMember", { guard: "session", touches: ["ai_call"], rateLimited: "yes" }],
  ["mvc", "DELETE", "/admin/users/:id", { guard: "admin" }],
  ["mvc", "GET", "/api/profiles/:id", { guard: "none", ownerCheck: "no", touches: ["personal_data"] }],
  ["mvc", "GET", "/api/profiles/me", { guard: "session", ownerCheck: "yes" }],
];
test("dotnet mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("dotnet mapper: coverage says why (run-time path, HEAD, framework-owned endpoint, conventional route)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("minimal")), ["Program.cs:dynamic_path:GET", "Program.cs:framework_owned", "Program.cs:unsupported_method:HEAD"]);
  assert.deepEqual(why(await mapFixture("mvc")), ["Controllers/HomeController.cs:mount_unresolved", "Controllers/OrdersController.cs:unsupported_method:HEAD"]);
});

test("dotnet mapper: dependency tags only (never package ids or versions); app facts from the csproj", async () => {
  const mi = await mapFixture("minimal");
  assert.deepEqual(mi.summary.deps, ["stripe", "openai", "jsonwebtoken", "pg"]);
  assert.deepEqual(mi.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
  const built = buildSummary(toRawAppFacts(mi), { repoTag: "c".repeat(32) });
  assert.deepEqual(built.summary.deps, ["stripe", "openai", "jsonwebtoken"]); // pg is a local-only tag: never on the wire
  assert.ok(!/Stripe\.net|Npgsql|MiniValidation|Serilog|47\.0\.0/i.test(built.body));
  const mv = await mapFixture("mvc");
  assert.deepEqual(mv.summary.deps, ["stripe", "anthropic"]);
  assert.equal(mv.summary.app.dataStore, "sqlite");
  const known = new Set<string>([...DEPS, ...WIRE_DEPS]);
  for (const [pkg, tag] of Object.entries(NET_DEP_TAGS)) assert.ok(known.has(tag), `${pkg} -> ${tag} is in no DEPS list`);
  assert.ok(!Object.values(NET_DEP_TAGS).includes("mongoose"), "MongoDB.Driver is not the Node mongoose library");
});

test("dotnet mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = ["sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3", "AKIA" + "QZ7X2M8V4B6N1K9J", "acme-corp-internal", "zebracanary", "wombat-canary",
    "QuokkaCanaryHandler", "CANARY_COMMENT_ZQX", "globex-billing-team", "Acme.Internal.Billing"];
  const dir = repoFrom("net-canary", null, (d) => {
    writeFileSync(join(d, "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Acme.Internal.Billing" Version="1.0.0" /><PackageReference Include="Stripe.net" Version="47.0.0" /></ItemGroup></Project>\n`);
    writeFileSync(join(d, "Program.cs"), [
      `// CANARY_COMMENT_ZQX ${planted[0]}`,
      `const string Key = "${planted[1]}";`,
      `var app = WebApplication.CreateBuilder(args).Build();`,
      `app.MapPost("/acme-corp-internal/zebracanary/{id}", QuokkaCanaryHandler);`,
      `app.MapGet("/acme-corp/wombat-canary", () => "${planted[0]}");`,
      `app.Run();`,
      `static string QuokkaCanaryHandler(int id) => $"globex-billing-team {Key}";`,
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

test("dotnet mapper: bin/, obj/, generated code, EF migrations and test projects are never read (route files named *Tests.cs are)", async () => {
  const route = (p: string) => `var app = WebApplication.CreateBuilder(args).Build();\napp.MapPost("${p}", () => "x");\n`;
  const dir = repoFrom("net-deny", null, (d) => {
    writeFileSync(join(d, "Program.cs"), route("/real"));
    for (const p of ["bin/Debug/net9.0/X.cs", "obj/Debug/net9.0/App.g.cs", "src/Api/obj/Y.cs", "Migrations/20240101_Init.cs", "Views/Home.Designer.cs",
      "Shop.Tests/ApiTests.cs", "src/Shop.IntegrationTests/Program.cs", "QA/OrdersControllerTests.cs", "tests/X.cs"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), route("/never"));
    }
    // a test project found by its csproj (not by its folder name); a route file merely named *Tests.cs is read
    writeFileSync(join(d, "QA/QA.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>\n`);
    mkdirSync(join(d, "Endpoints"), { recursive: true });
    writeFileSync(join(d, "Endpoints/LabTests.cs"), route("/lab"));
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`).sort(), ["POST /lab Endpoints/LabTests.cs", "POST /real Program.cs"]);
  assert.equal(r.coverage.length, 0);
  // the .NET pack has its own read budget: C# files never push JS / TS files out
  const plan = planReads(["a.js", "b.js", "c.cs", "d.cs", "App.csproj"], 1, 1, 4000, 4000, 4000, 4000, 2);
  assert.deepEqual(plan.read, ["a.js", "App.csproj", "c.cs"]);
  assert.deepEqual(plan.capped, ["b.js", "d.cs"]);
});

test("dotnet lexer: comments, verbatim / raw / interpolated strings and chars never drive discovery", async () => {
  const mi = await mapFixture("minimal");
  assert.ok(![...mi.handles.values()].some((h) => /fake|commented/.test(h.path)));
  const src = `var a = @"x ""q"" \\"; // MapGet("/c")\nvar b = """\n "MapGet" \n""";\nvar c = $"{(d ? "e" : $"{f}")}"; var ch = '"'; var e = '\\'';\n/* MapPost("/g") */ var z = 1;\n`;
  const s = prepareCs(src);
  assert.equal(s.masked.length, src.length);
  assert.equal(s.code.split("\n").length, src.split("\n").length);
  assert.ok(!/Map(Get|Post)/.test(s.masked), "comments and string bodies are blanked");
  assert.ok(/var z = 1;/.test(s.masked) && /var ch = /.test(s.masked) && /var e = /.test(s.masked), "code after strings and chars stays code");
  assert.equal(s.literals[0].value, `x "q" \\`, "verbatim: \"\" is a quote and \\ is not an escape");
  assert.ok(s.literals[2].hasExpr, "an interpolated string is never a plain path");
});

test("dotnet mapper: hostile input stays fast (unterminated raw strings, nested holes, unclosed brackets)", { timeout: 30_000 }, () => {
  const t0 = Date.now();
  const r = mapFiles([
    { path: "A.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` },
    { path: "a.cs", text: `var app = WebApplication.CreateBuilder(args).Build();\n` + "(".repeat(100_000) + "app.MapGet(" + "[".repeat(50_000) },
    { path: "b.cs", text: `var s = """` + "x".repeat(200_000) },
    { path: "c.cs", text: `var s = ` + `$"{`.repeat(60_000) },
    { path: "d.cs", text: `class AController : ControllerBase {` + `[HttpGet("x")] public int A() => 1;`.repeat(5_000) },
    { path: "e.cs", text: `var g = app.MapGroup("/a");\n` + Array.from({ length: 300 }, (_, i) => `var g${i + 1} = g${i}.MapGroup("/x");`).join("\n").replace("g0", "g") + `\ng300.MapGet("/y", () => 1);\n` },
  ]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
});

test("dotnet mapper: app-wide guards, [AllowAnonymous] precedence, middleware, unknown base controller, ambiguous mounts", () => {
  const map = (program: string, extra: { path: string; text: string }[] = []) => mapFiles([
    { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` }, { path: "Program.cs", text: program }, ...extra]);
  const guardOf = (r: MapResult, path: string) => { const [h] = [...r.handles].find(([, t]) => t.path === path)!; return r.summary.routes.find((x) => x.h === h)!.guard; };
  const base = `var builder = WebApplication.CreateBuilder(args);\n`;
  // fallback policy: every endpoint without metadata needs a signed-in user; [AllowAnonymous] / .AllowAnonymous() opt out
  const fb = map(base + `builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());\nvar app = builder.Build();\napp.MapPost("/a", (int x) => x);\napp.MapPost("/b", (int x) => x).AllowAnonymous();\napp.MapControllers();\n`,
    [{ path: "C.cs", text: `[ApiController][Route("c")] public class CController : ControllerBase { [HttpPost] public int A() => 1; [AllowAnonymous][HttpPost("open")] public int B() => 1; }` }]);
  assert.equal(guardOf(fb, "/a"), "session");
  assert.equal(guardOf(fb, "/b"), "none");
  assert.equal(guardOf(fb, "/c"), "session");
  assert.equal(guardOf(fb, "/c/open"), "none");
  // a global AuthorizeFilter / MapControllers().RequireAuthorization() covers controllers only
  for (const g of [`builder.Services.AddControllers(o => o.Filters.Add(new AuthorizeFilter()));\nvar app = builder.Build();\napp.MapControllers();\n`,
    `var app = builder.Build();\napp.MapControllers().RequireAuthorization();\n`]) {
    const r = map(base + g + `app.MapPost("/m", (int x) => x);\n`, [{ path: "C.cs", text: `[Route("c")] public class CController : Controller { [HttpPost] public int A() => 1; }` }]);
    assert.equal(guardOf(r, "/c"), "session");
    assert.equal(guardOf(r, "/m"), "none");
  }
  // an auth-like middleware MAY guard every route: never "none", never a guard
  const mw = map(base + `var app = builder.Build();\napp.UseMiddleware<ApiKeyMiddleware>();\napp.MapPost("/m", (int x) => x);\n`);
  assert.equal(guardOf(mw, "/m"), "unknown");
  const neutral = map(base + `var app = builder.Build();\napp.Use(async (ctx, next) => { ctx.Response.Headers["X-Frame-Options"] = "DENY"; await next(); });\napp.MapPost("/m", (int x) => x);\n`);
  assert.equal(guardOf(neutral, "/m"), "none");
  // a base controller not in the repo may carry [Authorize] and the route prefix: never "none", prefix not guessed
  const ub = map(base + `var app = builder.Build();\napp.MapControllers();\n`, [{ path: "C.cs", text: `public class OrdersController : Company.Web.SecureApiController { [HttpPost("/abs")] public int A() => 1; [HttpPost("rel")] public int B() => 1; }` }]);
  assert.equal(guardOf(ub, "/abs"), "unknown");
  assert.deepEqual(ub.coverage.map((c) => c.reason), ["mount_unresolved"]);
  // an extension method mounted from two places: its prefix is not guessed
  const two = map(base + `var app = builder.Build();\napp.MapGroup("/a").MapThings();\napp.MapGroup("/b").MapThings();\n`,
    [{ path: "E.cs", text: `static class E { public static RouteGroupBuilder MapThings(this RouteGroupBuilder g) { g.MapPost("/t", (int x) => x); return g; } }` }]);
  assert.equal(two.summary.routes.length, 0);
  assert.deepEqual(two.coverage.map((c) => `${c.file}:${c.reason}`), ["E.cs:mount_unresolved"]);
  // a fallback policy built earlier (or with roles / claims) still refuses anonymous calls
  const fb2 = map(base + `var policy = new AuthorizationPolicyBuilder().RequireClaim("scp", "api").Build();\nbuilder.Services.AddAuthorization(o => o.FallbackPolicy = policy);\nvar app = builder.Build();\napp.MapPost("/a", (int x) => x);\n`);
  assert.equal(guardOf(fb2, "/a"), "session");
  // a custom sign-in convention written as a statement on the group keeps its routes out of "none"
  const cv = map(base + `var app = builder.Build();\nvar api = app.MapGroup("/api");\napi.RequireApiKey();\napi.MapPost("/a", (int x) => x);\n`);
  assert.equal(guardOf(cv, "/api/a"), "unknown");
  // a constant-time compare without an HMAC is not a webhook signature; an owner read through a helper is never "no"
  const ft = map(base + `var app = builder.Build();\napp.MapPost("/k/{id}", (int id, HttpRequest r, AppDb db) => { if (!CryptographicOperations.FixedTimeEquals(a, b)) return Results.Unauthorized(); return db.Orders.Find(id); });\napp.MapGet("/o/{id}", (int id, AppDb db) => db.Orders.FirstOrDefault(o => o.Id == id && o.Owner == _currentUser.Id));\n`);
  assert.notEqual(guardOf(ft, "/k/:id"), "signature");
  { const [h] = [...ft.handles].find(([, t]) => t.path === "/o/:id")!; assert.equal(ft.summary.routes.find((x) => x.h === h)!.ownerCheck, "unknown"); }
  // AutoMapper's mapper.Map<T>(x) is not a route; Map("/x", h) answers any method: assessed as POST, not dropped;
  // a middleware branch app.Map("/b", b => b.Run(..)) is not one endpoint: listed
  const am = map(base + `var app = builder.Build();\nvar dto = mapper.Map<OrderDto>(order);\nvar y = mapper.Map(order, dto);\napp.Map("/any", () => 1);\napp.Map("/branch", b => b.Run(async ctx => await ctx.Response.WriteAsync("x")));\n`);
  assert.deepEqual(am.coverage.map((c) => c.reason), ["any_method"]);
  assert.deepEqual([...am.handles.values()].map((t) => `${t.method} ${t.path}`), ["POST /any"]);
});

test("dotnet mapper: nested generic type arguments in a convention chain do not hide the calls after them", () => {
  const map = (program: string) => mapFiles([
    { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` }, { path: "Program.cs", text: program }]);
  const guardOf = (r: MapResult, path: string) => { const [h] = [...r.handles].find(([, t]) => t.path === path)!; return r.summary.routes.find((x) => x.h === h)!.guard; };
  const r = map(`var app = WebApplication.CreateBuilder(args).Build();\n`
    + `app.MapPost("/admin/nested", () => "ok").AddEndpointFilter<Outer<Inner>>().RequireAuthorization();\n`
    + `app.MapPost("/open/nested", () => "ok").AddEndpointFilter<Outer<Inner>>();\n`);
  assert.equal(guardOf(r, "/admin/nested"), "session");
  assert.equal(guardOf(r, "/open/nested"), "none");
});

test("dotnet mapper: a wide repo (1,500 handler files, method-group endpoints) stays fast", { timeout: 30_000 }, () => {
  const n = 1500;
  const files = [{ path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` },
    { path: "Program.cs", text: `var app = WebApplication.CreateBuilder(args).Build();\nvar api = app.MapGroup("/api");\napi.RequireAuthorization();\n` + Array.from({ length: n }, (_, i) => `api.MapGet("/r${i}/{id}", H${i}.Get${i});`).join("\n") + "\n" },
    ...Array.from({ length: n }, (_, i) => ({ path: `H/H${i}.cs`, text: `static class H${i} {\n  public static async Task<IResult> Get${i}(int id, AppDb db) { var x = await db.Items.FindAsync(id); return Results.Ok(x); }\n}\n` }))];
  const t0 = Date.now();
  const r = mapFiles(files);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.equal(r.stats.summarised + r.stats.notUnderstood, n);
});

test("JS apps and plain C# projects are unchanged by the .NET pack", () => {
  const js = mapFiles([
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", stripe: "17.0.0" } }) },
    { path: "server.js", text: `import express from "express";\nconst app = express();\napp.get("/x", (req, res) => res.send("ok"));\n` },
    { path: "tools/Gen/Program.cs", text: `Console.WriteLine("hi");\n` },
    { path: "tools/Gen/Gen.csproj", text: `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Stripe.net" /></ItemGroup></Project>` },
  ], [{ path: "tools/Gen/Big.cs", reason: "file_too_large" }]);
  assert.equal(js.summary.app.framework, "express");
  assert.equal(js.coverage.length, 0, "a console project's skipped .cs file is not a route gap");
  assert.equal(js.summary.routes.length, 1);
});
