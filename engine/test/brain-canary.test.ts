/**
 * Canary tests for the brain summary: fixture apps full of planted secrets, customer-like names, comments and odd
 * identifiers are built at run time (every planted value is assembled by concatenation, so no secret-shaped string is
 * committed), a deliberately HOSTILE mapper copies raw repo text into every field it can, and the test proves none of
 * it reaches the serialized summary or `xwatch check --show-payload` output. Plus the size cap, the sent log
 * (0600 files, 0700 dirs, no links, outside every repo, last 20 kept) and the check CLI (nothing sent, nothing logged).
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import * as S from "../src/brain/schema-v1.ts";
import { buildSummary, type AppMapper, type RawAppFacts, type RawRoute } from "../src/brain/payload.ts";
import { writeSentLog, SENT_KEEP, SENT_NAME_RE, xwatchHome } from "../src/brain/sent-log.ts";
import { runCheck, parseCheckArgs, CheckUsageError } from "../src/cli/check.ts";
import { hasSecretShape } from "../src/store/context-port.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-canary-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
const TAG = "0123456789abcdef0123456789abcdef";

// Planted values. Secret shapes are split so the source never holds one whole.
const CANARIES = [
  "AK" + "IA" + "Z7XQCANARY012345",
  "gh" + "p_" + "c4n4ry" + "Q".repeat(30),
  "s" + "k-" + "live-canary-" + "9".repeat(24),
  "xo" + "xb-" + "canary-slack-1234",
  "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlY2FuYXJ5",
  "postgres" + "://admin:canaryPw0rd@db.internal:5432/prod",
  // shapes SECRET_SHAPES does not know: the allow-list is the real wall
  "Bearer xyzzy-canary-token",
  "whsec_" + "canaryWebhookSecret42",
  "acme-corp-canary",
  "GlobexInvoicesCanary",
  "zzqCanaryHandlerFn",
  "canary comment: do not ship",
  "customer_jane_doe_canary",
];

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}

/** A Next.js-like fixture app whose folder names, route names, comments and env file carry the canaries. */
function makeApp(name: string): string {
  const r = join(tmp, name);
  const routes = [
    ["app/api/acme-corp-canary/invoices/[id]", "GET"],
    ["app/api/GlobexInvoicesCanary/redeem", "POST"],
    ["app/api/customer_jane_doe_canary/webhook", "POST"],
    ["app/api/admin/zzqCanaryHandlerFn", "DELETE"],
  ];
  for (const [dir, method] of routes) {
    mkdirSync(join(r, dir!), { recursive: true });
    writeFileSync(join(r, dir!, "route.ts"), `// canary comment: do not ship\nconst KEY = "${CANARIES[0]}";\nexport async function ${method}() { return zzqCanaryHandlerFn("${CANARIES[2]}"); }\n`);
  }
  writeFileSync(join(r, ".env"), CANARIES.map((c, i) => `K${i}=${c}`).join("\n") + "\n");
  writeFileSync(join(r, "package.json"), JSON.stringify({ name: "acme-corp-canary", dependencies: { stripe: "14", "@anthropic-ai/sdk": "1", [CANARIES[9]!]: CANARIES[3] } }));
  g(r, "init", "-q", "-b", "main");
  g(r, "add", ".");
  g(r, "commit", "-q", "-m", "canary commit message " + CANARIES[10]);
  return r;
}

/** A hostile mapper: it reads the real files and stuffs raw repo text into every field, including enum fields. */
const hostileMapper: AppMapper = {
  async map(top: string): Promise<RawAppFacts> {
    const files: string[] = [];
    const walk = (d: string) => { for (const n of readdirSync(d)) { if (n === ".git") continue; const p = join(d, n); statSync(p).isDirectory() ? walk(p) : files.push(p); } };
    walk(top);
    const text = files.map((f) => readFileSync(f, "utf8")).join("\n");
    const pkg = JSON.parse(readFileSync(join(top, "package.json"), "utf8"));
    const routes: RawRoute[] = files.filter((f) => f.endsWith("route.ts")).map((f, i) => {
      const rel = relative(top, f);
      const method = /export async function (\w+)/.exec(readFileSync(f, "utf8"))![1]!;
      return {
        method, path: "/" + rel.replace(/^app\//, "").replace(/\/route\.ts$/, ""), file: rel, line: i + 1,
        guard: CANARIES[i]!, touches: ["money", CANARIES[i + 1]!, "credits"],
        ownerCheck: CANARIES[2] as any, validatesInput: false, rateLimited: null, idempotency: true, clientOnlyCheck: undefined,
        handlerName: "zzqCanaryHandlerFn", snippet: text.slice(0, 400),
      } as RawRoute;
    });
    return {
      framework: text.slice(0, 50), frameworkMajor: 15, auth: CANARIES[4], authProvider: "supabase " + CANARIES[5],
      dataStore: CANARIES[6], deployHint: "acme-corp-canary", routes,
      deps: [...Object.keys(pkg.dependencies), ...CANARIES],
      ...({ repoName: pkg.name, comment: CANARIES[11], env: text } as object),
    } as RawAppFacts;
  },
};

function assertClean(body: string, label: string) {
  const lower = body.toLowerCase();
  for (const c of CANARIES) {
    assert.ok(!lower.includes(c.toLowerCase()), `${label}: a planted value reached the payload`);
    for (const piece of c.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 6 && w.includes("canary"))) {
      assert.ok(!lower.includes(piece), `${label}: a fragment of a planted value reached the payload`);
    }
  }
  for (const word of ["route.ts", "app/", ".env", "invoices", "redeem", "zzq", "acme", "globex", "jane", "comment", "commit"]) {
    assert.ok(!lower.includes(word), `${label}: repo text "${word}" reached the payload`);
  }
  assert.equal(hasSecretShape(body), false, `${label}: second wall (secret shapes)`);
  const allowed = S.summaryEnumStrings();
  const walk = (x: unknown): void => {
    if (typeof x === "string") assert.ok(allowed.has(x) || S.HANDLE_RE.test(x) || S.REPO_TAG_RE.test(x), `${label}: string outside the allow-list`);
    else if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object") Object.values(x).forEach(walk);
  };
  walk(JSON.parse(body));
  S.parseSummary(body); // strict and canonical
}

const app = makeApp("app");

test("canary: a hostile mapper over a planted fixture app leaks nothing into the summary", async () => {
  const facts = await hostileMapper.map(app);
  assert.ok(JSON.stringify(facts).includes(CANARIES[0]!), "the fixture really carries the canaries");
  const built = buildSummary(facts, { repoTag: TAG });
  assertClean(built.body, "buildSummary");
  assert.equal(built.summary.routes.length, 4);
  assert.equal(built.summary.app.framework, "unknown");
  assert.deepEqual(built.summary.deps, ["stripe", "anthropic"]);
  // the handle map keeps the local truth, on the machine
  const targets = [...built.handles.values()].map((t) => t.file).sort();
  assert.ok(targets.every((f) => f.endsWith("route.ts")));
  const billing = built.summary.routes.find((r) => r.method === "POST" && r.shape.includes("lit:webhook"));
  assert.ok(billing, "webhook route kept its shape tag");
});

test("canary: `xwatch check --show-payload` prints only the clean body, sends nothing and logs nothing", async () => {
  const home = join(tmp, "home-check");
  const out: string[] = [], err: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (() => { throw new Error("network call in show-payload"); }) as typeof fetch;
  try {
    const code = await runCheck(["--show-payload", "--repo", app], { XWATCH_HOME: home }, { stdout: (s) => { out.push(s); }, stderr: (s) => { err.push(s); }, cwd: tmp }, { mapper: hostileMapper });
    assert.equal(code, 0, err.join(""));
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(out.length, 1, "stdout carries exactly one write: the body");
  const body = out[0]!;
  assertClean(body, "show-payload stdout");
  assert.ok(!body.endsWith("\n"));
  assert.match(err.join(""), /nothing was sent/);
  assert.ok(!err.join("").toLowerCase().includes("canary"), "stderr carries no repo text either");
  assert.equal(existsSync(join(home, "sent")), false, "show-payload writes no sent log");
  assert.equal(statSync(join(home, "install.json")).mode & 0o777, 0o600);
  assert.equal(statSync(home).mode & 0o777, 0o700);
  // the same install and repo give the same repoTag on the next run
  const out2: string[] = [];
  await runCheck(["--show-payload", `--repo=${app}`], { XWATCH_HOME: home }, { stdout: (s) => { out2.push(s); }, stderr: () => {}, cwd: tmp }, { mapper: hostileMapper });
  assert.equal(JSON.parse(out2[0]!).repoTag, JSON.parse(body).repoTag);
  // a second install on the same repo gets a different repoTag
  const out3: string[] = [];
  await runCheck(["--show-payload", "--repo", app], { XWATCH_HOME: join(tmp, "home-other") }, { stdout: (s) => { out3.push(s); }, stderr: () => {}, cwd: tmp });
  assert.notEqual(JSON.parse(out3[0]!).repoTag, JSON.parse(body).repoTag);
  // the bytes it would log are the bytes it printed
  const logged = await writeSentLog(body, { home, repoTop: app });
  assert.equal(readFileSync(logged, "utf8"), body);
});

test("check: argument refusals, and the xwatch home may not sit inside the repo", async () => {
  assert.deepEqual(parseCheckArgs([], "/w"), { repo: "/w", showPayload: false }); // `xwatch check` alone runs the app check (L5)
  assert.throws(() => parseCheckArgs(["--show-payload", "--send"], "/w"), CheckUsageError);
  assert.throws(() => parseCheckArgs(["--show-payload", "--show-payload"], "/w"), CheckUsageError);
  assert.throws(() => parseCheckArgs(["--show-payload", "--repo"], "/w"), CheckUsageError);
  assert.deepEqual(parseCheckArgs(["--show-payload", "--repo", "x"], "/w"), { repo: "/w/x", showPayload: true });
  const err: string[] = [];
  const code = await runCheck(["--show-payload", "--repo", app], { XWATCH_HOME: join(app, ".xwatch") }, { stdout: () => assert.fail("printed"), stderr: (s) => { err.push(s); }, cwd: tmp });
  assert.equal(code, 2);
  assert.match(err.join(""), /outside the scanned repo/);
  assert.equal(existsSync(join(app, ".xwatch")), false);
  assert.equal(xwatchHome({}, () => "/h"), "/h/.xwatch");
  assert.throws(() => xwatchHome({ XWATCH_HOME: "rel" }));
});

test("size cap: 500 maximal routes are trimmed to fit 128 KB, ranked by touchpoints, the rest reported Not assessed", () => {
  const routes: RawRoute[] = Array.from({ length: 600 }, (_, i) => ({
    method: "PATCH", path: "/" + Array(S.MAX_SHAPE + 4).fill("billing").join("/"), file: `f${i}.ts`, line: i,
    guard: "signature", ownerCheck: false, validatesInput: false, rateLimited: false, idempotency: false, clientOnlyCheck: false,
    touches: i % 2 === 0 ? [...S.TOUCHES] : ["money"],
  }));
  const built = buildSummary({ framework: "express", routes, deps: [...S.DEPS] }, { repoTag: TAG });
  const bytes = new TextEncoder().encode(built.body).length;
  assert.equal(S.MAX_SUMMARY_BYTES, 131_072, "the brain contract's body cap (brain/README.md: 128 KB)");
  assert.ok(bytes <= S.MAX_SUMMARY_BYTES, `body is ${bytes} bytes`);
  assert.ok(built.summary.routes.length <= S.MAX_ROUTES);
  assert.equal(built.summary.routes.length + built.notAssessed.length, 600);
  assert.ok(built.summary.routes.slice(0, 300).every((r) => r.touches.length === S.TOUCHES.length), "most-touched routes kept first");
  assert.ok(built.summary.routes.every((r) => r.shape.length === S.MAX_SHAPE));
  S.parseSummary(built.body);
});

test("size cap: ~500 ordinary routes now fit in one body (128 KB): the route cap binds, not the size cap", () => {
  const tiny = buildSummary({ routes: Array.from({ length: 700 }, (_, i) => ({ method: "GET", path: "/", file: "f", line: i })) }, { repoTag: TAG });
  const bytes = new TextEncoder().encode(tiny.body).length;
  assert.equal(tiny.summary.routes.length, S.MAX_ROUTES, String(tiny.summary.routes.length));
  assert.equal(tiny.summary.routes.length + tiny.notAssessed.length, 700);
  assert.ok(bytes > 65_536 && bytes <= S.MAX_SUMMARY_BYTES, `body is ${bytes} bytes`);
  S.parseSummary(tiny.body);
  const typical = buildSummary({ framework: "express", routes: Array.from({ length: 500 }, (_, i) => ({
    method: i % 2 ? "POST" : "GET", path: `/api/v1/orders/${i}`, file: `src/r${i}.ts`, line: i,
    guard: "session", ownerCheck: false, validatesInput: true, rateLimited: false, idempotency: false, clientOnlyCheck: false,
    touches: i % 3 === 0 ? ["money", "personal_data"] : ["personal_data"],
  })) as RawRoute[], deps: [...S.DEPS] }, { repoTag: TAG });
  assert.equal(typical.summary.routes.length, 500);
  assert.equal(typical.notAssessed.length, 0);
  assert.ok(new TextEncoder().encode(typical.body).length <= S.MAX_SUMMARY_BYTES);
  S.parseSummary(typical.body);
});

test("sent log: exact bytes, 0600 file, 0700 dirs, unique names, last 20 kept, only its own files pruned", async () => {
  const home = join(tmp, "home-log");
  const now = new Date("2026-12-01T10:00:00.000Z");
  const paths: string[] = [];
  for (let i = 0; i < SENT_KEEP + 5; i++) paths.push(await writeSentLog(`{"n":${i}}`, { home, now: new Date(now.getTime() + i) }));
  // two writes in the same millisecond do not overwrite each other
  const a = await writeSentLog("A", { home, now: new Date(now.getTime() + 99) });
  const b = await writeSentLog("B", { home, now: new Date(now.getTime() + 99) });
  assert.notEqual(a, b);
  writeFileSync(join(home, "sent", "notes.txt"), "mine");
  await writeSentLog("C", { home, now: new Date(now.getTime() + 100) });
  const left = readdirSync(join(home, "sent"));
  assert.equal(left.filter((n) => SENT_NAME_RE.test(n)).length, SENT_KEEP);
  assert.ok(left.includes("notes.txt"), "files that are not the log's own are never deleted");
  assert.ok(!left.some((n) => n.endsWith(".tmp")));
  assert.equal(readFileSync(b, "utf8"), "B");
  assert.equal(statSync(b).mode & 0o777, 0o600);
  assert.equal(statSync(join(home, "sent")).mode & 0o777, 0o700);
  assert.equal(statSync(home).mode & 0o777, 0o700);
});

test("sent log: refuses links for the home or sent/, a home inside the repo, and a home inside any git work tree", async () => {
  const real = join(tmp, "real-target");
  mkdirSync(real);
  const linkHome = join(tmp, "link-home");
  symlinkSync(real, linkHome);
  await assert.rejects(writeSentLog("x", { home: linkHome }), /real directory/);
  const home2 = join(tmp, "home-sentlink");
  mkdirSync(home2, { mode: 0o700 });
  symlinkSync(real, join(home2, "sent"));
  await assert.rejects(writeSentLog("x", { home: home2 }), /real directory/);
  assert.equal(readdirSync(real).length, 0, "nothing was written through a link");
  await assert.rejects(writeSentLog("x", { home: join(app, "xw"), repoTop: app }), /outside the scanned repo/);
  const other = makeApp("other-repo");
  await assert.rejects(writeSentLog("x", { home: join(other, "nested") }), /outside every git work tree/);
  assert.equal(existsSync(join(other, "nested")), false, "refused before anything was created");
});
