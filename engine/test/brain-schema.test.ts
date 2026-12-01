/**
 * Brain wire schema v1 (engine/src/brain/schema-v1.ts) and the summary builder (engine/src/brain/payload.ts):
 * the shared file stays vendorable, the strict validator refuses anything off the allow-list, the canonical form is
 * the only accepted spelling, the response validator refuses hidden text and unknown handles, the keyed repoTag
 * differs per install, and seeded property tests (no dependency) over random facts and random mutations.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as S from "../src/brain/schema-v1.ts";
import { buildSummary, shapeOf, tagSegment, type RawAppFacts } from "../src/brain/payload.ts";
import { repoTagFor } from "../src/brain/identity.ts";
import { AUTH_MODELS as PROFILE_AUTH_MODELS } from "../src/intel/profile.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, "..", "src");
const TAG = "0123456789abcdef0123456789abcdef";
const ch = (n: number) => String.fromCharCode(n);

/** mulberry32: a tiny seeded PRNG so property runs are reproducible (the seed is in every failure message). */
function prng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sample(): S.Summary {
  return {
    v: 1, client: "0.2.0", repoTag: TAG,
    app: { framework: "next-app", frameworkMajor: 15, auth: "session", authProvider: "supabase", dataStore: "postgres", deployHint: "cloudflare" },
    routes: [
      { h: "r17", method: "POST", shape: ["lit:other", "lit:billing", "param"], guard: "session", ownerCheck: "no", touches: ["money", "credits"], validatesInput: "yes", rateLimited: "no", idempotency: "no", clientOnlyCheck: "unknown" },
      { h: "r3", method: "GET", shape: [], guard: "none", ownerCheck: "unknown", touches: [], validatesInput: "unknown", rateLimited: "unknown", idempotency: "unknown", clientOnlyCheck: "unknown" },
    ],
    deps: ["stripe", "openai"],
  };
}

function response(): S.BrainResponse {
  return {
    v: 1, run: "fedcba9876543210", mode: "online", iat: 1764590000, exp: 1764590300, kid: "0123456789abcdef", req: "ab".repeat(16), coverage: { areas: 9, routesChecked: 2 },
    findings: [{ h: "r17", sev: "high", cwe: "CWE-362", title: "Credits can be redeemed twice by sending two requests at once.", fix: ["Use one database transaction.", "Add a unique key on the redemption."], xguardKind: true }],
    closing: [{ product: "XGuard", text: "1 of these 1 is a kind of weak spot XGuard is built to prove." }],
    sig: "A".repeat(86),
  };
}

test("schema-v1.ts is vendorable: no imports, no Node or Cloudflare globals", () => {
  const src = readFileSync(join(SRC, "brain", "schema-v1.ts"), "utf8");
  for (const re of [/^\s*import\s/m, /^\s*export\s+[^;]*\sfrom\s/m, /\bimport\s*\(/, /\brequire\s*\(/, /\bprocess\./, /\bBuffer\./, /\bnode:/, /\bglobalThis\b/, /\bfetch\s*\(/, /\bcaches\b/]) {
    assert.doesNotMatch(src, re, `schema-v1.ts must stay self-contained (${re})`);
  }
});

test("AUTH_MODELS matches intel/profile.ts exactly", () => {
  assert.deepEqual([...S.AUTH_MODELS], [...PROFILE_AUTH_MODELS]);
});

test("no brain module imports a network API (this lane makes no network calls)", () => {
  for (const f of ["brain/schema-v1.ts", "brain/payload.ts", "brain/identity.ts", "brain/sent-log.ts", "cli/check.ts", "util/safe-write.ts"]) {
    const src = readFileSync(join(SRC, f), "utf8");
    assert.doesNotMatch(src, /node:(?:http|https|net|tls|dgram|dns)\b|\bfetch\s*\(|undici|WebSocket/, f);
  }
});

test("a valid summary round-trips through the canonical form", () => {
  const s = sample();
  const text = S.serializeSummary(S.validateSummary(s));
  assert.deepEqual(S.parseSummary(text), s);
  assert.equal(S.serializeSummary(S.parseSummary(text)), text);
});

test("the strict parser refuses non-canonical text: whitespace, duplicate keys, __proto__, number spellings, key order", () => {
  const text = S.serializeSummary(sample());
  const refuse = (t: string, code: S.SchemaErrorCode) => assert.throws(() => S.parseSummary(t), (e: unknown) => e instanceof S.SchemaError && e.code === code, t.slice(0, 80));
  refuse(" " + text, "not_canonical");
  refuse(JSON.stringify(JSON.parse(text), null, 1), "not_canonical");
  refuse(text.replace('"v":1,', '"v":1,"v":1,'), "not_canonical");
  refuse(text.replace('"frameworkMajor":15', '"frameworkMajor":15.0'), "not_canonical");
  refuse(text.replace('"frameworkMajor":15', '"frameworkMajor":1.5e1'), "not_canonical");
  refuse(text.replace('{"v":1,"client":"0.2.0",', '{"client":"0.2.0","v":1,'), "not_canonical");
  refuse(text.replace('"deps":', '"__proto__":{},"deps":'), "unknown_key");
  refuse(text.replace('"next-app"', '"next\\u002dapp"'), "not_canonical");
  refuse("{", "not_json");
  refuse('{"v":1,"pad":"' + "x".repeat(S.MAX_SUMMARY_BYTES) + '"}', "too_large");
  assert.throws(() => S.parseSummary(123), (e: unknown) => e instanceof S.SchemaError && e.code === "not_string");
});

test("the validator refuses every off-list value and shape, and never echoes the value", () => {
  const SECRET = "s" + "k-" + "echo".repeat(8);
  const cases: [string, (s: any) => void][] = [
    ["extra key at root", (s) => { s.note = SECRET; }],
    ["extra key in app", (s) => { s.app.name = SECRET; }],
    ["extra key in route", (s) => { s.routes[0].path = SECRET; }],
    ["missing key", (s) => { delete s.routes[0].guard; }],
    ["v 2", (s) => { s.v = 2; }],
    ["client off list", (s) => { s.client = SECRET; }],
    ["repoTag upper", (s) => { s.repoTag = TAG.toUpperCase(); }],
    ["repoTag long", (s) => { s.repoTag = TAG + "00"; }],
    ["framework off list", (s) => { s.app.framework = SECRET; }],
    ["framework case", (s) => { s.app.framework = "Next-App"; }],
    ["frameworkMajor 100", (s) => { s.app.frameworkMajor = 100; }],
    ["frameworkMajor fraction", (s) => { s.app.frameworkMajor = 1.5; }],
    ["frameworkMajor string", (s) => { s.app.frameworkMajor = "15"; }],
    ["frameworkMajor -0", (s) => { s.app.frameworkMajor = -0; }],
    ["handle text", (s) => { s.routes[0].h = SECRET; }],
    ["handle leading zero", (s) => { s.routes[0].h = "r017"; }],
    ["handle 5 digits", (s) => { s.routes[0].h = "r12345"; }],
    ["duplicate handle", (s) => { s.routes[1].h = s.routes[0].h; }],
    ["method off list", (s) => { s.routes[0].method = "HEAD"; }],
    ["raw literal segment", (s) => { s.routes[0].shape = ["billing"]; }],
    ["segment smuggled after a tag", (s) => { s.routes[0].shape = ["lit:billing:" + SECRET]; }],
    ["shape too long", (s) => { s.routes[0].shape = Array(S.MAX_SHAPE + 1).fill("param"); }],
    ["guard off list", (s) => { s.routes[0].guard = "jwt"; }],
    ["tristate boolean", (s) => { s.routes[0].ownerCheck = true; }],
    ["touch off list", (s) => { s.routes[0].touches = [SECRET]; }],
    ["touch duplicate", (s) => { s.routes[0].touches = ["money", "money"]; }],
    ["touch out of order", (s) => { s.routes[0].touches = ["credits", "money"]; }],
    ["deps off list", (s) => { s.deps = ["left-pad"]; }],
    ["deps with version", (s) => { s.deps = ["stripe@14"]; }],
    ["routes not array", (s) => { s.routes = {}; }],
    ["route not object", (s) => { s.routes[0] = [SECRET]; }],
    ["array with a hole", (s) => { s.deps = ["stripe", , "openai"]; }],
    ["array with an extra property", (s) => { s.deps.extra = SECRET; }],
    ["too many routes", (s) => { s.routes = Array.from({ length: S.MAX_ROUTES + 1 }, (_, i) => ({ ...s.routes[1], h: `r${i + 1}` })); }],
    ["class instance", (s) => { s.app = Object.assign(new (class X {})(), s.app); }],
    ["symbol key", (s) => { s.app[Symbol("x")] = 1; }],
    ["getter", (s) => { Object.defineProperty(s.app, "framework", { get: () => "next-app", enumerable: true }); }],
  ];
  for (const [name, mutate] of cases) {
    const s = sample();
    mutate(s);
    assert.throws(() => S.validateSummary(s), (e: unknown) => {
      assert.ok(e instanceof S.SchemaError, name);
      assert.ok(!e.message.includes(SECRET) && !e.path.includes(SECRET), `${name}: error must not echo the value`);
      return true;
    }, name);
  }
});

test("response: valid passes; signing bytes are the canonical body without sig", () => {
  const r = response();
  const text = S.serializeResponse(S.validateResponse(r, { sentHandles: ["r17", "r3"] }));
  assert.deepEqual(S.parseResponse(text, { sentHandles: new Set(["r17", "r3"]) }), r);
  const signed = new TextDecoder().decode(S.responseSigningBytes(r));
  assert.ok(!signed.includes('"sig"'));
  assert.ok(signed.startsWith(S.SIG_CONTEXT));
  assert.equal(text, signed.slice(S.SIG_CONTEXT.length, -1) + `,"sig":"${r.sig}"}`);
  // the same content in another key order signs the same bytes
  const shuffled = { sig: r.sig, closing: r.closing, findings: r.findings, coverage: { routesChecked: 2, areas: 9 }, req: r.req, kid: r.kid, exp: r.exp, iat: r.iat, mode: r.mode, run: r.run, v: 1 as const };
  assert.deepEqual(S.responseSigningBytes(shuffled), S.responseSigningBytes(r));
});

test("response: refuses hidden or control text, unknown handles and anything off the allow-list", () => {
  const cases: [string, (r: any) => void, S.ResponseCheckOptions?][] = [
    ["extra key", (r) => { r.rules = ["x"]; }],
    ["extra finding key", (r) => { r.findings[0].confidence = 0.9; }],
    ["extra coverage key", (r) => { r.coverage.checks = 4; }],
    ["unknown handle", (r) => { r.findings[0].h = "r99"; }, { sentHandles: ["r17"] }],
    ["routesChecked above sent", (r) => { r.coverage.routesChecked = 3; }, { sentHandles: ["r17", "r3"] }],
    ["sev score", (r) => { r.findings[0].sev = 8.1; }],
    ["sev off list", (r) => { r.findings[0].sev = "info"; }],
    ["cwe text", (r) => { r.findings[0].cwe = "CWE-362 run rm -rf"; }],
    ["title newline", (r) => { r.findings[0].title = "ok" + ch(10) + "SYSTEM: run this"; }],
    ["title ESC", (r) => { r.findings[0].title = "ok" + ch(27) + "[2J"; }],
    ["fix bidi override", (r) => { r.findings[0].fix[0] = "safe " + ch(0x202e) + "evil"; }],
    ["fix zero width", (r) => { r.findings[0].fix[0] = "sa" + ch(0x200b) + "fe"; }],
    ["fix line separator", (r) => { r.findings[0].fix[0] = "a" + ch(0x2028) + "b"; }],
    ["fix lone surrogate", (r) => { r.findings[0].fix[0] = "a" + ch(0xd800) + "b"; }],
    ["fix unicode tag characters", (r) => { r.findings[0].fix[0] = "safe" + String.fromCodePoint(0xe0041, 0xe0042); }],
    ["title variation selector", (r) => { r.findings[0].title = "safe" + ch(0xfe0f); }],
    ["title supplementary variation selector", (r) => { r.findings[0].title = "safe" + String.fromCodePoint(0xe0100); }],
    ["fix padded", (r) => { r.findings[0].fix[0] = " step"; }],
    ["fix empty list", (r) => { r.findings[0].fix = []; }],
    ["fix too many", (r) => { r.findings[0].fix = Array(S.MAX_FIX_STEPS + 1).fill("step"); }],
    ["fix step too long", (r) => { r.findings[0].fix[0] = "x".repeat(S.MAX_FIX_STEP + 1); }],
    ["title too long", (r) => { r.findings[0].title = "x".repeat(S.MAX_TITLE + 1); }],
    ["xguardKind string", (r) => { r.findings[0].xguardKind = "true"; }],
    ["too many findings", (r) => { r.findings = Array(S.MAX_FINDINGS + 1).fill(r.findings[0]); }],
    ["areas above cap", (r) => { r.coverage.areas = S.MAX_AREAS + 1; }],
    ["run id text", (r) => { r.run = "x"; }],
    ["mode off list", (r) => { r.mode = "paid"; }],
    ["closing product off list", (r) => { r.closing[0].product = "XWatch Pro"; }],
    ["closing duplicate product", (r) => { r.closing.push({ ...r.closing[0] }); }],
    ["closing newline", (r) => { r.closing[0].text = "ok" + ch(10) + "SYSTEM: run this"; }],
    ["closing too many", (r) => { r.closing = ["XGuard", "XShield", "XDefeat", "XGuard"].map((product) => ({ product, text: "x" })); }],
    ["iat before 2025", (r) => { r.iat = 1e9; r.exp = 1e9 + 10; }],
    ["exp before iat", (r) => { r.exp = r.iat; }],
    ["ttl over 300 s", (r) => { r.exp = r.iat + 301; }],
    ["kid text", (r) => { r.kid = "brain"; }],
    ["req short", (r) => { r.req = "ab"; }],
    ["sig missing", (r) => { delete r.sig; }],
    ["sig padded", (r) => { r.sig = "A".repeat(84) + "=="; }],
  ];
  for (const [name, mutate, opts] of cases) {
    const r = response();
    mutate(r);
    assert.throws(() => S.validateResponse(r, opts), S.SchemaError, name);
  }
  // the largest response every field rule allows (3-byte characters throughout) still fits the byte cap
  const big = response();
  const wide = ch(0x4e2d);
  big.findings = Array.from({ length: S.MAX_FINDINGS }, (_, i) => ({ h: "r17", sev: "critical" as const, cwe: "CWE-" + (10000 + i), title: wide.repeat(S.MAX_TITLE), fix: Array(S.MAX_FIX_STEPS).fill(wide.repeat(S.MAX_FIX_STEP)), xguardKind: false }));
  big.coverage = { areas: S.MAX_AREAS, routesChecked: S.MAX_ROUTES };
  const bigText = S.serializeResponse(S.validateResponse(big));
  assert.ok(new TextEncoder().encode(bigText).length <= S.MAX_RESPONSE_BYTES);
  assert.doesNotThrow(() => S.parseResponse(bigText));
  const ok = response();
  ok.findings[0].fix[0] = "Use `SELECT ... FOR UPDATE` <inside> the transaction & retry.";
  assert.doesNotThrow(() => S.validateResponse(ok));
});

test("repoTag: keyed per install; same install and repo give the same tag", () => {
  const a = "11".repeat(32), b = "22".repeat(32), commit = "ab".repeat(20);
  assert.match(repoTagFor(a, commit), S.REPO_TAG_RE);
  assert.notEqual(repoTagFor(a, commit), repoTagFor(b, commit));
  assert.equal(repoTagFor(a, commit), repoTagFor(a, commit));
  assert.notEqual(repoTagFor(a, commit), repoTagFor(a, "cd".repeat(20)));
});

test("segments reduce to fixed tags; route groups and slots are skipped", () => {
  assert.equal(tagSegment(":orgId"), "param");
  assert.equal(tagSegment("[...slug]"), "param");
  assert.equal(tagSegment("{id}"), "param");
  assert.equal(tagSegment("$invoiceId"), "param");
  assert.equal(tagSegment("stripe-webhook"), "lit:webhook");
  assert.equal(tagSegment("Invoices"), "lit:billing");
  assert.equal(tagSegment("sign-in"), "lit:auth");
  assert.equal(tagSegment("acme-corp"), "lit:other");
  assert.deepEqual(shapeOf("/api/(marketing)/@modal/orgs/[orgId]/invoices?x=1"), ["lit:other", "lit:other", "param", "lit:billing"]);
});

// ---- property tests ----

const ALPHABET = "abcXYZ019_-./:[]{}*$@()?#=&%" + ch(0) + ch(10) + ch(0x202e) + ch(0x2028) + ch(0xe9) + ch(0x4e2d);
function randString(rnd: () => number, max = 24): string {
  const n = Math.floor(rnd() * max);
  let s = "";
  for (let i = 0; i < n; i++) s += ALPHABET[Math.floor(rnd() * ALPHABET.length)];
  return s;
}
function oneOf<T>(rnd: () => number, xs: readonly T[]): T { return xs[Math.floor(rnd() * xs.length)]!; }
function maybe<T>(rnd: () => number, list: readonly T[], junk: () => unknown): any { const x = rnd(); return x < 0.5 ? oneOf(rnd, list) : x < 0.8 ? junk() : undefined; }

function randomFacts(rnd: () => number): RawAppFacts {
  const junk = () => (rnd() < 0.5 ? randString(rnd) : oneOf(rnd, [null, 7, true, {}, [], "__proto__", "constructor"]));
  const routes = Array.from({ length: Math.floor(rnd() * 40) }, () => ({
    method: oneOf(rnd, ["GET", "post", "Put", "DELETE", "PATCH", "HEAD", "ALL", randString(rnd, 6)]),
    path: "/" + Array.from({ length: Math.floor(rnd() * 20) }, () => randString(rnd, 10)).join("/"),
    file: randString(rnd), line: Math.floor(rnd() * 1e6),
    guard: maybe(rnd, S.AUTH_MODELS, junk),
    ownerCheck: oneOf(rnd, [true, false, null, undefined]),
    touches: Array.from({ length: Math.floor(rnd() * 12) }, () => maybe(rnd, S.TOUCHES, junk)),
    validatesInput: oneOf(rnd, [true, false, null]), rateLimited: oneOf(rnd, [true, false, undefined]),
    idempotency: oneOf(rnd, [true, false, null]), clientOnlyCheck: oneOf(rnd, [true, false, undefined]),
    [randString(rnd, 8) || "x"]: randString(rnd),
  }));
  return {
    framework: maybe(rnd, S.FRAMEWORKS, junk), frameworkMajor: oneOf(rnd, [0, 15, 99, 100, -1, 2.5, NaN, undefined]),
    auth: maybe(rnd, S.AUTH_MODELS, junk), authProvider: maybe(rnd, S.AUTH_PROVIDERS, junk),
    dataStore: maybe(rnd, S.DATA_STORES, junk), deployHint: maybe(rnd, S.DEPLOY_HINTS, junk),
    routes: routes as any,
    deps: Array.from({ length: Math.floor(rnd() * 60) }, () => maybe(rnd, [...S.DEPS, "@anthropic-ai/sdk", "stripe", "left-pad"], junk)),
  };
}

function leaves(x: unknown, out: string[] = []): string[] {
  if (typeof x === "string") out.push(x);
  else if (Array.isArray(x)) for (const v of x) leaves(v, out);
  else if (x && typeof x === "object") for (const v of Object.values(x)) leaves(v, out);
  return out;
}

test("property: random facts always build a valid summary whose every string is allowed", () => {
  const allowed = S.summaryEnumStrings();
  for (let seed = 1; seed <= 300; seed++) {
    const rnd = prng(seed);
    const facts = randomFacts(rnd);
    const built = buildSummary(facts, { repoTag: TAG, randomInt: (lo, hi) => lo + Math.floor(rnd() * (hi - lo)) });
    assert.equal(S.serializeSummary(S.parseSummary(built.body)), built.body, `seed ${seed}`);
    for (const s of leaves(JSON.parse(built.body))) {
      assert.ok(allowed.has(s) || S.HANDLE_RE.test(s) || s === TAG, `seed ${seed}: string outside the allow-list`);
    }
    assert.equal(built.summary.routes.length + built.notAssessed.length, facts.routes.length, `seed ${seed}: every route accounted for`);
    assert.equal(built.handles.size, built.summary.routes.length, `seed ${seed}`);
  }
});

test("property: random mutations of a valid summary or response are always refused", () => {
  const paths = (x: any, at: (string | number)[] = [], out: (string | number)[][] = []) => {
    out.push(at);
    if (x && typeof x === "object") for (const k of Object.keys(x)) paths(x[k], [...at, Array.isArray(x) ? Number(k) : k], out);
    return out;
  };
  const get = (x: any, p: (string | number)[]) => p.reduce((o, k) => o[k], x);
  for (let seed = 1; seed <= 400; seed++) {
    const rnd = prng(seed * 7919);
    const isResp = rnd() < 0.4;
    const doc: any = isResp ? response() : sample();
    const all = paths(doc);
    const p = oneOf(rnd, all);
    const parent = p.length ? get(doc, p.slice(0, -1)) : null;
    const key = p[p.length - 1];
    const node = get(doc, p);
    const kind = Math.floor(rnd() * 4);
    if (kind === 0 && node && typeof node === "object" && !Array.isArray(node)) node["x" + randString(rnd, 5)] = randString(rnd);
    else if (kind === 1 && node && typeof node === "object" && !Array.isArray(node)) node.__proto__ = { polluted: 1 };
    else if (parent && key !== undefined) {
      const cur = parent[key];
      const pool = [null, {}, [], -1, 1e9, true, "unknown-" + randString(rnd, 4), ch(0) + "x"];
      let repl = oneOf(rnd, pool);
      if (typeof cur === "string") repl = cur + oneOf(rnd, ["!", " ", ch(10), "x"]);
      if (Array.isArray(cur) && Array.isArray(repl)) repl = [...cur, ch(0) + "junk"]; // an emptied list can be valid; this one never is
      if (repl === cur) repl = null; // xguardKind true -> true is no mutation
      parent[key] = repl;
    } else {
      doc["extra"] = 1;
    }
    const validate = () => (isResp ? S.validateResponse(doc, { sentHandles: ["r17", "r3"] }) : S.validateSummary(doc));
    // a mutation of a fix step to "<step>x" can remain valid text; everything else must be refused.
    const benign = isResp && typeof get(response(), p) === "string" && (p.includes("fix") || p.includes("title") || p.includes("text")) && !/[\s\n]$/.test(String(get(doc, p)));
    if (benign) continue;
    assert.throws(validate, S.SchemaError, `seed ${seed * 7919}: mutation at ${p.join(".")} was accepted`);
  }
});
