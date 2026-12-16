/**
 * XWatch brain wire schema, version 1: the summary the client sends and the response the brain returns.
 *
 * SHARED FILE. The private Xtarwall brain vendors this file byte for byte, so it must stay self-contained: no imports
 * of any kind (not even relative ones), no Node or Cloudflare globals (process, Buffer, require), plain ECMAScript
 * only. engine/test/brain-schema.test.ts enforces that.
 *
 * The rule (plan section 4.1): only coded facts leave the machine. Every string in a summary is a member of a fixed
 * list below, or an opaque handle (`r17`), or the keyed `repoTag`. There is no free-text field. No source code, file
 * name, route name, identifier or comment can be represented, so none can be sent.
 *
 * Strict allow-list: every object must have exactly the listed keys (all required), every string must be in its list,
 * every array is capped and, where it is a set, unique and in list order. Anything else is refused with a fixed error
 * code; errors name the schema path (built from allow-listed key names and indices only) and never echo the value.
 *
 * Canonical form: `serializeSummary` / `serializeResponse` write keys in one fixed order with no whitespace. The
 * strict parsers require the input text to equal the canonical form of what it parses to, which rules out duplicate
 * keys, `__proto__` games, whitespace padding and number spellings (1.0, 1e0, -0). The brain fingerprints the
 * canonical text; client and brain sign and verify `responseSigningBytes` (the canonical response without `sig`).
 */

export const SCHEMA_VERSION = 1 as const;

/** Client versions the schema accepts (a fixed list, so the field cannot carry text). */
export const CLIENT_VERSIONS = ["0.2.0", "0.2.1", "0.2.2", "0.2.3", "0.3.0"] as const;
/** K7 (0.3.0 on): these clients send `report: 0|1` as the summary's last key; older clients never send the key.
 *  0 = store nothing and return no report link (public or unknown CI, or XWATCH_REPORT_LINK=0); 1 = the brain may
 *  keep this check's results (coded labels only) for 7 days behind a private report link. */
export const REPORT_CLIENTS = ["0.3.0"] as const;
export const isReportClient = (client: unknown): boolean => (REPORT_CLIENTS as readonly unknown[]).includes(client);
export const CLIENT_VERSION = "0.2.0" as const;

export const FRAMEWORKS = [
  "next-app", "next-pages", "express", "hono", "fastify", "koa", "nestjs", "remix", "sveltekit", "nuxt", "astro",
  "cloudflare-workers", "unknown",
] as const;
/** Same list, same order, as AUTH_MODELS in engine/src/intel/profile.ts (a test keeps them equal). */
export const AUTH_MODELS = ["none", "session", "api_key", "signature", "admin", "unknown"] as const;
export const AUTH_PROVIDERS = [
  "supabase", "clerk", "next-auth", "auth0", "firebase", "lucia", "better-auth", "custom", "none", "unknown",
] as const;
export const DATA_STORES = [
  "postgres", "mysql", "sqlite", "mongo", "supabase", "firebase", "d1", "dynamodb", "redis", "unknown",
] as const;
export const DEPLOY_HINTS = ["cloudflare", "vercel", "node", "docker", "unknown"] as const;
export const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const;
/** A path segment, reduced on the machine: a literal becomes one of six topic tags or `lit:other`; a parameter
 *  (`:id`, `[id]`, `[...slug]`, `{id}`, `*`) becomes `param`. */
export const SEGMENT_TAGS = [
  "lit:billing", "lit:admin", "lit:auth", "lit:webhook", "lit:upload", "lit:ai", "lit:other", "param",
] as const;
export const TRISTATE = ["yes", "no", "unknown"] as const;
export const TOUCHES = ["money", "credits", "ai_call", "personal_data", "credentials", "admin", "upload", "webhook"] as const;
/** Packages that matter to the checks, as tags (never npm names, never versions). */
export const DEPS = [
  "stripe", "paddle", "lemonsqueezy", "openai", "anthropic", "google-ai", "groq", "mistral", "vercel-ai", "langchain",
  "supabase", "prisma", "drizzle", "mongoose", "clerk", "next-auth", "jsonwebtoken", "multer", "zod",
  "express-rate-limit", "upstash-ratelimit", "resend", "twilio",
] as const;
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;

export type Framework = (typeof FRAMEWORKS)[number];
export type AuthModel = (typeof AUTH_MODELS)[number];
export type AuthProvider = (typeof AUTH_PROVIDERS)[number];
export type DataStore = (typeof DATA_STORES)[number];
export type DeployHint = (typeof DEPLOY_HINTS)[number];
export type Method = (typeof METHODS)[number];
export type SegmentTag = (typeof SEGMENT_TAGS)[number];
export type Tristate = (typeof TRISTATE)[number];
export type Touch = (typeof TOUCHES)[number];
export type Dep = (typeof DEPS)[number];
export type Severity = (typeof SEVERITIES)[number];

// ---- caps (plan 4.2 / 5.1) ----
export const MAX_SUMMARY_BYTES = 131_072;
export const MAX_ROUTES = 500;
/** "16 tags per route" applies to `shape` (path segments). `touches` is a unique subset of TOUCHES, so at most 8. */
export const MAX_SHAPE = 16;
export const MAX_DEPS = 40;
export const MAX_FRAMEWORK_MAJOR = 99;
/** Derived from the field caps: 25 findings x (200 + 6 x 400) UTF-16 units x up to 3 UTF-8 bytes each, plus keys,
 *  is about 200 KB, so a response that obeys every field rule always fits (a test builds the maximal one). */
export const MAX_RESPONSE_BYTES = 262_144;
export const MAX_FINDINGS = 25;
export const MAX_AREAS = 100;
export const MAX_TITLE = 200;
export const MAX_FIX_STEPS = 6;
export const MAX_FIX_STEP = 400;

export const HANDLE_RE = /^r(?:0|[1-9][0-9]{0,3})$/;
export const REPO_TAG_RE = /^[0-9a-f]{32}$/;
/** The brain's run id: 8 random bytes, hex (brain-l3 core.ts randomId). */
export const RUN_ID_RE = /^[0-9a-f]{16}$/;
/** Key id of the brain's signing key: first 16 hex of sha256(raw Ed25519 public key). */
export const KID_RE = /^[0-9a-f]{16}$/;
/** First 32 hex of sha256(the exact request body): binds an answer to the one request it answers. */
export const REQ_RE = /^[0-9a-f]{32}$/;
/** online = the brain checked; busy = over its day cap or a store error (fail closed); offline = kill switch. */
export const MODES = ["online", "busy", "offline"] as const;
export type Mode = (typeof MODES)[number];
/** Answers live at most this long (brain responseTtlSec). */
export const MAX_ANSWER_TTL_SEC = 300;
/** iat/exp are Unix seconds; anything before 2025-01-01 is refused. */
export const MIN_EPOCH_SEC = 1_735_689_600;
export const MAX_EPOCH_SEC = 4_102_444_800;
/** Prefix of the signed message: SIG_CONTEXT + canonical response without sig (brain-l3 core.ts). */
export const SIG_CONTEXT = "xwatch-brain-v1\n";
/** The closing section "What the other Xtarwall products would do for this app" (plan 8): at most one line per
 *  product, written by the brain from this app's facts and signed with the rest of the answer. */
export const CLOSING_PRODUCTS = ["XGuard", "XShield", "XDefeat"] as const;
export type ClosingProduct = (typeof CLOSING_PRODUCTS)[number];
export const MAX_CLOSING = 3;
export const MAX_CLOSING_TEXT = 300;
export const CWE_RE = /^CWE-[1-9][0-9]{0,4}$/;
/** Ed25519 signature (64 bytes) as unpadded base64url. */
export const SIG_RE = /^[A-Za-z0-9_-]{86}$/;

export interface RouteSummary {
  h: string;
  method: Method;
  shape: SegmentTag[];
  guard: AuthModel;
  ownerCheck: Tristate;
  touches: Touch[];
  validatesInput: Tristate;
  rateLimited: Tristate;
  idempotency: Tristate;
  clientOnlyCheck: Tristate;
}

export interface AppSummary {
  framework: Framework;
  frameworkMajor: number;
  auth: AuthModel;
  authProvider: AuthProvider;
  dataStore: DataStore;
  deployHint: DeployHint;
}

export interface Summary {
  v: 1;
  client: (typeof CLIENT_VERSIONS)[number];
  repoTag: string;
  app: AppSummary;
  routes: RouteSummary[];
  deps: Dep[];
  /** K7: present (and required) only for REPORT_CLIENTS; absent for 0.2.x */
  report?: 0 | 1;
}

export interface Finding {
  h: string;
  sev: Severity;
  cwe: string;
  title: string;
  fix: string[];
  xguardKind: boolean;
}

export interface BrainResponse {
  v: 1;
  run: string;
  mode: Mode;
  iat: number;
  exp: number;
  kid: string;
  req: string;
  coverage: { areas: number; routesChecked: number };
  findings: Finding[];
  closing: { product: ClosingProduct; text: string }[];
  /** 0.3.0 "top" answers only (the brain's report store on): suspected weak spots by severity; `findings` then holds
   *  at most the top one (MAX_TOP_FINDINGS) and the rest are in the private report. Absent in today's full answer. */
  counts?: SeverityCounts;
  /** 0.3.0 "top" answers only: the private report's id (K1, 22 base64url characters = 128 random bits) and when it is
   *  deleted (Unix seconds); null when nothing was stored (report: 0, a daily cap, or a busy store). */
  report?: ReportRef | null;
  sig: string;
}

export interface SeverityCounts { critical: number; high: number; medium: number; low: number; }
export interface ReportRef { id: string; expires: number; }
/** K1: 16 random bytes, base64url without padding. The page is https://xtarwall.com/r/<id>. */
export const REPORT_ID_RE = /^[A-Za-z0-9_-]{22}$/;
export const MAX_TOP_FINDINGS = 1;
export const MAX_COUNT = 100_000;
/** A report lives 7 days; its `expires` is at most this far after the answer's iat. */
export const MAX_REPORT_TTL_SEC = 7 * 86_400;

/** Fixed error codes. `path` uses allow-listed key names and indices only; the offending value is never included. */
export type SchemaErrorCode =
  | "not_string" | "too_large" | "not_json" | "not_canonical" | "not_object" | "unknown_key" | "missing_key"
  | "not_array" | "too_many" | "not_unique" | "not_ordered" | "bad_value" | "bad_integer" | "bad_text" | "unknown_handle";

export class SchemaError extends Error {
  readonly code: SchemaErrorCode;
  readonly path: string;
  constructor(code: SchemaErrorCode, path: string) {
    super(`xwatch schema v1: ${code} at ${path || "(root)"}`);
    this.name = "SchemaError";
    this.code = code;
    this.path = path;
  }
}

// ---- strict primitives ----

function plainObject(x: unknown, path: string, keys: readonly string[]): Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) throw new SchemaError("not_object", path);
  const proto = Object.getPrototypeOf(x);
  if (proto !== Object.prototype && proto !== null) throw new SchemaError("not_object", path);
  const own = Reflect.ownKeys(x);
  for (const k of own) {
    if (typeof k !== "string" || !keys.includes(k)) throw new SchemaError("unknown_key", path);
    const d = Object.getOwnPropertyDescriptor(x, k);
    if (!d || !("value" in d) || !d.enumerable) throw new SchemaError("bad_value", `${path}.${k}`);
  }
  for (const k of keys) if (!Object.prototype.hasOwnProperty.call(x, k)) throw new SchemaError("missing_key", path ? `${path}.${k}` : k);
  return x as Record<string, unknown>;
}

function plainArray(x: unknown, path: string, max: number): unknown[] {
  if (!Array.isArray(x) || Object.getPrototypeOf(x) !== Array.prototype) throw new SchemaError("not_array", path);
  if (x.length > max) throw new SchemaError("too_many", path);
  const own = Reflect.ownKeys(x);
  if (own.length !== x.length + 1) throw new SchemaError("bad_value", path); // holes or extra properties
  for (let i = 0; i < x.length; i++) if (!Object.prototype.hasOwnProperty.call(x, i)) throw new SchemaError("bad_value", `${path}[${i}]`);
  return x;
}

function member<T extends string>(list: readonly T[], x: unknown, path: string): T {
  if (typeof x !== "string" || !(list as readonly string[]).includes(x)) throw new SchemaError("bad_value", path);
  return x as T;
}

function matches(re: RegExp, x: unknown, path: string): string {
  if (typeof x !== "string" || !re.test(x)) throw new SchemaError("bad_value", path);
  return x;
}

function int(x: unknown, path: string, max: number): number {
  if (typeof x !== "number" || !Number.isInteger(x) || x < 0 || x > max || Object.is(x, -0)) throw new SchemaError("bad_integer", path);
  return x;
}

/** A set: unique members of `list`, written in `list` order (so one set has one spelling). */
function orderedSet<T extends string>(list: readonly T[], x: unknown, path: string, max: number): T[] {
  const arr = plainArray(x, path, max);
  let last = -1;
  arr.forEach((v, i) => {
    const at = (list as readonly string[]).indexOf(member(list, v, `${path}[${i}]`));
    if (at === last) throw new SchemaError("not_unique", `${path}[${i}]`);
    if (at < last) throw new SchemaError("not_ordered", `${path}[${i}]`);
    last = at;
  });
  return arr as T[];
}

// Characters refused in brain text: C0/C1 controls, line/paragraph separators, zero-width and bidi controls, BOM,
// Unicode tag characters (U+E0000-E007F) and variation selectors (invisible instructions to an agent), and lone
// surrogates. The text is shown to a person and read by a coding agent; it must not hide anything.
const BAD_TEXT = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffb]|\udb40[\udc00-\udc7f\udd00-\uddef]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function text(x: unknown, path: string, max: number): string {
  if (typeof x !== "string" || x.length === 0 || x.length > max || x.trim() !== x || BAD_TEXT.test(x)) throw new SchemaError("bad_text", path);
  return x;
}

function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

// ---- summary ----

const SUMMARY_KEYS = ["v", "client", "repoTag", "app", "routes", "deps"] as const;
const SUMMARY_KEYS_REPORT = ["v", "client", "repoTag", "app", "routes", "deps", "report"] as const;
const APP_KEYS = ["framework", "frameworkMajor", "auth", "authProvider", "dataStore", "deployHint"] as const;
const ROUTE_KEYS = [
  "h", "method", "shape", "guard", "ownerCheck", "touches", "validatesInput", "rateLimited", "idempotency", "clientOnlyCheck",
] as const;

/** Validate a parsed summary in place (no copy, no coercion). Throws SchemaError; returns the same value typed. */
export function validateSummary(x: unknown): Summary {
  // K7: the key set depends on the client version (read as a plain data property only; no getter runs)
  const cd = typeof x === "object" && x !== null ? Object.getOwnPropertyDescriptor(x, "client") : undefined;
  const withReport = !!cd && "value" in cd && isReportClient(cd.value);
  const s = plainObject(x, "", withReport ? SUMMARY_KEYS_REPORT : SUMMARY_KEYS);
  if (s.v !== SCHEMA_VERSION) throw new SchemaError("bad_value", "v");
  member(CLIENT_VERSIONS, s.client, "client");
  matches(REPO_TAG_RE, s.repoTag, "repoTag");
  const a = plainObject(s.app, "app", APP_KEYS);
  member(FRAMEWORKS, a.framework, "app.framework");
  int(a.frameworkMajor, "app.frameworkMajor", MAX_FRAMEWORK_MAJOR);
  member(AUTH_MODELS, a.auth, "app.auth");
  member(AUTH_PROVIDERS, a.authProvider, "app.authProvider");
  member(DATA_STORES, a.dataStore, "app.dataStore");
  member(DEPLOY_HINTS, a.deployHint, "app.deployHint");
  const routes = plainArray(s.routes, "routes", MAX_ROUTES);
  const seen = new Set<string>();
  routes.forEach((r0, i) => {
    const p = `routes[${i}]`;
    const r = plainObject(r0, p, ROUTE_KEYS);
    const h = matches(HANDLE_RE, r.h, `${p}.h`);
    if (seen.has(h)) throw new SchemaError("not_unique", `${p}.h`);
    seen.add(h);
    member(METHODS, r.method, `${p}.method`);
    plainArray(r.shape, `${p}.shape`, MAX_SHAPE).forEach((t, j) => member(SEGMENT_TAGS, t, `${p}.shape[${j}]`));
    member(AUTH_MODELS, r.guard, `${p}.guard`);
    member(TRISTATE, r.ownerCheck, `${p}.ownerCheck`);
    orderedSet(TOUCHES, r.touches, `${p}.touches`, TOUCHES.length);
    member(TRISTATE, r.validatesInput, `${p}.validatesInput`);
    member(TRISTATE, r.rateLimited, `${p}.rateLimited`);
    member(TRISTATE, r.idempotency, `${p}.idempotency`);
    member(TRISTATE, r.clientOnlyCheck, `${p}.clientOnlyCheck`);
  });
  orderedSet(DEPS, s.deps, "deps", MAX_DEPS);
  if (withReport) int(s.report, "report", 1);
  return x as Summary;
}

function canonicalRoute(r: RouteSummary) {
  return {
    h: r.h, method: r.method, shape: [...r.shape], guard: r.guard, ownerCheck: r.ownerCheck, touches: [...r.touches],
    validatesInput: r.validatesInput, rateLimited: r.rateLimited, idempotency: r.idempotency, clientOnlyCheck: r.clientOnlyCheck,
  };
}

/** The canonical text of one route, as it appears inside `serializeSummary` (used for size budgeting). */
export function serializeRoute(r: RouteSummary): string {
  return JSON.stringify(canonicalRoute(r));
}

/** Canonical text of a VALIDATED summary: fixed key order, no whitespace. Only allow-listed keys are copied. */
export function serializeSummary(s: Summary): string {
  const a = s.app;
  const base = {
    v: s.v, client: s.client, repoTag: s.repoTag,
    app: { framework: a.framework, frameworkMajor: a.frameworkMajor, auth: a.auth, authProvider: a.authProvider, dataStore: a.dataStore, deployHint: a.deployHint },
    routes: s.routes.map(canonicalRoute),
    deps: [...s.deps],
  };
  // K7: 0.2.x text is unchanged (no `report` key at all); 0.3.0 adds it last
  return JSON.stringify(isReportClient(s.client) ? { ...base, report: s.report } : base);
}

/** Strict parse of the exact text a client sends: size cap, JSON, schema, then canonical-form equality. */
export function parseSummary(body: unknown): Summary {
  if (typeof body !== "string") throw new SchemaError("not_string", "");
  if (body.length > MAX_SUMMARY_BYTES || utf8Length(body) > MAX_SUMMARY_BYTES) throw new SchemaError("too_large", "");
  let x: unknown;
  try { x = JSON.parse(body); } catch { throw new SchemaError("not_json", ""); }
  const s = validateSummary(x);
  if (serializeSummary(s) !== body) throw new SchemaError("not_canonical", "");
  return s;
}

/** Every string a summary may contain apart from handles and the repoTag (for tests and audits). */
export function summaryEnumStrings(): ReadonlySet<string> {
  return new Set<string>([
    ...CLIENT_VERSIONS, ...FRAMEWORKS, ...AUTH_MODELS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...METHODS,
    ...SEGMENT_TAGS, ...TRISTATE, ...TOUCHES, ...DEPS,
  ]);
}

// ---- response ----

const RESPONSE_KEYS = ["v", "run", "mode", "iat", "exp", "kid", "req", "coverage", "findings", "closing", "sig"] as const;
const COVERAGE_KEYS = ["areas", "routesChecked"] as const;
const RESPONSE_KEYS_TOP = ["v", "run", "mode", "iat", "exp", "kid", "req", "coverage", "counts", "findings", "closing", "report", "sig"] as const;
const COUNT_KEYS = ["critical", "high", "medium", "low"] as const;
const REPORT_KEYS = ["id", "expires"] as const;
const FINDING_KEYS = ["h", "sev", "cwe", "title", "fix", "xguardKind"] as const;

export interface ResponseCheckOptions {
  /** The handles this client sent. When given, every finding must name one of them, and routesChecked ≤ their count. */
  sentHandles?: ReadonlySet<string> | readonly string[];
}

/** Validate a parsed brain response in place. Text is refused (not cleaned) if it carries control, zero-width or
 *  bidi characters. Throws SchemaError; returns the same value typed. */
export function validateResponse(x: unknown, opts: ResponseCheckOptions = {}): BrainResponse {
  // a 0.3.0 "top" answer is told apart by its `counts` key; today's full answer has none
  const top = typeof x === "object" && x !== null && Object.prototype.hasOwnProperty.call(x, "counts");
  const r = plainObject(x, "", top ? RESPONSE_KEYS_TOP : RESPONSE_KEYS);
  if (r.v !== SCHEMA_VERSION) throw new SchemaError("bad_value", "v");
  matches(RUN_ID_RE, r.run, "run");
  member(MODES, r.mode, "mode");
  const iat = int(r.iat, "iat", MAX_EPOCH_SEC);
  const exp = int(r.exp, "exp", MAX_EPOCH_SEC);
  if (iat < MIN_EPOCH_SEC) throw new SchemaError("bad_integer", "iat");
  if (exp <= iat || exp - iat > MAX_ANSWER_TTL_SEC) throw new SchemaError("bad_integer", "exp");
  matches(KID_RE, r.kid, "kid");
  matches(REQ_RE, r.req, "req");
  const sent = opts.sentHandles === undefined ? null : new Set<string>(opts.sentHandles);
  const c = plainObject(r.coverage, "coverage", COVERAGE_KEYS);
  int(c.areas, "coverage.areas", MAX_AREAS);
  int(c.routesChecked, "coverage.routesChecked", sent ? Math.min(sent.size, MAX_ROUTES) : MAX_ROUTES);
  let counts: Record<string, unknown> | null = null;
  if (top) {
    counts = plainObject(r.counts, "counts", COUNT_KEYS);
    for (const k of COUNT_KEYS) int(counts[k], `counts.${k}`, MAX_COUNT);
    if (r.report !== null) {
      const rep = plainObject(r.report, "report", REPORT_KEYS);
      matches(REPORT_ID_RE, rep.id, "report.id");
      const ex = int(rep.expires, "report.expires", MAX_EPOCH_SEC);
      if (ex <= iat || ex - iat > MAX_REPORT_TTL_SEC) throw new SchemaError("bad_integer", "report.expires");
    }
  }
  plainArray(r.findings, "findings", top ? MAX_TOP_FINDINGS : MAX_FINDINGS).forEach((f0, i) => {
    const p = `findings[${i}]`;
    const f = plainObject(f0, p, FINDING_KEYS);
    const h = matches(HANDLE_RE, f.h, `${p}.h`);
    if (sent && !sent.has(h)) throw new SchemaError("unknown_handle", `${p}.h`);
    const sev = member(SEVERITIES, f.sev, `${p}.sev`);
    if (counts && (counts[sev] as number) < 1) throw new SchemaError("bad_integer", `counts.${sev}`);
    matches(CWE_RE, f.cwe, `${p}.cwe`);
    text(f.title, `${p}.title`, MAX_TITLE);
    const fix = plainArray(f.fix, `${p}.fix`, MAX_FIX_STEPS);
    if (fix.length === 0) throw new SchemaError("bad_value", `${p}.fix`);
    fix.forEach((step, j) => text(step, `${p}.fix[${j}]`, MAX_FIX_STEP));
    if (typeof f.xguardKind !== "boolean") throw new SchemaError("bad_value", `${p}.xguardKind`);
  });
  const seenP = new Set<string>();
  plainArray(r.closing, "closing", MAX_CLOSING).forEach((l0, i) => {
    const l = plainObject(l0, `closing[${i}]`, ["product", "text"]);
    const prod = member(CLOSING_PRODUCTS, l.product, `closing[${i}].product`);
    if (seenP.has(prod)) throw new SchemaError("not_unique", `closing[${i}].product`);
    seenP.add(prod);
    text(l.text, `closing[${i}].text`, MAX_CLOSING_TEXT);
  });
  matches(SIG_RE, r.sig, "sig");
  return x as BrainResponse;
}

function canonicalUnsigned(r: Omit<BrainResponse, "sig">) {
  const head = {
    v: r.v, run: r.run, mode: r.mode, iat: r.iat, exp: r.exp, kid: r.kid, req: r.req,
    coverage: { areas: r.coverage.areas, routesChecked: r.coverage.routesChecked },
  };
  const findings = r.findings.map((f) => ({ h: f.h, sev: f.sev, cwe: f.cwe, title: f.title, fix: [...f.fix], xguardKind: f.xguardKind }));
  const closing = r.closing.map((l) => ({ product: l.product, text: l.text }));
  if (r.counts === undefined) return { ...head, findings, closing };
  // the 0.3.0 "top" answer: counts and the report id are inside the signed bytes too
  const c = r.counts;
  return {
    ...head, counts: { critical: c.critical, high: c.high, medium: c.medium, low: c.low }, findings, closing,
    report: r.report ? { id: r.report.id, expires: r.report.expires } : null,
  };
}

/** The exact bytes the brain signs and the client verifies: SIG_CONTEXT + the canonical response without `sig`, UTF-8
 *  (the brain builds its body in this key order and signs SIG_CONTEXT + JSON.stringify(body)). */
export function responseSigningBytes(r: Omit<BrainResponse, "sig">): Uint8Array {
  return new TextEncoder().encode(SIG_CONTEXT + JSON.stringify(canonicalUnsigned(r)));
}

/** Canonical text of a VALIDATED response (sig last). */
export function serializeResponse(r: BrainResponse): string {
  return JSON.stringify({ ...canonicalUnsigned(r), sig: r.sig });
}

/** Strict parse of the exact text the brain returns. Signature VERIFICATION is the caller's job (it needs a crypto
 *  library); verify `responseSigningBytes(parsed)` against `parsed.sig` before using anything in it. */
export function parseResponse(body: unknown, opts: ResponseCheckOptions = {}): BrainResponse {
  if (typeof body !== "string") throw new SchemaError("not_string", "");
  if (body.length > MAX_RESPONSE_BYTES || utf8Length(body) > MAX_RESPONSE_BYTES) throw new SchemaError("too_large", "");
  let x: unknown;
  try { x = JSON.parse(body); } catch { throw new SchemaError("not_json", ""); }
  const r = validateResponse(x, opts);
  if (serializeResponse(r) !== body) throw new SchemaError("not_canonical", "");
  return r;
}
