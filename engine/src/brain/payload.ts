/**
 * Client side of the brain summary: turns the mapper's local facts into the coded summary (schema-v1.ts) and keeps
 * the handle map on the machine.
 *
 *   mapper (L2, reads the code)  →  RawAppFacts (local only: paths, files, lines)
 *                                →  buildSummary  →  { body (the exact bytes that may leave), handles (never leave) }
 *
 * Nothing from RawAppFacts is copied into the summary. Every value is REDUCED to a member of a fixed list: an
 * unrecognised framework becomes "unknown", an unknown dependency or touch is dropped, a path segment becomes one of
 * the SEGMENT_TAGS by keyword, a method outside the list makes the route Not assessed. The finished summary is then
 * re-validated by the shared strict validator, fail-closed, before anyone can print, log or send it.
 *
 * Size: the summary is capped at MAX_ROUTES routes AND MAX_SUMMARY_BYTES. Routes are ranked by how many sensitive
 * touchpoints they have; the ones that do not fit are returned in `notAssessed` (the report says so).
 */
import { randomInt } from "node:crypto";
import {
  AUTH_MODELS, AUTH_PROVIDERS, CLIENT_VERSION, CLIENT_VERSIONS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, MAX_FRAMEWORK_MAJOR,
  MAX_ROUTES, MAX_SHAPE, MAX_SUMMARY_BYTES, METHODS, SCHEMA_VERSION, TOUCHES,
  isReportClient, serializeRoute, serializeSummary, validateSummary,
  type Dep, type Method, type RouteSummary, type SegmentTag, type Summary, type Touch, type Tristate,
} from "./schema-v1.ts";
import { PACKAGE_VERSION } from "../version.ts";

/**
 * The `client` value on the wire, chosen at runtime from package.json (engine/src/version.ts), never a string here.
 * The field is a closed list in the shared schema (CLIENT_VERSIONS) and the live brain refuses any value outside its
 * own copy of that list (0.2.0 to 0.3.0 since XWatch 0.3.0; the build refuses a version missing from it). So the package version is sent when the list has it, else
 * the newest version the list accepts (CLIENT_VERSION). Adding a version to CLIENT_VERSIONS (here AND in the brain's
 * vendored copy, brain first) makes it go out as-is with no other change. engine/test/version.test.ts checks this.
 */
export function wireClientVersion(pkgVersion: string = PACKAGE_VERSION, accepted: readonly string[] = CLIENT_VERSIONS): Summary["client"] {
  return (accepted.includes(pkgVersion) ? pkgVersion : CLIENT_VERSION) as Summary["client"];
}

/** One route as the mapper found it. Local only: `path`, `file` and `line` never leave the machine. */
export interface RawRoute {
  method: string;
  /** The route pattern as written in the app (`/api/orgs/:orgId/invoices`, `/api/items/[id]`). */
  path: string;
  file: string;
  line: number;
  guard?: string;
  ownerCheck?: boolean | null;
  touches?: readonly string[];
  validatesInput?: boolean | null;
  rateLimited?: boolean | null;
  idempotency?: boolean | null;
  clientOnlyCheck?: boolean | null;
}

/** What the mapper (lane L2) reports about an app. Local only. */
export interface RawAppFacts {
  framework?: string;
  frameworkMajor?: number;
  auth?: string;
  authProvider?: string;
  dataStore?: string;
  deployHint?: string;
  routes: readonly RawRoute[];
  /** npm package names (or DEPS tags) the app depends on. */
  deps?: readonly string[];
}

/** Reads the repo on the machine. Lane L2 provides the real one. */
export interface AppMapper {
  map(repoTop: string): Promise<RawAppFacts>;
}

/** Placeholder until lane L2's mapper lands: knows nothing, so the summary says "unknown" and lists no routes. */
export const stubMapper: AppMapper = {
  async map() { return { routes: [] }; },
};

/** Where a handle points, kept on the machine only. */
export interface HandleTarget {
  method: string;
  path: string;
  file: string;
  line: number;
}

export interface BuiltSummary {
  summary: Summary;
  /** The exact bytes that may leave the machine (canonical JSON, UTF-8). */
  body: string;
  /** handle → where it points. Never sent. */
  handles: Map<string, HandleTarget>;
  /** Routes left out (unsupported method, or over the route or size cap). Reported as Not assessed. */
  notAssessed: HandleTarget[];
}

export interface BuildOptions {
  repoTag: string;
  /** K7 (0.3.0 on): 1 = the brain may keep this check's results behind a private report link; 0 = store nothing.
   *  Sent only by report clients (the key is absent for 0.2.x). Default 0: nothing kept unless the caller decided. */
  report?: 0 | 1;
  /** Test seam: integer in [min, max). Defaults to crypto.randomInt. */
  randomInt?: (min: number, max: number) => number;
}

/** npm package → DEPS tag. Anything not here is not sent. */
export const DEP_PACKAGES: Readonly<Record<string, Dep>> = {
  "stripe": "stripe", "@stripe/stripe-js": "stripe",
  "@paddle/paddle-node-sdk": "paddle", "@paddle/paddle-js": "paddle",
  "@lemonsqueezy/lemonsqueezy.js": "lemonsqueezy",
  "openai": "openai", "@anthropic-ai/sdk": "anthropic",
  "@google/generative-ai": "google-ai", "@google/genai": "google-ai",
  "groq-sdk": "groq", "@mistralai/mistralai": "mistral",
  "ai": "vercel-ai", "langchain": "langchain", "@langchain/core": "langchain",
  "@supabase/supabase-js": "supabase", "@supabase/ssr": "supabase",
  "@prisma/client": "prisma", "prisma": "prisma", "drizzle-orm": "drizzle", "mongoose": "mongoose",
  "@clerk/nextjs": "clerk", "@clerk/express": "clerk", "@clerk/backend": "clerk",
  "next-auth": "next-auth", "@auth/core": "next-auth",
  "jsonwebtoken": "jsonwebtoken", "multer": "multer", "zod": "zod",
  "express-rate-limit": "express-rate-limit", "@upstash/ratelimit": "upstash-ratelimit",
  "resend": "resend", "twilio": "twilio",
};

function pick<T extends string>(list: readonly T[], v: unknown, fallback: T): T {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : fallback;
}

function tri(v: boolean | null | undefined): Tristate {
  return v === true ? "yes" : v === false ? "no" : "unknown";
}

/** Keywords per topic tag. A literal segment matching none is `lit:other`. First match in this order wins. */
const SEGMENT_TOPICS: readonly [SegmentTag, ReadonlySet<string>][] = [
  ["lit:webhook", new Set(["webhook", "webhooks", "hook", "hooks"])],
  ["lit:billing", new Set([
    "billing", "bill", "bills", "invoice", "invoices", "payment", "payments", "pay", "checkout", "subscription",
    "subscriptions", "subscribe", "pricing", "price", "prices", "charge", "charges", "refund", "refunds", "wallet",
    "credit", "credits", "coupon", "coupons", "redeem", "payout", "payouts", "stripe", "paddle",
  ])],
  ["lit:admin", new Set(["admin", "admins", "administrator", "internal", "staff", "superuser", "backoffice", "sudo"])],
  ["lit:auth", new Set([
    "auth", "login", "logout", "signin", "signout", "signup", "register", "session", "sessions", "oauth", "sso",
    "token", "tokens", "password", "passwords", "reset", "verify", "callback", "mfa", "otp", "2fa", "magic", "apikey", "apikeys",
  ])],
  ["lit:upload", new Set(["upload", "uploads", "file", "files", "media", "attachment", "attachments", "image", "images", "avatar", "avatars"])],
  ["lit:ai", new Set([
    "ai", "chat", "chats", "completion", "completions", "llm", "gpt", "generate", "generation", "prompt", "prompts",
    "agent", "agents", "embedding", "embeddings", "assistant", "assistants",
  ])],
];

/** True for a segment that is a parameter in some framework's syntax: `:id`, `[id]`, `[...slug]`, `[[...slug]]`,
 *  `{id}`, `*`, `$id` (Remix), `<id>`. */
function isParam(seg: string): boolean {
  return /^[:*$[{<]/.test(seg) || seg.includes("*");
}

/** Reduce one literal segment to a topic tag. Only the constant tag leaves; the segment text never does. */
export function tagSegment(seg: string): SegmentTag {
  if (isParam(seg)) return "param";
  const lower = seg.toLowerCase();
  const words = new Set(lower.split(/[^a-z0-9]+/).filter(Boolean));
  words.add(lower.replace(/[^a-z0-9]+/g, ""));
  for (const [tag, keys] of SEGMENT_TOPICS) for (const w of words) if (keys.has(w)) return tag;
  return "lit:other";
}

/** A path → its shape. Route groups `(group)` and parallel-route slots `@slot` (Next.js) are not URL segments and are
 *  skipped; a query string or hash is ignored. At most MAX_SHAPE segments are kept. */
export function shapeOf(path: string): SegmentTag[] {
  const p = String(path).split(/[?#]/, 1)[0]!;
  const segs = p.split("/").filter((s) => s !== "" && !/^\(.*\)$/.test(s) && !s.startsWith("@"));
  return segs.slice(0, MAX_SHAPE).map(tagSegment);
}

function depTags(raw: readonly string[] | undefined): Dep[] {
  const got = new Set<Dep>();
  for (const d of raw ?? []) {
    if (typeof d !== "string") continue;
    const tag = Object.prototype.hasOwnProperty.call(DEP_PACKAGES, d) ? DEP_PACKAGES[d] : (DEPS as readonly string[]).includes(d) ? (d as Dep) : undefined;
    if (tag) got.add(tag);
  }
  return DEPS.filter((d) => got.has(d));
}

function touchTags(raw: readonly string[] | undefined): Touch[] {
  const got = new Set(Array.isArray(raw) ? raw : []);
  return TOUCHES.filter((t) => got.has(t));
}

function target(r: RawRoute): HandleTarget {
  return { method: String(r.method), path: String(r.path), file: String(r.file), line: Number(r.line) | 0 };
}

/** Distinct random handles r1..r9999, so a handle says nothing about file or discovery order. */
function handles(n: number, rnd: (min: number, max: number) => number): string[] {
  const used = new Set<number>();
  const out: string[] = [];
  while (out.length < n) {
    const k = rnd(1, 10_000);
    if (!used.has(k)) { used.add(k); out.push(`r${k}`); }
  }
  return out;
}

/** Build the summary. Throws SchemaError only if this code has a bug (the result is re-validated, fail-closed). */
export function buildSummary(facts: RawAppFacts, opts: BuildOptions): BuiltSummary {
  const rnd = opts.randomInt ?? randomInt;
  const major = facts.frameworkMajor;
  const app = {
    framework: pick(FRAMEWORKS, facts.framework, "unknown"),
    frameworkMajor: typeof major === "number" && Number.isInteger(major) && major >= 0 && major <= MAX_FRAMEWORK_MAJOR ? major : 0,
    auth: pick(AUTH_MODELS, facts.auth, "unknown"),
    authProvider: pick(AUTH_PROVIDERS, facts.authProvider, "unknown"),
    dataStore: pick(DATA_STORES, facts.dataStore, "unknown"),
    deployHint: pick(DEPLOY_HINTS, facts.deployHint, "unknown"),
  };
  const deps = depTags(facts.deps);

  const notAssessed: HandleTarget[] = [];
  const candidates: { raw: RawRoute; route: Omit<RouteSummary, "h"> }[] = [];
  for (const r of Array.isArray(facts.routes) ? facts.routes : []) {
    if (!r || typeof r !== "object") continue;
    const method = typeof r?.method === "string" ? r.method.toUpperCase() : "";
    if (!(METHODS as readonly string[]).includes(method)) { notAssessed.push(target(r)); continue; }
    candidates.push({
      raw: r,
      route: {
        method: method as Method,
        shape: shapeOf(r.path),
        guard: pick(AUTH_MODELS, r.guard, "unknown"),
        ownerCheck: tri(r.ownerCheck),
        touches: touchTags(r.touches),
        validatesInput: tri(r.validatesInput),
        rateLimited: tri(r.rateLimited),
        idempotency: tri(r.idempotency),
        clientOnlyCheck: tri(r.clientOnlyCheck),
      },
    });
  }
  // Rank by sensitive touchpoints; ties by the route's own coded text (never discovery order, which mirrors the
  // repo's file order; and the same app always yields the same sequence), then discovery order for exact twins.
  const ranked = candidates
    .map((c, i) => ({ ...c, i, key: serializeRoute({ h: "", ...c.route }) }))
    .sort((a, b) => b.route.touches.length - a.route.touches.length || (a.key < b.key ? -1 : a.key > b.key ? 1 : a.i - b.i));

  // Fit under both caps. Handles are at most 5 characters ("r9999"); budget with that, then assign the real ones.
  const client = wireClientVersion();
  const empty: Summary = { v: SCHEMA_VERSION, client, repoTag: opts.repoTag, app, routes: [], deps };
  if (isReportClient(client)) empty.report = opts.report === 1 ? 1 : 0; // K7: last key, inside the byte budget below
  let bytes = new TextEncoder().encode(serializeSummary(empty)).length;
  let keep = 0;
  for (const c of ranked) {
    if (keep >= MAX_ROUTES) break;
    const add = serializeRoute({ h: "r9999", ...c.route }).length + (keep > 0 ? 1 : 0); // ASCII only: length = bytes
    if (bytes + add > MAX_SUMMARY_BYTES) break;
    bytes += add;
    keep++;
  }
  for (const c of ranked.slice(keep)) notAssessed.push(target(c.raw));

  const hs = handles(keep, rnd);
  const map = new Map<string, HandleTarget>();
  const routes: RouteSummary[] = ranked.slice(0, keep).map((c, i) => {
    map.set(hs[i]!, target(c.raw));
    return { h: hs[i]!, ...c.route };
  });
  const summary = validateSummary({ ...empty, routes });
  const body = serializeSummary(summary);
  if (new TextEncoder().encode(body).length > MAX_SUMMARY_BYTES) throw new Error("summary over the size cap (bug)");
  return { summary, body, handles: map, notAssessed };
}
