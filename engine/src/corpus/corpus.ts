/**
 * The validated-exploit corpus — the moat.
 *
 * When the engine CONFIRMS a flaw (and only then — the entry is derived from a
 * Confirmed finding, which by construction carries an executed proof), it writes
 * a GENERALIZED, validated pattern to the corpus. The owned corpus is what later
 * buys precision and lets cheap models do the routine 80% affordably.
 *
 * PW-04 6a: learned patterns are kept ONLY with no customer
 * data in them. Every stored field is built from fixed vocabularies (pattern, class,
 * summary, tags) or is a one-way hash / timestamp (digest, capturedAt); no free text
 * of the finding is copied. Legacy rows are scrubbed by dh_org_prune (0007).
 */
import type { Confirmed } from "../findings/state.ts";
import { safeSummary } from "./retrieve.ts";

export interface CorpusEntry {
  orgId: string;
  sourceFindingClass: string;
  pattern: string;          // the generalized, tenant-neutral exploit shape
  provenance: {
    validatedBy: "executed-poc";
    digest: string;         // the proof digest — ties the pattern to real evidence
    capturedAt: string;
    /** PATTERN_VERSION: marks a row built by the 6a write path. */
    patternVersion: typeof PATTERN_VERSION;
    /** one short, NON-sensitive line for retrieval (P3-01b), or null when the
     *  built line fails `safeSummary`. Built from fixed vocabularies only. */
    summary: string | null;
    /** class family, CWE, money/data impact kind (P3-01b). No application tag (PW-04 6a). */
    tags: string[];
  };
}

/** pattern format version: 2 = built from fixed vocabularies by `generalize` (PW-04 6a).
 *  A row without it is a legacy row; `dh_org_prune` (0007) replaces its pattern. */
export const PATTERN_VERSION = 2 as const;
/** what a PoC with no HTTP request line generalises to: nothing of it is kept. */
export const PATTERN_OPAQUE = "{opaque}";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REQ_RE = /^\s*(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(\S{1,2048})(\s|$)/i;
const HEADER_RE = /^\s*([A-Za-z][A-Za-z0-9-]{0,63})\s*:/;
/** generic route words kept besides the RESOURCES nouns (no tenant meaning). */
const GENERIC_SEGS = new Set(["api", "graphql", "rest", "me", "self", "new", "edit", "bulk", "batch", "login", "logout",
  "signup", "register", "auth", "oauth", "token", "callback", "health", "status", "download", "redeem", "apply", "verify",
  "reset", "password", "invite", "invites", "public", "internal", "v"]);
const SEG_PLACEHOLDERS = new Set(["{id}", "{uuid}", "{seg}"]);
/** standard header NAMES that may be kept (lower-cased, never their values). A custom
 *  name (e.g. X-Acme-Tenant) can itself be customer data, so it is dropped. */
const STD_HEADERS = new Set(["host", "cookie", "authorization", "content-type", "accept", "origin", "referer",
  "user-agent", "x-csrf-token", "x-xsrf-token", "x-requested-with", "x-forwarded-for", "x-forwarded-host",
  "content-length", "if-match", "idempotency-key", "x-api-key"]);

function genSegment(seg: string): string {
  const low = seg.toLowerCase();
  if (SEG_PLACEHOLDERS.has(low)) return low;
  if (/^\d+$/.test(low)) return "{id}";
  if (UUID_RE.test(low)) return "{uuid}";
  if (/^[a-z]{1,24}$/.test(low) && (RESOURCES.has(low) || GENERIC_SEGS.has(low))) return low;
  if (/^v\d{1,2}$/.test(low)) return low;
  return "{seg}";
}

/** one request line → "METHOD [{host}]/kept/{seg}/{id}[?{query}]". Only the method,
 *  allowlisted route words and fixed placeholders come out. */
function genRequest(method: string, target: string): string {
  let t = target, host = "";
  const abs = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i.exec(t);
  if (abs) { host = "{host}"; t = t.slice(abs[0].length); }
  else if (t.startsWith("{host}")) { host = "{host}"; t = t.slice(6); }
  const q = t.search(/[?#]/);
  const hasQuery = q >= 0 && t[q] === "?" && t.length > q + 1;
  const path = (q >= 0 ? t.slice(0, q) : t).split("/").filter(Boolean).map(genSegment);
  return `${method.toUpperCase()} ${host}/${path.join("/")}${hasQuery ? "?{query}" : ""}`;
}

/** The corpus pattern of a PoC, built from vocabulary, never redacted from it (PW-04 6a:
 *  learned patterns hold NO customer data). Per line: a request line keeps its method,
 *  allowlisted route words and placeholders ({host}, {id}, {uuid}, {seg}, {query}); a
 *  header line keeps only a standard header NAME ("cookie: {value}"); anything else
 *  becomes "{body}". A PoC whose first line is not a request line is PATTERN_OPAQUE.
 *  Idempotent: generalize(generalize(x)) === generalize(x). */
export function generalize(poc: string): string {
  if (typeof poc !== "string") return PATTERN_OPAQUE;
  const lines = poc.slice(0, 16384).split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "");
  if (!lines.length || !REQ_RE.test(lines[0])) return PATTERN_OPAQUE;
  const out: string[] = [];
  for (const l of lines.slice(0, 64)) {
    const req = REQ_RE.exec(l);
    let o: string | null;
    if (req) o = genRequest(req[1], req[2]);
    else {
      const h = HEADER_RE.exec(l);
      const name = h ? h[1].toLowerCase() : null;
      if (name && STD_HEADERS.has(name)) o = `${name}: {value}`;
      else if (h) o = null; // a non-standard header: dropped, name and value
      else o = "{body}";
    }
    if (o !== null && out[out.length - 1] !== o) out.push(o);
  }
  return out.join("\n");
}

/** The stored `class`: a CWE id, else a family key, else "unclassified". Never the
 *  finding's free text (it can carry a URL or a customer word). */
export function corpusClass(cls: string | null | undefined): string {
  const { key, cwe } = familyOf(cls ?? undefined);
  return cwe ?? (key ? FAMILIES[key].family : "unclassified");
}

// ── P3-01b: a safe retrieval descriptor (summary + tags) ─────────────────────
//
// The summary is ASSEMBLED from fixed vocabularies, never copied: a class-family
// label + a canned impact phrase (looked up by CWE / alias), plus, when one can
// be recognised, "(<resource> <verb>)" where <resource> is a word from a fixed
// list of common resource nouns and <verb> comes from the HTTP method. The
// hypothesis, the evidence, the target and the PoC text are never copied; the
// PoC is only scanned for its first request line, and from it only an
// allowlisted noun survives. `moneyDataImpact` is only keyword-classified into
// an enum tag, its text never copied (and since PW-04 6a never stored either). The result is then put through
// `safeSummary` (retrieve.ts): anything it rejects is stored as null.
// The SAME function builds a new candidate's retrieval query, so a candidate
// that matches a recorded entry tokenises identically.

interface ClassFamily { family: string; label: string; phrase: string; }

const FAMILIES: Record<string, ClassFamily> = {
  idor: { family: "idor", label: "IDOR", phrase: "tenant id taken from the request, not the session" },
  sqli: { family: "sqli", label: "SQL injection", phrase: "query built from untrusted input" },
  xss: { family: "xss", label: "XSS", phrase: "untrusted input rendered as markup" },
  ssrf: { family: "ssrf", label: "SSRF", phrase: "server fetches a caller-chosen address" },
  traversal: { family: "traversal", label: "Path traversal", phrase: "file path built from untrusted input" },
  csrf: { family: "csrf", label: "CSRF", phrase: "state change accepted without an origin check" },
  auth: { family: "auth", label: "Broken authentication", phrase: "action reachable without a valid session" },
  massassign: { family: "mass-assignment", label: "Mass assignment", phrase: "protected field writable from the request" },
  logic: { family: "business-logic", label: "Business logic", phrase: "a limit or workflow step not enforced on the server" },
  race: { family: "race", label: "Race condition", phrase: "concurrent requests bypass a single-use check" },
  cmdi: { family: "command-injection", label: "Command injection", phrase: "shell command built from untrusted input" },
  redirect: { family: "open-redirect", label: "Open redirect", phrase: "redirect target chosen by the caller" },
  deser: { family: "deserialization", label: "Unsafe deserialization", phrase: "untrusted data deserialised into objects" },
  exposure: { family: "data-exposure", label: "Data exposure", phrase: "response returns fields the caller should not see" },
};

const CWE_FAMILY: Record<string, string> = {
  "CWE-639": "idor", "CWE-284": "idor", "CWE-285": "idor", "CWE-862": "idor", "CWE-863": "idor", "CWE-566": "idor",
  "CWE-89": "sqli", "CWE-79": "xss", "CWE-918": "ssrf",
  "CWE-22": "traversal", "CWE-23": "traversal", "CWE-35": "traversal",
  "CWE-352": "csrf",
  "CWE-287": "auth", "CWE-306": "auth", "CWE-288": "auth", "CWE-307": "auth", "CWE-384": "auth",
  "CWE-915": "massassign",
  "CWE-840": "logic", "CWE-841": "logic", "CWE-837": "logic", "CWE-799": "logic",
  "CWE-362": "race", "CWE-367": "race",
  "CWE-77": "cmdi", "CWE-78": "cmdi",
  "CWE-601": "redirect", "CWE-502": "deser",
  "CWE-200": "exposure", "CWE-359": "exposure", "CWE-213": "exposure",
};

const ALIAS_FAMILY: Record<string, string> = {
  idor: "idor", bola: "idor", bfla: "idor", authz: "idor",
  sqli: "sqli", xss: "xss", ssrf: "ssrf", traversal: "traversal", lfi: "traversal",
  csrf: "csrf", authn: "auth", logic: "logic", race: "race", rce: "cmdi", redirect: "redirect",
};

/** Common resource nouns. A route word outside this list is dropped (it could
 *  be a tenant slug, a customer name or an id). */
const RESOURCES = new Set([
  "orders", "order", "invoices", "invoice", "users", "user", "accounts", "account", "payments", "payment",
  "refunds", "refund", "carts", "cart", "checkout", "coupons", "coupon", "subscriptions", "subscription",
  "members", "member", "files", "file", "documents", "document", "messages", "message", "projects", "project",
  "teams", "team", "tenants", "tenant", "organizations", "organization", "orgs", "org", "settings",
  "profiles", "profile", "keys", "sessions", "transfers", "transfer", "wallets", "wallet", "balances", "balance",
  "credits", "credit", "plans", "plan", "reports", "report", "comments", "comment", "posts", "post",
  "products", "product", "items", "item", "customers", "customer", "addresses", "address", "notes", "note",
  "tickets", "ticket", "webhooks", "webhook", "roles", "role", "permissions", "admin", "search", "exports",
  "export", "uploads", "upload", "billing", "discounts", "discount", "vouchers", "voucher", "receipts", "receipt",
]);

const VERB: Record<string, string> = { GET: "read", HEAD: "read", POST: "create", PUT: "update", PATCH: "update", DELETE: "delete" };

/** "(orders read)" from a METHOD + path (a template or a request line), or null.
 *  Only an allowlisted resource noun and a fixed verb ever come out. */
export function routeLabel(route: string | null | undefined): string | null {
  if (typeof route !== "string") return null;
  const m = /^\s*(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(\S+)/i.exec(route);
  if (!m) return null;
  const verb = VERB[m[1].toUpperCase()];
  let path = m[2].replace(/^[a-z]+:\/\/[^/]*/i, ""); // drop scheme + host
  path = path.split(/[?#]/)[0];
  const segs = path.split("/").map((x) => x.trim().toLowerCase()).filter(Boolean);
  for (let i = segs.length - 1; i >= 0; i--) {
    const seg = segs[i];
    if (!/^[a-z]{2,24}$/.test(seg)) continue; // ids, {id}, uuids, slugs with digits
    return RESOURCES.has(seg) ? `(${seg} ${verb})` : null;
  }
  return null;
}

/** The first HTTP request line in a PoC, or null. Only its method + path are
 *  handed to routeLabel; nothing of the PoC is stored. */
export function firstRequestLine(poc: string | null | undefined): string | null {
  if (typeof poc !== "string") return null;
  // ONLY the first non-empty line, and only if it IS a request line: text before
  // it (attacker-influenced) must not choose the resource noun. (Codex review #10)
  const first = poc.slice(0, 4096).split(/\r?\n/).find((l) => l.trim() !== "");
  if (!first) return null;
  const m = /^\s*(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(\S{1,512})(\s|$)/.exec(first);
  return m ? `${m[1]} ${m[2]}` : null;
}

function familyOf(cls: string | undefined): { key: string | null; cwe: string | null } {
  const c = (cls ?? "").trim();
  const cweM = /\bCWE-(\d{1,5})\b/i.exec(c);
  const cwe = cweM ? `CWE-${Number(cweM[1])}` : null;
  if (cwe && CWE_FAMILY[cwe]) return { key: CWE_FAMILY[cwe], cwe };
  for (const w of c.toLowerCase().split(/[^a-z]+/)) if (ALIAS_FAMILY[w]) return { key: ALIAS_FAMILY[w], cwe };
  if (/business[\s_-]*logic/i.test(c)) return { key: "logic", cwe };
  return { key: null, cwe };
}

/** money / data impact KIND from the free text, which itself is never stored. */
export function impactKinds(text: string | null | undefined): string[] {
  if (typeof text !== "string" || !text.trim()) return ["impact:unknown"];
  const t = text.toLowerCase();
  const out: string[] = [];
  if (/[$€£₹]|\b(money|pay|payment|paid|refund|charge|price|pricing|invoice|balance|credit|coupon|discount|billing|wallet|transfer|fund|revenue|fee)s?\b/.test(t)) out.push("impact:money");
  if (/\b(data|pii|email|address|record|leak|leaks|expos\w*|personal|profile|card|order|orders|read|reads|customer|private)\b/.test(t)) out.push("impact:data");
  return out.length ? out : ["impact:unknown"];
}

export interface DescriptorInput {
  class?: string;
  moneyDataImpact?: string;
  /** accepted for callers' convenience; never stored or used (PW-04 6a). */
  applicationId?: string;
  /** a route template or request line (e.g. "GET /api/orders/{id}"); only an
   *  allowlisted resource noun + a verb survive. */
  route?: string | null;
}

export interface SafeDescriptor { summary: string | null; tags: string[]; }

/** THE builder, for both the write path and a candidate's retrieval query. Pure. */
export function corpusDescriptorFor(input: DescriptorInput): SafeDescriptor {
  const { key, cwe } = familyOf(input.class);
  const fam = key ? FAMILIES[key] : null;
  const head = fam ? fam.label : cwe ?? "Finding";
  const phrase = fam ? fam.phrase : "a flaw validated by an executed proof";
  const where = routeLabel(input.route);
  const summary = safeSummary(`${head}: ${phrase}${where ? ` ${where}` : ""}`);

  const tags = new Set<string>();
  tags.add(fam ? fam.family : "unclassified");
  if (cwe) tags.add(cwe.toLowerCase());
  // No `app:` tag (PW-04 6a): it would keep rows of one customer app linkable after
  // the finding is pruned. The application match in retrieval comes from the live
  // source-finding join (retrieve.ts), which disappears with the finding.
  for (const k of impactKinds(input.moneyDataImpact)) tags.add(k);
  return { summary, tags: [...tags].sort() };
}

/** Derive a corpus entry from a Confirmed finding. Only Confirmed reaches here. */
export function toCorpusEntry(f: Confirmed): CorpusEntry {
  const d = corpusDescriptorFor({
    class: f.class, moneyDataImpact: f.moneyDataImpact, applicationId: f.applicationId,
    route: firstRequestLine(f.proof.poc),
  });
  return {
    orgId: f.orgId,
    sourceFindingClass: corpusClass(f.class),
    pattern: generalize(f.proof.poc),
    provenance: {
      validatedBy: "executed-poc",
      digest: f.proof.digest,
      capturedAt: f.proof.capturedAt,
      patternVersion: PATTERN_VERSION,
      summary: d.summary,
      tags: d.tags,
    },
  };
}
