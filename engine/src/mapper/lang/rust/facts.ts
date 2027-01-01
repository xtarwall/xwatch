/**
 * Per-route facts for Rust handlers (axum, actix-web): the same enums as the JS extractor (../../facts.ts), with Rust
 * patterns. The default is "unknown"; "none" / "no" is said only when the pattern is unambiguous, because the brain's
 * rules are judged at 0 false positives.
 *
 * Every regex here is fixed (never built from repo text) and linear: bounded repeats, no nested quantifiers. Inputs are
 * comment-free code (`code`, strings kept) and the same text with strings blanked (`masked`). Nothing matched is copied out.
 */
import type { AuthKind, Method, Segment, Touch, Tri } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";

/** what a wrapper (layer, wrap, extractor, attribute) proves: a guard kind, nothing (clear), or possibly something (maybe). */
export type WrapKind = "session" | "admin" | "api_key" | "clear" | "maybe";
export interface WrapFact { kind: WrapKind; rate: boolean }

export interface RsHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** handler signature + body (empty when not read). */
  code: string;
  masked: string;
  /** what wraps it: layers / wraps that apply, extractors in its arguments, guard attributes. */
  wraps: WrapFact[];
  /** names bound to a sign-in extractor (identity expressions for the owner check). */
  ids: ReadonlySet<string>;
  /** the arguments read a path parameter (Path / web::Path). */
  pathParam: boolean;
  /** request body: typed by a repo struct (yes), untyped (no), or not read / not known (unknown). */
  body: Tri;
  imports: string[];
  bodyKnown: boolean;
}

export interface RsSignals { rateLimitAnywhere: boolean }

const SIG = /\bconstruct_event\s*\(|\bverify_(?:signature|webhook\w{0,40}|header)\s*\(|\bvalidate_signature\s*\(|\bverify_slice\s*\(|\bconstant_time_eq\s*\(|\bct_eq\s*\(|\bWebhook::/;
const DENY = /\bStatusCode::(?:UNAUTHORIZED|FORBIDDEN)\b|\bErrorUnauthorized\b|\bErrorForbidden\b|\bHttpResponse::(?:Unauthorized|Forbidden)\b|\bUnauthorized\b|\bForbidden\b/;
const ADMIN_CODE = /\b(?:is_admin|is_superuser|is_staff)\b|\bRole::(?:Admin|Owner|SuperAdmin)\b|\brole\b[^;\n{]{0,60}(?:==|!=)\s*"(?:admin|owner|superadmin)"/;
const APIKEY_CODE = /"x-api-key"|\bapi_key\b|\bAPI_KEY\b|\bApiKey\b/i;
/** auth-specific reads only (bare `user`, `headers` or `decode` are not): a guard needs one of these AND a 401 / 403. */
const SESSION_CODE = /\bauthorization\b|\bbearer\b|\btoken\b|\bsession\b|\bclaims\b|\bjwt\b|\bcookie\b|\bis_authenticated\b|\blogged_in\b/i;
/** anything that MAY be a sign-in check in a handler body: blocks a "none". */
const AUTHISH_BODY = /\b\w{0,40}(?:auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|Jwt|JWT|claims|Claims|identity|Identity)\w{0,40}\b|\bheaders\b|\bHeaderMap\b|\bcookie\w{0,20}|\bCookie\w{0,20}/;
const SESSION_CALL = /\b(?:verify_token|verify_jwt|validate_token|require_auth|require_user|check_auth|current_user)\s*\(|\bdecode\s*::\s*<\s*[A-Za-z_]{0,40}Claims\w{0,20}\s*>\s*\(/;
const OK_OR_DENY = /\.ok_or(?:_else)?\s*\([^;]{0,120}\b(?:UNAUTHORIZED|Unauthorized|FORBIDDEN|Forbidden)\b/;

const OWNER = "(?:user|owner|author|created_by|account|tenant|org|organization|workspace)_id";
const OWNER_MENTION = /\b(?:user_id|owner_id|created_by|author_id|account_id|tenant_id|org_id|organization_id|workspace_id)\b/;
const ID_FIELD = "(?:id|sub|user_id|0)";
const OWNER_CMP = new RegExp(`\\b${OWNER}\\s*(?:==|!=)\\s*&?\\s*([a-z_]\\w{0,60})\\s*\\.\\s*${ID_FIELD}\\b`, "g");
const OWNER_CMP_REV = new RegExp(`\\b([a-z_]\\w{0,60})\\s*\\.\\s*${ID_FIELD}\\s*(?:==|!=)\\s*&?\\s*[a-z_]\\w{0,60}\\s*\\.\\s*${OWNER}\\b`, "g");
const OWNER_EQ = new RegExp(`\\b${OWNER}\\s*\\.\\s*eq\\s*\\(\\s*&?\\s*([a-z_]\\w{0,60})\\s*\\.\\s*${ID_FIELD}\\b`, "g");
const SQL_OWNER = new RegExp(`\\b${OWNER}\\s*=\\s*(?:\\$\\d{1,3}|\\?)`, "i");
const BIND_ID = new RegExp(`(?:\\bbind\\s*\\(|,)\\s*&?\\s*([a-z_]\\w{0,60})\\s*\\.\\s*${ID_FIELD}\\b`, "g");
const DB_BY_ID = /\bsqlx::query\w{0,10}\s*[!(:<]|\bquery(?:_as|_scalar)?!\s*\(|\bquery_as\s*::|\.fetch_(?:one|optional|all)\s*\(|\.execute\s*\(|\.query_(?:one|opt)\s*\(|\.find\s*\(\s*&?[a-z_]\w{0,60}\s*\)|\.find_by_id\s*\(|\.get_result\s*\(|\bdiesel::(?:delete|update)\s*\(/;

const MONEY = /\bstripe::|\bPaymentIntent\b|\bCheckoutSession\b|\bCreateCheckoutSession\b|\bCharge::create\b|\bRefund::create\b|\bCreateRefund\b|\bSubscription::(?:create|update|cancel)\b|\bpaddle\b/i;
const CREDITS = /\bcredits?\b|\bcredit_balance\b|\bbalance\b|\bquota\b|\bremaining_credits\b/i;
const AI = /\.chat\s*\(\s*\)\s*\.create\s*\(|\bCreateChatCompletionRequest\w{0,20}\b|\.completions\s*\(\s*\)\s*\.create\s*\(|\.messages\s*\(\s*\)\s*\.create\s*\(|api\.openai\.com|api\.anthropic\.com|\bChatCompletionRequest\b|\bMessagesRequest\b/;
const AI_IMPORT = /^(?:async_openai|openai_api_rs|anthropic|anthropic_sdk)(?:::|$)/;
const PERSONAL = /\b(?:email|emails|phone|phone_number|address|date_of_birth|dob|ssn|birthday|full_name|first_name|last_name|profile)\b/;
const PERSONAL_SEGMENT = /^(?:users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\bquery_as!?\s*(?:::\s*<\s*_\s*,\s*|\(\s*)(?:User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)\b/;
const CREDS = /\b(?:password|password_hash|hashed_password|hash_password|verify_password|bcrypt|argon2|Argon2|api_key|api_keys|client_secret|reset_token|refresh_token|private_key)\b/;
const UPLOAD = /\bMultipart\b|\.next_field\s*\(|\bput_object\s*\(|\bTempFile\b|\bMultipartForm\b/;
const VALIDATES = /\.validate\s*\(|\bValid(?:ated)?(?:Json|Form|Query)?\s*[<(]|\bGarde\b/;
export const RS_RATE = /\b(?:GovernorLayer|GovernorConfig\w{0,20}|Governor|RateLimitLayer|RateLimiter|RateLimit|rate_limit\w{0,20})\b/;
const IDEMP = /idempotency|\bON CONFLICT\b|\bon_conflict\s*\(|\bFOR UPDATE\b|\bprocessed_events?\b|\balready_processed\b|\bis_duplicate\b/i;

/** what depends only on the handler body (and its file's imports), computed once per handler: up to 1,000 routes may
 *  point at one handler, and every regex below scans the whole body. Keyed by the body string (the pack hands the same
 *  string object for one handler, so the lookup is a pointer compare). */
interface BodyFacts { code: string; imps: string; body: ReturnType<typeof bodyChecks>; sig: boolean; authish: boolean; money: boolean; credits: boolean;
  ai: boolean; db: boolean; personal: boolean; creds: boolean; upload: boolean; validates: boolean; rate: boolean; idemp: boolean; ownerMention: boolean;
  owner: Map<string, boolean> }
const AUTHISH_BODY_G = new RegExp(AUTHISH_BODY.source, "g");
const AUTHISH_NOT_ROLE = /auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|guard|Guard|protect|Protect|admin|Admin|jwt|Jwt|JWT|claims|Claims|identity|Identity|headers|HeaderMap|cookie|Cookie/;
/** May the body hold a sign-in check? Not because of the handler's own name (`async fn verify_webhook(`), and a word
 *  that says only "role" (a `role` field, a `RoleForm` struct) counts only when it is compared or called. One pass. */
function rsAuthish(masked: string): boolean {
  const own = /\bfn\s+(\w+)/.exec(masked);
  const ownAt = own ? own.index + own[0].length - own[1].length : -1;
  for (const m of masked.matchAll(AUTHISH_BODY_G)) {
    const at = m.index!, t = m[0];
    if (at === ownAt && t === own![1]) continue;
    if (AUTHISH_NOT_ROLE.test(t)) return true;
    if (/^\s*(?:==|!=|\(|\.\s*(?:eq|contains|matches|starts_with)\b)/.test(masked.slice(at + t.length, at + t.length + 40))) return true;
    if (/(?:==|!=)\s*$/.test(masked.slice(Math.max(0, at - 8), at))) return true;
  }
  return false;
}

const BODY_MEMO = new Map<string, BodyFacts>();
function bodyFacts(masked: string, code: string, imports: string[]): BodyFacts {
  const imps = imports.join("\n");
  const hit = BODY_MEMO.get(masked);
  if (hit && hit.code === code && hit.imps === imps) return hit;
  if (BODY_MEMO.size > 4096) BODY_MEMO.clear();
  const b: BodyFacts = {
    code, imps, body: bodyChecks(masked, code), sig: SIG.test(masked), authish: rsAuthish(masked), money: MONEY.test(masked),
    credits: CREDITS.test(masked), ai: AI.test(code) || (imports.some((x) => AI_IMPORT.test(x)) && /\b(?:openai|anthropic|client|model|generate\w{0,20}|chat)\b/i.test(masked)),
    db: DB_BY_ID.test(masked), personal: PERSONAL.test(masked) || PERSONAL_MODEL.test(masked), creds: CREDS.test(masked), upload: UPLOAD.test(masked),
    validates: VALIDATES.test(masked), rate: RS_RATE.test(masked), idemp: IDEMP.test(code), ownerMention: OWNER_MENTION.test(code), owner: new Map(),
  };
  BODY_MEMO.set(masked, b);
  return b;
}

export function rsHandlerFacts(h: RsHandler, sig: RsSignals): HandlerFacts {
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const kinds = new Set(h.wraps.map((w) => w.kind));
  const B = bodyFacts(h.masked, h.code, h.imports);
  const body = B.body;
  let guard: AuthKind = "unknown";
  if (B.sig) guard = "signature";
  else if (kinds.has("admin") || body === "admin") guard = "admin";
  else if (kinds.has("api_key") || body === "api_key") guard = "api_key";
  else if (kinds.has("session") || body === "session") guard = "session";
  else if (h.bodyKnown && !kinds.has("maybe") && !B.authish) guard = "none";

  const t = new Set<Touch>();
  if (B.money || tags.has("billing")) t.add("money");
  if (B.credits) t.add("credits");
  if (B.ai) t.add("ai_call");
  const db = B.db;
  const personalPath = h.segments.some((seg) => !/^[:{*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (B.personal || (db && personalPath)) t.add("personal_data");
  if (B.creds) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (B.upload || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  let ownerCheck: Tri = "unknown";
  const idKey = [...h.ids].sort().join(",");
  let owned = B.owner.get(idKey);
  if (owned === undefined) { owned = ownerScoped(h.masked, h.code, h.ids); B.owner.set(idKey, owned); }
  if (owned) ownerCheck = "yes";
  else if (B.ownerMention) ownerCheck = "unknown";
  else if (h.bodyKnown && h.pathParam && db && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  if (B.validates || h.body === "yes") validatesInput = "yes";
  else if (h.bodyKnown && h.body === "no") validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (h.wraps.some((w) => w.rate) || B.rate) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (B.idemp) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

/** An owner key compared to / filtered by a signed-in identity. Names are captured by fixed regexes and looked up in
 *  `ids` (never a RegExp built from repo text). SQL in a string counts when a bind / argument passes an identity's id. */
export function ownerScoped(masked: string, code: string, ids: ReadonlySet<string>): boolean {
  if (!ids.size) return false;
  for (const re of [OWNER_CMP, OWNER_CMP_REV, OWNER_EQ]) for (const m of masked.matchAll(re)) if (ids.has(m[1])) return true;
  if (SQL_OWNER.test(code)) for (const m of masked.matchAll(BIND_ID)) if (ids.has(m[1])) return true;
  return false;
}

/** a call or comparison that VERIFIES a credential (not just reads it). */
const VERIFY = /\b(?:decode\w{0,20}|verify\w{0,30}|validate\w{0,30}|valid\w{0,20}|is_valid\w{0,20}|authenticate\w{0,20}|authorize\w{0,20}|check\w{0,30}|introspect\w{0,20}|lookup\w{0,20}|find\w{0,30}|get_user\w{0,20}|load_user\w{0,20}|fetch\w{0,20}|ct_eq|constant_time_eq|compare\w{0,20})\s*(?:::\s*<[^<>]{0,100}>\s*)?\(|==|!=|\.eq\s*\(/;
const PRESENCE = /\.(?:is_none|is_empty|is_err)\s*\(\s*\)/;
/** `if let Some(..) = … { … }` / `if let Ok(..)` blocks: a deny inside runs only when the credential IS there (bounded). */
function optionalRegions(masked: string): [number, number][] {
  const out: [number, number][] = [];
  for (const m of masked.matchAll(/\bif\s+let\s+(?:Some|Ok)\s*\(/g)) {
    let e = m.index! + m[0].length, depth = 1;
    for (; e < masked.length && e < m.index! + 600; e++) {
      const c = masked[e];
      if (c === "(" || c === "[") depth++;
      else if (c === ")" || c === "]") depth--;
      else if (c === "{" && depth <= 0) break;
    }
    if (masked[e] !== "{") continue;
    let end = e, d = 0;
    for (; end < masked.length && end < e + 2000; end++) { if (masked[end] === "{") d++; else if (masked[end] === "}" && --d === 0) break; }
    out.push([m.index!, end + 1]);
  }
  return out;
}
/** merge into disjoint, sorted intervals; then a moving pointer answers "inside?" for increasing positions in O(1). */
function regionCursor(rs: [number, number][]): (k: number) => boolean {
  const m: [number, number][] = [];
  for (const r of [...rs].sort((a, b) => a[0] - b[0])) { const l = m[m.length - 1]; if (l && r[0] <= l[1]) l[1] = Math.max(l[1], r[1]); else m.push([r[0], r[1]]); }
  let i = 0;
  return (k) => { while (i < m.length && m[i][1] <= k) i++; return i < m.length && m[i][0] <= k; };
}
function strip(masked: string, rs: [number, number][]): string {
  if (!rs.length) return masked;
  const a = masked.split("");
  for (const [s, e] of rs) for (let k = s; k < e && k < a.length; k++) if (a[k] !== "\n") a[k] = " ";
  return a.join("");
}

/** The signature is not looked at: nothing in this text proves who sent the token. */
const UNSIGNED = /\binsecure_disable_signature_validation\s*\(|\b(?:dangerous_)?insecure_decode\w*\b|\bdecode_unverified\b|\bdangerous_unsafe_decode\b/;
/** the end of the block that opens at or after `from`, and whether what is in it refuses or leaves. */
function block(masked: string, from: number): { end: number; refuses: boolean; text: string } {
  const s = masked.indexOf("{", from);
  let e = s, d = 0;
  for (; s >= 0 && e < masked.length && e < s + 4_000; e++) { if (masked[e] === "{") d++; else if (masked[e] === "}" && --d === 0) break; }
  const text = s < 0 || masked[e] !== "}" ? "" : masked.slice(s, e + 1);
  return { end: e, text, refuses: /\breturn\b|\bErr\s*\((?![^()]*\)\s*=>)|\bpanic!/.test(text) || DENY.test(text) };
}
/** the `else` behind the block that closes at `b`: does it refuse or leave? */
function elseRefuses(masked: string, b: number): boolean { return /^\}\s*else\s*\{/.test(masked.slice(b, b + 40)) && block(masked, b + 1).refuses; }
/** `match result { Ok(..) => .., Err(..) => .. }`: does the failing arm (or `_`) refuse or leave? */
function matchRefuses(masked: string, from: number): boolean {
  const { text } = block(masked, from), at = /(?:\bErr\s*\([^()]*\)|[,{}]\s*_)\s*(?:if\b[^=]{0,200})?=>/.exec(text);
  if (!at) return false;
  const arm = text.slice(at.index + at[0].length), next = /\b(?:Ok|Err)\s*\([^()]*\)\s*=>/.exec(arm);
  const own = next ? arm.slice(0, next.index) : arm;
  return /\breturn\b|\bErr\s*\(|\bpanic!/.test(own) || DENY.test(own);
}
/** `checked?` or `checked.map_err(|e| ..)?`. Walked once from the name on, each bracket counted: one pattern for the whole chain takes exponential time on a hostile file. */
function asksWithMark(text: string, n: string): boolean {
  let left = 20_000;
  for (const m of text.matchAll(new RegExp(`(?<![\\w.!])${n}\\b`, "g"))) {
    let i = m.index! + m[0].length;
    for (; left > 0; left--) {
      while (/\s/.test(text[i] ?? "")) { i++; left--; }
      if (text[i] === "?") return true;
      const call = /^\.\s{0,20}\w{1,80}\s{0,20}\(/.exec(text.slice(i, i + 130));
      if (!call) break;
      i += call[0].length;
      for (let d = 1; d > 0 && i < text.length && left > 0; i++, left--) { const c = text[i]; if (c === "(") d++; else if (c === ")") d--; else if (c === ";") { left--; break; } }
      if (text[i - 1] !== ")") break;
    }
    if (left <= 0) return false;   // too much to read: not asked, so the check is not believed
  }
  return false;
}
/** `let checked = decode(..);`: is there no place behind it where a failure of it refuses or leaves? Looking is not enough. */
function unasked(lead: string, rest: string, after: string): boolean {
  const n = /^let\s+(?:mut\s+)?(\w+)\s*(?::[^=]{0,200})?=(?:[^=]|$)/.exec(lead)?.[1];
  if (!n || /\?\s*$|\?\s*\.|\b(?:unwrap|expect)\s*\(/.test(rest)) return false;
  if (new RegExp(`\\breturn\\s+${n}\\b|\\b${n}\\s*\\.\\s*(?:unwrap|expect)\\s*\\(`).test(after) || asksWithMark(after, n)) return false;
  let looks = 0;
  for (const x of after.matchAll(new RegExp(`\\b(if|match)\\b([^{};]{0,300}(?<![\\w.])${n}\\b[^{};]{0,300})\\{`, "g"))) {
    if (++looks > 20) return true;
    const open = x.index! + x[0].length - 1;
    if (x[1] === "match") { if (matchRefuses(after, open)) return false; continue; }
    const good = /\bis_ok\s*\(|\blet\s+Ok\b|^\s*\w+\s*$/.test(x[2]!) !== /!\s*\w+(?:\.is_ok\s*\(\s*\))?\s*$/.test(x[2]!), b = block(after, open);
    if (good ? elseRefuses(after, b.end) || /\breturn\b|\bnext\b/.test(b.text) : b.refuses) return false;
  }
  return true;
}
/** verifying calls whose failure is lost: `let _ = decode(..);`, `.unwrap_or_default()`, `decode(..).ok();`, and an
 *  `if let Ok(..) = decode(..) { .. }` without an `else` that refuses or returns, and a result that gets a name and is never asked. */
function lostChecks(masked: string): [number, number][] {
  const out: [number, number][] = [];
  for (const m of masked.matchAll(/\b(?:decode|verify\w{0,30}|validate\w{0,30})\s*(?:::\s*<[^<>]{0,100}>\s*)?\(/g)) {
    let s = m.index!, e = s + m[0].length, d = 1;
    while (s > 0 && m.index! - s < 200 && !/[;{}]/.test(masked[s - 1]!)) s--;
    for (; e < masked.length && e < m.index! + 2_000; e++) { const c = masked[e]!; if (c === "(" || c === "[") d++; else if (c === ")" || c === "]") d--; else if (d <= 0 && (c === ";" || c === "{" || c === "}")) break; }
    const lead = masked.slice(s, m.index!).trim(), rest = masked.slice(m.index!, e);
    if (/^if\s+let\s+Ok\s*\(/.test(lead)) {
      let b = e, k = 0;
      for (; b < masked.length && b < e + 4_000; b++) { if (masked[b] === "{") k++; else if (masked[b] === "}" && --k === 0) break; }
      if (!/\breturn\b|\bnext\b|\?\s*;/.test(masked.slice(e, b)) && !elseRefuses(masked, b)) out.push([s, e]);
    } else if (masked[e] === "{" && /(?:^|=\s*)match$/.test(lead)) { if (!matchRefuses(masked, e)) out.push([s, e]);
    } else if (masked[e] === ";" && (/^let\s+_\s*=/.test(lead) || /\.\s*unwrap_or(?:_default|_else)?\s*\(/.test(rest) || (/^(?:[\w:]*::)?$/.test(lead) && !/\?\s*$|\bunwrap\s*\(|\bexpect\s*\(/.test(rest)) || unasked(lead, rest, masked.slice(e, e + 20_000)))) out.push([s, e]);
  }
  return out;
}

/** A sign-in check in the handler body: an `if` whose condition reads credentials and whose block denies, an
 *  `.ok_or(UNAUTHORIZED)?`, or a decode / verify call. Admin when the condition checks an admin role. A deny that runs only
 *  when the credential is present (inside `if let Some(..)`), or a presence-only test (`is_none()` / `is_empty()` with
 *  nothing verified anywhere) is not a check. */
export function bodyChecks(masked: string, code: string): "admin" | "api_key" | "session" | null {
  let out: "admin" | "api_key" | "session" | null = null;
  const rank = { session: 1, api_key: 2, admin: 3 } as const;
  const put = (k: "admin" | "api_key" | "session") => { if (!out || rank[k] > rank[out]) out = k; };
  if (UNSIGNED.test(masked)) return null;
  const lost = lostChecks(masked);
  if (lost.length) { code = strip(code, lost); masked = strip(masked, lost); }
  const opt = optionalRegions(masked);
  const inOpt = regionCursor(opt);
  const verifies = VERIFY.test(masked);
  for (const m of masked.matchAll(/\bif\b/g)) {
    if (inOpt(m.index!) || /^if\s+let\s+(?:Some|Ok)\b/.test(masked.slice(m.index!, m.index! + 40))) continue;
    const s = m.index! + 2;
    let e = s, depth = 0;
    for (; e < masked.length && e < s + 400; e++) {
      const c = masked[e];
      if (c === "(" || c === "[") depth++;
      else if (c === ")" || c === "]") depth--;
      else if (c === "{" && depth <= 0) break;
    }
    if (masked[e] !== "{") continue;
    let end = e, d = 0;
    for (; end < masked.length && end < e + 800; end++) { if (masked[end] === "{") d++; else if (masked[end] === "}" && --d === 0) break; }
    if (!DENY.test(masked.slice(e, end + 1))) continue;
    const condC = code.slice(s, e);
    if (PRESENCE.test(masked.slice(s, e)) && !VERIFY.test(masked.slice(s, e)) && !verifies) continue;
    if (ADMIN_CODE.test(condC)) put("admin");
    else if (APIKEY_CODE.test(condC)) put("api_key");
    else if (SESSION_CODE.test(condC)) put("session");
  }
  const outside = strip(masked, opt);
  if (OK_OR_DENY.test(outside) || (SESSION_CALL.test(masked) && DENY.test(outside))) put("session");
  return out;
}

/** What an extractor / middleware / validator body proves: reads credentials and rejects = a guard (admin when it checks
 *  an admin role); reads nothing auth-like and never rejects = clear; anything else = maybe. A body that branches on the
 *  request path or method guards only some routes: maybe. */
export function classifyGuardBody(masked: string, code: string): WrapKind {
  const authish = /\b(?:Authorization|AUTHORIZATION|authorization|bearer|Bearer|cookie\w{0,20}|Cookie\w{0,20}|jwt|Jwt|JWT|session|Session|token|Token|Identity|claims|Claims|api_key|ApiKey|x-api-key)\b/.test(code);
  const rejects = DENY.test(masked);
  const mayReject = rejects || /\bErr\s*\(/.test(masked);
  if (/\.uri\s*\(\s*\)|\.path\s*\(\s*\)|\.method\s*\(\s*\)|\bmatch_info\s*\(/.test(masked)) return authish || mayReject ? "maybe" : "clear";
  if (authish && rejects) {
    if (UNSIGNED.test(masked)) return "maybe";
    masked = strip(masked, lostChecks(masked));
    // optional auth: every deny sits inside `if let Some(..)` / `if let Ok(..)` on the credential (a request without it passes)
    if (!DENY.test(strip(masked, optionalRegions(masked)))) return "maybe";
    // presence only: the denies test is_none() / is_empty() and nothing anywhere verifies, decodes or compares
    if (!VERIFY.test(masked) && !OK_OR_DENY.test(masked) && PRESENCE.test(masked)) return "maybe";
    if (ADMIN_CODE.test(code)) return "admin";
    if (/"x-api-key"|\bapi_key\b|\bAPI_KEY\b/i.test(code) && !/\bdecode\b|\bjwt\b|\bsession\b/i.test(code)) return "api_key";
    return "session";
  }
  if (!authish && !mayReject) return "clear";
  return "maybe";
}
