/**
 * Per-route facts for PHP handlers (Laravel, Symfony): the same enums as the JS and Python extractors, with PHP
 * patterns. The default is "unknown"; "none" / "no" is said only when the pattern is unambiguous, because the brain's
 * rules are judged at 0 false positives.
 *
 * Inputs are comment-free code (strings kept) and the same text with strings blanked (masked). Every regex here is
 * linear on hostile input: no nested or overlapping quantifiers, bounded repeats. Nothing matched is ever copied out.
 */
import { reached } from "../../limits.ts";
import { proof, provenKind } from "../../flow.ts";
import type { Method, Segment, Touch, Tri, AuthKind } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";
import { closeTable } from "../python/source.ts";
import { closeOf } from "./source.ts";

/** What a middleware, attribute or access rule says about a route. "maybe" blocks a "none" and never gives a guard;
 *  "clear" says nothing about sign-in (web, api, guest, PUBLIC_ACCESS). */
export type GuardKind = "session" | "admin" | "api_key" | "signature" | "clear" | "maybe";

export interface PhpHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** route parameter names (local only). */
  params: string[];
  /** handler signature + body. Empty when the body is not in the repo. */
  code: string;
  masked: string;
  /** guards from route / group / controller middleware, attributes and access rules. */
  kinds: GuardKind[];
  /** something may guard it that cannot be read (conditional or unparsed middleware): blocks a "none". */
  weak: boolean;
  /** a throttle middleware applies (route, group or controller). */
  rate: boolean;
  /** the group's rate limit cannot be read (Laravel 11 keeps the api group in the framework): never a "no". */
  rateUnknown: boolean;
  /** a policy / voter / `can` middleware may scope the data: the owner check is never "no". */
  policy: boolean;
  /** masked + code text of a FormRequest `authorize()` the handler takes (may hold the owner check). */
  ownerExtra: string;
  /** a route parameter is bound to a model by the framework (Laravel implicit binding, Doctrine entity argument). */
  bound: boolean;
  /** a FormRequest / #[MapRequestPayload] parameter validates the input. */
  validated: boolean;
  /** extra signed-in identity variables (`#[CurrentUser] User $user`, `$user = $request->user()`). */
  identities: string[];
  /** use-imports of the handler's file (fully qualified). */
  imports: string[];
  bodyKnown: boolean;
  /** body-only results, worked out once per handler (many routes may share one handler). */
  scan?: BodyScan;
  /** ownerScoped(code + ownerExtra, identities), worked out once per handler. */
  ownerYes?: boolean;
  /** a route parameter is read in the body. */
  paramRead?: boolean;
}

export interface PhpSignals { globalWeak: boolean; rateLimitAnywhere: boolean }

// guards (masked unless noted)
/** calls that throw on a bad signature: a guard wherever they run. */
const SIG = /\bconstructEvent\s*\(|\bverify(?:Signature|Webhook\w{0,40}|Header)\s*\(|\bSignatureVerifier\b|\bWebhookSignature\b/;
/** calls that only return a bool: a guard only when their result gates a deny (phpCheck). */
const SIG_COND = /\bhash_equals\s*\(|\bhasValidSignature\s*\(/;
const ADMIN_ATTR = /->(?:is_admin|is_superuser|is_super_admin)\b|->(?:isAdmin|isSuperAdmin|hasRole|hasAnyRole)\s*\(/;
/** code text: an admin role compared, or a privileged check by name. */
const ADMIN_CODE = /\bROLE_(?:SUPER_)?ADMIN\b|->role\s*[!=]==?\s*(['"])(?:admin|owner|superadmin)\1|\b(?:allows|denies|isGranted|can|hasRole|hasAnyRole|check)\s*\(\s*['"][\w.:-]{0,60}admin/i;
/** code text: a call that throws when the admin check fails. */
const ADMIN_DIRECT = /\b(?:authorize|denyAccessUnlessGranted)\s*\(\s*['"](?:ROLE_(?:SUPER_)?ADMIN|[\w.:-]{0,60}admin)/i;
const SESSION_DIRECT = /\bdenyAccessUnlessGranted\s*\(\s*['"](?:IS_AUTHENTICATED\w{0,30}|ROLE_\w{1,60})['"]/;
const SESSION_COND = /\bAuth::(?:check|guest|user|id)\s*\(|\bauth\s*\(\s*\)\s*->\s*(?:check|guest|user|id)\s*\(|->user\s*\(\s*\)|->getUser\s*\(\s*\)/;
const APIKEY_COND = /(['"])(?:x-api-key|HTTP_X_API_KEY|api_key|apikey|api-key)\1/i;
const DENY = /\babort\s*\(|\bthrow\b|\bredirect\s*\(|->redirectToRoute\s*\(|\bHTTP_(?:FORBIDDEN|UNAUTHORIZED)\b|\b40[13]\b|\bAccessDenied|\bcreateAccessDeniedException\b|\bUnauthorized|\bAuthorizationException\b|\bAuthenticationException\b/;
/** anything that MAY be a sign-in check: blocks a "none" (substring tests only: linear). */
const AUTHISH = /\bauth\s*\(|\bAuth::|->user\s*\(|\bgetUser\s*\(|\bauthorize|\bGate::|->can(?:not)?\s*\(|isGranted|IsGranted|denyAccess|[Tt]oken|[Ss]ession|[Pp]ermission|[Aa]dmin|[Ll]ogin|[Gg]uard|[Pp]rotect|[Vv]erify|[Jj]wt|JWT|[Aa]pi_?[Kk]ey|bearer|Bearer|->headers\b|->header\s*\(|\bPHP_AUTH|\$_SERVER\b|\$_SESSION\b|CurrentUser/;

// owner (code text: the owner key is usually a string, `where('user_id', ...)`)
const OWNER_KEY = "(?:user|owner|author|created_by|account|tenant|org|organization|workspace|team)(?:_id)?";
const SIGNED_IN = [
  "\\$request->user\\(\\)", "\\$this->user\\(\\)", "auth\\(\\)->user\\(\\)", "Auth::user\\(\\)", "auth\\(\\)->id\\(\\)",
  "Auth::id\\(\\)", "\\$this->getUser\\(\\)", "\\$request->user\\(\\)",
];
const OWNER_MENTION = /\b(?:user_id|owner_id|author_id|created_by|account_id|tenant_id|team_id|org_id|organization_id|workspace_id)\b|->user\s*\(|\bAuth::(?:user|id)\b|\bauth\s*\(\s*\)\s*->\s*(?:user|id)\b|\bgetUser\s*\(|->get(?:Owner|Author)\s*\(/;
const POLICY = /\bauthorize\w{0,20}\s*\(|\bGate::|->can(?:not)?\s*\(|\bdenyAccessUnlessGranted\s*\(|\bisGranted\s*\(/;
const DB_BY_ID = /::(?:find|findOrFail|findMany|firstWhere|where|whereKey|destroy)\s*\(|->(?:find|findOrFail|findOneBy|findBy|firstWhere|whereKey)\s*\(|\bDB::(?:table|select|update|delete|statement)\s*\(|->getRepository\s*\(|->createQueryBuilder\s*\(|->prepare\s*\(|->(?:fetchAssociative|fetchAllAssociative|fetchNumeric|fetchOne|executeQuery)\s*\(/;

// touches
const MONEY = /\bStripe\\|\bStripeClient\b|\bPaymentIntent\b|->(?:charges|refunds|paymentIntents|checkout|subscriptions|invoices)\s*->|\bCashier\b|->(?:charge|refund|newSubscription|checkout|invoiceFor)\s*\(|\bpaddle\b/i;
const CREDITS = /\bcredits?\b|\bcredit_balance\b|\bbalance\b|\bquota\b|\bremaining_credits\b|\btokens_remaining\b/i;
const AI = /\bOpenAI::|\bAnthropic::|\bOpenAI\\|\bAnthropic\\|->(?:chat|messages|completions|responses)\s*\(\s*\)\s*->\s*create\s*\(/;
const AI_URL = /api\.openai\.com|api\.anthropic\.com/;
const AI_IMPORT = /^(?:OpenAI|Anthropic)(?:\\|$)/;
const PERSONAL = /\b(?:email|emails|phone|phone_number|address|date_of_birth|dob|ssn|birthday|full_name|first_name|last_name|profile)\b/;
const PERSONAL_KEY = /(['"])(?:email|phone|phone_number|address|date_of_birth|dob|ssn|birthday|full_name|first_name|last_name)\1/;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\b(?:User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)::|\bgetRepository\s*\(\s*(?:User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee)::class/;
const CREDS = /\b(?:password|password_hash|password_verify|bcrypt|argon2|api_key|apiKey|secret|client_secret|reset_token|refresh_token|private_key|hashPassword|plainPassword)\b|\bHash::(?:make|check)\b|\bUserPasswordHasher/;
const CREDS_KEY = /(['"])(?:password|api_key|secret|client_secret|private_key)\1/;
const UPLOAD = /->file\s*\(|->hasFile\s*\(|\bUploadedFile\b|\$_FILES\b|->files->|->storeAs?\s*\(|\bStorage::put/;

const VALIDATES = /->validate\s*\(|\bValidator::make\s*\(|->validated\s*\(|->safe\s*\(|->isValid\s*\(|\bMapRequestPayload\b|\bMapQueryString\b/;
const READS_INPUT = /\$request->(?:all|input|post|get|query|json|only|except|collect|string|integer|boolean|float|date|getContent|toArray|getPayload)\s*\(|\$request->(?:request|query|files)\s*->|\$_(?:POST|GET|REQUEST)\b/;
const RATE = /\bRateLimiter::(?:attempt|hit|tooManyAttempts)\s*\(|\bRateLimiterFactory\b|->consume\s*\(/;
const IDEMP = /idempotency|firstOrCreate\s*\(|updateOrCreate\s*\(|->upsert\s*\(|lockForUpdate\s*\(|insertOrIgnore\s*\(|ON CONFLICT|processed_events?|alreadyProcessed|isDuplicate|dedupe/i;

/** any rate limiter anywhere (code text of PHP files and route / security YAML). */
export const PHP_RATE_ANYWHERE = /throttle|\bRateLimiter\b|\brate_limiter\b|\blogin_throttling\b|\bRateLimiterFactory\b/;

type Bt = { closeAt: ReturnType<typeof closeTable> };
const COND_MAX = 2000;

/** end of the first argument of the call whose `(` is at `open` (nested brackets jumped through the table). */
function firstArgEnd(m: string, t: Bt, open: number, close: number): number {
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "[" || c === "{") { const e = closeOf(t, k); if (e < 0) return close - 1; k = e - 1; }
    else if (c === ",") return k;
  }
  return close - 1;
}

/** split [s, e) of masked text at top-level `||` / `or` (kind "or") or `&&` / `and` (kind "and"); `mixed` when the other
 *  kind (or `xor`) also appears at top level. Linear: nested brackets are jumped. */
function splitTop(m: string, t: Bt, s: number, e: number, kind: "or" | "and"): { parts: [number, number][]; mixed: boolean } {
  const parts: [number, number][] = [];
  let start = s, mixed = false;
  for (let k = s; k < e; k++) {
    const c = m[k];
    if (c === "(" || c === "[" || c === "{") { const x = closeOf(t, k); if (x < 0 || x > e) return { parts: [], mixed: true }; k = x - 1; continue; }
    const two = m.slice(k, k + 2);
    const word = /^(or|and|xor)\b/i.exec(m.slice(k, k + 4));
    const wordOk = word && (k === 0 || !/[\w$]/.test(m[k - 1]));
    const isOr = two === "||" || (wordOk && word![1].toLowerCase() === "or");
    const isAnd = two === "&&" || (wordOk && word![1].toLowerCase() === "and");
    if (wordOk && word![1].toLowerCase() === "xor") mixed = true;
    if ((kind === "or" && isOr) || (kind === "and" && isAnd)) { parts.push([start, k]); k += (two === "||" || two === "&&") ? 1 : word![1].length - 1; start = k + 1; }
    else if (isOr || isAnd) mixed = true;
  }
  parts.push([start, e]);
  return { parts, mixed };
}

/** "neg" when the operand reads "not X" (`!x`, `x === null`, `x !== y`, `empty(x)`, `guest()`), "pos" for plain "X". */
function polarity(d: string): "neg" | "pos" {
  let t = d.trim();
  let neg = false;
  for (let guard = 0; guard < 8; guard++) {
    if (t[0] === "!" && t[1] !== "=") { neg = !neg; t = t.slice(1).trim(); continue; }
    if (t[0] === "(" && t.endsWith(")")) {
      let dep = 0, wraps = true;
      for (let k = 0; k < t.length - 1; k++) { if (t[k] === "(") dep++; else if (t[k] === ")") dep--; if (dep === 0) { wraps = false; break; } }
      if (wraps) { t = t.slice(1, -1).trim(); continue; }
    }
    break;
  }
  if (/\bnull\b/i.test(t)) {
    if (/!==?\s*null\b|\bnull\s*!==?/i.test(t)) { /* "is set": positive */ }
    else if (/===?\s*null\b|\bnull\s*===?/i.test(t)) neg = !neg;
  } else if (/!==?|<>/.test(t)) neg = !neg;
  if (/^(?:is_null|empty)\s*\(/.test(t)) neg = !neg;
  if (/\bguest\s*\(/.test(t)) neg = !neg;
  return neg ? "neg" : "pos";
}

/** the branch an `if (...)` runs: `{ ... }`, or one statement up to `;` (capped), or `: ... endif` (capped). */
function branchOf(m: string, t: Bt, close: number): string {
  let k = close;
  while (k < m.length && /\s/.test(m[k])) k++;
  if (m[k] === "{") { const e = closeOf(t, k); return e > 0 ? m.slice(k, e) : ""; }
  if (m[k] === ":") { const e = m.indexOf("endif", k); return m.slice(k, e < 0 ? Math.min(m.length, k + 300) : Math.min(e, k + 2000)); }
  const semi = m.indexOf(";", k);
  return m.slice(k, semi < 0 ? Math.min(m.length, k + 300) : Math.min(semi + 1, k + 2000));
}

/**
 * A real check, with its polarity:
 *   • `if` / `elseif` / `abort_if` / `throw_if` deny when the condition is TRUE, so it must read "not signed in / not
 *     admin / key does not match" (`!Auth::check()`, `=== null`, `Auth::guest()`, `!==`); a top-level `&&` is no guard;
 *   • `abort_unless` / `throw_unless` deny when it is FALSE, so it must read "signed in / admin / key matches"; a
 *     top-level `||` is no guard;
 *   • an `if` must deny (abort, throw, redirect, 401 / 403) inside its own branch, not just somewhere after it.
 * `if ($this->getUser()) { redirect }` (a guest-only page: the maker-bundle login) is therefore never a guard.
 */
export function phpCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  const t: Bt = { closeAt: closeTable(masked) };
  for (const m of masked.matchAll(/\b(if|elseif|abort_if|abort_unless|throw_if|throw_unless)\s*\(/g)) {
    const open = m.index! + m[0].length - 1;
    const close = closeOf(t, open);
    if (close < 0 || close - open > COND_MAX) { if (close >= 0) reached(); continue; }
    const isIf = m[1] === "if" || m[1] === "elseif";
    const ce = isIf ? close - 1 : firstArgEnd(masked, t, open, close);
    if (!hit(masked.slice(open, ce), code.slice(open, ce))) continue;
    const unless = m[1].endsWith("unless");
    const { parts, mixed } = splitTop(masked, t, open + 1, ce, unless ? "and" : "or");
    if (mixed) continue;
    const ok = parts.some(([a, b]) => hit(masked.slice(a, b), code.slice(a, b)) && polarity(masked.slice(a, b)) === (unless ? "pos" : "neg"));
    if (!ok) continue;
    if (!isIf) return true;
    if (DENY.test(branchOf(masked, t, close))) return true;
  }
  return false;
}

/** Everything that depends on the handler body alone (memoised per handler by the caller). */
export interface BodyScan {
  signature: boolean; admin: boolean; apiKey: boolean; session: boolean; authish: boolean;
  money: boolean; credits: boolean; ai: boolean; aiWords: boolean; dbById: boolean; personal: boolean; creds: boolean;
  upload: boolean; policy: boolean; ownerMention: boolean; validates: boolean; readsInput: boolean; rate: boolean; idemp: boolean;
}
export function scanBody(code: string, masked: string): BodyScan {
  return {
    signature: SIG.test(masked) || phpCheck(masked, code, (m) => SIG_COND.test(m)),
    admin: ADMIN_DIRECT.test(code) || phpCheck(masked, code, (m, c) => ADMIN_ATTR.test(m) || ADMIN_CODE.test(c)),
    apiKey: phpCheck(masked, code, (m, c) => APIKEY_COND.test(c) || /\bapi_?key\b/i.test(m)),
    session: SESSION_DIRECT.test(code) || phpCheck(masked, code, (m) => SESSION_COND.test(m)),
    authish: AUTHISH.test(masked),
    money: MONEY.test(masked), credits: CREDITS.test(masked),
    ai: AI.test(masked) || AI_URL.test(code),
    aiWords: /\b(?:client|chat|messages|completions|generate\w{0,20}|stream\w{0,20})\b/i.test(masked),
    dbById: DB_BY_ID.test(masked),
    personal: PERSONAL.test(masked) || PERSONAL_KEY.test(code) || PERSONAL_MODEL.test(masked),
    creds: CREDS.test(masked) || CREDS_KEY.test(code),
    upload: UPLOAD.test(masked),
    policy: POLICY.test(masked),
    ownerMention: OWNER_MENTION.test(code),
    validates: VALIDATES.test(masked), readsInput: READS_INPUT.test(masked), rate: RATE.test(masked), idemp: IDEMP.test(code),
  };
}

export function phpHandlerFacts(h: PhpHandler, sig: PhpSignals): HandlerFacts {
  const k = new Set(h.kinds);
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const b = h.scan ?? scanBody(h.code, h.masked);

  let guard: AuthKind = "unknown";
  const inside = b.signature || b.admin || b.apiKey || b.session;
  const proven = inside ? proof(h.code, h.masked, "php") : null;
  const held = proven === null ? null : provenKind(proven, b.signature ? "signature" : b.admin ? "admin" : b.apiKey ? "api_key" : "session");
  if (k.has("signature") || held === "signature") guard = "signature";
  else if (k.has("admin") || held === "admin") guard = "admin";
  else if (k.has("api_key") || held === "api_key") guard = "api_key";
  else if (k.has("session") || held === "session") guard = "session";
  else if (h.bodyKnown && !inside && !k.has("maybe") && !h.weak && !sig.globalWeak && !b.authish) guard = "none";

  const t = new Set<Touch>();
  if (b.money || tags.has("billing")) t.add("money");
  if (b.credits) t.add("credits");
  if (b.ai || (h.imports.some((s) => AI_IMPORT.test(s)) && b.aiWords)) t.add("ai_call");
  const dbAccess = b.dbById || h.bound;
  const personalPath = h.segments.some((seg) => !/^[:{]/.test(seg) && seg.toLowerCase().split(/[-_.~]/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (b.personal || (dbAccess && personalPath)) t.add("personal_data");
  if (b.creds) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (b.upload || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  let ownerCheck: Tri = "unknown";
  const ownerYes = h.ownerYes ?? ownerScoped(h.code + "\n" + h.ownerExtra, h.identities);
  const paramRead = h.paramRead ?? h.params.some((p) => new RegExp(`\\$${p}\\b`).test(h.masked));
  if (ownerYes) ownerCheck = "yes";
  else if (h.policy || b.policy || b.ownerMention || OWNER_MENTION.test(h.ownerExtra)) ownerCheck = "unknown";
  else if (h.bodyKnown && (h.bound || (paramRead && b.dbById)) && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  if (h.validated || b.validates) validatesInput = "yes";
  else if (h.bodyKnown && b.readsInput) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (h.rate || b.rate) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere && !h.rateUnknown) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (b.idemp) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

/** An owner key compared to / filtered by a signed-in identity (code text, strings kept, comments gone). */
export function ownerScoped(code: string, extra: string[]): boolean {
  const ids = [...SIGNED_IN, ...extra.filter((v) => /^\w{1,64}$/.test(v)).map((v) => `\\$${v}(?!\\w)`)];
  const ID = `(?:${ids.join("|")})(?:->(?:id\\b|getId\\(\\)))?`;
  const re = new RegExp([
    `\\bwhere\\s*\\(\\s*['"]${OWNER_KEY}['"]\\s*,\\s*(?:['"]=['"]\\s*,\\s*)?${ID}`, // where('user_id', $request->user()->id)
    `['"]${OWNER_KEY}['"]\\s*=>\\s*${ID}`, // findOneBy(['owner' => $this->getUser()]), where(['user_id' => auth()->id()])
    `->${OWNER_KEY}\\s*[!=]==?\\s*${ID}`, // $order->user_id !== $request->user()->id
    `${ID}\\s*[!=]==?\\s*\\$\\w{1,64}->${OWNER_KEY}\\b`,
    `->get(?:Owner|User|Author|Account|Tenant|Organization|Workspace)\\(\\)\\s*[!=]==?\\s*${ID}`, // Symfony getters
    `${ID}\\s*[!=]==?\\s*\\$\\w{1,64}->get(?:Owner|User|Author|Account|Tenant|Organization|Workspace)\\(\\)`,
    `${ID}\\s*->\\s*\\w{1,64}\\s*\\(\\s*\\)\\s*->\\s*(?:find\\w{0,20}|where\\w{0,20}|first\\w{0,20}|get|paginate|latest)\\s*\\(`, // $request->user()->orders()->findOrFail($id)
  ].join("|"));
  return re.test(code);
}
