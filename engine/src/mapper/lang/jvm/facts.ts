/**
 * Per-route facts for Java / Kotlin handlers (Spring MVC / WebFlux annotations, Ktor routing): the same enums as the JS
 * extractor (../../facts.ts), with JVM patterns. The default is "unknown"; "none" / "no" is said only when the pattern
 * is unambiguous, because the brain's rules are judged at 0 false positives.
 *
 * Inputs are comment-free code (`*Code`, strings kept) and the same text with strings blanked (`*Masked`). Role names
 * inside annotations (`@PreAuthorize("hasRole('ADMIN')")`) are read from the code text, never copied out.
 */
import { reached } from "../../limits.ts";
import { proof, provenKind } from "../../flow.ts";
import type { AuthKind, Method, Segment, Touch, Tri } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";

// Every pattern below is linear: bounded repeats, no nested or overlapping quantifiers, no RegExp built from repo
// text (names that reach a RegExp pass ^\\w{1,64}$ first). Identifier-shaped tests tokenise once, then test the token.

/** What a URL rule (Spring Security `authorizeHttpRequests`) or a method annotation says about a route. "absent" = no
 *  rule applies because the app has no such layer; "unknown" = a rule may apply but could not be read. */
export type Decision = "none" | "session" | "admin" | "unknown" | "absent";

/** One annotation as parsed by the pack: its simple name and its argument text `( ... )` sliced from the code text over
 *  the bracket table span (never a regex over the body), "" when it has no arguments. */
export interface AnnoText { name: string; args: string }

/** Which method-security annotation families are enforced (Spring's defaults: `@EnableMethodSecurity` turns on
 *  pre/post only; `@EnableGlobalMethodSecurity` turns on nothing unless asked). `metaAuth` = custom annotations that
 *  are meta-annotated with a security annotation anywhere in the repo. */
export interface MethodSec { prePost: boolean; secured: boolean; jsr250: boolean; metaAuth: Set<string> }

/** The path-independent part of a handler: everything here is read once per (handler, method). */
export interface JvmHandler {
  method: Method;
  /** the handler's own annotations + signature + body. */
  code: string;
  masked: string;
  /** the signature only (parameters, return type). */
  sigCode: string;
  sigMasked: string;
  /** class annotations, Ktor `authenticate { }` / `rateLimit { }` headers: may give a positive guard. */
  wrapCode: string;
  wrapMasked: string;
  /** masked text that may only BLOCK a "none" (optional authentication, interceptors). */
  weakMasked: string;
  /** the handler's own annotations, and its class's (Spring: the handler's win). Ktor: []. */
  annos: AnnoText[];
  classAnnos: AnnoText[];
  /** a private / non-public handler: a proxy may not enforce its annotations. */
  privateFn: boolean;
  /** the file hides structure from the lexer (a Java unicode escape of a quote, newline or comment char): no guard. */
  opaque: boolean;
  /** the file is Kotlin: a statement ends with its line. */
  kotlin: boolean;
  /** a Ktor `authenticate { }` (required) encloses the route. */
  ktorAuth: boolean;
  bodyKnown: boolean;
}

/** The path-dependent part: one per emitted route. */
export interface JvmRoute {
  /** the Spring Security URL rule for this route. */
  rule: Decision;
  segments: string[];
  shape: Segment[];
  /** path parameter names (local only). */
  params: string[];
}

// Guard patterns run on MASKED text (strings and comments blanked) unless they need a string value.
const SIG = /\bWebhook\.constructEvent\s*\(|\bMessageDigest\.isEqual\s*\(|\bverify(Signature|Webhook\w*|Header)\s*\(|\bvalidateSignature\s*\(|\bsvix\b|\bWebhooks?\s*\([^)\n]{0,200}\)\s*\.verify\s*\(|\bwebhook\w*\.verify\s*\(/;
const ADMIN_NAMED = /\b(requireAdmin|assertAdmin|ensureAdmin|checkAdmin|adminOnly|AdminOnly|RequireAdmin|RequiresAdmin)\b/;
const ADMIN_ATTR = /\b(isAdmin|isSuperuser|isSuperUser|isStaff)\b/;
const ADMIN_ROLE = /\b(hasRole|hasAuthority|isUserInRole|hasAnyRole|hasAnyAuthority)\s*\([^)\n]*["'](ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)["']|\brole\w*\b[^\n;]{0,80}?(==|!=|equals\s*\()\s*["'](admin|ADMIN|owner|OWNER|superadmin|ROLE_ADMIN)["']|["'](admin|ADMIN|ROLE_ADMIN)["']\s*(==|!=|\.equals\s*\()[^\n;]{0,60}\brole/;
const ADMIN_WORD = /\b(ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)\b/;
const APIKEY_NAMED = /\b(requireApiKey|verifyApiKey|checkApiKey|validateApiKey|ApiKeyAuth\w*|apiKeyGuard|RequireApiKey)\b/;
/** a sign-in check: only on the signed-in identity (principal parameters, `call.principal` locals), never a lookup. */
const SESSION_FIXED = /\bisAuthenticated\s*\(|\bgetUserPrincipal\s*\(\s*\)\s*==\s*null|\bnull\s*==\s*\w+\.getUserPrincipal\s*\(/;
/** Ktor: `call.principal<T>() ?: return@x call.respond(HttpStatusCode.Unauthorized)` / `?: throw ...`. */
const PRINCIPAL_OR_DENY = /\bprincipal\s*<[^>\n]{1,200}>\s*\(\s*\)\s*\?:\s*(throw\b|return@?\w{0,64}[^\n]{0,200}?(Unauthorized|Forbidden|40[13]))/;
/** the branch after an if: it refuses the request. */
const DENY = /\bthrow\b|\bHttpStatus\.(FORBIDDEN|UNAUTHORIZED)\b|\bHttpStatusCode\.(Forbidden|Unauthorized)\b|\bstatus\s*\(\s*40[13]\s*\)|\bAccessDeniedException\b|\bResponseStatusException\b|\breturn\b[^\n]*\b40[13]\b|\bsendError\s*\(|\bForbidden\b|\bUnauthorized\b/;
/** a deny branch that is about sign-in (401 / 403 / access denied), never a bare `throw` (a 404 lookup is not a check). */
const DENY_AUTH = /\bHttpStatus\.(FORBIDDEN|UNAUTHORIZED)\b|\bHttpStatusCode\.(Forbidden|Unauthorized)\b|\bstatus\s*\(\s*40[13]\s*\)|\b(AccessDenied|Authentication|Unauthorized|Forbidden|BadCredentials|InsufficientAuthentication|NotAuthenticated|Unauthenticated)\w{0,40}Exception\b|\bSC_(UNAUTHORIZED|FORBIDDEN)\b|\b40[13]\b|\bUnauthorized\b|\bForbidden\b/;
/** anything that MAY be a sign-in check: blocks a "none". Tested per identifier token (linear). */
const AUTH_WRAP_WORD = /auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|Jwt|principal|Principal|Secured|PreAuthorize|PostAuthorize|RolesAllowed|security|Security/;
const AUTH_BODY_WORD = /auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|Jwt|principal|Principal|currentUser|CurrentUser/;
const AUTHISH_FIXED = /\bSecurityContextHolder\b|\bgetUserPrincipal\b|\bgetHeader\s*\(|@RequestHeader\b|@CookieValue\b|\bcall\.principal\b|\bcall\.request\.(headers|header|cookies)\b|@AuthenticationPrincipal\b|\bPrincipal\b|\bAuthentication\b|\bHttpServletRequest\b|\bServerWebExchange\b/;
/** Custom annotation names that may enforce access (`@IsAdmin`, `@RequiresPermission`, `@Authenticated`): unknown, never none. */
const AUTH_ANNO_NAME = /auth|Auth|admin|Admin|role|Role|permission|Permission|Permit|secur|Secur|guard|Guard|login|Login|protect|Protect|jwt|Jwt|JWT|principal|Principal|Allowed|Owner|Scope|Requires|Access|Privilege|Signed/;

/** True when some identifier token matches `word` (and, with `call`, is followed by `(` or `<`). One pass. */
function authishToken(m: string, word: RegExp, call: boolean): boolean {
  for (const t of m.matchAll(/\b[A-Za-z_]\w*/g)) {
    if (!word.test(t[0])) continue;
    if (!call) return true;
    let k = t.index! + t[0].length;
    while (k < m.length && (m[k] === " " || m[k] === "\t" || m[k] === "\n" || m[k] === "\r")) k++;
    if (m[k] === "(" || m[k] === "<") return true;
  }
  return false;
}
const authishBody = (m: string) => AUTHISH_FIXED.test(m) || authishToken(m, AUTH_BODY_WORD, true);
const authishWrap = (m: string) => authishToken(m, AUTH_WRAP_WORD, false);

const OWNER_MENTION = /\b(userId|ownerId|createdBy|createdById|authorId|accountId|tenantId|orgId|organizationId|workspaceId)\b|\bget(Owner|User|Author|Account|Tenant|CreatedBy)(Id)?\s*\(|@AuthenticationPrincipal\b|\bPrincipal\b|\bAuthentication\b|\bcall\.principal\b|\bSecurityContextHolder\b/;
const OWNER_ACCESSOR = /\.(get)?(Owner|User|Author|Account|Tenant|CreatedBy)(Id)?\s*\(\s*\)|\.(owner|user|author|account|tenant|createdBy)(Id)?\b/;
/** a finder call `.findByIdAndOwner(` is found by tokenising `.name(` (the name is then tested on its own, anchored),
 *  and its argument span by a bounded bracket walk: no nested quantifier ever sees the text. */
const DOT_CALL = /\.(\w{1,100})\s*\(/g;
const OWNER_WORD = /(Owner|User|Account|Tenant|Author|CreatedBy|Customer)/;
function ownerFinderArgs(masked: string): string[] {
  const out: string[] = [];
  for (const m of masked.matchAll(DOT_CALL)) {
    const name = m[1];
    const by = name.indexOf("By");
    if (by < 0 || !OWNER_WORD.test(name.slice(by + 2))) continue;
    const open = m.index! + m[0].length - 1;
    let depth = 0, close = -1;
    for (let k = open; k < masked.length && k < open + 600; k++) {
      const c = masked[k];
      if (c === "(") depth++;
      else if (c === ")" && --depth === 0) { close = k; break; }
      else if (c === "\n" && depth === 1 && k > open + 300) break;
    }
    if (close > 0) out.push(masked.slice(open + 1, close));
    if (out.length > 200) { reached(); break; }
  }
  return out;
}
const DB_BY_ID = /\.(findById|findByIdOrNull|getById|getReferenceById|getOne|deleteById|existsById|findOne)\s*\(|\.find(First)?By\w*\s*\(|\b(jdbcTemplate|namedParameterJdbcTemplate|jdbcClient|jdbc)\w*\.\w+\s*\(|\bentityManager\.(find|createQuery|createNativeQuery)\s*\(|\.selectAll\s*\(|\.select\s*\{|\btransaction\s*\{|\bnewSuspendedTransaction\s*\{|\.(prepareStatement|executeQuery)\s*\(/;

const MONEY = /\b(PaymentIntent|Charge|Refund|Subscription|Invoice|Payout|Transfer)\.(create|retrieve|update|cancel|capture|pay)\b|\b(PaymentIntent|Charge|Refund|Subscription|Payout|Transfer)CreateParams\b|\bSessionCreateParams\b|\b[sS]tripe\w*\.\w|\b[pP]addle\w*\.\w|\bpayment(Service|Gateway|Provider|Client)\w*\.\w/;
const CREDITS = /\bcredits?\b|\bcreditBalance\b|\bbalance\b|\bquota\b|\bremainingCredits\b|\b(get|set|add|deduct|consume)(Credits?|Balance|Quota)\b/i;
const AI = /\.chat\(\)\s*\.completions\(\)\s*\.create\s*\(|\.messages\(\)\s*\.create\s*\(|\.responses\(\)\s*\.create\s*\(|\b(ChatCompletionCreateParams|MessageCreateParams|ResponseCreateParams)\b|\bchatClient\w*\s*\.\s*prompt\s*\(|\bchatModel\w*\s*\.\s*(call|generate|chat|stream)\s*\(|\bChat(Language)?Model\b|\bgenerateContent\s*\(|api\.openai\.com|api\.anthropic\.com/;
const PERSONAL = /\b(email|emails|phone|phoneNumber|address|dateOfBirth|dob|ssn|birthday|fullName|firstName|lastName|profile)\b|\b(get|set)(Email|Phone|PhoneNumber|Address|DateOfBirth|Ssn|Birthday|FullName|FirstName|LastName|Profile)\s*\(/;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\b(user|account|customer|profile|member|person|contact|patient|employee|student)(Repository|Repo|Dao|Service)\b|\b(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)(Repository|Dao|Table)\b|\b(Users|Customers|Profiles|Accounts|Members|Patients)\.(select\w*|insert|update|deleteWhere)\b/;
const CREDS = /\b(password|passwordHash|hashedPassword|passwordEncoder|PasswordEncoder|BCrypt\w*|apiKey|apiKeys|secret|clientSecret|resetToken|refreshToken|privateKey|getPassword|setPassword)\b/;
const UPLOAD = /\bMultipartFile\b|@RequestPart\b|\breceiveMultipart\s*\(|\bPartData\.FileItem\b|\bputObject\s*\(|\bFilePart\b/;

const VALIDATES = /@Valid\b|@Validated\b|\bvalidator\w*\.validate\w*\s*\(|\bvalidate\w*\s*\(/;
const RAW_BODY = /@RequestBody\s+(?:final\s+)?(Map|HashMap|LinkedHashMap|String|JsonNode|ObjectNode|Object|byte\s*\[\s*\])\b|@RequestBody\s+\w+\s*:\s*(Map|HashMap|MutableMap|String|JsonNode|ObjectNode|Any|ByteArray)\b|@RequestParam\s+(?:final\s+)?(Map|MultiValueMap)\b|@RequestParam\s+\w+\s*:\s*(Map|MultiValueMap)\b/;
const RAW_READ = /\b(getParameter|getParameterMap|getReader|getInputStream)\s*\(|\bcall\.receive(Text|Parameters|Channel|Stream)\s*\(|\bcall\.receive\s*<\s*(Map|JsonObject|String|Any)\b|\bcall\.request\.queryParameters\b/;
const TYPED_RECEIVE = /\bcall\.receive\s*<\s*[A-Z]\w*\s*>/;
export const JVM_RATE = /@RateLimiter\b|@RateLimit\w*\b|\bBucket4j\b|\bBandwidth\b|\btryConsume\w*\s*\(|\brateLimiter\w*\b|\bRateLimiter\b|\brateLimit\s*\(|\bRateLimitName\b|\bthrottle\w*\b/;
const IDEMP = /idempotency|\bprocessedEvents?\b|\balreadyProcessed\b|\bisDuplicate\b|\bexistsBy\w*EventId\b|ON CONFLICT|\bdedupe\w*\b|\bupsert\w*\b|PESSIMISTIC_WRITE|\bputIfAbsent\s*\(|\bfindOrCreate\w*\b|\binsertIgnore\b/i;

const ADMIN_NAME = /^(ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)$/i;
const ANON_NAME = /^(IS_AUTHENTICATED_ANONYMOUSLY|ROLE_ANONYMOUS|ANONYMOUS|PERMIT_ALL|permitAll)$/i;
const ROLE_NAME = /^[A-Za-z][\w:.\-]{0,63}$/;

/** Role / authority names: admin only when EVERY name is an admin word; one ordinary name = signed in; anonymous
 *  names = anyone; several names with an ordinary one, or anything unreadable = unknown (never admin). */
export function rolesDecision(values: string[]): Decision {
  if (!values.length || values.length > 50) return "unknown";
  if (values.every((v) => ANON_NAME.test(v))) return "none";
  if (values.some((v) => ANON_NAME.test(v) || !ROLE_NAME.test(v))) return "unknown";
  if (values.every((v) => ADMIN_NAME.test(v))) return "admin";
  return values.length === 1 ? "session" : "unknown";
}

/** Quoted values inside a call's argument text (bounded, linear). */
export const quoted = (args: string): string[] => [...args.matchAll(/["']([^"'\n]{0,200})["']/g)].map((m) => m[1]);

/** A SpEL expression (`@PreAuthorize`): one plain call only. Any operator (`or`, `||`, `!`, `not`, `and`, `&&`, `?`),
 *  `permitAll` / `isAnonymous` mixed in, or anything else is unknown: never a guessed admin. */
export function spelDecision(expr: string): Decision {
  const e = expr.trim();
  if (e.length > 400) return "unknown";
  if (/^permitAll\s*\(\s*\)$/.test(e)) return "none";
  if (/\bor\b|\|\||!|\bnot\b|\band\b|&&|\?|\bpermitAll\b|\bisAnonymous\b|\bdenyAll\b|\bhasIpAddress\b/.test(e)) return "unknown";
  const call = /^(hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)\s*\(([^()]{0,300})\)$/.exec(e);
  if (call) {
    const vals = quoted(call[2]);
    // every argument must be a quoted name (a constant or a bean call is unreadable)
    if (call[2].replace(/["'][^"'\n]{0,200}["']/g, "").replace(/[\s,]/g, "") !== "") return "unknown";
    return rolesDecision(vals);
  }
  if (/^(isAuthenticated|isFullyAuthenticated|isRememberMe)\s*\(\s*\)$/.test(e)) return "session";
  if (/^#\w{1,64}(\.\w{1,64}){0,4}\s*==\s*(authentication|principal)(\.\w{1,64}){0,4}$/.test(e)) return "session";
  return "unknown";
}

/** One method-security annotation: null = not a security annotation. Families switched off by the enabling
 *  annotation are not enforced (unknown); `@PostAuthorize` runs after the method (unknown); a private handler's
 *  annotations may not be proxied (unknown). Custom auth-looking annotations are unknown, never none. */
function oneAnnotation(a: AnnoText, ms: MethodSec, privateFn: boolean): Decision | null {
  const args = a.args;
  let d: Decision;
  let on: boolean;
  if (a.name === "PermitAll") { d = "none"; on = ms.jsr250; }
  else if (a.name === "DenyAll") { d = "unknown"; on = true; }
  else if (a.name === "Secured" || a.name === "RolesAllowed") {
    on = a.name === "Secured" ? ms.secured : ms.jsr250;
    const rest = args.replace(/["'][^"'\n]{0,200}["']/g, "").replace(/\b(value|arrayOf)\b/g, "");
    d = /^[\s(){}\[\],=]*$/.test(rest) ? rolesDecision(quoted(args)) : "unknown";
  } else if (a.name === "PreAuthorize") {
    on = ms.prePost;
    const one = /^\(\s*(?:value\s*=\s*)?"([^"\n]{0,400})"\s*\)$/.exec(args.trim());
    d = one ? spelDecision(one[1]) : "unknown";
  } else if (a.name === "PostAuthorize" || a.name === "PreFilter" || a.name === "PostFilter") { d = "unknown"; on = true; }
  else if (ms.metaAuth.has(a.name) || AUTH_ANNO_NAME.test(a.name)) { d = "unknown"; on = true; }
  else return null;
  if (!on) return "unknown";
  if (privateFn && d !== "none") return "unknown";
  return d;
}

/** The method annotations of a handler, then (if it has none) of its class: Spring's precedence. Several on one
 *  declaration all apply (the strictest wins). null = no security annotation. */
export function annotationDecision(annos: AnnoText[], ms: MethodSec, privateFn = false): Decision | null {
  let out: Decision | null = null;
  for (const a of annos) {
    const d = oneAnnotation(a, ms, privateFn);
    if (d !== null && rank(d) > rank(out)) out = d;
  }
  return out;
}
const rank = (d: Decision | null) => d === "admin" ? 4 : d === "session" ? 3 : d === "unknown" ? 2 : d === "none" ? 1 : 0;

/** A check in masked text: an `if (...)` whose condition `hit`s and whose branch refuses, or a Kotlin `require` /
 *  `check` whose condition hits. `code` is the same text with strings kept (for `role == "admin"`). */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean, deny: RegExp = DENY): boolean {
  for (const m of masked.matchAll(/(?<![\w.])(if|require|check)\s*\(/g)) {
    const open = m.index! + m[0].length - 1;
    let depth = 0, close = -1;
    for (let k = open; k < masked.length && k < open + 600; k++) {
      const c = masked[k];
      if (c === "(") depth++;
      else if (c === ")" && --depth === 0) { close = k + 1; break; }
    }
    if (close < 0 || !hit(masked.slice(open, close), code.slice(open, close))) continue;
    if (m[1] !== "if") return true;
    if (deny.test(masked.slice(close, Math.min(masked.length, close + 400)).split(/\n\s*\n|\belse\b/)[0])) return true;
  }
  return false;
}

/** An owner key compared to / filtered by the signed-in identity. */
export function ownerScoped(masked: string, code: string, ids: string[]): boolean {
  const ID = new RegExp(`(?<![\\w.])(${ids.join("|")})\\b|\\bSecurityContextHolder\\b|\\bcall\\.principal\\b`);
  for (const args of ownerFinderArgs(masked)) if (ID.test(args)) return true;
  for (const line of masked.split("\n")) {
    if (OWNER_ACCESSOR.test(line) && ID.test(line.replace(OWNER_ACCESSOR, " ")) && /==|!=|\.equals\s*\(|\bObjects\.equals\s*\(/.test(line)) return true;
  }
  // @PreAuthorize("#id == authentication.principal.id") / @PostAuthorize("returnObject.ownerId == authentication.name")
  for (const m of code.matchAll(/@P(re|ost)Authorize\s*\(\s*"([^"\n]*)"/g)) {
    if (/(#\w+|returnObject\.\w+)/.test(m[2]) && /\b(authentication|principal)\b/.test(m[2]) && /==|equals/.test(m[2])) return true;
  }
  return false;
}

/** Signed-in identity names for this handler: `@AuthenticationPrincipal`, `Principal`, `Authentication` parameters and
 *  Ktor `val x = call.principal<T>()` locals, plus the usual names. */
export function identities(sigMasked: string, masked: string): string[] {
  const out = new Set(["principal", "authentication", "currentUser"]);
  for (const m of sigMasked.matchAll(/@AuthenticationPrincipal\b(?:\s*\([^)]{0,200}\))?\s+(?:final\s+)?(?:[\w.<>?]+\s+(\w+)|(\w+)\s*:)/g)) out.add(m[1] ?? m[2]);
  for (const m of sigMasked.matchAll(/\b(?:Principal|Authentication|\w*UserDetails|Jwt)\s+(\w+)\b|\b(\w+)\s*:\s*(?:Principal|Authentication|\w*UserDetails|Jwt)\b/g)) out.add(m[1] ?? m[2]);
  for (const m of masked.matchAll(/\b(?:val|var)\s+(\w+)\s*=\s*call\.principal\s*</g)) out.add(m[1]);
  return [...out].filter((s) => /^\w{1,64}$/.test(s));
}

/** Facts for one handler and method: the path-independent work runs once here, and the returned function finishes
 *  each emitted route (its URL rule, segments, parameters) cheaply, so a path expansion never repeats the scans. */
export function jvmFactsFor(h: JvmHandler, sig: JvmSignals): (r: JvmRoute) => HandlerFacts {
  const scanM = h.masked + "\n" + h.wrapMasked;
  const scanC = h.code + "\n" + h.wrapCode;
  const weakBlocks = /\S/.test(h.weakMasked) && (authishWrap(h.weakMasked) || authishBody(h.weakMasked) || DENY.test(h.weakMasked));

  // method annotations: the handler's own win over the class's; enforced only for the families switched on
  const ann = annotationDecision(h.annos, sig.methodSecurity, h.privateFn) ?? annotationDecision(h.classAnnos, sig.methodSecurity);
  const ids = identities(h.sigMasked, h.masked);
  const ID_NULL = new RegExp(`(?<![\\w.])(${ids.join("|")})\\s*==\\s*null\\b|\\bnull\\s*==\\s*(${ids.join("|")})\\b`);
  // the handler's own name is not a call it makes (`setRole(`, `verifyWebhook(`): blanked (same length) before EVERY
  // guard test. The name is the identifier right before the parameter list, after any annotations (`@PostMapping(...)`).
  const sigBare = h.sigMasked ? h.sigMasked.replace(/@[\w.]+(?:\s*\((?:[^()]|\([^()]{0,400}\)){0,2000}\))?/g, (a) => " ".repeat(a.length)) : "";
  const own = sigBare ? /\b(\w+)\s*\(/.exec(sigBare) : null;
  const sigAt = own ? h.masked.indexOf(h.sigMasked) : -1;
  const unnamed = own && sigAt >= 0 ? h.masked.slice(0, sigAt + own.index) + "_".repeat(own[1].length) + h.masked.slice(sigAt + own.index + own[1].length) : h.masked;
  const scanU = unnamed + "\n" + h.wrapMasked;
  const sigHit = SIG.test(scanU);
  const adminHit = ADMIN_NAMED.test(scanU) || inCheck(unnamed, h.code, (m, c) => ADMIN_ATTR.test(m) || ADMIN_ROLE.test(c));
  const apiHit = APIKEY_NAMED.test(scanU) || inCheck(unnamed, h.code, (m, c) => /x-api-key/i.test(c) || /\bapi_?key\b/i.test(m));
  const sessionHit = h.ktorAuth || inCheck(unnamed, h.code, (m) => SESSION_FIXED.test(m) || ID_NULL.test(m), DENY_AUTH) || PRINCIPAL_OR_DENY.test(unnamed);
  const proven = (sigHit || adminHit || apiHit || (sessionHit && !h.ktorAuth)) ? proof(h.code, unnamed, h.kotlin ? "kotlin" : "jvm") : null;
  const held = proven === null ? null : provenKind(proven, sigHit ? "signature" : adminHit ? "admin" : apiHit ? "api_key" : "session");
  const noneOk = h.bodyKnown && !sig.globalWeak && (ann === null || ann === "none") && !weakBlocks
    && !authishBody(unnamed) && !authishWrap(h.wrapMasked) && !ADMIN_ATTR.test(h.masked);

  const money = MONEY.test(scanM), credits = CREDITS.test(h.masked), ai = AI.test(scanC);
  const dbAccess = DB_BY_ID.test(h.masked);
  const personal = PERSONAL.test(h.masked) || PERSONAL_MODEL.test(h.masked);
  const creds = CREDS.test(h.masked), upload = UPLOAD.test(h.masked);
  const owned = ownerScoped(h.masked, h.code, ids);
  const ownerMention = OWNER_MENTION.test(h.masked);
  const pathVarRead = /@PathVariable\b|\bcall\.parameters\b/.test(h.masked);
  const paramSeen = new Map<string, boolean>();
  const reads = (p: string) => { let v = paramSeen.get(p); if (v === undefined) { v = new RegExp(`\\b${p}\\b`).test(h.masked); paramSeen.set(p, v); } return v; };
  const validates = VALIDATES.test(h.masked) || /@Validated\b/.test(h.wrapMasked) || (sig.validationPlugin && TYPED_RECEIVE.test(h.masked));
  const rawIn = h.bodyKnown && (RAW_BODY.test(h.sigMasked) || RAW_READ.test(h.masked));
  const rate = sig.globalRateLimit || JVM_RATE.test(scanM);
  const idem = IDEMP.test(scanC);
  const positive = (d: Decision | null) => d === "admin" ? 2 : d === "session" ? 1 : 0;

  return (r: JvmRoute): HandlerFacts => {
    const tags = new Set(r.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
    const best = Math.max(positive(ann), positive(r.rule));
    let guard: AuthKind = "unknown";
    if (h.opaque) guard = "unknown";
    else if (sigHit && (held === "signature" || SIG.test(h.wrapMasked))) guard = "signature";
    else if (best === 2 || (adminHit && (held === "admin" || ADMIN_NAMED.test(h.wrapMasked)))) guard = "admin";
    else if (apiHit && (held === "api_key" || APIKEY_NAMED.test(h.wrapMasked))) guard = "api_key";
    else if (best === 1 || h.ktorAuth || held === "session") guard = "session";
    else if (noneOk && !sigHit && !adminHit && !apiHit && !sessionHit && (r.rule === "none" || r.rule === "absent")) guard = "none";

    const t = new Set<Touch>();
    if (money || tags.has("billing")) t.add("money");
    if (credits) t.add("credits");
    if (ai) t.add("ai_call");
    const personalPath = r.segments.some((seg) => !/^[:{*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
    if (personal || (dbAccess && personalPath)) t.add("personal_data");
    if (creds) t.add("credentials");
    if (guard === "admin" || tags.has("admin")) t.add("admin");
    if (upload || tags.has("upload")) t.add("upload");
    if (guard === "signature" || tags.has("webhook")) t.add("webhook");
    const touches = TOUCHES.filter((x) => t.has(x));

    let ownerCheck: Tri = "unknown";
    const paramRead = pathVarRead || r.params.some(reads);
    if (owned) ownerCheck = "yes";
    else if (ownerMention) ownerCheck = "unknown";
    else if (h.bodyKnown && paramRead && dbAccess && !sig.supabaseData && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

    const validatesInput: Tri = validates ? "yes" : rawIn ? "no" : "unknown";
    const rateLimited: Tri = rate ? "yes" : !sig.rateLimitAnywhere ? "no" : "unknown";
    let idempotency: Tri = "unknown";
    if (idem) idempotency = "yes";
    else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

    return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
  };
}
