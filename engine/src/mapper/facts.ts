/**
 * Per-route fact extractors. Each fact is an enum; the default is "unknown", and "no"/"none"
 * is said only when the pattern is unambiguous (the brain's rules are judged at 0 false
 * positives, so a guessed "none" would become a false finding downstream).
 * Patterns run over comment-free code; nothing matched is ever copied out.
 */
import type { AuthKind, Method, Segment, SegmentTag, Touch, Tri } from "./summary-v1.ts";
import { TOUCHES } from "./summary-v1.ts";
import { proof } from "./flow.ts";
import { provesOwner } from "./owner.ts";
import type { FlowOptions } from "./flow.ts";

/* ---------------- literal path segments -> fixed tags ---------------- */

const TAG_RULES: [SegmentTag, RegExp][] = [
  ["webhook", /^(webhooks?|hooks?|callbacks?|ipn)$/],
  ["billing", /^(billing|invoices?|payments?|pay|checkout|subscriptions?|subscribe|stripe|paddle|prices?|pricing|plans?|credits?|wallet|refunds?|charges?|orders?|purchase|topup)$/],
  ["admin", /^(admin|admins|internal|staff|superadmin|backoffice|ops|manage|management)$/],
  ["auth", /^(auth|login|logout|signin|signout|signup|register|session|sessions|oauth|sso|password|reset|token|tokens|verify|otp|mfa|2fa|magic|me)$/],
  ["upload", /^(uploads?|files?|media|attachments?|avatars?|images?|assets|storage|blob|blobs)$/],
  ["ai", /^(ai|chat|chats|completions?|generate|generation|llm|gpt|prompts?|agents?|assistants?|embed|embeddings|inference|models?|openai|anthropic|claude)$/],
];

export function tagSegment(seg: string): SegmentTag {
  const words = seg.toLowerCase().split(/[-_.~]+/).filter(Boolean);
  for (const [tag, re] of TAG_RULES) if (words.some((w) => re.test(w))) return tag;
  return "other";
}

/** A raw path ("/api/:id/billing", "/api/[id]") -> shape. Params: ":x", "[x]", "[...x]", "{x}", "*". */
export function shapeOf(rawSegments: string[]): Segment[] {
  const out: Segment[] = [];
  for (const s of rawSegments) {
    if (s === "") continue;
    if (/^(:|\[|\{|\*)/.test(s) || s.includes(":")) out.push("param");
    else out.push(`lit:${tagSegment(s)}`);
  }
  return out;
}

/* ---------------- handler facts ---------------- */

export interface RepoSignals {
  /** a guard that runs before every route we cannot evaluate (Next middleware.ts, app-wide auth `.use`). */
  globalGuard: boolean;
  /** an app-wide rate limiter (e.g. `app.use(rateLimit(...))`). */
  globalRateLimit: boolean;
  /** any rate limiter anywhere in the repo (dependency or identifier). */
  rateLimitAnywhere: boolean;
  /** Supabase is the data store (row-level security may hold the owner check). */
  supabaseData: boolean;
}

export interface HandlerInput {
  method: Method;
  shape: Segment[];
  /** comment-free code of the handler (strings kept). */
  code: string;
  /** the same region with strings blanked. */
  masked: string;
  /** middleware / wrapper identifiers wrapped around the handler (local only). */
  wrappers: string;
  /** module specifiers imported by the handler's file (local only). */
  imports: string[];
  /** false when the handler body lives somewhere the mapper did not read (imported controller). */
  bodyKnown: boolean;
  /** middleware of the router or app in front of the route: may block a "none", never answers the owner question. */
  above?: string;
  /** the part of `wrappers` and `above` that is known to turn a stranger away (local only); absent = nothing in front is trusted. */
  trusted?: string;
  /** helpers of the repo the handler calls, by what they do (local only). */
  flow?: FlowOptions;
  /** raw path segments (local only): a literal like "users" says the route serves people's records. */
  segments?: string[];
}

export interface HandlerFacts {
  guard: AuthKind;
  ownerCheck: Tri;
  touches: Touch[];
  validatesInput: Tri;
  rateLimited: Tri;
  idempotency: Tri;
  clientOnlyCheck: Tri;
}

const SIG = /\bconstructEvent(Async)?\s*\(|\.webhooks\.unmarshal\s*\(|\bverifyWebhook\w*\s*\(|\b(wh|webhook|svix)\.verify\s*\(|\bverifySignature\s*\(|\bvalidateSignature\s*\(|\btimingSafeEqual\s*\(/;
const ADMIN = /\b(requireAdmin|isAdmin|adminOnly|assertAdmin|ensureAdmin|checkAdmin|requireRole|hasRole)\b|\brole\s*(===|==|!==|!=)\s*["'](admin|owner|superadmin)["']|["']admin["']\s*(===|==|!==|!=)\s*[\w$.]*role/;
const APIKEY = /\b(requireApiKey|apiKeyAuth|verifyApiKey|checkApiKey|validateApiKey|apiKeyGuard)\b|["']x-api-key["']/i;
const SESSION = /\bauth\.getUser\s*\(|\bauth\.getSession\s*\(|\bgetServerSession\s*\(|\bcurrentUser\s*\(|\bgetAuth\s*\(|\bawait\s+auth\s*\(\s*\)|\bauth\.protect\s*\(|\b(requireAuth|requireUser|requireSession|requireLogin|isAuthenticated|ensureAuthenticated|ensureAuth|ensureLoggedIn|authenticate|withAuth|protect|protectedRoute|verifyToken|verifyJWT|verifyJwt|authMiddleware|authGuard|checkAuth|requiresAuth|clerkMiddleware|requireAuthentication)\b|\bpassport\.authenticate\s*\(|\bisAuthenticated\s*\(|\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bgetToken\s*\(|\bgetSession\s*\(|\bgetIronSession\s*\(|\bvalidateRequest\s*\(/;
const AUTHISH_CALL = /\b[\w$]*(auth|Auth|session|Session|user|User|login|Login|admin|Admin|guard|Guard|protect|Protect|token|Token|verify|Verify|permission|Permission|role|Role)[\w$]*\s*\(/;

const OWNER = /\b(user_id|owner_id|userId|ownerId|createdBy|created_by|authorId|author_id|accountId|account_id|tenantId|tenant_id|orgId|org_id|workspaceId|workspace_id)\b/;
const PARAM_READ = /\bparams\b|\breq\.params\b|\bc\.req\.param\s*\(|\brequest\.params\b|\bquery\.id\b|\bsearchParams\.get\s*\(/;
const DB_BY_ID = /\.(findUnique|findFirst|findOne|findById|findByIdAndUpdate|findByIdAndDelete|deleteOne|updateOne|update|delete|destroy)\s*\(|\.from\s*\(|\bdb\.(select|update|delete|query|insert)\b|\bsql\s*`|\.query\s*\(/;

const MONEY = /\bstripe\b|\bpaddle\b|\bpaymentIntents\b|\bcheckout\.sessions\b|\bcharges?\.create\b|\brefunds?\.create\b|\bsubscriptions\.(create|update|cancel)\b/i;
const CREDITS = /\bcredits?\b|\bcreditBalance\b|\bbalance\b|\bquota\b|\bremainingCredits\b|\btokensRemaining\b/i;
const AI = /\bchat\.completions\.create\s*\(|\bmessages\.create\s*\(|\bresponses\.create\s*\(|\bgenerateText\s*\(|\bstreamText\s*\(|\bgenerateObject\s*\(|\bstreamObject\s*\(|api\.openai\.com|api\.anthropic\.com/;
const AI_IMPORT = /^(openai|@anthropic-ai\/sdk|ai|@ai-sdk\/.+|@google\/generative-ai|@google\/genai|groq-sdk|@mistralai\/.+|cohere-ai)$/;
const MONEY_IMPORT = /^(stripe|@stripe\/.+|@paddle\/.+)$/;
const PERSONAL = /\b(email|emails|phone|phoneNumber|address|dateOfBirth|dob|ssn|birthday|fullName|firstName|lastName|profile)\b/;
const CREDS = /\b(password|passwordHash|hashPassword|bcrypt|argon2|apiKey|api_key|apiKeys|secret|clientSecret|resetToken|refreshToken|privateKey)\b/;
/** People's records, named by the route path ("/api/users/:id"), a SQL table in a query string, or an ORM model. */
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_TABLE = /\b(from|join|into|update)\s+["'`\[]?(users?|accounts|customers?|profiles?|members|people|persons|contacts|patients|employees|clients|students)\b/i;
const PERSONAL_MODEL = /\.(user|users|account|customer|customers|profile|profiles|member|members|person|contact|patient|employee)\.(find\w*|update\w*|delete\w*|upsert)\s*\(|\b(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee)\.(find\w*|update\w*|delete\w*|get)\s*\(/;
const UPLOAD = /\bformData\s*\(\s*\)|\bmulter\b|\bupload\.(single|array|fields|any)\b|\.upload\s*\(|\bPutObjectCommand\b|\bputObject\s*\(|\breq\.files?\b|\bbusboy\b|\brequest\.file\s*\(|\bc\.req\.parseBody\s*\(/;

const VALIDATES = /(?<!JSON)\.(parse|safeParse|parseAsync|safeParseAsync)\s*\(|\bzValidator\s*\(|\bvalidator\s*\(|\bvalidate\w*\s*\(|\bcelebrate\s*\(|\bJoi\.|\bschema\s*:|\bcheckSchema\s*\(|\bvalidationResult\s*\(|\bplainToInstance\s*\(|\bv\.parse\s*\(/;
const READS_INPUT = /\b(req|request)\.(json|formData|text)\s*\(|\breq\.body\b|\brequest\.body\b|\bc\.req\.(json|parseBody|formData|query)\s*\(|\breq\.query\b|\brequest\.query\b|\bsearchParams\b/;
const RATE = /\b(ratelimit|rateLimit|rateLimiter|RateLimiter|Ratelimit|limiter|slowDown|throttle|withRateLimit)\b/;
const IDEMP = /idempotency|idempotencyKey|\bupsert\s*\(|\bonConflict\w*\s*\(|ON CONFLICT|\bprocessedEvents?\b|\bprocessed_events\b|\balreadyProcessed\b|\bisDuplicate\b|\bdedupe\w*\b/i;

/** the places a framework keeps the signed-in person in. A header compared with a key that may not be set is not one of them. */
export const PERSON_PLACE = /\b(?:req|request|ctx|c|res)\??\.(?:user\b|auth\b|session\b|locals\b|state\b)/;

export function handlerFacts(h: HandlerInput, sig: RepoSignals): HandlerFacts {
  const own = h.code + "\n" + h.wrappers;
  const scan = h.above ? own + "\n" + h.above : own;
  const maskedScan = h.masked + "\n" + h.wrappers + (h.above ? "\n" + h.above : "");
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));

  // guard
  let guard: AuthKind = "unknown";
  const named = (x: string): AuthKind | null => SIG.test(x) ? "signature" : ADMIN.test(x) ? "admin" : APIKEY.test(x) ? "api_key" : SESSION.test(x) ? "session" : null;
  // a name says which check it is; it counts only where it stands in the way of the work (flow.ts), or in front of the route
  const front = named(h.trusted ?? ""), inside = named(h.code);
  // `if (!req.user) return 401`: no name of a check, and still one. It counts when the statements prove it
  const plain = !inside && !front && PERSON_PLACE.test(h.masked) && /\b40[13]\b|[uU]nauthori[sz]ed|[fF]orbidden|\bredirect\b/.test(h.masked);
  const proven = (inside && inside !== front) || plain ? proof(h.code, h.masked, "js", "handler", h.flow) : null;
  // the kind is the one of the check that held, not of a name that stands elsewhere in the handler
  const kind = proven === null || (plain && !PERSON_PLACE.test(proven)) ? null : inside === "session" ? inside : named(proven) ?? "session";
  if (kind && (kind !== "session" || !front)) guard = kind;
  else if (front) guard = front;
  else if (!inside && !named(h.wrappers) && !named(h.above ?? "") && h.bodyKnown && !sig.globalGuard && !AUTHISH_CALL.test(maskedScan)
    && !(/\b40[13]\b|[uU]nauthori[sz]ed|[fF]orbidden/.test(h.masked) && /\bheaders?\b|\bcookies?\b/i.test(h.masked))) guard = "none"; // it turns somebody away for what he sent: not proven, and not plainly open either

  // touches
  const t = new Set<Touch>();
  const imports = h.imports;
  if (MONEY.test(maskedScan) || imports.some((s) => MONEY_IMPORT.test(s)) || tags.has("billing")) t.add("money");
  if (CREDITS.test(maskedScan)) t.add("credits");
  if (AI.test(scan) || (imports.some((s) => AI_IMPORT.test(s)) && /\b(openai|anthropic|client|model|generate\w*|stream\w*)\b/i.test(maskedScan))) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(maskedScan);
  const personalPath = (h.segments ?? []).some((seg) => !/^(:|\[|\{|\*)/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(maskedScan) || PERSONAL_MODEL.test(maskedScan) || (dbAccess && (personalPath || sqlNamesPeople(h.code)))) t.add("personal_data");
  if (CREDS.test(maskedScan)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(maskedScan) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  // owner check
  let ownerCheck: Tri = "unknown";
  if (provesOwner(h.code, h.masked)) ownerCheck = "yes"; // owner.ts
  else if (OWNER.test(own)) ownerCheck = "unknown";
  else if (h.bodyKnown && PARAM_READ.test(maskedScan) && DB_BY_ID.test(maskedScan) && !(sig.supabaseData && /\.from\s*\(/.test(maskedScan))
    && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  // input validation
  let validatesInput: Tri = "unknown";
  if (VALIDATES.test(scan)) validatesInput = "yes";
  else if (h.bodyKnown && READS_INPUT.test(maskedScan)) validatesInput = "no";

  // rate limit
  let rateLimited: Tri = "unknown";
  if (sig.globalRateLimit || RATE.test(scan)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  // idempotency
  let idempotency: Tri = "unknown";
  if (IDEMP.test(scan)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

export const RATE_ANYWHERE = RATE;
export const SESSION_GUARD = SESSION;

/* ---------------- local-only code checks (never sent: they read code, and the summary has no slot for them) ---------------- */

/** SQL-shaped text: the statement keyword STARTS the literal (a CTE's `WITH x AS (SELECT` counts), and a SELECT names
 *  columns (`*`, a list, count(...)) before FROM, so English such as 'Please select a plan from the list' or
 *  `Select ${n} items from your cart` stays quiet. */
const SQL_TEXT = /^\s*(with\s+(recursive\s+)?[\w"`]+\s+as\s*\(\s*select\b|select\s+(distinct\s+)?(\*|count\s*\(|[\w."`]+(\s*,\s*[\w."`*]+)*)[\s\S]*?\bfrom\b|(insert|replace|merge)\s+into\b|update\s+[\w."`\[\]]+\s+set\b|delete\s+from\b)/i;
/** A call that runs SQL text (raw drivers and the ORMs' unsafe escape hatches). */
const SQL_CALL = /\.(query|execute|raw|prepare|exec|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\(/;
/** A string literal, quoted or template (in comment-free code; a template's `${...}` may not hold another backtick). */
const LIT = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g;
/** Literals joined only by `+` ("SELECT id " + "FROM users"): read as one string. */
const LIT_CHAIN = new RegExp(`(?:${LIT.source})(?:\\s*\\+\\s*(?:${LIT.source}))*`, "g");
/** Reads request input: path params, body, query, form. */
const INPUT = new RegExp(`${PARAM_READ.source}|${READS_INPUT.source}`);
/** Words that may stand right before a template literal without being its tag (`return \`...\``). */
const NOT_TAG = /^(return|await|yield|case|typeof|void|in|of|else|do|throw|new|delete|instanceof)$/;
const LEAD_KEYWORD = /^(return|await|yield|typeof|void|throw|case|else|do|new)\s+/;
/** A call whose arguments are logged or thrown, never run as SQL. */
const LOG_CALL = /(^|\.)(console|logger|log|winston|pino)\.\w+$|^(log|debug|info|warn|error|trace|\w*Error)$/;
/** Values that cannot carry SQL text: an ALL_CAPS constant, a number conversion, a driver's escape function. */
const SAFE_VALUE = /^[A-Z][A-Z0-9_]*$|^(Number|parseInt|parseFloat|Math\.\w+)\s*\(|\bescape(Id|Literal|Identifier)?\s*\(/;
const OPENERS = "([{";
const CLOSERS = ")]}";

/** True when a SQL string in the handler (literals joined with `+` read as one) names a table of people's records. */
function sqlNamesPeople(code: string): boolean {
  for (const m of code.matchAll(LIT_CHAIN)) {
    const text = [...m[0].matchAll(LIT)].map((x) => x[0].slice(1, -1)).join("");
    if (SQL_TEXT.test(text) && PERSONAL_TABLE.test(text)) return true;
  }
  return false;
}

/** Names the handler sets from request input: `const id = req.params.id`, `const { id, name: n } = req.body`. */
function inputNames(masked: string): Set<string> {
  const out = new Set<string>();
  for (const m of masked.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]*)/g)) {
    if (INPUT.test(m[2]!) && !SAFE_VALUE.test(m[2]!.trim())) out.add(m[1]!);
  }
  for (const m of masked.matchAll(/\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]*)/g)) {
    if (!INPUT.test(m[2]!)) continue;
    for (const part of m[1]!.split(",")) {
      const name = /([A-Za-z_$][\w$]*)\s*(=[^,]*)?$/.exec(part.replace(/^\s*\.\.\./, "").trim());
      if (name) out.add(name[1]!);
    }
  }
  return out;
}

/** An operand (masked text) that carries request input: a direct read, or a name set from one. */
function isInput(expr: string, taint: ReadonlySet<string>): boolean {
  const e = expr.trim().replace(LEAD_KEYWORD, "");
  if (!e || SAFE_VALUE.test(e)) return false;
  if (INPUT.test(e)) return true;
  for (const w of e.matchAll(/(?<![.\w$])[A-Za-z_$][\w$]*/g)) if (taint.has(w[0])) return true;
  return false;
}

/** The `${...}` expressions of a template literal (masked text: the template's own text is already blanked). */
function templateExprs(tpl: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < tpl.length - 1; i++) {
    if (tpl[i] !== "$" || tpl[i + 1] !== "{") continue;
    let d = 0;
    let j = i + 1;
    for (; j < tpl.length; j++) { if (tpl[j] === "{") d++; else if (tpl[j] === "}" && --d === 0) break; }
    out.push(tpl.slice(i + 2, j));
    i = j;
  }
  return out;
}

/** A tagged template (sql`...`, $queryRaw`...`) sends its values apart from the text; `return \`...\`` is not a tag. */
function tagged(code: string, at: number): boolean {
  let i = at - 1;
  while (i >= 0 && /\s/.test(code[i]!)) i--;
  if (i < 0) return false;
  if (code[i] === ")" || code[i] === "]") return true;
  let j = i;
  while (j >= 0 && /[\w$]/.test(code[j]!)) j--;
  const word = code.slice(j + 1, i + 1);
  return word !== "" && !NOT_TAG.test(word);
}

/** The operands of the `+` chain holding the literal at [s, e), as [start, end) spans; `a` is where the chain starts. */
function plusChain(masked: string, s: number, e: number): { a: number; parts: [number, number][] } {
  const joins = (i: number) => /\+\s*$/.test(masked.slice(Math.max(0, i - 80), i)) || /^\s*\+(?![+=])/.test(masked.slice(i + 1, i + 81));
  const stop = (i: number) => {
    const c = masked[i]!;
    if (c === "\n") return !joins(i);
    if (c === "?") return masked[i + 1] !== ".";
    return ",;=:&|!<>".includes(c);
  };
  let a = s;
  for (let i = s - 1, d = 0; i >= 0; i--) {
    const c = masked[i]!;
    if (CLOSERS.includes(c)) d++;
    else if (OPENERS.includes(c)) { if (d === 0) break; d--; }
    else if (d === 0 && stop(i)) break;
    a = i;
  }
  let b = e;
  for (let i = e, d = 0; i < masked.length; i++) {
    const c = masked[i]!;
    if (OPENERS.includes(c)) d++;
    else if (CLOSERS.includes(c)) { if (d === 0) break; d--; }
    else if (d === 0 && stop(i)) break;
    b = i + 1;
  }
  const parts: [number, number][] = [];
  let p = a;
  for (let i = a, d = 0; i < b; i++) {
    const c = masked[i]!;
    if (OPENERS.includes(c)) d++;
    else if (CLOSERS.includes(c)) d--;
    else if (d === 0 && c === "+" && masked[i - 1] !== "+" && masked[i + 1] !== "+" && masked[i + 1] !== "=") { parts.push([p, i]); p = i + 1; }
  }
  parts.push([p, b]);
  return { a, parts };
}

/** The name of the call whose arguments hold position `at` ("db.query", "console.log"), or "" when none. */
function enclosingCall(masked: string, at: number): string {
  for (let i = at - 1, d = 0; i >= 0; i--) {
    const c = masked[i]!;
    if (CLOSERS.includes(c)) d++;
    else if (OPENERS.includes(c)) {
      if (d > 0) { d--; continue; }
      let j = i - 1;
      while (j >= 0 && /\s/.test(masked[j]!)) j--;
      if (c === "{" && (masked[j] === ")" || masked[j] === ">")) return ""; // a function body: no call holds this statement
      if (c !== "(") continue; // inside an object, array or block: look further out
      j = i - 1;
      while (j >= 0 && /\s/.test(masked[j]!)) j--;
      let k = j;
      while (k >= 0 && /[\w$.]/.test(masked[k]!)) k--;
      return masked.slice(k + 1, j + 1);
    }
  }
  return "";
}

/**
 * True when the handler builds SQL text from request input: a SQL string joined with `+` to a value read from the request
 * (or a name set from it), or an UNTAGGED template literal with SQL and such a value in `${...}`. Quiet on: literals
 * joined to literals (SQL split over lines), ALL_CAPS constants (`"FROM " + TABLE`), placeholders with the values in a
 * separate array, tagged templates (sql`...`, $queryRaw`...`), and SQL text that is only logged or thrown. Only when the
 * handler runs SQL at all. `code` is comment-free with strings kept; `masked` is the same text with strings blanked.
 */
export function buildsSqlFromInput(code: string, masked: string): boolean {
  if (!INPUT.test(masked) || !SQL_CALL.test(masked)) return false;
  const taint = inputNames(masked);
  for (const m of code.matchAll(LIT)) {
    const s = m.index!;
    const e = s + m[0].length;
    if (!SQL_TEXT.test(m[0].slice(1, -1))) continue;
    if (m[0][0] === "`" && tagged(code, s)) continue;
    const { a, parts } = plusChain(masked, s, e);
    const fromInput = parts.some(([ps, pe]) => {
      const raw = code.slice(ps, pe).trim().replace(LEAD_KEYWORD, "");
      const mk = masked.slice(ps, pe).trim().replace(LEAD_KEYWORD, "");
      if (raw.startsWith("`")) return templateExprs(mk).some((x) => isInput(x, taint));
      if (raw.startsWith('"') || raw.startsWith("'")) return false;
      return isInput(mk, taint);
    });
    if (fromInput && !LOG_CALL.test(enclosingCall(masked, a))) return true;
  }
  return false;
}
