/**
 * Per-route fact extractors. Each fact is an enum; the default is "unknown", and "no"/"none"
 * is said only when the pattern is unambiguous (the brain's rules are judged at 0 false
 * positives, so a guessed "none" would become a false finding downstream).
 * Patterns run over comment-free code; nothing matched is ever copied out.
 */
import type { AuthKind, Method, Segment, SegmentTag, Touch, Tri } from "./summary-v1.ts";
import { TOUCHES } from "./summary-v1.ts";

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
const UPLOAD = /\bformData\s*\(\s*\)|\bmulter\b|\bupload\.(single|array|fields|any)\b|\.upload\s*\(|\bPutObjectCommand\b|\bputObject\s*\(|\breq\.files?\b|\bbusboy\b|\brequest\.file\s*\(|\bc\.req\.parseBody\s*\(/;

const VALIDATES = /(?<!JSON)\.(parse|safeParse|parseAsync|safeParseAsync)\s*\(|\bzValidator\s*\(|\bvalidator\s*\(|\bvalidate\w*\s*\(|\bcelebrate\s*\(|\bJoi\.|\bschema\s*:|\bcheckSchema\s*\(|\bvalidationResult\s*\(|\bplainToInstance\s*\(|\bv\.parse\s*\(/;
const READS_INPUT = /\b(req|request)\.(json|formData|text)\s*\(|\breq\.body\b|\brequest\.body\b|\bc\.req\.(json|parseBody|formData|query)\s*\(|\breq\.query\b|\brequest\.query\b|\bsearchParams\b/;
const RATE = /\b(ratelimit|rateLimit|rateLimiter|RateLimiter|Ratelimit|limiter|slowDown|throttle|withRateLimit)\b/;
const IDEMP = /idempotency|idempotencyKey|\bupsert\s*\(|\bonConflict\w*\s*\(|ON CONFLICT|\bprocessedEvents?\b|\bprocessed_events\b|\balreadyProcessed\b|\bisDuplicate\b|\bdedupe\w*\b/i;

export function handlerFacts(h: HandlerInput, sig: RepoSignals): HandlerFacts {
  const scan = h.code + "\n" + h.wrappers;
  const maskedScan = h.masked + "\n" + h.wrappers;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));

  // guard
  let guard: AuthKind = "unknown";
  if (SIG.test(scan)) guard = "signature";
  else if (ADMIN.test(scan)) guard = "admin";
  else if (APIKEY.test(scan)) guard = "api_key";
  else if (SESSION.test(scan)) guard = "session";
  else if (h.bodyKnown && !sig.globalGuard && !AUTHISH_CALL.test(maskedScan)) guard = "none";

  // touches
  const t = new Set<Touch>();
  const imports = h.imports;
  if (MONEY.test(maskedScan) || imports.some((s) => MONEY_IMPORT.test(s)) || tags.has("billing")) t.add("money");
  if (CREDITS.test(maskedScan)) t.add("credits");
  if (AI.test(scan) || (imports.some((s) => AI_IMPORT.test(s)) && /\b(openai|anthropic|client|model|generate\w*|stream\w*)\b/i.test(maskedScan))) t.add("ai_call");
  if (PERSONAL.test(maskedScan)) t.add("personal_data");
  if (CREDS.test(maskedScan)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(maskedScan) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  // owner check
  let ownerCheck: Tri = "unknown";
  if (OWNER.test(scan)) ownerCheck = "yes";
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
