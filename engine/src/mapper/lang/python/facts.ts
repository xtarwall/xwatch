/**
 * Per-route facts for Python handlers: the same enums as the JS extractor (../../facts.ts), with Python patterns.
 * The default is "unknown"; "none" / "no" is said only when the pattern is unambiguous, because the brain's rules are
 * judged at 0 false positives (a guessed "none" becomes a false finding downstream).
 *
 * Inputs are comment-free code (`*Code`, strings kept) and the same text with strings blanked (`*Masked`). Nothing
 * matched is ever copied out.
 */
import { proof, provenKind } from "../../flow.ts";
import type { Method, Segment, Touch, Tri, AuthKind } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";

export interface PyHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** handler signature + body. */
  code: string;
  masked: string;
  /** decorators, class body (views), router / app dependencies, unconditional hooks: everything wrapped around it that
   *  may give a positive guard. */
  wrapCode: string;
  wrapMasked: string;
  /** masked text that may only BLOCK a "none", never give a guard: middleware, and hooks that branch on the request path,
   *  endpoint or method or return early (a hook guarding only /admin must not mark every route admin). */
  weakMasked: string;
  /** what each FastAPI `Depends(...)` / `Security(...)` in the signature resolved to, with the parameter it fills. */
  deps: DepRef[];
  /** the same for the wrap (router / include / decorator `dependencies=`). */
  wrapDeps: DepKind[];
  /** masked text of class-level helpers that scope the handler's data (`get_queryset` / `get_object`), when used. */
  ownerExtra: string;
  /** modules the handler's file imports. */
  imports: string[];
  /** false when the body lives somewhere not read (a generic view or viewset action the framework implements). */
  bodyKnown: boolean;
  /** path parameter names (local only). */
  params: string[];
  /** names of the repo's request-model classes (pydantic BaseModel, DRF serializers, marshmallow schemas). */
  models: ReadonlySet<string>;
  /** dependencies in the signature whose own code does not refuse a stranger, whatever they are called. */
  hollow?: string[];
}

/** A resolved dependency: a security scheme (session / api_key), something that cannot be a sign-in check (clear), or
 *  anything else (maybe: blocks a "none", never gives a guard). */
export type DepKind = "session" | "api_key" | "maybe" | "clear";
/** `scheme`: FastAPI's own reader of a credential (`HTTPBearer()`, `APIKeyHeader(...)`). It answers 401 when none was sent
 *  and takes any text for one, so it is no check; the handler may check what it hands over. */
export interface DepRef { kind: DepKind; param: string | null; name: string; scheme?: boolean }

export interface PySignals {
  /** a guard that runs before every route (Django LoginRequiredMiddleware, a DRF default permission, an app-wide hook). */
  globalGuard: boolean;
  /** DRF's DEFAULT_PERMISSION_CLASSES requires sign-in (applies to DRF views only). */
  drfGuard: boolean;
  globalRateLimit: boolean;
  rateLimitAnywhere: boolean;
  supabaseData: boolean;
}

// Guard patterns run on MASKED text (strings and comments blanked): a docstring saying "login_required" is not a guard.
const SIG = /\bconstruct_event\s*\(|\bcompare_digest\s*\(|\bverify_(signature|webhook\w*|header)\s*\(|\bvalidate_signature\s*\(|\bsvix\b|\bWebhookVerifier\b|\bunmarshal\s*\(/;
/** named admin guards: decorators, permission classes, mixins, dependency names. They count wherever they appear. */
const ADMIN_NAMED = /\b(IsAdminUser|staff_member_required|superuser_required|admin_required|require_admin|requires_admin|admin_only|IsSuperUser|require_role|roles_required|roles_accepted|permission_required|PermissionRequiredMixin)\b/;
/** attribute reads: they count only as a CHECK (an if/elif/assert that denies, a decorator, a permission method). */
const ADMIN_ATTR = /\b(is_superuser|is_staff|is_admin)\b|\bhas_role\s*\(/;
const ADMIN_ROLE = /\brole\b["']?\s*[\])]?\s*(==|!=)\s*(["'])(admin|owner|superadmin)\2/;
const APIKEY_NAMED = /\b(HasAPIKey|require_api_key|verify_api_key|check_api_key|validate_api_key|api_key_auth|get_api_key)\b/;
const SESSION_NAMED = /\b(login_required|jwt_required|auth_required|token_required|fresh_jwt_required|verify_jwt_in_request|LoginRequiredMixin|IsAuthenticated|get_current_user|get_current_active_user|current_active_user|require_user|require_login|requires_auth|UserPassesTestMixin|user_passes_test)\b|\bfastapi_users\.current_user\s*\(|\bDepends\s*\(\s*(get_)?current_\w*\s*\)/;
/** the refusal is for people who are NOT signed in. `if closed or request.user.is_authenticated: return 403` (a sign-up
 *  page) turns away the signed-in ones and guards nothing. */
const NOT_SIGNED_IN = /\bnot\s+\(?\s*(?:request\.user|current_user)\.is_authenticated\b|\.is_authenticated\s*(?:is|==)\s*False\b/;
const SIGNED_IN_ASSERT = /^[ \t]*assert[ \t]+(?:request\.user|current_user)\.is_authenticated\b/m;
const SESSION_ATTR = /\b(request\.user|current_user)\.is_authenticated\b/;
/** after an if/elif header: the branch denies (abort, raise, 401/403, redirect to sign-in). */
const DENY = /\babort\s*\(|\braise\b|\bHttpResponseForbidden\b|\bPermissionDenied\b|\bredirect\s*\(|\bredirect_to_login\s*\(|\bHTTP_40[13]\w*|\breturn\b[^\n]*\b40[13]\b/;
/** Anything that MAY be a sign-in check: its presence blocks a "none". Includes Depends(<name>) and decorators
 *  without a call, `request.user` / `current_user` / `g.user`, and any call whose name says auth. */
const AUTHISH_WRAP = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|user|User|staff|Staff|superuser|Security|Bearer|APIKey|api_key|secret)\w*\b/;
const AUTHISH_BODY = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|current_user|staff)\w*\s*\(|\brequest\.user\b|\bcurrent_user\b|\bg\.user\b|\brequest\.auth\b|\bself\.request\.user\b|\brequest\.headers\b|\brequest\.META\b|\bget_user\s*\(/;
/** Explicit "anyone may call this": DRF AllowAny. */
const ALLOW_ANY = /\bpermission_classes\s*=\s*[[(]\s*AllowAny\s*,?\s*[\])]|@permission_classes\s*\(\s*[[(]\s*AllowAny\s*,?\s*[\])]\s*\)/;

/** an owner key mentioned at all: never a "no" (the check may live where we cannot see it), but alone never a "yes". */
const OWNER_MENTION = /\b(user_id|owner_id|created_by|created_by_id|author_id|account_id|tenant_id|org_id|organization_id|workspace_id)\b|\b(self\.request\.user|request\.user|current_user|g\.user)\b/;
const OWNER_KEY = "(?:user|owner|author|created_by|account|tenant|org|organization|workspace)(?:_id)?";
const SIGNED_IN = ["self\\.request\\.user", "request\\.user", "current_user", "g\\.user", "request\\.auth"];
const DB_BY_ID = /\.objects\.(get|filter|update|delete|select_for_update)\b|\bget_object_or_404\s*\(|\.query\.(get|filter_by|filter|get_or_404)\b|\b(session|db)\.(get|query|execute|delete|scalar|scalars)\s*\(|\.(find_one|find_one_and_update|find_one_and_delete|delete_one|update_one)\s*\(|\bcursor\.execute\s*\(|\b\w*(?:cursor|cur)\.(?:execute|executemany)\s*\(|\bconnection\.cursor\s*\(|\.get_or_404\s*\(|\bselect\s*\(/;

const MONEY = /\bstripe\.|\bpaddle\b|\bPaymentIntent\b|\bcheckout\.Session\b|\bCharge\.create\b|\bRefund\.create\b|\bSubscription\.(create|modify|delete)\b/i;
const CREDITS = /\bcredits?\b|\bcredit_balance\b|\bbalance\b|\bquota\b|\bremaining_credits\b|\btokens_remaining\b/i;
const AI = /\.chat\.completions\.create\s*\(|\.messages\.create\s*\(|\.responses\.create\s*\(|\bgenerate_content\s*\(|\bChat(OpenAI|Anthropic|Groq|MistralAI)\s*\(|\ba?completion\s*\(|api\.openai\.com|api\.anthropic\.com/;
const AI_IMPORT = /^(openai|anthropic|google\.generativeai|google\.genai|groq|mistralai|litellm|cohere|langchain\w*)(\.|$)/;
const PERSONAL = /\b(email|emails|phone|phone_number|address|date_of_birth|dob|ssn|birthday|full_name|first_name|last_name|profile)\b/;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\b(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)\.(objects|query)\b|\bget_object_or_404\s*\(\s*(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee)\b|\.(get|query)\s*\(\s*(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee)\b|\bget_user_model\s*\(/;
const CREDS = /\b(password|password_hash|hashed_password|hash_password|make_password|check_password|set_password|bcrypt|argon2|passlib|api_key|api_keys|secret|client_secret|reset_token|refresh_token|private_key)\b/;
const UPLOAD = /\bUploadFile\b|\bFile\s*\(|\brequest\.files\b|\brequest\.FILES\b|\bFileField\b|\bImageField\b|\bupload_fileobj\s*\(|\bput_object\s*\(|\bMultiPartParser\b|\bFileUploadParser\b/;

const VALIDATES = /\.is_valid\s*\(|\bmodel_validate\w*\s*\(|\bparse_obj\s*\(|\bparse_raw\s*\(|\bvalidate\w*\s*\(|\bvalidate_on_submit\s*\(|\bserializer_class\s*=|\bget_serializer\s*\(|\bSchema\s*\(\s*\)\s*\.load\s*\(|\.load\s*\(\s*request\./;
const READS_INPUT = /\brequest\.(json|get_json|form|args|values|data|POST|GET|body|query_params|files|FILES)\b/;
const RAW_BODY_PARAM = /:\s*(dict|Dict|Any|typing\.Any)\b|=\s*Body\s*\(/;
const RATE = /\blimiter\.limit\s*\(|\bRateLimiter\s*\(|\bratelimit\b|\b(throttle_classes|ScopedRateThrottle|UserRateThrottle|AnonRateThrottle)\b|\brate_limit\w*\b|@limits\s*\(/;
const IDEMP = /idempotency|\bget_or_create\s*\(|\bupdate_or_create\s*\(|\bon_conflict\w*\s*\(|ON CONFLICT|\bselect_for_update\s*\(|\bprocessed_events?\b|\balready_processed\b|\bis_duplicate\b|\bdedupe\w*\b/i;
const ATOMIC_F = /\bF\s*\(\s*["']/;

export const PY_RATE_ANYWHERE = RATE;
export const PY_GLOBAL_RATE = /\bSlowAPIMiddleware\b|\bdefault_limits\s*=|["']DEFAULT_THROTTLE_CLASSES["']/;

/** Request-model classes in a file: pydantic BaseModel / SQLModel, DRF serializers, marshmallow / ninja schemas. */
export function modelClasses(masked: string): string[] {
  const out: string[] = [];
  for (const m of masked.matchAll(/^[ \t]*class[ \t]+(\w+)[ \t]*\(([^)\n]*)\)/gm)) {
    if (/\b(BaseModel|SQLModel|Serializer|ModelSerializer|Schema|ModelSchema|Form|ModelForm)\b/.test(m[2]) || /Schema|Serializer|Form\b|In\b|Create\b|Update\b/.test(m[2])) out.push(m[1]);
  }
  return out;
}

/** the check a text names, whether it holds or not. */
function positive(masked: string, scan: string, method: Method, sessionDep: boolean, apiKeyDep: boolean): AuthKind | null {
  if (SIG.test(masked)) return "signature";
  if (ADMIN_NAMED.test(masked) || inCheck(masked, scan, (m, c) => ADMIN_ATTR.test(m) || ADMIN_ROLE.test(c)) || permissionMethod(masked)) return "admin";
  if (APIKEY_NAMED.test(masked) || apiKeyDep || inCheck(masked, scan, (m, c) => /(["'])x-api-key\1/i.test(c) || /\b(x_)?api_?key\b/i.test(m))) return "api_key";
  if (SESSION_NAMED.test(neutralOptional(masked, method)) || sessionDep || inCheck(masked, scan, (m) => SESSION_ATTR.test(m) && NOT_SIGNED_IN.test(m)) || SIGNED_IN_ASSERT.test(masked)
    || (method !== "GET" && /\bIsAuthenticatedOrReadOnly\b/.test(masked))) return "session";
  return null;
}

export function pyHandlerFacts(h: PyHandler, sig: PySignals, drfView: boolean): HandlerFacts {
  const scan = h.code + "\n" + h.wrapCode;
  const maskedScan = h.masked + "\n" + h.wrapMasked;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const global = sig.globalGuard || (drfView && sig.drfGuard);

  // a middleware / conditional hook that touches the request's credentials or can refuse it MAY guard this route
  const weakBlocks = /\S/.test(h.weakMasked) && (AUTHISH_WRAP.test(h.weakMasked) || AUTHISH_BODY.test(h.weakMasked) || DENY.test(h.weakMasked));
  const sessionDep = h.deps.some((d) => d.kind === "session") || h.wrapDeps.includes("session");
  const apiKeyDep = h.deps.some((d) => d.kind === "api_key") || h.wrapDeps.includes("api_key");
  const depMaybe = h.deps.some((d) => d.kind !== "clear") || h.wrapDeps.some((d) => d !== "clear");

  // the handler's own name is not a call it makes: `def verify_webhook(` or `def get_current_user(` says nothing about a
  // sign-in check. Every guard test reads the body with that name blanked to underscores (same length, offsets aligned).
  const own = /(^|\n)([ \t]*(?:async[ \t]+)?def[ \t]+)(\w+)/.exec(h.masked);
  const unname = (x: string) => (own ? x.slice(0, own.index + own[1].length + own[2].length) + "_".repeat(own[3].length) + x.slice(own.index + own[0].length) : x);
  const body = unname(h.masked);
  const gMasked = body + "\n" + h.wrapMasked;
  const gScan = unname(h.code) + "\n" + h.wrapCode;
  const own_ = unname(h.code);
  // first what stands around the handler alone, then with its body: a check inside the body counts only when it stands in
  // the way of the work (flow.ts)
  // (the signature with its `Depends(...)` belongs to what stands around it; a dependency read and found hollow does not)
  const sigEnd = signatureOf(h.masked).length + (own ? own.index + own[0].length : 0);
  let head = body.slice(0, own ? sigEnd : 0);
  for (const n of h.hollow ?? []) head = head.split(n).join("_".repeat(n.length));
  const around = positive(head + "\n" + h.wrapMasked, gScan.slice(0, own ? sigEnd : 0) + "\n" + h.wrapCode, h.method, sessionDep, apiKeyDep);
  // Flask: `if not session.get("user_id"): abort(401)`. Only the way the handler goes on can make it a check
  const asksSession = !/\bsession\b/.test(signatureOf(body)) && inCheck(body, own_, (m) => /\bsession\s*(?:\[|\.get\s*\()|\bin\s+session\b/.test(m));
  const inside = positive(head + body.slice(head.length) + "\n" + h.wrapMasked, gScan, h.method, sessionDep, apiKeyDep) ?? (h.deps.some((d) => d.scheme) || asksSession ? "session" : null);
  let guard: AuthKind = "unknown";
  const proven = inside && inside !== around ? proof(own_, body, "python") : null;
  const kind = proven === null || !inside || inside === "none" || inside === "unknown" ? null : provenKind(proven, inside);
  if (kind && (kind !== "session" || !around)) guard = kind;
  else if (around) guard = around;
  else if (inside) guard = "unknown";
  else if (ALLOW_ANY.test(h.wrapMasked) && !AUTHISH_BODY.test(body) && !ADMIN_ATTR.test(body) && !sig.globalGuard && !weakBlocks) guard = "none";
  else if (h.bodyKnown && !global && !depMaybe && !ADMIN_ATTR.test(body) && !AUTHISH_WRAP.test(h.wrapMasked) && !weakBlocks
    && !AUTHISH_WRAP.test(injected(body)) && !AUTHISH_BODY.test(body)) guard = "none";

  const t = new Set<Touch>();
  // the body's own calls, not the file's imports: a Python module usually imports stripe once for all its routes
  if (MONEY.test(maskedScan) || tags.has("billing")) t.add("money");
  if (CREDITS.test(maskedScan)) t.add("credits");
  if (AI.test(scan) || (h.imports.some((s) => AI_IMPORT.test(s)) && /\b(openai|anthropic|client|model|generate\w*|stream\w*|invoke|chat)\b/i.test(h.masked))) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(maskedScan);
  const personalPath = h.segments.some((seg) => !/^[:{<*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(maskedScan) || PERSONAL_MODEL.test(maskedScan) || (dbAccess && personalPath)) t.add("personal_data");
  if (CREDS.test(maskedScan)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(maskedScan) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  let ownerCheck: Tri = "unknown";
  const paramRead = h.params.some((p) => new RegExp(`\\b${p}\\b`).test(h.masked)) || /\bself\.kwargs\b|\bkwargs\s*\[/.test(h.masked);
  // "yes" only when an owner key is compared to, or filtered by, the SIGNED-IN identity (request.user, current_user,
  // g.user, or a parameter an auth dependency injects). A client-supplied `user_id` (path, query or body) is the id
  // being asked for, not a check: it says "unknown", never "yes".
  const ownerText = h.masked + "\n" + h.ownerExtra;
  if (ownerScoped(ownerText, identities(h))) ownerCheck = "yes";
  else if (OWNER_MENTION.test(ownerText)) ownerCheck = "unknown";
  else if (h.bodyKnown && paramRead && DB_BY_ID.test(h.masked) && !(sig.supabaseData && /\.table\s*\(/.test(h.masked))
    && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  const sigText = signatureOf(h.code);
  const modelParam = [...sigText.matchAll(/:\s*([A-Z]\w*)/g)].some((m) => h.models.has(m[1]));
  if (VALIDATES.test(scan) || modelParam) validatesInput = "yes";
  else if (h.bodyKnown && (READS_INPUT.test(h.masked) || RAW_BODY_PARAM.test(signatureOf(h.masked)))) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (sig.globalRateLimit || RATE.test(scan)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (IDEMP.test(scan) || ATOMIC_F.test(scan)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

/** Signed-in identity expressions for this handler: the framework ones plus each parameter an auth dependency fills. */
function identities(h: PyHandler): string[] {
  const out = [...SIGNED_IN];
  for (const d of h.deps) {
    if (!d.param || d.kind === "clear" || !/^\w{1,64}$/.test(d.param)) continue;
    if (d.kind === "session" || /user|principal|identity|account|member|owner|caller|subject/i.test(d.param + " " + d.name)) out.push(d.param);
  }
  return out;
}

/** An owner key compared to / filtered by a signed-in identity (masked text: `["id"]` reads as `["xx"]`). */
export function ownerScoped(masked: string, ids: string[]): boolean {
  const ID = `(?:${ids.join("|")})(?![\\w])(?:\\.(?:id|pk|uuid)\\b|\\s*\\[\\s*["']\\w*["']\\s*\\])?`;
  const re = new RegExp([
    `\\b${OWNER_KEY}\\s*=(?!=)\\s*${ID}(?![\\w.(\\[])`, // filter(user=request.user), user_id=current_user.id
    `\\.${OWNER_KEY}\\s*(?:==|!=|\\bis\\b)\\s*${ID}`, // Model.owner_id == user["id"]
    `${ID}\\s*(?:==|!=)\\s*[\\w.]*\\.${OWNER_KEY}\\b`, // current_user.id != order.user_id
    `\\b(?:self\\.request\\.user|request\\.user|current_user|g\\.user)\\.\\w+\\.(?:objects\\.)?(?:get|filter|filter_by|all)\\s*\\(`, // request.user.orders.get(...)
  ].join("|"));
  return re.test(masked);
}

/** Optional sign-in reads as nothing: calls with optional=True / auto_error=False, `Optional[User] = Depends(...)`,
 *  names saying optional / or_none / maybe, and IsAuthenticatedOrReadOnly on a read. They still block a "none" (the
 *  AUTHISH tests run on the original text). */
export function neutralOptional(masked: string, method: string): string {
  const cut: [number, number][] = [];
  for (const m of masked.matchAll(/\b(optional\s*=\s*True|auto_error\s*=\s*False)\b/g)) {
    // the enclosing call: the nearest unmatched "(" before it (bounded look-back), and the callee name before that
    let depth = 0;
    for (let k = m.index! - 1; k >= 0 && k > m.index! - 400; k--) {
      const c = masked[k];
      if (c === ")" || c === "]" || c === "}") depth++;
      else if (c === "(" || c === "[" || c === "{") {
        if (depth === 0) { let b = k; while (b > 0 && /[\w.]/.test(masked[b - 1]) && k - b < 200) b--; cut.push([b, k]); break; }
        depth--;
      }
    }
  }
  let out = masked;
  if (cut.length) { const arr = masked.split(""); for (const [a, b] of cut) arr.fill(" ", a, b); out = arr.join(""); }
  out = out.replace(/(Optional\s*\[[^\]\n]{0,200}\]|\|\s*None)\s*=\s*(Depends|Security)\s*\(\s*[\w.]*/g, " ");
  out = out.replace(/\bAnnotated\s*\[\s*(Optional\s*\[[^\]\n]{0,200}\]|[\w.]+\s*\|\s*None)\s*,\s*(Depends|Security)\s*\(\s*[\w.]*/g, " ");
  out = out.replace(/\b\w*(optional|Optional|OPTIONAL|or_none|OrNone|maybe|Maybe)\w*\b/g, " ");
  if (method === "GET") out = out.replace(/\bIsAuthenticatedOrReadOnly\b/g, " ");
  return out;
}

/**
 * A real check in masked text: an if / elif / assert whose condition `hit`s and whose branch denies (abort, raise, a 401 /
 * 403 return, a redirect), or a decorator line that hits (`@user_passes_test(lambda u: u.is_staff)`). `code` is the same
 * text with strings kept, for conditions that need a string value (`role == "admin"`).
 */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  for (const m of masked.matchAll(/^[ \t]*(if|elif|assert)\b/gm)) {
    const s = m.index! + m[0].length;
    let e = s;
    for (let depth = 0; e < masked.length && e < s + 400; e++) {
      const c = masked[e];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (depth <= 0 && (c === ":" || c === "\n")) break;
    }
    if (!hit(masked.slice(s, e), code.slice(s, e))) continue;
    if (m[1] === "assert") return true;
    // the branch: the rest of the header line and the next three lines
    let end = e;
    for (let lines = 0; end < masked.length && end < e + 600; end++) if (masked[end] === "\n" && ++lines > 3) break;
    if (DENY.test(masked.slice(e, end))) return true;
  }
  for (const m of masked.matchAll(/^[ \t]*@[^\n]{0,400}/gm)) if (hit(m[0], code.slice(m.index!, m.index! + m[0].length))) return true;
  return false;
}

/** DRF / Django permission methods that return an admin attribute (`def has_permission(...): return request.user.is_staff`). */
function permissionMethod(masked: string): boolean {
  for (const m of masked.matchAll(/\bdef\s+(test_func|has_permission|has_object_permission)\b/g)) {
    if (/\breturn\b[^\n]*(\b(is_superuser|is_staff|is_admin)\b|\bhas_role\s*\()/.test(masked.slice(m.index!, m.index! + 400))) return true;
  }
  return false;
}

/** What the signature injects (FastAPI `Depends(...)` / `Security(...)`): only these can hide a sign-in check, so a
 *  parameter merely named `user_id` does not block a "none", while `Depends(get_session)` (ambiguous) does. */
function injected(masked: string): string {
  return [...signatureOf(masked).matchAll(/\b(Depends|Security)\s*\(([^()]*(\([^()]*\))?[^()]*)\)/g)].map((m) => m[0]).join("\n");
}

/** The `def ...(...)` header at the start of a handler's code (signature only). */
export function signatureOf(code: string): string {
  const m = /^\s*(async\s+)?def\s+\w+\s*\(/.exec(code);
  if (!m) return "";
  let d = 0;
  for (let k = m[0].length - 1; k < code.length; k++) {
    if (code[k] === "(" || code[k] === "[" || code[k] === "{") d++;
    else if (code[k] === ")" || code[k] === "]" || code[k] === "}") { d--; if (d === 0) return code.slice(0, k + 1); }
  }
  return code;
}
