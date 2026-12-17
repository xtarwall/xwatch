/**
 * Per-route facts for Python handlers: the same enums as the JS extractor (../../facts.ts), with Python patterns.
 * The default is "unknown"; "none" / "no" is said only when the pattern is unambiguous, because the brain's rules are
 * judged at 0 false positives (a guessed "none" becomes a false finding downstream).
 *
 * Inputs are comment-free code (`*Code`, strings kept) and the same text with strings blanked (`*Masked`). Nothing
 * matched is ever copied out.
 */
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
  /** decorators, class body (views), router / app dependencies, before_request hooks: everything wrapped around it. */
  wrapCode: string;
  wrapMasked: string;
  /** modules the handler's file imports. */
  imports: string[];
  /** false when the body lives somewhere not read (a generic view or viewset action the framework implements). */
  bodyKnown: boolean;
  /** path parameter names (local only). */
  params: string[];
  /** names of the repo's request-model classes (pydantic BaseModel, DRF serializers, marshmallow schemas). */
  models: ReadonlySet<string>;
}

export interface PySignals {
  /** a guard that runs before every route (Django LoginRequiredMiddleware, a DRF default permission, an app-wide hook). */
  globalGuard: boolean;
  /** DRF's DEFAULT_PERMISSION_CLASSES requires sign-in (applies to DRF views only). */
  drfGuard: boolean;
  globalRateLimit: boolean;
  rateLimitAnywhere: boolean;
  supabaseData: boolean;
}

const SIG = /\bconstruct_event\s*\(|\bcompare_digest\s*\(|\bverify_(signature|webhook\w*|header)\s*\(|\bvalidate_signature\s*\(|\bsvix\b|\bWebhookVerifier\b|\bunmarshal\s*\(/;
const ADMIN = /\b(IsAdminUser|staff_member_required|superuser_required|admin_required|require_admin|requires_admin|admin_only|IsSuperUser|is_superuser|is_staff|is_admin|has_role|require_role|roles_required|roles_accepted|permission_required|PermissionRequiredMixin)\b|\brole\s*(==|!=)\s*["'](admin|owner|superadmin)["']/;
const APIKEY = /\b(APIKeyHeader|APIKeyQuery|APIKeyCookie|HasAPIKey|require_api_key|verify_api_key|check_api_key|validate_api_key|api_key_auth|get_api_key)\b|["']x-api-key["']/i;
const SESSION = /\b(login_required|jwt_required|auth_required|token_required|fresh_jwt_required|verify_jwt_in_request|get_jwt_identity|LoginRequiredMixin|IsAuthenticated|IsAuthenticatedOrReadOnly|get_current_user|get_current_active_user|current_active_user|require_user|require_login|requires_auth|HTTPBearer|OAuth2PasswordBearer|HTTPBasic|UserPassesTestMixin|user_passes_test)\b|\brequest\.user\.is_authenticated\b|\bcurrent_user\.is_authenticated\b|\bfastapi_users\.current_user\s*\(|\bDepends\s*\(\s*(get_)?current_\w*\s*\)|\bSecurity\s*\(/;
/** Anything that MAY be a sign-in check: its presence blocks a "none". Includes Depends(<name>) and decorators
 *  without a call, `request.user` / `current_user` / `g.user`, and any call whose name says auth. */
const AUTHISH_WRAP = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|user|User|staff|Staff|superuser|Security|Bearer|APIKey|api_key|secret)\w*\b/;
const AUTHISH_BODY = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|current_user|staff)\w*\s*\(|\brequest\.user\b|\bcurrent_user\b|\bg\.user\b|\brequest\.auth\b|\bself\.request\.user\b|\brequest\.headers\b|\brequest\.META\b|\bget_user\s*\(/;
/** Explicit "anyone may call this": DRF AllowAny. */
const ALLOW_ANY = /\bpermission_classes\s*=\s*[[(]\s*AllowAny\s*,?\s*[\])]|@permission_classes\s*\(\s*[[(]\s*AllowAny\s*,?\s*[\])]\s*\)/;

const OWNER = /\b(user_id|owner_id|created_by|created_by_id|author_id|account_id|tenant_id|org_id|organization_id|workspace_id)\b|\b(user|owner|author|created_by|account|tenant)\s*=\s*(request\.user|current_user|self\.request\.user|user)\b|\brequest\.user\.(id|pk)\b|\bcurrent_user\.id\b|\bself\.request\.user\b/;
const DB_BY_ID = /\.objects\.(get|filter|update|delete|select_for_update)\b|\bget_object_or_404\s*\(|\.query\.(get|filter_by|filter|get_or_404)\b|\b(session|db)\.(get|query|execute|delete|scalar|scalars)\s*\(|\.(find_one|find_one_and_update|find_one_and_delete|delete_one|update_one)\s*\(|\bcursor\.execute\s*\(|\.get_or_404\s*\(|\bselect\s*\(/;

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

export function pyHandlerFacts(h: PyHandler, sig: PySignals, drfView: boolean): HandlerFacts {
  const scan = h.code + "\n" + h.wrapCode;
  const maskedScan = h.masked + "\n" + h.wrapMasked;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const global = sig.globalGuard || (drfView && sig.drfGuard);

  let guard: AuthKind = "unknown";
  if (SIG.test(scan)) guard = "signature";
  else if (ADMIN.test(scan)) guard = "admin";
  else if (APIKEY.test(scan)) guard = "api_key";
  else if (SESSION.test(scan)) guard = "session";
  else if (ALLOW_ANY.test(h.wrapMasked) && !AUTHISH_BODY.test(h.masked)) guard = "none";
  else if (h.bodyKnown && !global && !AUTHISH_WRAP.test(h.wrapMasked) && !AUTHISH_WRAP.test(injected(h.masked)) && !AUTHISH_BODY.test(h.masked)) guard = "none";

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
  // a path parameter named like an owner key (`/orgs/{org_id}/...`) is the id being asked for, not a check against
  // the signed-in user: it alone says neither yes nor no
  const scanNoParams = h.params.length ? scan.replace(new RegExp(`\\b(${h.params.join("|")})\\b`, "g"), "_") : scan;
  if (OWNER.test(scanNoParams)) ownerCheck = "yes";
  else if (OWNER.test(scan)) ownerCheck = "unknown";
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
