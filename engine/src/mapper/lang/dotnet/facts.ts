/**
 * Per-route facts for ASP.NET Core handlers: the same enums as the JS extractor (../../facts.ts), with C# patterns.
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

export interface NetHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** the handler: an action's attributes + signature + body, or a minimal-API lambda / method. */
  code: string;
  masked: string;
  /** everything wrapped around it that may give a positive guard: controller (and base) attributes, the endpoint's
   *  convention chain (`.RequireAuthorization()`), its route groups and their chains. */
  wrapCode: string;
  wrapMasked: string;
  /** masked text that may only BLOCK a "none", never give a guard: auth-like middleware and global filters. */
  weakMasked: string;
  /** an app-wide sign-in requirement covers this route (a fallback policy, a global AuthorizeFilter, MapControllers()
   *  .RequireAuthorization()). [AllowAnonymous] still opts out. */
  globalGuard: boolean;
  /** the base controller could not be read: its attributes may guard the route. */
  baseUnknown: boolean;
  /** a controller with [ApiController] (DataAnnotations on its DTOs are checked by the framework). */
  apiController: boolean;
  /** false when the body lives somewhere not read (a method group that could not be resolved). */
  bodyKnown: boolean;
  /** route parameter names (local only). */
  params: string[];
  /** DTO types that carry validation attributes. */
  validated: ReadonlySet<string>;
  /** authorization policy names whose definition requires a role / admin. */
  adminPolicies: ReadonlySet<string>;
  /** policies that ask for no signed-in user (`RequireAssertion(_ => true)`): their name on a route proves nothing. */
  loosePolicies?: ReadonlySet<string>;
  /** every policy whose name and rule were read, by its text and by the constant that holds it. */
  knownPolicies?: ReadonlySet<string>;
  /** an attribute or convention that may guard this route sits inside an `#if` group: the guard is never claimed
   *  either way (no guard from it, no "none"). */
  cond: boolean;
}

export interface NetSignals {
  globalRateLimit: boolean;
  rateLimitAnywhere: boolean;
  /** minimal-API validation is switched on (`builder.Services.AddValidation()`, .NET 10). */
  minimalValidation: boolean;
  supabaseData: boolean;
}

const SIG = /\bEventUtility\s*\.\s*(ConstructEvent|ValidateSignature)\w*\s*\(|\bVerify(Signature|Webhook\w*|Header)\s*\(|\bValidateSignature\s*\(|\bWebhook\s*\.\s*Verify\s*\(|\bRequestValidator\s*\(\s*[\w.]+\s*\)\s*\.\s*Validate\s*\(/;
/** a constant-time compare is a signature check only next to an HMAC (alone it is usually an API-key compare). */
const HMAC = /\bHMACSHA\d+\b|\bComputeHash\s*\(|\bHashData\s*\(/;
const ADMIN_NAMED = /\b(RequireAdmin|AdminOnly|AdminRequired|RequiresAdmin|AdminFilter|IsAdminFilter)\b/;
/** bounded repeats only (rule 10): a long identifier never costs more than a fixed window per occurrence. */
const APIKEY_NAMED = /(?:ApiKey|APIKey)\w{0,64}(?:Filter|Attribute|Auth|Required|Guard)/;
/** attribute names are read by attrNames() (one linear pass, the same normalising as index.ts parseAttrs); only the
 *  convention calls and `WithMetadata(new XAttribute())` are matched here, with no nested quantifier. */
const ANON_CALL = /\.\s*AllowAnonymous\s*\(|\bnew\s+(?:global\s*::\s*)?(?:[\w.]{0,300}\.)?AllowAnonymous(?:Attribute)?\s*[({]/;
const AUTH_CALL = /\.\s*RequireAuthorization\s*\(|\bnew\s+(?:global\s*::\s*)?(?:[\w.]{0,300}\.)?Authorize(?:Attribute)?\s*[({]/;
const VALIDATION_ATTRS = new Set(["Required", "StringLength", "Range", "EmailAddress", "MaxLength", "MinLength", "RegularExpression", "Phone", "Url", "CreditCard", "Compare", "Length", "AllowedValues", "DeniedValues", "Base64String"]);
/** Anything that MAY be a sign-in check: blocks a "none". */
const AUTHISH_WRAP = /\b\w*(Auth|auth|Login|login|Session|session|Token|token|Verify|verify|Permission|permission|Role|role|Guard|guard|Protect|protect|Admin|admin|Jwt|JWT|jwt|User|Claim|claim|Policy|policy|Bearer|ApiKey|APIKey|apiKey|Secret|secret|Signature|signature|Identity)\w*\b/;
// `User` = the controller's signed-in principal; a type argument (`QueryAsync<User>(...)`) is a model, not a check
const AUTHISH_BODY = /(?<![.\w<])User\b(?!\s*>)|\b(ClaimsPrincipal|IsInRole|IsAuthenticated|Claims|FindFirst\w*|GetUserId\w*|GetUserAsync|AuthenticateAsync|Authorization|AuthorizeAsync|IAuthorizationService|SignInManager|UserManager|Session)\b|\.\s*Headers\b|\bRequest\s*\.\s*Cookies\b|(?:Verify|Validate)(?:Token|ApiKey|Signature|Jwt)\w{0,64}\s*\(|\b\w*(ApiKey|apiKey|Jwt|jwt|AccessToken|accessToken|BearerToken|AuthToken|authToken)\w*\b/;
/** after an if header: the branch denies (Unauthorized, Forbid, a 401 / 403, a throw, a challenge). */
const DENY = /\b(Unauthorized|Forbid|Challenge)\s*\(|\bResults\s*\.\s*(Unauthorized|Forbid|Challenge|StatusCode)\s*\(|\bTypedResults\s*\.\s*(Unauthorized|Forbid|Challenge)\s*\(|\bStatusCode\s*\(\s*40[13]\b|\bStatus40[13]\w*|\bthrow\b/;
const ADMIN_ATTR = /\bIsInRole\s*\(|\bHasClaim\s*\(|\bIsAdmin\b|\bIsSuperUser\b/;
const ADMIN_STR = /admin|owner|superuser|superadmin|staff/i;
const SESSION_ATTR = /\bIdentity\s*\??\s*\.\s*IsAuthenticated\b/;

const OWNER_KEY = "(?:UserId|OwnerId|AuthorId|CreatedBy(?:Id)?|AccountId|TenantId|OrgId|OrganizationId|WorkspaceId|CustomerId|MemberId)";
const OWNER_MENTION = /\b(UserId|OwnerId|AuthorId|CreatedBy|CreatedById|AccountId|TenantId|OrgId|OrganizationId|WorkspaceId)\b|\bUser\s*\.\s*(FindFirst\w*|Identity|Claims|GetUserId)\b|\bHttpContext\s*\.\s*User\b|\bClaimTypes\b|\bGetUserId\w*\s*\(|(?<![.\w])User\s*[,)]|\b\w*[Cc]urrentUser\w*\b/;
const DB_BY_ID = /\.\s*(Find|FindAsync|FirstOrDefault|FirstOrDefaultAsync|SingleOrDefault|SingleOrDefaultAsync|First|FirstAsync|Single|SingleAsync|Where|Remove|ExecuteDelete|ExecuteDeleteAsync|ExecuteUpdate|ExecuteUpdateAsync)\s*\(|\b(Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|Execute|ExecuteAsync|ExecuteScalar\w*|FromSql\w*|ExecuteSql\w*)\s*[<(]/;

const MONEY = /\bStripe\b|\bPaymentIntent\w*|\b(Charge|Refund|Subscription|Invoice|Payout|Transfer)Service\b|\b(Charge|Refund|PaymentIntent)CreateOptions\b|\bCheckout\b|\bPaddle\b/;
const CREDITS = /\b(credits?|credit_?balance|creditBalance|balance|quota|remaining_?credits|tokens_?remaining)\b/i;
const AI = /\bChatClient\b|\bCompleteChat\w*\s*\(|\bGetChatCompletions?\w*\s*\(|\bOpenAIClient\b|\bAnthropicClient\b|\bGetClaudeMessage\w*\s*\(|\.\s*Messages\s*\.\s*Create\w*\s*\(|\bIChatClient\b|\bInvokePrompt\w*\s*\(|\bGenerateContent\w*\s*\(|api\.openai\.com|api\.anthropic\.com/;
const PERSONAL = /\b(Email|Emails|EmailAddress|PhoneNumber|Phone|Address|DateOfBirth|Dob|Ssn|Birthday|FullName|FirstName|LastName|Profile)\b/i;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\.\s*(Users|Accounts|Customers|Profiles|Members|People|Persons|Contacts|Patients|Employees|Students)\b|\bUserManager\b/;
const CREDS = /\b(Password|PasswordHash|HashPassword|VerifyHashedPassword|PasswordHasher|BCrypt|Argon2|ApiKey|ApiKeys|ClientSecret|Secret|ResetToken|RefreshToken|PrivateKey)\b/i;
const UPLOAD = /\bIFormFile\w*\b|\bRequest\s*\.\s*Form\s*\.\s*Files\b|\bMultipartReader\b|\bPutObjectAsync\s*\(|\bBlobClient\b|\bUploadAsync\s*\(/;

const VALIDATES = /\bMiniValidator\s*\.\s*TryValidate\s*\(|\bModelState\s*\.\s*IsValid\b|\.\s*Validate(Async)?\s*\(|\bTryValidateModel\s*\(|\bValidator\s*\.\s*(TryValidateObject|ValidateObject)\s*\(|\bWithParameterValidation\s*\(|\bAddEndpointFilter\s*<\s*\w*Validat\w*|\bIValidator\s*</;
const RAW_INPUT = /\b[Rr]equest\s*\.\s*(Body|Form|Query)\b|\bReadFromJsonAsync\s*<\s*(JsonElement|JsonDocument|JsonNode|JsonObject|dynamic|object|Dictionary)\b|\bJson(Document|Node)\s*\.\s*Parse\s*\(/;
const RAW_PARAM = /\b(JsonElement|JsonDocument|JsonNode|JsonObject|dynamic|ExpandoObject|Dictionary\s*<\s*string\s*,\s*object\??\s*>)\s+\w+\s*[,)=]/;
const RATE = /\bRequireRateLimiting\s*\(|\bEnableRateLimiting\b/;
const IDEMP = /idempoten|\bProcessedEvents?\b|\bAlreadyProcessed\b|\bIsDuplicate\b|\bDedup\w*|ON CONFLICT/i;

export const NET_RATE_ANYWHERE = /\bAddRateLimiter\s*\(|\bRequireRateLimiting\s*\(|\bEnableRateLimiting\b|\bIpRateLimit\w*|\bClientRateLimit\w*/;
export const NET_GLOBAL_RATE = /\bGlobalLimiter\s*=|\bUseIpRateLimiting\s*\(|\bUseClientRateLimiting\s*\(/;

/** DTO types with DataAnnotations: classes / records whose members or parameters carry validation attributes. */
export function validatedTypes(masked: string): string[] {
  const out: string[] = [];
  const heads = [...masked.matchAll(/\b(class|record|struct)\s+(\w+)/g)];
  for (let i = 0; i < heads.length; i++) {
    const m = heads[i];
    // windows never overlap (each ends at the next declaration), so the whole pass is linear
    const slice = masked.slice(m.index!, Math.min(m.index! + 4000, i + 1 < heads.length ? heads[i + 1].index! : masked.length));
    const open = slice.search(/[{;]/);
    const head = open < 0 ? slice : slice.slice(0, open);
    let body = "";
    if (open >= 0 && slice[open] === "{") { const close = slice.indexOf("}", open); body = slice.slice(open, close < 0 ? slice.length : close); }
    for (const a of attrNames(head + body)) if (VALIDATION_ATTRS.has(a)) { out.push(m[2]); break; }
  }
  return out;
}

/**
 * Names of the attributes in every outermost `[...]` list of `text` (masked), in one linear pass: `[A, B(x), C]`,
 * `[property: Required]`, `[global::X.Y.AllowAnonymousAttribute]` give A, B, C, Required, AllowAnonymous (namespace and
 * `Attribute` suffix stripped, as ASP.NET resolves them). No regex runs over a whole list (the old list regex was
 * exponential on `[P(1),P(1),…]`).
 */
export function attrNames(text: string): Set<string> {
  const out = new Set<string>();
  const n = text.length;
  let depth = 0, open = -1;
  for (let k = 0; k < n; k++) {
    const c = text[k];
    if (c === "[") { if (depth++ === 0) open = k; }
    else if (c === "]" && depth > 0 && --depth === 0) {
      // split [open+1, k) at depth-0 commas
      let d = 0, start = open + 1;
      for (let q = open + 1; q <= k; q++) {
        const x = text[q];
        if (q < k && (x === "(" || x === "[" || x === "{")) d++;
        else if (q < k && (x === ")" || x === "]" || x === "}")) d--;
        else if (q === k || (x === "," && d === 0)) {
          const nm = /^\s*(?:\w{1,64}\s*:(?!:)\s*)?(?:global\s*::\s*)?([\w.]{1,300})/.exec(text.slice(start, Math.min(q, start + 400)));
          if (nm) out.add(nm[1].split(".").pop()!.replace(/Attribute$/, ""));
          start = q + 1;
        }
      }
    }
  }
  return out;
}

export function netHandlerFacts(h: NetHandler, sig: NetSignals): HandlerFacts {
  const scan = h.code + "\n" + h.wrapCode;
  const maskedScan = h.masked + "\n" + h.wrapMasked;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const names = new Set([...attrNames(attrsOf(h.masked)), ...attrNames(h.wrapMasked)]);
  const anon = names.has("AllowAnonymous") || ANON_CALL.test(maskedScan);
  // the body without its own attribute lists ([Microsoft.AspNetCore.Authorization.AllowAnonymous] is not a sign-in check)
  const bodyMasked = h.masked.slice(attrsEnd(h.masked));
  const weakBlocks = /\S/.test(h.weakMasked) && (AUTHISH_WRAP.test(h.weakMasked) || DENY.test(h.weakMasked));
  // [AllowAnonymous] wins over [Authorize] wherever either sits: attribute-given guards count only without it
  const attrCode = anon ? "" : h.wrapCode + "\n" + attrsOf(h.code);
  const attrMasked = anon ? "" : h.wrapMasked + "\n" + attrsOf(h.masked);

  let guard: AuthKind = "unknown";
  let provenMemo: string | null | undefined;
  const held = (kind: "signature" | "admin" | "api_key" | "session") => { if (provenMemo === undefined) provenMemo = proof(h.code, h.masked, "csharp"); return provenMemo !== null && provenKind(provenMemo, kind) === kind; };
  const bodyCheck = SIG.test(h.masked) || inCheck(h.masked, h.code, (m) => ADMIN_ATTR.test(m) || SESSION_ATTR.test(m) || /\bapi_?key\b/i.test(m));
  if ((SIG.test(h.masked) || (/\bFixedTimeEquals\s*\(/.test(h.masked) && HMAC.test(h.masked))) && held("signature")) guard = "signature";
  else if (!anon && h.loosePolicies?.size && routePolicies(attrCode).some((x) => x === null || h.loosePolicies!.has(x) || !h.knownPolicies?.has(x)) && !/\bAuthorize\s*(?:\]|,)/.test(attrMasked)) guard = "unknown";
  else if (ADMIN_NAMED.test(attrMasked) || adminAttr(attrMasked, attrCode, h.adminPolicies)
    || (inCheck(h.masked, h.code, (m, c) => (ADMIN_ATTR.test(m) && (ADMIN_STR.test(c) || /\bIsAdmin\b/.test(m)))) && held("admin"))) guard = "admin";
  else if (APIKEY_NAMED.test(attrMasked) || (!anon && (names.has("ApiKey") || names.has("RequireApiKey"))) || (inCheck(h.masked, h.code, (m, c) => /(["'])x-api-key\1/i.test(c) || /\bapi_?key\b/i.test(m)) && held("api_key"))) guard = "api_key";
  else if ((!anon && (names.has("Authorize") || AUTH_CALL.test(attrMasked))) || (!anon && h.globalGuard) || (inCheck(h.masked, h.code, (m) => SESSION_ATTR.test(m)) && held("session"))) guard = "session";
  else if (bodyCheck) guard = "unknown";
  else if (anon && h.bodyKnown && !AUTHISH_BODY.test(bodyMasked) && !weakBlocks) guard = "none";
  else if (h.bodyKnown && !h.globalGuard && !h.baseUnknown && !AUTHISH_WRAP.test(h.wrapMasked) && !AUTHISH_WRAP.test(attrsOf(h.masked))
    && !weakBlocks && !AUTHISH_BODY.test(bodyMasked)) guard = "none";
  // a conditional (#if) attribute or convention: neither its guard nor its absence is claimed
  if (h.cond && guard !== "signature") guard = "unknown";

  const t = new Set<Touch>();
  if (MONEY.test(h.masked) || tags.has("billing")) t.add("money");
  if (CREDITS.test(h.masked)) t.add("credits");
  if (AI.test(h.code)) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(h.masked);
  const personalPath = h.segments.some((seg) => !/^[:{*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(h.masked) || PERSONAL_MODEL.test(h.masked) || (dbAccess && personalPath)) t.add("personal_data");
  if (CREDS.test(h.masked)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(h.masked) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  let ownerCheck: Tri = "unknown";
  const paramRead = h.params.some((p) => new RegExp(`\\b${p}\\b`, "i").test(bodyOf(h.masked)));
  if (ownerScoped(h.masked, identities(h.masked))) ownerCheck = "yes";
  else if (OWNER_MENTION.test(h.masked)) ownerCheck = "unknown";
  else if (h.bodyKnown && paramRead && dbAccess && !(sig.supabaseData && /\.\s*From\s*</.test(h.masked))
    && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  const sigText = signatureOf(h.masked);
  const dtoParam = [...sigText.matchAll(/\b([A-Z]\w*)\s*\??\s+\w+\s*[,)=]/g)].some((m) => h.validated.has(m[1]));
  if (VALIDATES.test(scan) || (dtoParam && (h.apiController || sig.minimalValidation))) validatesInput = "yes";
  else if (h.bodyKnown && (RAW_INPUT.test(h.masked) || RAW_PARAM.test(sigText))) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (sig.globalRateLimit || RATE.test(maskedScan)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (IDEMP.test(scan)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

/** The leading `[...]` attribute lists of a handler (an action's or a lambda's). Each list is read whole, however
 *  long (a cut list could lose its [AllowAnonymous]); one pass, so still linear. */
export function attrsOf(text: string): string {
  return text.slice(0, attrsEnd(text));
}
/** Offset just past the leading attribute lists (0 when there are none). */
export function attrsEnd(text: string): number {
  let k = 0, last = 0;
  for (let guardN = 0; guardN < 64; guardN++) {
    while (k < text.length && /\s/.test(text[k])) k++;
    if (text[k] !== "[") break;
    let d = 0, e = k;
    for (; e < text.length; e++) { if (text[e] === "[") d++; else if (text[e] === "]" && --d === 0) break; }
    k = e + 1;
    last = Math.min(k, text.length);
  }
  return last;
}

/** the policies a route names, by text or by the last part of a constant / `nameof`; null = a name that cannot be read. */
export function policyName(arg: string): string | null {
  const a = arg.trim(), lit = /^@?"([^"\n]{1,200})"$/.exec(a);
  return lit ? lit[1]! : /^(?:nameof\s*\(\s*)?(?:\w+\s*\.\s*){0,6}(\w{1,200})\s*\)?$/.exec(a)?.[1] ?? null;
}
function routePolicies(code: string): (string | null)[] {
  const out: (string | null)[] = [];
  for (const m of code.matchAll(/\bPolicy\s*=\s*([^,\])\n]{1,300}\)?)|\b(?:Authorize|RequireAuthorization)\s*\(\s*([^=()\n]{1,300}(?:\([^()\n]{0,200}\))?)\s*[,)]/g)) {
    if (m[2] !== undefined && /^\s*(?:Roles|AuthenticationSchemes)\s*$/.test(m[2])) continue;
    const t = (m[1] ?? m[2]!).trim();
    out.push(policyName(m[1] !== undefined && !t.includes("(") ? t.replace(/\)+$/, "") : t));
  }
  return out;
}

/** Roles = "Admin", Policy = "AdminOnly", RequireRole(...), RequireAuthorization("AdminPolicy") or a policy whose
 *  definition requires a role. */
function adminAttr(masked: string, code: string, adminPolicies: ReadonlySet<string>): boolean {
  if (/\bRequireRole\s*\(/.test(masked)) return true;
  for (const m of code.matchAll(/\b(Roles|Policy)\s*=\s*"([^"\n]{1,200})"/g)) if (m[1] === "Roles" || ADMIN_STR.test(m[2]) || adminPolicies.has(m[2])) return true;
  for (const m of code.matchAll(/\b(?:Authorize|RequireAuthorization)\s*\(\s*"([^"\n]{1,200})"/g)) if (ADMIN_STR.test(m[1]) || adminPolicies.has(m[1])) return true;
  return false;
}

/** The handler's parameter list: the first top-level (...) after its attributes. */
export function signatureOf(masked: string): string {
  const a = attrsOf(masked).length;
  const rest = masked.slice(0, Math.min(masked.length, 4000));
  let k = rest.indexOf("(", a > 0 ? Math.min(a, rest.length) : 0);
  if (k < 0) return "";
  const s = k;
  for (let d = 0; k < rest.length; k++) {
    if (rest[k] === "(") d++;
    else if (rest[k] === ")" && --d === 0) return rest.slice(s, k + 1);
  }
  return rest.slice(s);
}

/** The text after the parameter list (the body), so a parameter's declaration is not read as its use. */
function bodyOf(masked: string): string {
  const s = signatureOf(masked);
  const at = s ? masked.indexOf(s) + s.length : 0;
  return masked.slice(at);
}

/** Signed-in identity expressions: `User`, `HttpContext.User`, ClaimsPrincipal parameters and locals read from them. */
function identities(masked: string): string[] {
  const ids = ["User", "HttpContext\\s*\\.\\s*User"];
  for (const m of masked.matchAll(/\bClaimsPrincipal\s+(\w{1,64})\b/g)) ids.push(m[1]);
  for (const m of masked.matchAll(/\b(?:var|string|int|long|Guid|string\?|int\?|Guid\?)\s+(\w{1,64})\s*=\s*([^;\n]{0,300})/g)) {
    if (/\bUser\b|\bClaimTypes\s*\.\s*NameIdentifier\b|\bGetUserId\w*\s*\(|\bFindFirst\w*\s*\(|\bGetUserAsync\s*\(/.test(m[2])) ids.push(m[1]);
  }
  return [...new Set(ids)];
}

/** An owner key compared to / assigned from a signed-in identity. */
export function ownerScoped(masked: string, ids: string[]): boolean {
  const ID = `(?:${ids.join("|")})(?![\\w])(?:\\s*\\.\\s*(?:Id|UserId|FindFirstValue\\s*\\([^()\\n]{0,200}\\)|GetUserId\\s*\\(\\s*\\)))?`;
  const re = new RegExp([
    `\\.\\s*${OWNER_KEY}\\s*(?:==|!=)\\s*${ID}(?![\\w.(\\[])`,
    `${ID}\\s*(?:==|!=)\\s*[\\w.]*\\.\\s*${OWNER_KEY}\\b`,
    `\\b${OWNER_KEY}\\s*=(?!=)\\s*${ID}(?![\\w.(\\[])`,
  ].join("|"));
  return re.test(masked);
}

/**
 * A real check in masked text: an `if (...)` whose condition `hit`s and whose branch (the next statement or block,
 * bounded) denies. `code` is the same text with strings kept, for conditions that need a string value.
 */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  for (const m of masked.matchAll(/\bif\s*\(/g)) {
    const s = m.index! + m[0].length;
    let e = s;
    for (let d = 1; e < masked.length && e < s + 600; e++) {
      if (masked[e] === "(") d++;
      else if (masked[e] === ")" && --d === 0) break;
    }
    if (!hit(masked.slice(s, e), code.slice(s, e))) continue;
    if (DENY.test(masked.slice(e, e + 300))) return true;
  }
  return false;
}
