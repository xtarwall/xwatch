/**
 * Per-route facts for Ruby handlers (Rails actions, Sinatra routes): the same enums as the JS extractor
 * (../../facts.ts), with Ruby patterns. The default is "unknown"; "none" / "no" is said only when the pattern is
 * unambiguous, because the brain's rules are judged at 0 false positives.
 *
 * Inputs are comment-free code (`*Code`, strings kept) and the same text with literals blanked (`*Masked`). Nothing
 * matched is ever copied out. Every regex is static (never built from repo text) and has only bounded or disjoint
 * quantifiers, so it stays linear on hostile input.
 */
import { holds } from "../../flow.ts";
import type { AuthKind, Method, Segment, Touch, Tri } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";
import { prepareRb } from "./source.ts";

/** What a before-filter, route block, helper or body amounts to. "maybe" blocks a "none" and never gives a guard. */
export type GuardKind = "signature" | "admin" | "api_key" | "session" | "maybe" | "clear";
export interface RbGuard { kind: GuardKind; weak: boolean }

const SIG = /\bconstruct_event\b|\bsecure_compare\b|\bverify_(?:webhook\w{0,40}|\w{0,40}signature)\b|\bvalid_signature\?|\bWebhook\.verify\b|\bverify_header\b/;
const ADMIN_NAMED = /(?<![:\w])(?:authenticate_admin(?:_user)?!|require_admin!?|admin_required!?|admin_only!?|ensure_admin!?|check_admin!?|authorize_admin!?|verify_admin!?|require_superuser!?)(?![\w:])/;
const APIKEY_NAMED = /(?<![:\w])(?:authenticate_api_key!?|require_api_key!?|verify_api_key!?|check_api_key!?|authenticate_with_api_key!?)(?![\w:])/;
const SESSION_NAMED = /(?<![:\w])(?:authenticate_[a-z]\w{0,40}!|authenticate!|require_login|require_user!?|require_authentication|login_required|require_signed_in|require_sign_in|ensure_signed_in|ensure_logged_in|require_logged_in(?:_(?:user|member|account))?|doorkeeper_authorize!|authenticate_or_request_with_http_(?:basic|token|digest)|request_http_basic_authentication)(?![\w:])/;
const SESSION_HIT = /\b(?:current_[a-z]\w{0,30}|user_signed_in\?|signed_in\?|logged_in\?|authenticated\?|warden)(?!\w)|\b[A-Z]\w*\.current\.logged\?|\bCurrent\.(?:user|session)\b|\bsession\s*\[/;
const ADMIN_HIT = /\badmin\?|\bis_admin\b|\bsuperuser\?|\bstaff\?|\bhas_role\?\s*\(?\s*:(?:admin|owner|superadmin)\b/;
const ADMIN_ROLE = /\brole\s*==\s*["':](?:admin|owner|superadmin)\b/;
const APIKEY_HIT = /x-api-key|http_x_api_key|\bapi_key\b/i;
/** a branch that refuses the request. */
const DENY = /\bhead\s*\(?\s*(?::(?:unauthorized|forbidden|not_found)|40[134])\b|\bredirect_to\b|\bredirect\b|\bhalt\b|\braise\b|\brender\b[^\n]{0,200}\bstatus:\s*(?::unauthorized|:forbidden|:not_found|40[134])|\brequest_authentication\b|\brequest_http_\w{0,20}_authentication\b|\berror!\s*\(|\bthrow\s*\(?\s*:warden/;
/** a refusal of an unsigned-in / unauthorised caller (narrower than DENY: never a plain redirect, `raise` or 404, so a
 *  loader filter that redirects or raises RecordNotFound stays clear). A filter / helper body that refuses is never
 *  "clear" (item 8 of the review); it is "maybe" unless an identity check or a guard name says which kind. */
export const REFUSE = /\bhead\s*\(?\s*(?::(?:unauthorized|forbidden)|40[13])\b|\bhalt\s*\(?\s*\[?\s*40[13]\b|\brender\b[^\n]{0,200}\bstatus:\s*(?::unauthorized|:forbidden|40[13])\b|\bredirect_to\b[^\n]{0,120}\b(?:login|log_in|sign_in|signin|new_session|new_user_session|new_\w{1,30}_session)\w{0,30}|\braise\b[^\n]{0,60}(?:NotAuthorized|AccessDenied|Forbidden|Unauthorized|NotAuthenticated)\w{0,30}|\bthrow\s*\(?\s*:warden|\brequest_(?:http_\w{0,20}_)?authentication\b|\berror!\s*\([^\n]{0,80}\b40[13]\b/;
/** what may precede a statement on its piece of line: a lambda / block opener and its parameters. */
const STMT_LEAD = /^\s*(?:->\s*(?:\([^()\n]{0,80}\))?\s*|(?:lambda|proc)\s*)?(?:\{|do(?![\w]))?\s*(?:\|[^|\n]{0,80}\|)?\s*/;
const MODIFIER = /(?<![\w:.])(?:if|unless|while|until|rescue|and|or)(?![\w:?!])|&&|\|\|/;
/** Is the call matched by `re` at `idx` (length `len`) a whole, unconditional statement: it starts its statement (after
 *  a newline, `;`, `{`, `do |x|` or `->`) and nothing after it on the statement makes it conditional (`if`, `unless`,
 *  `&&`, `||`, `and`, `or`, `rescue`)? */
export function certainAt(masked: string, idx: number, len: number): boolean {
  let a = idx;
  while (a > 0 && masked[a - 1] !== "\n" && masked[a - 1] !== ";" && idx - a < 400) a--;
  const lead = masked.slice(a, idx);
  const ld = STMT_LEAD.exec(lead);
  if (!ld || ld[0].length !== lead.length) return false;
  let b = idx + len;
  while (b < masked.length && masked[b] !== "\n" && masked[b] !== ";" && b - idx < 400) b++;
  return !MODIFIER.test(masked.slice(idx + len, b));
}
const COND_BLOCK = new Set(["if", "unless", "case", "while", "until", "for", "begin"]);
/** A checker: is offset `idx` of this code nested in an `if` / `unless` / `case` / `while` / `until` / `for` / `begin`
 *  block (so a call there may not run)? The code is lexed once, lazily, from `code` (strings kept, so heredoc
 *  terminators are seen); a slice whose blocks do not balance counts as nested everywhere. */
export function nestedIn(code: string): (idx: number) => boolean {
  let blocks: { word: string; start: number; end: number }[] | null | undefined;
  return (idx) => {
    if (blocks === undefined) { const p = prepareRb(code); blocks = p.blocksOk ? p.blocks.filter((b) => COND_BLOCK.has(b.word)) : null; }
    return !blocks || blocks.some((b) => b.start < idx && idx < b.end);
  };
}

/** "yes" when some match of `re` is a certain statement, "cond" when it only appears conditionally, null when absent. */
function namedCall(masked: string, code: string, re: RegExp): "yes" | "cond" | null {
  const g = new RegExp(re.source, "g");
  let seen = false;
  let n = 0;
  let nested: ((idx: number) => boolean) | null = null;
  for (const m of masked.matchAll(g)) {
    seen = true;
    if (certainAt(masked, m.index!, m[0].length) && !(nested ??= nestedIn(code))(m.index!)) return "yes";
    if (++n > 256) break;
  }
  return seen ? "cond" : null;
}

/** anything that touches the caller's identity or credentials: blocks a "none". */
const AUTHISH = /(?<![:\w])[a-z_]{0,30}(?:auth|login|logged_in|signed_in|session|token|verify|permission|role|guard|protect|admin|jwt|current_|warden)\w{0,30}[!?]?(?![\w:])|\brequest\.headers\b|\bCurrent\.(?:user|session)\b|\bsession\s*\[/;

const OWNER_KEY = "(?:user|owner|author|creator|account|tenant|org|organization|workspace|member|customer)(?:_id)?";
const IDENT = "(?:@?current_[a-z]\\w{0,30}|Current\\.user)(?:&?\\.id)?";
const OWNER_SCOPED = new RegExp([
  `\\b(?:@?current_[a-z]\\w{0,30}|Current\\.user)&?\\.[a-z]\\w{0,40}\\.(?:find|find_by!?|where|find_sole_by|first|find_each|includes|order|lock)\\b`, // current_user.orders.find(…)
  `\\b${OWNER_KEY}:\\s*${IDENT}(?![\\w.(\\[])`, // where(user: current_user), user_id: current_user.id
  `\\b${OWNER_KEY}\\s*=>\\s*${IDENT}(?![\\w.(\\[])`,
  `\\.${OWNER_KEY}\\s*(?:==|!=)\\s*${IDENT}`, // order.user_id == current_user.id
  `${IDENT}\\s*(?:==|!=)\\s*[\\w@.]{0,60}\\.${OWNER_KEY}\\b`,
  `(?<![\\w:])authorize!?(?:\\s*\\(|[ \\t]+[@:\\w])`, // Pundit authorize @order, CanCanCan authorize! :read, @order
  `\\bpolicy_scope\\s*\\(|\\baccessible_by\\s*\\(`,
].join("|"));
const OWNER_MENTION = /\b(?:user_id|owner_id|account_id|tenant_id|org_id|organization_id|workspace_id|member_id|customer_id|created_by|author_id)\b|\bcurrent_[a-z]\w{0,30}|\bCurrent\.user\b/;
const DB_BY_ID = /\b(?!ENV\b)[A-Z]\w{0,60}(?:::[A-Z]\w{0,60}){0,4}\s*(?:\.(?:find|find_by!?|find_sole_by|where|first|with_pk|update|update_all|destroy|delete|destroy_by|delete_by|lock)\b|\[)|\bDB\s*\[|\.exec_query\s*\(|\.execute\s*\(/;

const MONEY = /\bStripe(?:::|\.)|\bPaddle(?:::|\.)|\bLemonSqueezy\b|\bPaymentIntent\b|\bCheckout::Session\b|\bCharge\.create\b|\bRefund\.create\b|\bSubscription\.(?:create|update|cancel)\b/;
const CREDITS = /\bcredits?\b|\bcredit_balance\b|\bbalance\b|\bquota\b|\bremaining_credits\b/i;
const AI = /\bOpenAI::Client\b|\bAnthropic::Client\b|\.chat\s*\(\s*parameters:|\.messages\.create\s*\(|\.chat\.completions\.create\b|\.responses\.create\b|\bRubyLLM\.chat\b|\bLangchain::LLM\b|\bGemini\.new\b|\.generate_content\s*\(|api\.openai\.com|api\.anthropic\.com/;
const PERSONAL = /\b(?:email|emails|phone|phone_number|address|date_of_birth|dob|ssn|birthday|full_name|first_name|last_name|profile)\b/;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\b(?:User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)\s*(?:\.(?:find\w{0,10}|where|create!?|update\w{0,4}|all|first|destroy\w{0,4}|delete\w{0,4})\b|\[)/;
const CREDS = /\b(?:password|password_digest|password_confirmation|encrypted_password|has_secure_password|authenticate_by|api_key|api_keys|api_token|secret|client_secret|reset_password_token|refresh_token|private_key)\b/;
const UPLOAD = /\.attach\s*\(|\bUploadedFile\b|\bparams\s*\[\s*:(?:file|upload|attachment|avatar|image|photo|document)\b|\bput_object\s*\(|\bupload_file\s*\(|\[:tempfile\]/;
const VALIDATES = /\.permit\s*\(|\bparams\.expect\s*\(|\bvalid\?|\.validate!?\b|\bContract\.new\b|\bJSON::Validator\b|\bschema\.(?:call|validate)\b/;
const READS_INPUT = /\bparams\.(?:require|fetch|dig|to_unsafe_h|to_h|slice|values_at)\b|\brequest\.(?:body|raw_post|POST|request_parameters|params)\b|\bJSON\.parse\s*\(\s*request\b/;
const PARAM_KEY = /\bparams\s*\[\s*(?::([A-Za-z_]\w{0,63})|["']([A-Za-z_]\w{0,63})["'])/g;
const PARAM_FN = /\bparams\.(?:fetch|require|expect|dig)\s*\(\s*:([A-Za-z_]\w{0,63})/g;
export const RB_RATE = /\brate_limit\b|\bthrottle\b|\bRack::Attack\b|\bRatelimit\b/;
const IDEMP = /idempoten|\bfind_or_create_by!?\b|\bcreate_or_find_by!?\b|\bupsert(?:_all)?\b|\bwith_lock\b|\block!|RecordNotUnique|processed_?events?\b|already_processed|\bdedupe\w{0,20}/i;

/** A named guard (filter or helper name), or null. */
export function namedKind(name: string): GuardKind | null {
  if (/^(?:authenticate_admin(?:_user)?!?|require_admin!?|admin_required!?|admin_only!?|ensure_admin!?|check_admin!?|authorize_admin!?|verify_admin!?|require_superuser!?)$/.test(name)) return "admin";
  if (/^(?:authenticate_api_key!?|require_api_key!?|verify_api_key!?|check_api_key!?|authenticate_with_api_key!?)$/.test(name)) return "api_key";
  if (/^verify_\w{0,40}signature!?$|^verify_webhook\w{0,40}$/.test(name)) return "signature";
  if (/^(?:authenticate_[a-z]\w{0,40}!|authenticate!|require_login|require_user!?|require_authentication|login_required|require_signed_in|require_sign_in|ensure_signed_in|ensure_logged_in|require_logged_in(?:_(?:user|member|account))?|doorkeeper_authorize!)$/.test(name)) return "session";
  return null;
}

/**
 * A real check in masked text: `deny if/unless cond`, `cond || deny` / `cond or deny`, or an `if` / `unless` /
 * `elsif` line whose next three lines deny. `code` is the same text with strings kept (`role == "admin"`).
 */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  let s = 0;
  for (let lines = 0; s < masked.length && lines < 20_000; lines++) {
    let e = masked.indexOf("\n", s);
    if (e < 0) e = masked.length;
    const lm = masked.slice(s, e), lc = code.slice(s, e);
    const k = /(?<![\w:.])(?:if|unless|elsif)(?![\w:?!])/.exec(lm);
    if (k) {
      const before = lm.slice(0, k.index);
      const kw = k[0].length;
      if (before.trim() === "") {
        let b = e;
        for (let n = 0; b < masked.length && n < 3; n++) { const nx = masked.indexOf("\n", b + 1); b = nx < 0 ? masked.length : nx; }
        if (hit(lm.slice(k.index + kw), lc.slice(k.index + kw)) && DENY.test(masked.slice(e, b))) return true;
      } else if (DENY.test(before) && hit(lm.slice(k.index + kw), lc.slice(k.index + kw))) return true;
    }
    const o = /\|\||(?<![\w:.])or(?![\w:])/.exec(lm);
    if (o && hit(lm.slice(0, o.index), lc.slice(0, o.index)) && DENY.test(lm.slice(o.index))) return true;
    s = e + 1;
  }
  return false;
}

/** What a piece of code (a filter body, helper, route block or action body) amounts to. */
export function classifyText(masked: string, code: string): GuardKind {
  if (!/\S/.test(masked)) return "clear";
  if (SIG.test(masked)) return "signature";
  // a named guard counts only as a whole, unconditional statement, not nested in an `if` / `unless` / `case` block
  // (`authenticate_user! if request.format.html?` lets JSON callers through: maybe)
  const adm = namedCall(masked, code, ADMIN_NAMED), key = namedCall(masked, code, APIKEY_NAMED), ses = namedCall(masked, code, SESSION_NAMED);
  if (adm === "yes" || inCheck(masked, code, (m, c) => ADMIN_HIT.test(m) || ADMIN_ROLE.test(c))) return "admin";
  if (key === "yes" || inCheck(masked, code, (_m, c) => APIKEY_HIT.test(c))) return "api_key";
  if (ses === "yes" || inCheck(masked, code, (m) => SESSION_HIT.test(m))) return "session";
  if (adm || key || ses || AUTHISH.test(masked)) return "maybe";
  return "clear";
}

export const STRENGTH: Record<GuardKind, number> = { clear: 0, maybe: 1, session: 2, api_key: 3, admin: 4, signature: 5 };

export interface RbHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** the handler's own body (action def or route block). */
  code: string;
  masked: string;
  /** bodies that run for this route without being guards: applied loader filters (`set_order`), called helpers. */
  extraCode: string;
  extraMasked: string;
  /** resolved filters, route blocks, global middleware and called guard helpers. */
  guards: RbGuard[];
  /** false when the body lives somewhere not read (an action with no def, a controller not found). */
  bodyKnown: boolean;
  /** path parameter names (local only). */
  params: string[];
  /** a Rails `rate_limit` that applies to this action. */
  rateYes: boolean;
  /** CanCanCan load_and_authorize_resource / authorize_resource applies. */
  authz: boolean;
}

export interface RbSignals { globalRateLimit: boolean; rateLimitAnywhere: boolean }

export function rbHandlerFacts(h: RbHandler, sig: RbSignals): HandlerFacts {
  const masked = h.masked + "\n" + h.extraMasked;
  const code = h.code + "\n" + h.extraCode;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const all = [...h.guards];
  // the action's own name is not a check (`def set_role`, `def admin_report`): blanked (same length) before reading
  const def = /^(\s*def[ \t]+(?:self\.)?)([A-Za-z_]\w*[!?]?)/.exec(h.masked);
  const unname = (x: string) => (def ? x.slice(0, def[1].length) + "_".repeat(def[2].length) + x.slice(def[0].length) : x);
  const own = classifyText(unname(h.masked), unname(h.code));
  if (own !== "clear") all.push({ kind: own, weak: own === "maybe" || !holds(h.code, unname(h.masked), "ruby") });
  let best: GuardKind = "clear";
  for (const g of all) if (!g.weak && g.kind !== "maybe" && STRENGTH[g.kind] > STRENGTH[best]) best = g.kind;

  let guard: AuthKind = "unknown";
  if (best === "signature" || best === "admin" || best === "api_key" || best === "session") guard = best;
  else if (h.bodyKnown && !h.authz && !all.some((g) => g.kind !== "clear")) guard = "none";

  const t = new Set<Touch>();
  if (MONEY.test(masked) || tags.has("billing")) t.add("money");
  if (CREDITS.test(masked)) t.add("credits");
  if (AI.test(code)) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(masked);
  const personalPath = h.segments.some((seg) => !/^[:*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(masked) || PERSONAL_MODEL.test(masked) || (dbAccess && personalPath)) t.add("personal_data");
  if (CREDS.test(masked)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(masked) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  const keys = new Set<string>();
  for (const m of code.matchAll(PARAM_KEY)) keys.add(m[1] ?? m[2]);
  for (const m of code.matchAll(PARAM_FN)) keys.add(m[1]);
  const paramRead = h.params.some((p) => keys.has(p));
  let ownerCheck: Tri = "unknown";
  if (h.authz || OWNER_SCOPED.test(masked)) ownerCheck = "yes";
  else if (OWNER_MENTION.test(masked)) ownerCheck = "unknown";
  else if (h.bodyKnown && paramRead && dbAccess && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  if (VALIDATES.test(masked)) validatesInput = "yes";
  else if (h.bodyKnown && ([...keys].some((k) => !h.params.includes(k) && k !== "format") || READS_INPUT.test(masked))) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (h.rateYes || sig.globalRateLimit || RB_RATE.test(masked)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (IDEMP.test(code)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}
