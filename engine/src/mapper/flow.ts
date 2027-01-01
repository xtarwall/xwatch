/**
 * Does a sign-in check really stand in the way? The fact extractors find the NAME of a check; this file reads the code
 * around it as a small tree of statements and follows the one question that matters: can the work be reached by a caller
 * nobody has recognised? It only ever takes trust away. `holds` answers true when every way to the work (or, in a
 * middleware, every way on to the next handler) passes the check first, and false for everything else: a check that is
 * missing, optional, joined with another condition, made for one method, caught and forgotten, not awaited, made after
 * the write, or written in a way this reader does not follow. The caller then says "unknown", never "session".
 *
 * Text only (`masked` has strings blanked, `code` keeps them, offsets are the same). One bracket table and one walk with
 * a single cursor: linear in the text. Bounded: 64 KB of text, 40 levels, 4,000 statements; past that the answer is false.
 */
import { ERR_HELPER, harmless } from "./answer.ts";
import type { AnswerLang } from "./answer.ts";
import { EVERYBODY } from "./limits.ts";
import { DIFFERS, Known, personKey, personKeys } from "./known.ts";

/** "jvm" is Java, where a statement ends with ";"; "kotlin" shares its words and ends with the line. */
export type FlowLang = "js" | "go" | "php" | "jvm" | "kotlin" | "csharp" | "python" | "ruby";
/** "handler": the text does the work itself. "gate": it hands the request on with a call (`next()`). "filter": it lets the
 *  request on by simply ending or returning (a FastAPI dependency, a Rails filter, a gin middleware). */
export type FlowMode = "handler" | "gate" | "filter";

export interface FlowOptions {
  /** further calls of this repo that refuse by themselves (names), and calls whose answer says who is calling. */
  enforce?: ReadonlySet<string>;
  read?: ReadonlySet<string>;
  /** names that sound like a check and, read in this repo, are none (or are told to be optional). */
  distrust?: ReadonlySet<string>;
  /** functions of the repo whose whole work is to refuse (`a.abort401(ctx)`). */
  refuses?: ReadonlySet<string>;
  /** the only answers that stop the request, where most do not (gin: `Abort...`). */
  refuse?: RegExp;
  /** what hands the request on, where it is not `next()` (a Python decorator calls the function it wraps). */
  pass?: RegExp;
  /** places that say who is calling (`user` of `req.user`) and that code of this repo fills with something nobody has
   *  checked: a header, a guest. Finding something there proves nothing. */
  doubt?: ReadonlySet<string>;
  /** calls whose answer is there for everybody, signed in or not (Clerk's `auth()`): only a part of it says who is calling. */
  always?: ReadonlySet<string>;
}

type Fn = { nodes: Node[]; params: string };
type Node =
  | { k: "if"; cond: Span; then: Node[]; else: Node[] | null }
  | { k: "try"; body: Node[]; catches: Node[][]; last: Node[] | null }
  | { k: "maybe"; head: Span; body: Node[]; cases: boolean }
  | { k: "stmt"; at: Span; fns: Fn[]; skip: Span[] };
interface Span { start: number; end: number }

const MAX_TEXT = 64 * 1024, MAX_DEPTH = 40, MAX_NODES = 4_000;

interface Words { enforce: RegExp; read: RegExp; self: RegExp; guest: RegExp | null; raw: RegExp; exit: RegExp | null; refuse: RegExp }
const NEVER = /(?!)/;
const WORDS: Record<Exclude<FlowLang, "kotlin">, Words> = {
  js: {
    enforce: /(?<![\w$])(?:auth\.protect|(?:[\w$]+\.)?(?:require(?:Auth|User|Session|Login|Admin|Role|ApiKey|Authentication)|ensure(?:Authenticated|Auth|LoggedIn|Admin)|assert(?:Admin|Auth|Authenticated|User|Session))|jwt\.verify|jwtVerify|(?:[\w$]+\.)*constructEvent(?:Async)?|(?:[\w$]+\.)*webhooks\.unmarshal|(?:wh|webhook|svix)\.verify)\s*\(/,
    read: /(?<![\w$])(?:[\w$]+\??\.)*(?:auth\.(?:getUser|getSession|api\.getSession)|getServerSession|currentUser|getAuth|auth|isAuthenticated|authenticate|verifyToken|verifyJWT|verifyJwt|checkAuth|getToken|getSession|getIronSession|validateRequest|isAdmin|checkAdmin|hasRole|requireRole|verifyApiKey|checkApiKey|validateApiKey|verifyWebhook\w*|verify\w{0,20}Signature|validateSignature|timingSafeEqual|validateSession\w*|getCurrentUser|getCurrentSession)\s*(?:<[^<>()]{0,80}>)?\(/,
    self: /^(?:(?:req|request|ctx|context|c|event|res)\??\.(?:state\??\.|locals\??\.)?(?:user|auth|session\??\.(?:user|userId|passport|uid|account|isLoggedIn|loggedIn))\b|(?:c|ctx|context)\.(?:get|var)\s*[(.]\s*["']?(?:user|session|auth|userId|jwtPayload)|[\w$.?]*\b(?:role|isAdmin|is_admin)\b)/,
    guest: null,
    raw: /\bheaders?\b|\bcookies?\b|\bauthorization\b|\bbearer/i,
    exit: /^(?:await\s+)?(?:redirect|permanentRedirect|notFound|unauthorized|forbidden|error|process\.exit)\s*\(/,
    refuse: /\b40[1347]\b|[uU]nauthori[sz]ed|[fF]orbidden|\bredirect\b|\bnext\s*\(\s*(?!\s*\))/,
  },
  go: {
    enforce: NEVER,
    read: /(?:\b[\w]+\.)*\b(?:[rR]equire(?:Auth|User|Login|Session|APIKey|ApiKey|Admin|Role)\w*|[eE]nsureAuth\w*|[mM]ustAuth\w*|[iI]s(?:Authenticated|Admin|LoggedIn|SignedIn)|[vV]erify(?:Token|JWT|APIKey|Signature|Webhook\w*)|[cC]heck(?:APIKey|Auth|Session|Token)\w*|[vV]alidate(?:APIKey|Token|Session)\w*|[hH]asRole|[rR]equireAnyRole|[aA]uthenticate\w*|\w*(?:UserFrom|userFrom|CurrentUser|currentUser|ClaimsFrom|claimsFrom|IdentityFrom|PrincipalFrom)\w*|\w*(?:[vV]erify|[vV]alidate|[pP]arse|[cC]heck)\w*(?:Session|Claims|Token|Auth|JWT|Credential)\w*|\w*(?:[gG]et|[fF]ind|[lL]ookup|[lL]oad|[rR]ead|[pP]arse|[cC]heck)\w*(?:User|Session|Claims|Token|Auth|Identity|Principal|Credential)\w*(?=\s*\(\s*(?:w\s*,\s*)?(?:r|req|request|c|ctx)(?:\.Request)?(?:\.Context\(\))?\s*\))|jwt\.Parse\w*|jwtauth\.FromContext|ConstructEvent\w*|ConstantTimeCompare|hmac\.Equal|BasicAuth)\s*\(|\.Context\(\)\.Value\s*\(|\b(?:c|ctx)\.(?:Get|MustGet|Locals|Value|GetString|GetInt\w*|GetUint\w*)\s*\(/,
    self: /^(?:[\w.]*\.(?:Role|IsAdmin)\b|(?:sessions\.Default\(\s*\w+\s*\)|\w*[sS]ess(?:ion)?\w*)\.(?:Get\s*\(|Values\s*\[)\s*")/,
    guest: null,
    raw: /\bHeader\b|\bGetHeader\s*\(|\bCookies?\s*\(|\bBearer|\bAuthorization\b/,
    exit: /^(?:panic|log\.Fatal\w*|os\.Exit)\s*\(/,
    refuse: /\b40[13]\b|\bStatus(?:Unauthorized|Forbidden|Found|SeeOther|TemporaryRedirect|NotFound)\b|\bAbort\w*\s*\(|\b[eE]rr\w*(?:Unauthorized|Forbidden|Unauthenticated|Auth\w*)|\bNewHTTPError\s*\(|\bhttp\.(?:Error|Redirect)\s*\(|\b\w*(?:[uU]nauthorized|[uU]nauthenticated|[fF]orbidden|[rR]edirect\w*)\s*\(|\bcodes\.(?:Unauthenticated|PermissionDenied)\b|\bCode(?:Unauthenticated|PermissionDenied)\b/,
  },
  php: {
    enforce: /\bdenyAccessUnlessGranted\s*\(|\bGate::authorize\s*\(|->authorize\s*\(|\bWebhook::constructEvent\s*\(|->authenticate\s*\(/,
    read: /\bAuth::(?:check|user|id|guard|attempt)\s*\(|\bauth\s*\([^()]*\)\s*->\s*(?:check|user|id)\s*\(|(?<!\$(?!(?:this|request|req|r)\b|\w{0,40}(?:[sS]ecurity|[aA]uth|[tT]oken|[gG]uard|[sS]torage))\w{1,60})->(?:user|getUser)\s*\(\s*\)|\bGate::(?:allows|check)\s*\(|->(?:can|isGranted|hasRole|isAdmin|hasValid\w*Signature\w*|hasValidSignature)\s*\(|\bhash_equals\s*\(|\bhash_hmac\s*\(|\bverify\w*(?:Signature|Token|Webhook|Key|Hash|Header)\w*\s*\(|\bpassword_verify\s*\(|->(?:tokenCan|check|validate\w*Token)\s*\(/,
    self: /^(?:\$\w+(?:->\w+)*->(?:is_admin|role)\b|\$user\b|\$_SESSION\b)/,
    guest: /\bAuth::guest\s*\(|\bauth\s*\([^()]*\)\s*->\s*guest\s*\(|\bGate::denies\s*\(|->cannot\s*\(/,
    raw: /->(?:get|query|input)\s*\(\s*['"]\w*(?:key|token|secret|signature)\w*['"]|->header\s*\(|->headers\b|->bearerToken\s*\(|->cookie\s*\(|\$_SERVER\b|->get(?:Password)\s*\(|->input\s*\(\s*['"](?:\w*token|api_?key)/i,
    exit: /^(?:abort|exit|die)\b/,
    refuse: /\b40[13]\b|\bHTTP_(?:FORBIDDEN|UNAUTHORIZED)\b|\bredirect\s*\(|[rR]edirect|\bAuthenticationException\b|\bAuthorizationException\b|\bAccessDenied|\bUnauthorized|->unauthenticated\s*\(|->guest\s*\(/,
  },
  jvm: {
    enforce: /\bconstructEvent\s*\(/,
    read: /\bgetUserPrincipal\s*\(|\bisAuthenticated\s*\(|\bgetAuthentication\s*\(|\bisUserInRole\s*\(|\bprincipal\s*(?:<[^<>\n]{0,200}>)?\s*\(|\bcall\.(?:principal|authentication|sessions)\b|\b(?:verify|validate|check)\w*(?:Token|Signature|Session|Key|Jwt|Webhook)\w*\s*\(|\bconstructEvent\s*\(|\b\w*(?:[cC]urrentUser|[aA]uthenticate)\w*\s*\(|\bget\w*(?:User|Session|Account)\w*\s*\(\s*(?:request|req|call|exchange)\s*[,)]|\b(?:MessageDigest\.isEqual|hasRole|hasAuthority|isAdmin)\s*\(/,
    self: /^(?:[\w.]*\b(?:principal|authentication|currentUser|user)\b|[\w.()?]*\b(?:getRole|isAdmin|role)\b)/,
    guest: /\bAnonymousAuthenticationToken\b/,
    raw: /\bgetHeader\s*\(|\bgetCookies\s*\(|\bheaders?\b|\bapi_?key\b|\btoken\b/i,
    exit: null,
    refuse: /\b40[13]\b|\bUNAUTHORIZED\b|\bFORBIDDEN\b|Unauthorized|Forbidden|\bsendError\s*\(|\bsendRedirect\s*\(|respondRedirect|redirect:/,
  },
  csharp: {
    enforce: /\bConstructEvent\s*\(/,
    read: /\bIsAuthenticated\b|\bIsInRole\s*\(|\bHasClaim\s*\(|\bUser\s*[?!]?\.\s*FindFirst(?:Value)?\s*\(|\b(?:Verify|Validate|Check)\w*(?:Token|Signature|Session|Key|Webhook)\w*\s*\(|\bConstructEvent\s*\(|\bFixedTimeEquals\s*\(|\bGetUser(?:Async|Id)\s*\(\s*(?:HttpContext\s*\.\s*)?(?:User|HttpContext)\s*[,)]|\bUser\.GetUserId\s*\(|\bIsAdmin\b|\bAuthorizeAsync\s*\(/,
    self: /^(?:[\w.?!()]*\bUser\b[\w.?!]*\b(?:IsAuthenticated|IsAdmin|Role)\b|[\w.?!]*\b(?:Role|IsAdmin)\b|[\w.?!]*\bCurrentUser\b)/,
    guest: null,
    raw: /\bHeaders?\b|\bCookies\b|\bapi_?key\b|\btoken\b/i,
    exit: null,
    refuse: /\b40[13]\b|\bUnauthorized|\bForbid|\bChallenge\s*\(|\bRedirect/,
  },
  python: {
    enforce: /\b(?:jwt\.decode|verify_jwt_in_request|require_user|require_login|requires_auth|require_admin|requires_admin|require_api_key|verify_api_key|\w*Webhook\.construct_event|stripe\.\w*construct_event|construct_event)\s*\(/,
    read: /\b(?:get_current_user|get_current_active_user|current_active_user|get_user(?=\s*\(\s*request\s*[,)])|authenticate|get_jwt_identity|get_jwt|decode_\w*(?:token|jwt|session)\w*|jwt\.decode|compare_digest|(?:verify|validate|check)_\w*(?:auth|key|token|session|signature|webhook|jwt|credential|header)\w*|has_role|has_perm\w*|has_permission\w*|\w*(?:current_user|user_from|session_user|load_session)\w*)\s*\(/,
    self: /^(?:(?:self\.)?request\.session\s*(?:\[|\.get\s*\()|[\w.]*(?:request\.user|current_user|g\.user|user)\.(?:is_authenticated|is_staff|is_superuser|is_admin|is_active|role\b|has_\w+)|g\.user\b|session\s*(?:\[|\.get\s*\()|[\w.]*\brole\b|[\w.]*\bis_admin\b|request\.auth\b)/,
    guest: /\bis_anonymous\b/,
    raw: /\brequest\.(?:headers|cookies|META)\b|\b(?:token|credentials?|authorization|api_?key|x_api_key|bearer|jwt|sid|session_id|cookie)\b/i,
    exit: /^(?:abort|flask\.abort|sys\.exit)\s*\(/,
    refuse: /\b40[13]\b|\bUNAUTHORIZED\b|\bHTTP_40[13]|\bredirect\w*\s*\(|\bPermissionDenied\b|\bHttpResponseForbidden\b|\bNotAuthenticated\b|\bAuthenticationFailed\b|[uU]nauthori[sz]ed|\b\w*(?:credentials|auth)\w*_(?:exception|error)\b|(?<!\w)\w{0,80}(?:Unauthori[sz]ed|Forbidden|Auth\w*)(?:Error|Exception)?\b/,
  },
  ruby: {
    enforce: /(?<![:\w.])(?:authenticate_[a-z]\w{0,40}!|authenticate!|authenticate_or_request_with_http_\w+|doorkeeper_authorize!|require_\w{1,40}!|ensure_\w{1,40}!|authorize_\w{1,40}!|verify_\w{1,40}!|check_\w{1,40}!)(?![\w:])|\bWebhook\.construct_event\b|\bconstruct_event\b/,
    read: /(?<![:\w])(?:current_[a-z]\w{0,30}|user_signed_in\?|signed_in\?|logged_in\?|authenticated\?|secure_compare|valid_signature\?|verify_\w{0,30}(?:token|signature|key|session|webhook|auth)\w{0,10}|valid_\w{0,30}(?:token|key|session)\w{0,10}\?|authenticate_\w{1,40}|find_signed\w*|resume_session|find_session_by_\w+|has_role\?|admin\?|warden)(?![\w:])/,
    self: /^(?:[A-Z]\w*\.current\.logged\?|@?current_[a-z]\w*|Current\.(?:user|session|\w+)|session\s*\[|@(?:user|session|current\w*|account|member)\b|[\w.@&]*\b(?:admin\?|is_admin|superuser\?|staff\?|role|is_moderator\??|moderator\?))/,
    guest: null,
    raw: /\brequest\.(?:headers|env|authorization)\b|\bcookies\b|\bparams\s*\[\s*:?["']?\w*(?:token|key)/i,
    exit: /^(?:halt|error!|not_found!?|raise|throw)\b/,
    refuse: /\bhead\s*\(?\s*(?::(?:unauthorized|forbidden|not_found)|40[134])\b|\bhalt\b|\bredirect_to\b|\bredirect\b|\brender\b|\braise\b|\brequest_\w*authentication\b|\berror!\s*\(|\bthrow\b|\bdeny_\w+|\baccess_denied\b/,
  },
};
/** words that write or act: done before the check, the check comes too late. */
const WRITES = /(?<![\w$])([dD]elete|[rR]emove|[dD]estroy|[iI]nsert|[uU]pdate|[uU]psert|[sS]ave|[dD]rop|[wW]ipe|[pP]urge|[tT]runcate|[tT]ransfer|[cC]harge|[rR]efund|[pP]ublish|[eE]xec|[eE]xecute|[sS]endMail|[sS]end_mail|[dD]eliver_now|[dD]eliver_later|[cC]reate|[bB]ulk_create|[wW]rite_text|[uU]nlink|[rR]mSync)(?:[A-Z_]\w{0,80}|!|s)?[ \t\n]{0,40}(?:\(|$)/g;
const NOT_A_WRITE = /(?:^|\.|->|::)(?:hash|hmac|mac|digest|h|cookies?\(?\)?|headers?|map|cache|params|searchParams|crypto|jwt|logger|log|console|res|response|z|Joi|yup|schema)\w*\)?(?:\.|->|::)$|^(?:hash|hmac|mac|cookies?|headers?|map|cache|crypto|jwt|log(?:ger)?|console)/i;
const MAKES = /^[cC]reate(?:Client|Server\w*|Hmac|Hash|Context|Logger|Supabase\w*|Route\w*|Schema|Browser\w*|Request\w*|Middleware\w*|Response\w*|Error\w*|Table\w*)|^create_(?:client|app|engine|access_token|logger)/;
/** worked out with a key of our own: no longer what the caller sent, and `.update(` on it writes nothing. */
const DIGEST = /hmac|digest|createHash|hashlib|\bhash\w*\s*\(|\bsign(?:ature)?\w*\s*\(/i;
/** the name a statement calls, read once from its first 600 characters. */
const CALLEE = /^\s*(?:await\s+)?((?:[\w$@]+\??(?:\.|->|::)){0,24})(\$?[A-Za-z_]\w*[!?]?)\s*(?:<[^<>()]{0,80}>)?\s*\(/;
/** a call with one of these words FIRST in its name only looks something up or gets something ready; any other call whose
 *  answer nobody takes does something. `disableAccount` is not `count`, `resetAll` is not `set`. */
const PREPARES = new Set("connect init initialize log logger limit throttle set header headers parse validate valid check verify cors status wait load get read fetch debug trace metric metrics track start open close lock require ensure assert auth authenticate authorize warn info error print printf println fprintf config configure decode bind unmarshal end use prepare measure span cache response res next defer super sleep preload boot with when".split(" "));
const LOOKS = new Set("find query select count list exists has is import cookies params form text json body cookie search lookup build make to from new format filter map sort parse resolve compute calculate sum digest hexdigest all any min max len length string int str number array object first last one by current extract cut now date time uuid random hash hmac sign encode encrypt decrypt compare equal match include includes contains in can should may allow known trim lower upper split join slice concat replace keys values entries url path env param input request header session user token crypto buffer promise zod schema safe collect context model model_validate retrieve peek pick client remote route default optional try normalize sanitize clean convert serialize deserialize dump dumps loads".split(" "));
/** `dbConnect`, `applyRateLimit`: a preparing word at the END counts behind one of these only. */
const LEADS = new Set("db mongo mongoose redis prisma orm sql apply with run do rate request req app server client".split(" ")), TAILS = new Set("connect connection init limit throttle log logger params headers cookies config context client".split(" "));
const wordsOf = (name: string): string[] => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** SQL text handed to the database as it is; `req.query(...)`, `url.Query()` are no databases. */
const RAW_SQL = /(?<![\w])(\$?(?:execute|query)Raw(?:Unsafe)?|sql|query|Query|QueryRow|QueryContext|raw|Raw|unsafe|statement|unprepared|affectingStatement|select|createNativeQuery|createQuery|FromSqlRaw|SqlQueryRaw)[ \t\n]{0,20}(?:<[^<>()]{0,80}>)?([(`])/g;
const DB_NAME = /(?:^|\W)\$?\w*(?:db|pool|client|conn|connection|pg|sql|tx|trx|knex|database|mysql|prisma|sequelize|cursor|DB|entityManager|em)\w*\W*$/i, NOT_DB = /(?:^|\W)\$?(?:req|request|ctx|c|context|url|uri|URL|params|router|route|this|self)\W*$/;
/** an answer handed to the caller by a statement of its own. */
const SENDS = /^\s*(?:await\s+)?(?:(?:res|response|reply|resp|w|rw|writer|ctx|c|context)\b[^;]{0,400}?\.\s*(?:json|jsonp|send|render|write|end|sendFile|download|pipe|respond\w*|Write|WriteString|WriteHeader|JSON\w*|String|HTML|XML|File|Data|Stream|Blob|Render|getWriter|getOutputStream|Send\w*)\s*\(|[\w.()]{0,80}\bEncode\s*\(|fmt\.Fprint\w*\s*\(|io\.(?:Copy|WriteString)\s*\(|http\.Serve[A-Z]\w*\s*\(|render\b|echo\b|print\b|readfile\s*\(|send_file\b|send_data\b|call\.respond\w*\s*\()/;
const REDIRECT = /redirect|\bto_route\b|\bRedirect|->guest\s*\(/i;
const ERR_NAME = /^(?:e|err|error|denied|failure|problem|res|response|resp|failed|reject\w*|unauthori\w+|\w*(?:Err|Error|_err|_error|Response))$/;
const WHO_NAME = /user|auth|session|claims|token|member|account|principal|identity|payload|^me$|caller|uid|^sub$|profile|admin|viewer|actor|owner|^data$|^ok$|login|^found$|exists|valid|cred/i;
/** names a helper of the repo or a library gives the refusal it hands back. */
const REFUSAL_PART = /\.(?:response|error|err|denied|failure|redirect)$/;
const NULLISH = /^(?:null|undefined|nil|None|false|False|0|""|''|``|DBNull\.Value|void 0)$/;
/** JavaScript: answers that are `null` when nobody is there, and places that are `undefined` then. `=== null` proves
 *  something only for the first, `=== undefined` only for the second; `== null` is right for both. */
const GIVES_NULL = /(?<![\w$])(?:getServerSession|currentUser|auth\.api\.getSession|getToken)\s*\(|\.(?:findUnique|findFirst|findOne|findById|maybeSingle)\s*\(|\bheaders\(?\)?\.get\s*\(|\b(?:cookieStore|searchParams)\.get\s*\(/, GIVES_UNDEFINED = /^(?:req|request)\??\.(?:user\b|auth\b|session\??\.\w|headers\s*[.[]|cookies\s*[.[])|\bres\.locals\??\.\w|\.rows\s*\[\s*0\s*\]|\brows\s*\[\s*0\s*\]|\.find\s*\(\s*\(?\w+\)?\s*=>/;
/** an answer that is true or false and nothing else. */
const YES_OR_NO = /(?:^|[.>:?])\s*(?:is|has|can|check|verif|valid|allow|contains|exists|includes|equals|compare|safeEqual|timingSafeEqual|hash_equals|hmac\.Equal|tokenCan)\w*[?!]?\s*(?:\([\s\S]*\))?\s*$|\bis_(?:authenticated|anonymous|staff|superuser|active)\s*$|\b\w+_(?:signed|logged)_in\?\s*$|\b(?:signed|logged)_in\?\s*$/i;
/** a number that counts something: 0 when nothing was found. */
const COUNTED = /(?:\.|->|&\.)\s*(?:length|size|count|rowCount|Count|RowsAffected|num_rows)\s*(?:\(\s*\))?\s*$|^\s*(?:len|count|sizeof)\s*\(/;
/** what the caller sent, next to a credential the caller sent: equal means nothing. */
const SENT = /\b(?:req|request|ctx|c|context)\b[\w.?>()-]{0,200}\b(?:body|query|params?|form|args|values|json|input|post|get|nexturl|url|data|files|getparameter|postform|formvalue|querystring|routevalues)\b|\$_(?:GET|POST|REQUEST)\b|->(?:input|query|post|json|all)\s*\(|\bparams\s*\[|\bsearchParams\b|\.(?:FormValue|PostFormValue|PathValue)\s*\(|\.URL\.Query\s*\(|\bgetParameter\s*\(/i;
/** a value that stands in the code: a text, a number, a constant, a name of a list (`Role.ADMIN`, `RoleAdmin`, `:admin`). */
const WRITTEN_OUT = /^(?:["'`\d:-]|(?:[\w$]+(?:\.|::))*[A-Z][A-Z0-9_]*$|\w*[rR]oles?\w*(?:\.|::)\w+$|(?:\w+\.)?Role[A-Z]\w*$)/;
const EQUAL_FN = /equal|compare|same|match/i;
/** Go: the second answer that is true or false; and the forms whose second answer is no error: `x.(T)`, `m[k]`, `c.Get(k)`. */
const OK_NAME = /^(?:ok|found|exists?|valid|is[A-Z]\w*|has[A-Z]\w*|\w+O[kK])$/, COMMA_OK = /(?:\.\s*\([^()]*\)|\])\s*$|\b(?:c|ctx)\.Get\s*\([^()]*\)\s*$/;
/** Go: a call that says whether a credential is good, not one that looks a row up. */
export const VERIFYING = /\bjwt\w*\.|(?:[pP]arse|[vV]erif|[vV]alidat|[aA]uthenticat|[dD]ecode|[cC]heck|[rR]ead)\w*(?:Token|JWT|Jwt|Claims|Session|Credential|Auth|Signature|Cookie)?\w*\s*\(|\bFromContext\s*\(/;
/** a token taken apart by a function that never looks at its signature. `jwt.decode(token, secret)` of JavaScript is one of them
 *  too: jsonwebtoken takes options there, and only the old jwt-simple verifies. Which package it is is not looked up. */
const OPENS = /\b(?:jwt_?decode|decode_?jwt|parse_?unverified|(?:get_)?unverified_\w+|loads_unsafe|ReadJwtToken|ReadJsonWebToken|parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims)\s*\(|\b(?:SignedJWT|JWTParser)\.parse\s*\(|\bparser\s*\(\s*\)\s*->\s*parse\s*\(/i;
/** the same by hand: `atob(token.split(".")[1])`. */
const BY_DOT = /(?:split|Split|explode|partition)\s*\(?\s*["'](?:\\\\|\\)?\.["']/, UNBASE = /base64|b64|atob|Base64/;
/** a token that is unpacked and never verified is still only what the caller sent. */
const UNPACKS = /^\s*(?:await\s+)?(?:[\w$]+(?:\([^()]*\))?\.)*(?:jwt_?decode|decode_?jwt|decode|decodeToken|atob|b64decode|b64_decode|base64\w*|parse_?unverified|get_?unverified\w*|unverified\w*|json_decode|parse|loads)\s*\(/i;
/** checks of Python that answer at once; any other one inside an `async def` is a promise until it is awaited. */
const PY_ASYNC = /^(?:get_current\w*|current_\w+|authenticate\w*|requires?_\w+|verify_(?:api_key|session|token|user)\w*|validate_session\w*|\w*(?:current_user|user_from|session_user|load_session)\w*)$/;
const YES_FN = /^(?!is_?(?:string|array|object|number|function|empty|blank|nil|null|defined|iterable|undefined|instance)\b)(?:is|has|check|verif|valid|known|allow|exist|match|contain|compare|auth|can|lookup|find|equal|ok|good|include|secure)/i;
const NO_FN = /(?:invalid|bad|missing|empty|blank|unknown|denied|IsNullOrEmpty|IsNullOrWhiteSpace|nil|null)/i;
const RAW_OP = /(?:^|\.|->|::)(?:trim\w*|split\w*|replace\w*|substr\w*|slice|fields|to_?string|to_?lower\w*|to_?upper\w*|strip|removeprefix|string|str|get|first|at|partition|parts|bearer\w*|header|headers|cookies?|join|cut|explode|startsWith|hasPrefix)\w*\s*\(?[^()]*\)?/i;

/** what the caller wrote into the request by himself: a role or a name read from there is a claim, not a fact. */
const CALLER_WROTE = /(?:\b(?:req|request|ctx|c|context|r|Request|event)|\$request)\b(?:\??\.(?:req|request|HttpContext|Request))?\??(?:\.|->)\s*(?:body|query\w*|params?|form|args|values|json|get_json|input|post|data|GET|POST|all|url|nextUrl|URL|FormValue|PostFormValue|PathValue|headers?|Headers?|cookies?|Cookies?|getParameter|getHeader|Query|Form|RouteValues)\b|\bparams\s*[\[.]|\bsearchParams\b|\$_(?:GET|POST|REQUEST|COOKIE)\b|\bcookies\s*\[|\bgetParameter\s*\(|\bheaders\s*\(\s*\)/;
/** a role or an admin flag says something only when it hangs on the person. */
const ROLE_WORD = /^([\s\S]*?)(?:[gG]etRole|\b(?:role|isAdmin|is_admin|Role|IsAdmin))\b/, HAS_PERSON = /user|auth|session|account|member|principal|profile|claims|token|\bme\b|viewer|admin|actor|caller|identity|current|payload|decoded|staff|employee|owner/i;
/** a part of an answer that is always there, which only a signed-in caller has. */
const PERSON = /^(?:user|userId|user_id|uid|sub|id|session|sessionId|isLoggedIn|loggedIn|isAuthenticated|isSignedIn|sessionClaims|claims|orgId|email|username|admin|isAdmin|account|accountId|profile|member|role)$/;
/** Supabase and iron-session hand back an object whoever asks. */
const ALWAYS_THERE = /^(?:[\w$]+\??\.)*(?:auth\.(?:getUser|getSession)|getIronSession)\s*(?:<[^<>()]{0,80}>)?\s*\(/;
/** the places of a request that say who is calling. */
const PERSON_PLACE = /^(?:jwtPayload|user|userId|auth|account|member|principal|currentUser|viewer|identity|role|isAdmin|session|admin|claims|loggedIn|isLoggedIn|isAuthenticated|uid)$/;
/** checks that prove something by themselves, without looking who was put where. */
const CHECKS_ITSELF = /verif|jwt|decode|compare|equal|construct|hmac|signature|passw|hash/i;
/** the names of headers and cookies read in a text. "secret": one of them carries a credential; "person": they only say a
 *  user's id, name or role, which anybody can write; "other": neither; null = no name is written there. */
const SENT_NAMES = /(?:headers?|cookies?|\bMETA|_SERVER|_COOKIE|environ|\benv)\b[\w.()>-]{0,24}?[\[(]\s*(?:["'`]|:(?=\w))([\w-]{1,80})|\b(?:headers|cookies)\??\.(?!(?:get|has|set|fetch|signed|encrypted|permanent|getFirst|firstHeader|delete|append|entries|keys|values|items)\b)([A-Za-z]\w{0,80})/gi;
const SECRET_NAME = /auth|token|jwt|bearer|secret|passw|credential|signature|hmac|sess|sid$|key$|(?:^|[-_])(?:sid|key|sig|hash|digest|nonce|otp|assertion|webhook)(?:$|[-_])/i, PERSON_NAME = /(?:^|[-_])(?:\w*user(?:name)?|uid|e?mail|name|roles?|account|tenant|org|groups?|member|login|admin|customer|client)(?:[-_]?(?:id|name))?$|(?:user|account|member|customer)[-_]?id$|authenticated|verified|logged/i;
export function sentName(c: string): "secret" | "person" | "other" | null {
  let out: "person" | "other" | null = null, n = 0;
  for (const x of c.matchAll(SENT_NAMES)) {
    if (++n > 20) break;
    const name = x[1] ?? x[2]!;
    if (/signed|encrypted/i.test(x[0].slice(0, x[0].length - name.length))) return "secret"; // the framework checked it
    if (PERSON_NAME.test(name)) out = "person"; else if (SECRET_NAME.test(name)) return "secret"; else out ??= "other";
  }
  return out;
}

/* ------------------------------------------------ reading the text into statements ------------------------------------------------ */

/** the body of a key function: does every way out hand back a key of our own? Of the token only its method, `kid` and `alg`
 *  may be looked at, and those pick the key, they never are the key. */
function ownKeyFunc(m: string, c: string, token: string): boolean {
  const use = new RegExp(`(?<![\\w.])${token}(?!\\w)(?!\\s*\\.\\s*Method\\b)(?!\\s*\\.\\s*Header\\s*\\[\\s*"(?:kid|alg)"\\s*\\])`);
  if (use.test(c)) return false;
  const named = [token, ...[...c.matchAll(new RegExp(`(\\w+)\\s*(?:,\\s*\\w+\\s*)?:?=\\s*(?:fmt\\.\\w+\\()?${token}\\.Header\\b`, "g"))].map((x) => x[1]!)], uses = new RegExp(`(?<![\\w.])(?:${named.join("|")})(?!\\w)`);
  let n = 0;
  for (const r of m.matchAll(/\breturn\b([^\n;}]{0,300})/g)) {
    n++;
    if (!uses.test(r[1]!)) continue;
    if (!/^\s*(?!byte\b|string\b|fmt\.|strings\.|hex\.|base64\.|bytes\.)[\w.]+(?:\[\s*\w+\s*\]|\(\s*\w+\s*\))\s*(?:,\s*nil\s*)?$/.test(r[1]!) || /^\s*nil\s*,/.test(r[1]!)) { if (!/^\s*nil\s*,/.test(r[1]!)) return false; }
  }
  return n > 0 && ![...m.matchAll(/(\w+)\s*:?=(?!=)([^\n;]*)/g)].some((x) => !named.includes(x[1]!) && !/^(?:_|ok)$/.test(x[1]!) && uses.test(x[2]!.replace(/\b\w+\.Method\b/g, "")));
}
const LISTS = /\.(?:Query|QueryContext|Queryx|QueryxContext|NamedQuery|Exec|ExecContext|Raw)\s*\(|\.(?:Select|SelectContext|Find|Scan|Pluck|Count)\s*\(/, ONE_ROW = /\.(?:First|Take|Last|FirstOrFail|QueryRow\w*|Get|GetContext|One|Only)\s*\(/;
/** a lookup whose answer is there even when nothing was found: a list, a result object, a query that has not run, an
 *  Optional. That it is there says nothing; how many it holds, or its first one, does. */
const MANY: Partial<Record<FlowLang, RegExp>> = {
  js: /\.(?:query|execute|findMany|\$?queryRaw\w*|raw|all|select|toArray|aggregate|findAll|scan|list)\s*\([^()]*\)\s*(?:\.\s*(?:from|where|limit|exec|lean|orderBy|innerJoin|leftJoin|toArray)\s*\([^()]*\)\s*)*$|\.find\s*\(\s*\{[^()]*\)\s*(?:\.\w+\s*\([^()]*\)\s*)*$/,
  python: /\.(?:filter|filter_by|where|query|scalars|execute|select|all)\s*\([^()]*\)\s*$/,
  php: /(?:->|::)(?:where\w*|get|all|query|prepare|select|newQuery|execute)\s*\([^()]*\)\s*$/,
  ruby: /\.(?:where|all|limit|order|joins|includes|select)\b\s*(?:\([^()]*\))?\s*$/,
  jvm: /\.(?:find\w*|query\w*|getResultList|lookup\w*|list\w*)\s*\([^()]*\)\s*$/,
  csharp: /\.(?:Where|ToList|ToListAsync|ToArray|ToArrayAsync|AsQueryable|Select)\s*\([^()]*\)\s*$/,
};
/** the first one of a list, or the question whether it holds any. */
const FROM_MANY = /(?:\[\s*0\s*\]|\.at\(\s*0\s*\)|(?:\.|->)(?:first|First\w*|exists|isNotEmpty|isPresent|any\?|present\?|Any\w*|scalar\w*|one_or_none|fetch\w*|orElse\w*)\s*(?:\([^()]*\))?)(?:\??\.\w+)*\s*$/, NONE_OF_MANY = /(?:\.|->)(?:isEmpty|empty\?|blank\?|none\?)\s*(?:\(\s*\))?\s*$/;
/** a chain of calls without what stands in their brackets: `db.Where().Find().Error`. */
function chain(t: string): string { let out = "", d = 0; for (let i = 0; i < t.length && i < 4_000; i++) { const c = t[i]!; if (c === ")" || c === "]" || c === "}") d--; if (d <= 0) out += c; if (c === "(" || c === "[" || c === "{") d++; } return out; }
/** the same text with everything inside the brackets of its calls blanked, but the first character. */
function flat(t: string): string { const x = t.trim().replace(/^\(?\s*await\s+/, "").replace(/;$/, ""); let out = "", d = 0; for (let i = 0; i < x.length && i < 4_000; i++) { const c = x[i]!; if (c === ")" || c === "]" || c === "}") d--; if (d <= 0) out += c; else if (d === 1 && c === "{") out += "{"; if (c === "(" || c === "[" || c === "{") d++; } return out.trim(); }
class Bail extends Error {}

/** close of every bracket, and an open bracket for every close; null when they do not match. */
function brackets(m: string): Int32Array | null {
  const at = new Int32Array(m.length).fill(-1);
  const st: number[] = [];
  for (let i = 0; i < m.length; i++) {
    const c = m[i];
    if (c === "(" || c === "[" || c === "{") st.push(i);
    else if (c === ")" || c === "]" || c === "}") {
      const o = st.pop();
      if (o === undefined) return null;
      const w = m[o];
      if ((c === ")" && w !== "(") || (c === "]" && w !== "[") || (c === "}" && w !== "{")) return null;
      at[o] = i; at[i] = o;
    }
  }
  return st.length ? null : at;
}

class BraceReader {
  n = 0;
  private readonly semi: boolean;
  readonly m: string; readonly lang: FlowLang; readonly pair: Int32Array;
  constructor(m: string, lang: FlowLang, pair: Int32Array, semi: boolean) { this.m = m; this.lang = lang; this.pair = pair; this.semi = semi; }
  private count(depth: number) { if (++this.n > MAX_NODES || depth > MAX_DEPTH) throw new Bail(); }
  private ws(i: number, end: number): number { while (i < end && /[\s;]/.test(this.m[i]!)) i++; return i; }
  private word(i: number): string { const r = /[A-Za-z_]\w*/y; r.lastIndex = i; return r.exec(this.m)?.[0] ?? ""; }

  block(from: number, end: number, depth: number): Node[] {
    const out: Node[] = [];
    let i = this.ws(from, end);
    while (i < end) { const before = i; i = this.ws(this.one(i, end, depth, out), end); if (i <= before) throw new Bail(); }
    return out;
  }
  /** a `{ ... }` or a single statement after `if (...)`, `else`. */
  private branch(i: number, end: number, depth: number, out: Node[]): number {
    while (i < end && /\s/.test(this.m[i]!)) i++;
    if (this.m[i] === "{") { const c = this.pair[i]!; out.push(...this.block(i + 1, c, depth + 1)); return c + 1; }
    if (this.m[i] === ":" && this.lang === "php") throw new Bail(); // if (...): ... endif
    if (this.m[i] === ";") return i + 1;
    return this.one(i, end, depth + 1, out);
  }
  private one(i: number, end: number, depth: number, out: Node[]): number {
    this.count(depth);
    const m = this.m;
    if (m[i] === "{") { const c = this.pair[i]!; out.push(...this.block(i + 1, c, depth + 1)); return c + 1; }
    const w = this.word(i);
    if (w === "if") return this.ifNode(i + 2, end, depth, out);
    if (w === "try") {
      let k = i + 3; while (k < end && /\s/.test(m[k]!)) k++;
      if (m[k] === "(") k = this.pair[k]! + 1; // try (resource)
      while (k < end && /\s/.test(m[k]!)) k++;
      if (m[k] === "{") {
        const node: Node = { k: "try", body: this.block(k + 1, this.pair[k]!, depth + 1), catches: [], last: null };
        k = this.pair[k]! + 1;
        for (;;) {
          const r = /\s*(catch|finally)\b/y; r.lastIndex = k; const g = r.exec(m);
          if (!g || g.index + g[0].length > end) break;
          k = g.index + g[0].length;
          const b = m.indexOf("{", m[this.sp(k)] === "(" ? this.pair[this.sp(k)]! : k);
          if (b < 0 || b >= end) throw new Bail();
          const body = this.block(b + 1, this.pair[b]!, depth + 1);
          if (g[1] === "catch") node.catches.push(body); else node.last = body;
          k = this.pair[b]! + 1;
        }
        out.push(node);
        return k;
      }
    }
    if (/^(?:for|foreach|while|switch|select|lock|synchronized|using|when)$/.test(w)) {
      let k = this.sp(i + w.length);
      const headAt = k;
      if (w === "for" && this.word(k) === "await") k = this.sp(k + 5);
      if (this.lang !== "go" && m[k] === "(") k = this.pair[k]! + 1;
      else if (this.lang !== "go" && w !== "select" && w !== "when") return this.stmt(i, end, depth, out);
      else { while (k < end && m[k] !== "{") { if (m[k] === "(" || m[k] === "[") k = this.pair[k]!; k++; } if (k >= end) throw new Bail(); }
      const head = { start: headAt, end: k };
      const body: Node[] = [];
      const after = this.branch(k, end, depth, body);
      if (w === "lock" || w === "synchronized" || w === "using") out.push(...body);
      else out.push({ k: "maybe", head, body, cases: w === "switch" || w === "select" || w === "when" });
      return after;
    }
    if (w === "do") { const b = this.sp(i + 2); if (m[b] === "{") { out.push(...this.block(b + 1, this.pair[b]!, depth + 1)); return this.pair[b]! + 1; } }
    if ((w === "function" || w === "class" || w === "interface") && /^(?:function|class|interface)\s*\*?\s*[A-Za-z_$]/.test(m.slice(i, i + 80))) { // a declaration runs nothing
      let k = i; while (k < end && m[k] !== "{") { if (m[k] === "(") k = this.pair[k]!; k++; }
      return k >= end ? end : this.pair[k]! + 1;
    }
    if (w === "case" || w === "default") { const c = /^(?:case\b[^\n:]{0,300}|default\s*)(?::|->)/.exec(m.slice(i, i + 320)); if (c) { out.push({ k: "stmt", at: { start: i, end: i + 4 }, fns: [], skip: [] }); return i + c[0].length; } }
    return this.stmt(i, end, depth, out);
  }
  private sp(k: number): number { while (k < this.m.length && /\s/.test(this.m[k]!)) k++; return k; }
  private ifNode(i: number, end: number, depth: number, out: Node[]): number {
    const m = this.m;
    let k = this.sp(i), cond: Span;
    if (this.lang === "go") {
      let semi = -1;
      const s = k;
      for (; k < end && m[k] !== "{"; k++) { if (m[k] === "(" || m[k] === "[") k = this.pair[k]!; else if (m[k] === ";") semi = k; else if (m.startsWith("func", k) && /^func\s*\(/.test(m.slice(k, k + 8))) throw new Bail(); }
      if (k >= end) throw new Bail();
      if (semi >= 0) out.push({ k: "stmt", at: { start: s, end: semi }, fns: [], skip: [] });
      cond = { start: semi >= 0 ? semi + 1 : s, end: k };
    } else {
      if (this.word(k) === "constexpr") throw new Bail();
      if (m[k] !== "(") throw new Bail();
      cond = { start: k + 1, end: this.pair[k]! };
      k = this.pair[k]! + 1;
    }
    const then: Node[] = [];
    k = this.branch(k, end, depth, then);
    let other: Node[] | null = null;
    const r = /[\s;]*(else\s*if|elseif|else)\b/y; r.lastIndex = k;
    const g = r.exec(m);
    if (g && g.index + g[0].length <= end) {
      other = [];
      k = g.index + g[0].length;
      this.count(depth);
      k = g[1] === "else" ? this.branch(k, end, depth, other) : this.ifNode(k, end, depth + 1, other);
    }
    out.push({ k: "if", cond, then, else: other });
    return k;
  }
  /** one plain statement; the bodies of functions written inside it are read on their own. */
  private stmt(i: number, end: number, depth: number, out: Node[]): number {
    const m = this.m;
    const fns: Fn[] = [], skip: Span[] = [];
    const open: number[] = [];
    let k = i, prev = "", prevAt = i;
    for (; k < end; k++) {
      const c = m[k]!;
      if (c === "{") {
        const body = prev === ")" || (prev === ">" && /[=-]>\s*$/.test(m.slice(Math.max(i, k - 6), k))) || (this.lang === "go" && /\bfunc\s*\([^{}]*$/.test(m.slice(Math.max(i, k - 300), k)))
          || (this.lang === "php" && /\)\s*(?:use\s*\([^()]*\)\s*)?(?::\s*[\w\\?|]+\s*)?$/.test(m.slice(Math.max(i, k - 200), k))) || (this.lang === "js" && /\)\s*:\s*[^(){};]{1,200}$/.test(m.slice(Math.max(i, k - 200), k)))
          || (this.lang === "jvm" && open.length === 0 && /[\w)>]\s*$/.test(m.slice(Math.max(i, k - 4), k)) && !/\bnew\b[^;]*$/.test(m.slice(Math.max(i, k - 200), k)));
        const close = this.pair[k]!;
        if (body) {
          const nodes = this.block(k + 1, close, depth + 1);
          fns.push({ nodes, params: m.slice(Math.max(i, k - 200), k) });
          skip.push({ start: k + 1, end: close });
          k = close; prev = "}"; prevAt = k;
          continue;
        }
        open.push(k); prev = c; prevAt = k;
        continue;
      }
      if (c === "(" || c === "[") { open.push(k); prev = c; prevAt = k; continue; }
      if (c === ")" || c === "]" || c === "}") { if (!open.length) break; open.pop(); prev = c; prevAt = k; continue; }
      if (open.length === 0) {
        if (c === ";") break;
        if (c === "\n" && this.lang !== "php" && k > i) {
          if (this.semi) continue; // C# and Java end a statement with ";", never with the line
          if (/[=,+&|?:(.<]$/.test(m.slice(prevAt, prevAt + 1)) && !/\+\+$/.test(m.slice(Math.max(i, prevAt - 1), prevAt + 1))) continue;
          const nx = this.sp(k);
          if (nx < end && /^(?:[.?:|&+=)]|\?\?|&&)/.test(m.slice(nx, nx + 2)) && this.lang !== "go") { k = nx - 1; continue; }
          break;
        }
      }
      if (!/\s/.test(c)) { prev = c; prevAt = k; }
    }
    out.push({ k: "stmt", at: { start: i, end: k }, fns, skip });
    return Math.max(k, i + 1) + (m[k] === ";" ? 1 : 0);
  }
}

interface Line { start: number; end: number; indent: number }
/** Python: logical lines (a bracket holds its line open), then blocks by indentation. */
function readPython(m: string): Node[] {
  const lines: Line[] = [];
  for (let i = 0; i < m.length;) {
    let k = i, d = 0;
    for (; k < m.length; k++) {
      const c = m[k]!;
      if ((c === '"' || c === "'") && m[k + 1] === c && m[k + 2] === c) { const e = m.indexOf(c + c + c, k + 3); k = e < 0 ? m.length : e + 2; continue; } // a docstring keeps its line open
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]" || c === "}") d--;
      else if (c === "\n" && d <= 0 && m[k - 1] !== "\\") break;
    }
    const t = m.slice(i, k), lead = /^[ \t]*/.exec(t)![0].length;
    if (t.trim()) lines.push({ start: i + lead, end: i + t.trimEnd().length, indent: lead });
    i = k + 1;
    if (lines.length > MAX_NODES) throw new Bail();
  }
  let p = 0;
  const colon = (l: Line): number => { let d = 0; for (let k = l.start; k < l.end; k++) { const c = m[k]!; if (c === "(" || c === "[" || c === "{") d++; else if (c === ")" || c === "]" || c === "}") d--; else if (c === ":" && d === 0 && m[k + 1] !== "=" && !/\blambda\b[^:]*$/.test(m.slice(l.start, k))) return k; } return -1; };
  const suite = (l: Line, depth: number): Node[] => {
    if (depth > MAX_DEPTH) throw new Bail();
    const c = colon(l);
    if (c < 0) throw new Bail();
    if (m.slice(c + 1, l.end).trim()) { const s = c + 1 + /^\s*/.exec(m.slice(c + 1, l.end))![0].length; return [{ k: "stmt", at: { start: s, end: l.end }, fns: [], skip: [] }]; }
    return p < lines.length && lines[p]!.indent > l.indent ? block(lines[p]!.indent, depth + 1) : [];
  };
  const head = (l: Line, w: number): Span => ({ start: l.start + w, end: Math.max(l.start + w, colon(l)) });
  const block = (indent: number, depth: number): Node[] => {
    const out: Node[] = [];
    while (p < lines.length && lines[p]!.indent >= indent) {
      const l = lines[p++]!;
      const w = /^(?:async\s+)?(\w+)/.exec(m.slice(l.start, l.start + 40));
      const kw = w?.[1] ?? "", kl = w?.[0].length ?? 0;
      if (kw === "if") out.push(ifs(l, kl, depth));
      else if (kw === "try") {
        const node: Node = { k: "try", body: suite(l, depth), catches: [], last: null };
        while (p < lines.length && lines[p]!.indent === l.indent) {
          const x = /^(except|else|finally)\b/.exec(m.slice(lines[p]!.start, lines[p]!.start + 10))?.[1];
          if (!x) break;
          const q = lines[p++]!, b = suite(q, depth);
          if (x === "except") node.catches.push(b); else if (x === "else") node.body.push(...b); else node.last = b;
        }
        out.push(node);
      } else if (kw === "for" || kw === "while" || kw === "match") {
        out.push({ k: "maybe", head: head(l, kl), body: suite(l, depth), cases: kw === "match" });
        if (p < lines.length && lines[p]!.indent === l.indent && /^else\s*:/.test(m.slice(lines[p]!.start, lines[p]!.start + 8))) { const q = lines[p++]!; out.push({ k: "maybe", head: head(q, 4), body: suite(q, depth), cases: false }); }
      } else if (kw === "case" && colon(l) > 0 && indent > 0 && /^case\s/.test(m.slice(l.start, l.start + 6))) {
        out.push({ k: "stmt", at: { start: l.start, end: l.start + 4 }, fns: [], skip: [] }, ...suite(l, depth));
      } else if (kw === "with") { out.push({ k: "stmt", at: head(l, kl), fns: [], skip: [] }, ...suite(l, depth)); }
      else if (kw === "def" || kw === "class") suite(l, depth);
      else if (m[l.start] !== "@") out.push({ k: "stmt", at: { start: l.start, end: l.end }, fns: [], skip: [] });
    }
    return out;
  };
  const ifs = (l: Line, w: number, depth: number): Node => {
    if (depth > MAX_DEPTH) throw new Bail();
    const cond = head(l, w), then = suite(l, depth);
    let other: Node[] | null = null;
    const nx = p < lines.length && lines[p]!.indent === l.indent ? /^(elif|else)\b/.exec(m.slice(lines[p]!.start, lines[p]!.start + 6))?.[1] : undefined;
    if (nx) { const q = lines[p++]!; other = nx === "elif" ? [ifs(q, 4, depth + 1)] : suite(q, depth); }
    return { k: "if", cond, then, else: other };
  };
  // the function's own body: past decorators and the `def` line; a bare body is read as it stands
  while (p < lines.length && m[lines[p]!.start] === "@") p++;
  if (p < lines.length && /^(?:async\s+)?def\b/.test(m.slice(lines[p]!.start, lines[p]!.start + 12))) { const l = lines[p++]!; return suite(l, 0); }
  return lines.length ? block(Math.min(...lines.slice(p).map((x) => x.indent).slice(0, 1), lines[0]!.indent), 0) : [];
}

/** Ruby: one statement per line or `;`, `if / unless / case / while / begin / do` closed by `end`. */
function readRuby(m: string): Node[] {
  const parts: Span[] = [];
  let d = 0;
  for (let i = 0, k = 0; k <= m.length; k++) {
    const c = m[k];
    if (c === "(" || c === "[" || c === "{") d++;
    else if (c === ")" || c === "]" || c === "}") d--;
    if (k === m.length || (d <= 0 && (c === ";" || (c === "\n" && !/(?:&&|\|\||[,.+=(|]|\band|\bor|\bnot)\s*$/.test(m.slice(Math.max(i, k - 12), k).replace(/^[\s\S]*$/, (x) => (/\bdo\s*\|[^|\n]*\|\s*$/.test(m.slice(Math.max(i, k - 200), k)) ? "" : x))) && !/^\s*(?:\.\w|&\.|&&|\|\|)/.test(m.slice(k + 1, k + 80)))))) {
      const t = m.slice(i, k), lead = /^\s*/.exec(t)![0].length;
      if (t.trim()) parts.push({ start: i + lead, end: i + t.trimEnd().length });
      if (parts.length > MAX_NODES) throw new Bail();
      i = k + 1;
    }
  }
  let p = 0;
  const stop = (re: RegExp) => p < parts.length && re.test(m.slice(parts[p]!.start, parts[p]!.start + 12));
  const seq = (depth: number, until: RegExp): Node[] => {
    if (depth > MAX_DEPTH) throw new Bail();
    const out: Node[] = [];
    while (p < parts.length && !stop(until)) one(out, depth);
    return out;
  };
  const END = /^end\b/, BRANCH = /^(?:end|else|elsif)\b/, RESCUE = /^(?:end|rescue|ensure|else)\b/;
  const need = (re: RegExp): Span => { if (!stop(re)) throw new Bail(); return parts[p++]!; };
  const neg = (n: Node, unless: boolean): Node => (unless && n.k === "if" ? { k: "if", cond: n.cond, then: n.else ?? [], else: n.then } : n);
  const afterThen = (s: Span, w: number): { cond: Span; rest: Span | null } => {
    const t = /\bthen\b/.exec(m.slice(s.start + w, s.end));
    return t ? { cond: { start: s.start + w, end: s.start + w + t.index }, rest: s.start + w + t.index + 4 < s.end ? { start: s.start + w + t.index + 5, end: s.end } : null } : { cond: { start: s.start + w, end: s.end }, rest: null };
  };
  const ifs = (s: Span, w: number, depth: number): Node => {
    if (depth > MAX_DEPTH) throw new Bail();
    const { cond, rest } = afterThen(s, w);
    const then: Node[] = rest ? [{ k: "stmt", at: rest, fns: [], skip: [] }] : [];
    then.push(...seq(depth + 1, BRANCH));
    let other: Node[] | null = null;
    if (stop(/^elsif\b/)) { const q = parts[p++]!; return { k: "if", cond, then, else: [ifs(q, 5, depth + 1)] }; }
    if (stop(/^else\b/)) { p++; other = seq(depth + 1, END); }
    need(END);
    return { k: "if", cond, then, else: other };
  };
  const rescued = (depth: number): Node => {
    const node: Node = { k: "try", body: seq(depth + 1, RESCUE), catches: [], last: null };
    while (!stop(END)) {
      const q = need(RESCUE), b = seq(depth + 1, RESCUE), w = m.slice(q.start, q.start + 6);
      if (w === "rescue") node.catches.push(b); else if (w === "ensure") node.last = b; else node.body.push(...b);
    }
    return node;
  };
  const one = (out: Node[], depth: number): void => {
    const s = parts[p++]!, t = m.slice(s.start, s.end);
    const w = /^[a-z_]+/.exec(t)?.[0] ?? "";
    if (w === "if" || w === "unless") { out.push(neg(ifs(s, w.length, depth), w === "unless")); return; }
    if (w === "while" || w === "until" || w === "for") { const body = seq(depth + 1, END); need(END); out.push({ k: "maybe", head: s, body, cases: false }); return; }
    if (w === "case") {
      const body: Node[] = [];
      while (!stop(END)) { const q = parts[p]; if (!q) throw new Bail(); if (/^(?:when|in|else)\b/.test(m.slice(q.start, q.start + 6))) { p++; body.push({ k: "stmt", at: { start: q.start, end: q.start + 4 }, fns: [], skip: [] }); } else one(body, depth + 1); }
      need(END); out.push({ k: "maybe", head: s, body, cases: true }); return;
    }
    if (w === "begin") { const n = rescued(depth); need(END); out.push(n); return; }
    if (w === "def" || w === "class" || w === "module") { seq(depth + 1, END); need(END); return; }
    if (/(?:^|[=(\s])(?:if|unless|case|begin)\b/.test(t) && /=\s*(?:if|unless|case|begin)\b/.test(t)) { let deep = 1; while (deep > 0) { const q = parts[p++]; if (!q) throw new Bail(); const x = m.slice(q.start, q.end); if (/^(?:if|unless|case|while|until|begin|def)\b/.test(x) || /\bdo\b\s*(?:\|[^|]*\|)?$/.test(x)) deep++; if (/^end\b/.test(x)) deep--; } return; }
    if (/\bdo\b\s*(?:\|[^|\n]*\|)?\s*$/.test(t)) { const nodes = seq(depth + 1, /^(?:end|rescue|ensure)\b/); while (!stop(END)) { p++; seq(depth + 1, /^(?:end|rescue|ensure)\b/); } need(END); out.push({ k: "stmt", at: s, fns: [{ nodes, params: "" }], skip: [] }); return; }
    // `x if cond`, `x unless cond`, `x rescue y`
    const mod = /(?<![\w:.])(if|unless|rescue|while|until)(?![\w:?!])/.exec(t);
    if (mod && mod.index > 0) {
      const what: Node = { k: "stmt", at: { start: s.start, end: s.start + mod.index }, fns: [], skip: [] };
      const cond = { start: s.start + mod.index + mod[1]!.length, end: s.end };
      if (mod[1] === "if") out.push({ k: "if", cond, then: [what], else: null });
      else if (mod[1] === "unless") out.push({ k: "if", cond, then: [], else: [what] });
      else out.push({ k: "maybe", head: cond, body: [what], cases: false });
      return;
    }
    out.push({ k: "stmt", at: s, fns: [], skip: [] });
  };
  if (stop(/^def\b/)) {
    p++;
    const n = rescued(0);
    need(END);
    return n.k === "try" && !n.catches.length ? n.body : [n];
  }
  const out: Node[] = [];
  while (p < parts.length) one(out, 0);
  return out;
}

/* ------------------------------------------------ following the caller ------------------------------------------------ */

/** what a truth value says about the caller: [when true, when false] the caller is known. */
type Says = readonly [boolean, boolean];
const NOTHING: Says = [false, false];

class Walk {
  bad = false; saw = false; passed = false;
  /** a stranger has been told no, and nothing was done since (`if (!user) { res.status(401).end(); } else { ... }`). */
  private said = false;
  get refused(): boolean { return this.said; }
  /** the texts that proved somebody known: which kind of check it was is read from these alone. */
  readonly proof: string[] = [];
  /** names set from what the caller sent; names a helper or library that reports its refusal handed back; where a name comes from. */
  private k = new Known();
  private readonly coroutine: boolean;
  /** Python: `session` is a database session here (`session: Session = Depends(...)`, `with Session(e) as session`). */
  private readonly dbSession: boolean;
  /** what was put into the places of the request that say who is calling, and whether somebody had been recognised. */
  readonly filled: { name: string; good: boolean }[] = [];
  readonly m: string; readonly c: string; readonly lang: FlowLang; readonly mode: FlowMode; readonly o: FlowOptions; readonly w: Words; readonly pass: RegExp;
  constructor(m: string, c: string, lang: FlowLang, mode: FlowMode, o: FlowOptions) {
    this.m = m; this.c = c; this.lang = lang; this.mode = mode; this.o = o; const words = WORDS[lang as Exclude<FlowLang, "kotlin">]; this.w = o.refuse ? { ...words, refuse: o.refuse } : words;
    this.coroutine = lang === "python" && /^\s*(?:@[^\n]*\n\s*)*async\s+def\b/.test(m);
    this.dbSession = lang === "python" && (/\bas\s+session\b/.test(m) || /\bdef\s+\w+\s*\([^:]{0,400}\bsession\b/.test(m.slice(0, 2_000)));
    this.pass = o.pass ?? (lang === "go" ? /\b\w+\.ServeHTTP\s*\(|\b\w*[nN]ext\w*\s*\(|\b(?:h|fn|f|handler|inner|hf|wrapped)\s*\(\s*\w+\s*(?:,\s*\w+\s*)?\)/ : lang === "php" ? /\$next\s*\(|\bparent::handle\s*\(/ : /\bnext\s*\(\s*\)|\bnext\s*\(\s*(?:req|ctx|request|context)\b/);
  }
  private text(s: Span): string { return this.m.slice(s.start, s.end); }
  /** PHP: `destroy(User $user, Item $item)`: the framework loads that user by the address. Only `#[CurrentUser]` is the caller. */
  given(): void {
    const at = /\bfunction\b[^(){}]{0,200}\(/.exec(this.m);
    if (at) for (const a of this.args(at.index + at[0].length, this.m.length)) { const t = this.text(a), n = /(\$\w+)\s*(?:=[^=]*)?$/.exec(t)?.[1]; if (n && !/\bCurrentUser\b/.test(t)) this.k.from.set(n, ""); }
  }
  /** is anything written in this text? For a function that stands in front of the check. */
  works(): boolean {
    if (this.lang !== "ruby") return this.writes(this.m, this.c);
    let at = 0; // a call without brackets ends with its line, or with the `if` behind it
    return this.m.split("\n").some((x) => { const c = this.c.slice(at, at + x.length); at += x.length + 1; const e = x.search(/\s(?:if|unless|rescue)\s/), n = e > 0 ? e : x.trimEnd().length; return this.writes(x.slice(0, n), c.slice(0, n)); });
  }

  /** is this expression the caller ("id"), the lack of one ("neg"), a credential nobody has looked at ("raw")? */
  private kind(at: Span): "id" | "neg" | "raw" | null {
    let s = at.start; const e = at.end;
    const lead = /^\s*(?:await\s+|new\s+|\(bool\)\s*|\(boolean\)\s*|Boolean\s*(?=\()|&)*/.exec(this.m.slice(s, e))![0].length;
    s += lead;
    const t = this.m.slice(s, e).trim();
    if (!t) return null;
    const c = this.c.slice(s, e).trim();
    const root = /^[$@]?[A-Za-z_$][\w$]*/.exec(t)?.[0] ?? "";
    if (this.open(t) !== undefined) return /^\w+\.Valid$/.test(t) ? "id" : null; // its error was not asked
    if (this.w.guest?.test(t)) return "neg";
    if (this.opened(t, c)) return null;
    const box = this.lang === "js" ? this.box(t) : null;
    if (box) return box.part === null ? null : PERSON.test(box.part) ? "id" : box.part === "error" && /getUser/.test(box.from) ? "neg" : null;
    const held = this.k.many.get(root);
    if (held) { const r = held === "result" ? /^[\w$]+\??\.(?:rows?|recordset|rowCount|affectedRows)\b|^[\w$]+\[\s*0\s*\]\s*(?:\[\s*0\s*\]|\??\.length\b)/.test(t) : true; return r && (COUNTED.test(t) || FROM_MANY.test(t)) ? "id" : NONE_OF_MANY.test(t) ? "neg" : null; }
    if (this.k.negs.has(root) && /^[$@]?[\w$]+(?:\??\.\w+)*$/.test(t)) return "neg";
    // `access.response`: the refusal a helper made; `session.error` says nothing about a session that is missing
    if (this.k.ids.has(root)) return !REFUSAL_PART.test(t) ? "id" : this.k.helped.has(root) && !/\?\./.test(t) ? "neg" : null;
    if (this.lang !== "js" && this.o.doubt?.size && ((this.o.doubt.has(EVERYBODY) && !CHECKS_ITSELF.test(t)) || [...c.matchAll(/[$A-Za-z_]\w*[?]?/g)].some((x) => this.o.doubt!.has(x[0])))) return null;
    if (this.dbSession && root === "session") return null;
    // a name of this function says who it is by what was put into it, not by being called `user`
    if (!personKeys(c)) return null; // `session["oauth_state"]`: there before anybody signed in
    if (this.w.self.test(c) && !this.k.from.has(root) && !this.k.put.some((x) => c.startsWith(x))) return this.claimed(t, c) ? null : "id";
    if (this.lang === "jvm" && this.anonymous(t, root)) return null;
    if (this.named(t, c, /\bawait\b/.test(this.m.slice(at.start, s)))) return "id";
    if (!this.k.raws.has(root) && this.plain(t, c)) return null; // `users.find(req.headers["x-user-id"])`: whoever he says he is
    if (this.k.raws.has(root) || (this.w.raw.test(c) && !/[=<>]/.test(t.replace(/->|=>/g, "")))) {
      // a yes / no question asked about the credential: `known(token)`, `tokens.has(t)`
      const f = /([A-Za-z_]\w*)\s*(?:[?!]?\([\s\S]*\)|\?)$/.exec(t);
      const own = f && (this.w.raw.test(f[0].slice(0, f[1]!.length)) || this.w.raw.test(c.slice(0, f.index)) || (f.index > 0 && this.k.raws.has(root))); // asked of the headers themselves (`headers.has("x")`): only that it is there
      if (UNPACKS.test(t)) return "raw";
      if (f && EQUAL_FN.test(f[1]!) && !this.fair(t, c)) return null;
      if (f && !own && !RAW_OP.test(f[1]! + "(")) return inStore(t, f[1]!, f.index) ? "id" : null;
      return "raw";
    }
    const ix = /^[\w$.>-]+\[([^\[\]]+)\]$/.exec(t); // `keys[token]`: found by the credential
    if (ix && !this.w.raw.test(t.slice(0, t.indexOf("["))) && [...ix[1]!.matchAll(/[$@]?[A-Za-z_$][\w$]*/g)].some((x) => this.k.raws.has(x[0]) || this.k.ids.has(x[0]))) return "id";
    const f = /^(?:[\w$.>:\\-]*?)([A-Za-z_]\w*)\s*\(([\s\S]*)\)$/.exec(t);
    if (f && !/^(?:await)$/.test(f[1]!)) {
      if (EQUAL_FN.test(f[1]!) && !this.fair(t, c)) return null;
      const a = [...f[2]!.matchAll(/[$@]?[A-Za-z_$][\w$]*/g)].slice(0, 40).map((x) => x[0]);
      if (a.some((x) => this.k.ids.has(x) || this.k.raws.has(x)) ) { const known = a.some((x) => this.k.ids.has(x)); // asked about a credential only (`known(token)`): a helper nobody has read, so its answer proves nothing
        if (NO_FN.test(f[1]!)) return known ? "neg" : null; if (YES_FN.test(f[1]!)) return known || inStore(t, f[1]!, t.indexOf(f[1]! )) ? "id" : null; if (/^len|^count|^isset|^typeof/.test(f[1]!)) return a.some((x) => this.k.ids.has(x)) ? "id" : "raw"; }
      if (/^(?:isset|empty)$/.test(f[1]!) && this.w.self.test(this.c.slice(this.c.indexOf("(", s) + 1, e))) return f[1] === "empty" ? "neg" : "id";
    }
    return null;
  }
  /** Spring puts an anonymous person there for everybody: he is not null and isAuthenticated() says true. Such a place
   *  counts only when two things were found out on the way to the work (`halves`): somebody is there, and it is not him. */
  private anonymous(t: string, root: string): boolean {
    const src = `${t}\n${this.k.from.get(root) ?? ""}`;
    return /SecurityContextHolder|\bgetContext\s*\(\s*\)\s*\.\s*(?:getA|a)uthentication|\bcontext\.authentication\b/.test(src) && !/\bhas(?:Role|Authority)\b/.test(t);
  }
  /** [when true, when false]: what a condition says about Spring's caller. "there": he is not null, or isAuthenticated();
   *  "named": he is not the anonymous one. */
  private halves(at: Span, depth = 0): readonly [readonly string[], readonly string[]] {
    const none = [[], []] as const;
    let { start, end } = at;
    while (start < end && /\s/.test(this.m[start]!)) start++;
    while (end > start && /\s/.test(this.m[end - 1]!)) end--;
    if (depth > 8 || end - start > 2_000) return none;
    for (const or of [true, false]) {
      const p = this.split({ start, end }, or);
      if (p.length < 2) continue;
      const v = p.map((x) => this.halves(x, depth + 1)), all = (k: 0 | 1) => [...new Set(v.flatMap((x) => x[k]))], common = (k: 0 | 1) => [...v[0]![k]].filter((w) => v.every((x) => x[k].includes(w)));
      return or ? [common(0), all(1)] : [all(0), common(1)];
    }
    const t = this.m.slice(start, end), c = this.c.slice(start, end);
    if (/^!(?!=)/.test(t)) { const v = this.halves({ start: start + 1, end }, depth + 1); return [v[1], v[0]]; }
    if (t[0] === "(") { let d = 0, k = 0; for (; k < t.length; k++) { if (t[k] === "(") d++; else if (t[k] === ")" && --d === 0) break; } if (k === t.length - 1) return this.halves({ start: start + 1, end: end - 1 }, depth + 1); }
    const who = (x: string): boolean => { const e = x.trim(), root = /^[A-Za-z_]\w*/.exec(e)?.[0] ?? ""; return this.anonymous(e, root); };
    let x = /^([\s\S]+?)\s+(?:instanceof|is)\s+AnonymousAuthenticationToken$/.exec(t);
    if (x && who(x[1]!)) return [[], ["named"]];
    x = /^([\s\S]+?)\s*(==|!=)\s*null$/.exec(t);
    if (x && who(x[1]!)) return x[2] === "==" ? [[], ["there"]] : [["there"], []];
    x = /^([\s\S]+?)\.(?:isAuthenticated\s*\(\s*\)|isAuthenticated)$/.exec(t);
    if (x && who(x[1]!)) return [["there"], []];
    x = /^["']anonymousUser["']\.equals\s*\(([\s\S]+)\)$/.exec(c);
    if (x && who(x[1]!)) return [[], ["named"]];
    return none;
  }
  private halve(h: readonly string[]): void { if (h.includes("there")) this.k.there = true; if (h.includes("named")) this.k.named = true; }
  private calls = 0; private readonly lost = new Set<number>(); private readonly verifying = new Set<number>();
  /** Go: this function hands on what a call gave it although the error was never asked, and does not say so. */
  leaks = false;
  /** the call behind the first name in this text whose error nobody has asked about. */
  private open(t: string): number | undefined {
    if (this.k.unsure.size) for (const x of t.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) { const c = this.k.unsure.get(x[0]); if (c !== undefined) return c; }
    return undefined;
  }
  /** [when true, when false]: the calls of which this condition says that they did not fail. */
  private vouch(at: Span, depth = 0): readonly [readonly number[], readonly number[]] {
    const none = [[], []] as const;
    if (!this.k.unsure.size || depth > 8) return none;
    let { start, end } = at;
    while (start < end && /\s/.test(this.m[start]!)) start++;
    while (end > start && /\s/.test(this.m[end - 1]!)) end--;
    if (end - start > 2_000) return none;
    for (const or of [true, false]) {
      const p = this.split({ start, end }, or);
      if (p.length < 2) continue;
      const v = p.map((x) => this.vouch(x, depth + 1)), all = (k: 0 | 1) => v.flatMap((x) => x[k]), common = (k: 0 | 1) => v[0]![k].filter((c) => v.every((x) => x[k].includes(c)));
      return or ? [common(0), all(1)] : [all(0), common(1)];
    }
    const t = this.m.slice(start, end);
    if (/^!(?!=)/.test(t)) { const v = this.vouch({ start: start + 1, end }, depth + 1); return [v[1], v[0]]; }
    if (t[0] === "(") { let d = 0, k = 0; for (; k < t.length; k++) { if (t[k] === "(") d++; else if (t[k] === ")" && --d === 0) break; } if (k === t.length - 1) return this.vouch({ start: start + 1, end: end - 1 }, depth + 1); }
    const e = /^(\w+)\s*(==|!=)\s*nil$/.exec(t), c = this.k.errOf.get(e?.[1] ?? t);
    if (e) return c === undefined || OK_NAME.test(e[1]!) ? none : e[2] === "==" ? [[c], []] : [[], [c]];
    if (c !== undefined) return [[c], []]; // `ok`
    const valid = /^(\w+)\.Valid$/.exec(t), token = valid ? this.k.unsure.get(valid[1]!) : undefined;
    return token === undefined ? none : [[token], []];
  }
  /** the parts of `a || b` or `a && b` in turn: each one is asked only after the ones before it did not decide. */
  private inTurn<T>(parts: Span[], or: boolean, ask: (x: Span) => T): T[] {
    if (!this.k.unsure.size) return parts.map(ask);
    const save = this.k;
    const out = parts.map((x) => { const r = ask(x), v = this.vouch(x)[or ? 1 : 0]; if (v.length) { this.k = this.k.copy(); this.k.passed(v); } return r; });
    this.k = save;
    return out;
  }
  /** Go: notes the names a call hands back next to its error. true = they wait for the error and prove nobody until then. */
  private waits(list: string[], t: string, known: boolean): boolean {
    const by = CALLEE.exec(t.slice(0, 600))?.[2], from = this.open(t);
    for (const n of list) { this.k.unsure.delete(n); this.k.errOf.delete(n); }
    const wait = (c: number, names: string[]) => { for (const n of names) if (n !== "_" && n !== "nil") this.k.unsure.set(n, c); };
    if (from !== undefined && !/^\s*\w+\.Valid\s*$/.test(t)) { wait(from, list.filter((n) => !ERR_NAME.test(n) && !OK_NAME.test(n))); return true; }
    if (by && this.o.distrust?.has(by)) { const c = ++this.calls; this.lost.add(c); this.verifying.add(c); wait(c, list); return true; } // read: it loses the error itself
    const last = list[list.length - 1]!, claims = /\bParseWithClaims\s*\(/.exec(t);
    // chi's jwtauth.FromContext reads what its Verifier left there: for a forged token that is no token and no claims
    const fails = list.length > 1 && (last === "_" ? !/\bjwtauth\.FromContext\s*\(/.test(t) : ERR_NAME.test(last) || OK_NAME.test(last)) && !COMMA_OK.test(t);
    if (!claims && (!known || !fails)) return false;
    const c = ++this.calls;
    if (claims || VERIFYING.test(t)) this.verifying.add(c);
    if (claims) { const a = this.args(claims.index + claims[0].length, t.length, t)[1], n = a && /^\s*&?(\w+)\s*$/.exec(t.slice(a.start, a.end))?.[1]; if (n) { this.k.forget(n); this.k.from.set(n, ""); this.k.unsure.set(n, c); } } // it fills them for a forged token as well
    if (!fails) return false;
    wait(c, list.slice(0, -1));
    if (last === "_") this.lost.add(c);
    else { this.k.errOf.set(last, c); if (OK_NAME.test(last)) this.k.ids.add(last); else this.k.negs.add(last); }
    return true;
  }
  /** Go: `return token`, `return token, nil` after the error was dropped. */
  private handsOn(body: Span): void {
    const t = this.text(body);
    if (!t.trim()) { if ([...this.k.unsure.values()].some((c) => this.lost.has(c) && this.verifying.has(c))) this.leaks = true; return; }
    const all = this.values(body), last = this.text(all[all.length - 1]!).trim();
    const c = this.open(t);
    if (c === undefined || !this.verifying.has(c) || /\.Valid\b/.test(t) || [...this.k.errOf].some(([n, x]) => x === c && new RegExp(`(?<![\\w.])${n}(?!\\w)`).test(t))) return;
    if (all.length < 2 || /^(?:nil|true)$/.test(last)) this.leaks = true;
  }
  /** the values of a `return`, split at its top-level commas. */
  private values(s: Span): Span[] {
    const out: Span[] = []; let d = 0, from = s.start;
    for (let k = s.start; k < s.end; k++) { const c = this.m[k]!; if (c === "(" || c === "[" || c === "{") d++; else if (c === ")" || c === "]" || c === "}") d--; else if (c === "," && d === 0) { out.push({ start: from, end: k }); from = k + 1; } }
    out.push({ start: from, end: s.end });
    return out;
  }
  /** a token that was unpacked and never verified: what stands in it is what the caller wrote. */
  private opened(t: string, c: string): boolean {
    if (this.lang === "go" || t.length > 4_000) return false;
    if (this.lang !== "ruby" && OPENS.test(t) || this.lang === "ruby" && /\bjwt_?decode\s*\(|\bunverified/i.test(t) && !/\bJWT\.decode/.test(t)) return true;
    if (this.lang === "python" && /\bjwt\.decode\s*\(/.test(t)) return !this.decodes(c);
    const at = /\b(?:jwt|JWT)\.decode\s*\(/.exec(t);
    if (at) {
      const a = this.args(at.index + at[0].length, t.length, t).map((x) => c.slice(x.start, x.end).trim()).filter(Boolean);
      if (this.lang === "js") return !/^\s*(?:await\s+)?(?:[\w$]+\.)*(?:verify|jwtVerify)\s*\(/.test(t);
      if (this.lang === "ruby") return a.length < 2 || a[1] === "nil" || a[2] === "false" || a.some((x) => /\bverify\w*:\s*false\b/.test(x) && /^verify:/.test(x));
      if (this.lang === "jvm") return true;
    }
    if (!UNBASE.test(c)) return false;
    return BY_DOT.test(c) || [...t.matchAll(/(?<![.\w$>])[$@]?[A-Za-z_$][\w$]*/g)].slice(0, 20).some((x) => BY_DOT.test(this.k.from.get(x[0]) ?? ""));
  }
  /** the caller says so himself (`req.body.role`), a role that hangs on nobody, or a place this repo fills with a guess. */
  private claimed(t: string, c: string): boolean {
    if (CALLER_WROTE.test(c)) return true;
    const role = ROLE_WORD.exec(t);
    if (role && !HAS_PERSON.test(role[1]!) && !(this.lang === "ruby" && !role[1]!.trim())) return true;
    return !!this.o.doubt?.has(EVERYBODY) || !!this.o.doubt?.size && [...c.matchAll(/[A-Za-z_]\w*/g)].some((x) => this.o.doubt!.has(x[0])) || (!!this.o.always?.has("getAuth") && /^(?:req|request)\.auth$/.test(t));
  }
  /** a header or cookie that names a person and no credential of this function beside it. */
  private plain(t: string, c: string): boolean {
    const k = sentName(c);
    return (k === "person" || k === "other") && ![...t.matchAll(/(?<![.\w$>])[$@]?[A-Za-z_$][\w$]*/g)].slice(0, 60).some((x) => this.k.raws.has(x[0]));
  }
  /** an answer that is there for everybody, or a part of it: `auth()`, `(await auth()).userId`, `data.user`. */
  private box(t: string): { part: string | null; from: string } | null {
    const inner = /^\(\s*(?:await\s+)?([\s\S]{1,600}\))\s*\)((?:\??\.\w+)*)$/.exec(t);
    if (inner) { const b = this.box(inner[1]!); return b && b.part === null ? this.partOf(inner[2]!, b.from) : null; }
    const root = /^[A-Za-z_$][\w$]*/.exec(t)?.[0];
    if (root && this.k.boxes.has(root)) return this.partOf(t.slice(root.length), this.k.boxes.get(root)!);
    const call = ALWAYS_THERE.exec(t) ?? (root && this.o.always?.has(root) ? /^[\w$]+\s*\(/.exec(t) : null);
    if (!call) return null;
    let d = 0, k = call[0].length - 1;
    for (; k < t.length; k++) { if (t[k] === "(") d++; else if (t[k] === ")" && --d === 0) break; }
    return this.partOf(t.slice(k + 1).trim(), call[0]);
  }
  private partOf(rest: string, from: string): { part: string | null; from: string } | null {
    if (rest && !/^(?:\??\.\w+)+$/.test(rest)) return { part: "?", from };
    const names = rest.split(/\??\./).filter(Boolean);
    if (names[0] === "data" && /auth\./.test(from)) names.shift();
    return { part: names.length ? names[names.length - 1]! : null, from };
  }
  /** is what is put there known to be the caller, or nothing at all? */
  private sure(s: Span, depth = 0): boolean {
    const t = this.text(s).trim();
    if (!t || NULLISH.test(t)) return true;
    const q = depth < 4 ? this.ternary(s) : null;
    if (q) return this.sure(q.a, depth + 1) && this.sure(q.b, depth + 1);
    const or = t.search(/\|\||\?\?/);
    if (or >= 0) { const at = s.start + this.text(s).indexOf(t) + or; return depth < 4 && this.sure({ start: s.start, end: at }, depth + 1) && this.sure({ start: at + 2, end: s.end }, depth + 1); }
    return this.kind(s) === "id";
  }
  private fill(name: string, lhs: string, rhs: Span, had: boolean): void {
    if (this.filled.length > 200) { if (this.filled[this.filled.length - 1]!.name !== EVERYBODY) this.filled.push({ name: EVERYBODY, good: false }); return; }
    const t = this.text(rhs), c = this.c.slice(rhs.start, rhs.end);
    // a session is filled where people sign in: what the caller sent goes into it there after his password was compared
    const good = /\bsession\b/.test(lhs) ? !(this.isSent(t, c) && !/passw|compare|verif|hash/i.test(this.c)) && !/^\s*[{["'`\d]/.test(t) && !/(?:\|\||\?\?)\s*[{["'`\d]/.test(t) && !had : this.sure(rhs);
    this.filled.push({ name, good });
  }
  /** a comparison of two things proves something only when one of them did not come with the request. */
  private fair(t: string, c: string): boolean {
    if (t.length > 2_000) return false;
    const nothing = (x: Span) => /^(?:b?(["'`])\1|nil|null|None|undefined|\[\])$/.test(c.slice(x.start, x.end).trim());
    // the arguments of the comparing call itself, wherever it stands in the expression
    const at = /(?:equal|compare|same|match)\w*\s*\(/i.exec(t);
    const parts = at ? this.args(at.index + at[0].length, t.length, t) : [];
    return parts.length < 2 || !parts.some(nothing) && parts.some((x) => !this.isSent(t.slice(x.start, x.end), c.slice(x.start, x.end)));
  }
  private isSent(t: string, c: string): boolean {
    if (DIGEST.test(t)) return false;
    return SENT.test(c) || this.w.raw.test(c) && /[.([]/.test(t) || [...t.matchAll(/(?<![.\w$>])[$@]?[A-Za-z_$][\w$]*/g)].some((x) => this.k.sent.has(x[0]) || this.k.raws.has(x[0]));
  }
  /** `jwt.decode(token, KEY)` proves a token; without a key, with `verify=False` or with options read elsewhere it only unpacks it. */
  private decodes(c: string): boolean {
    const at = /\bjwt\.decode\s*\(/.exec(c);
    if (!at) return true;
    const from = at.index + at[0].length, args = this.args(from, c.length, c).map((x) => c.slice(x.start, x.end).trim()).filter(Boolean);
    if (args.length < 2 || !args.slice(1).some((x) => (!/^\w+\s*=(?!=)/.test(x) || /^key\s*=/.test(x)) && !this.isSent(x.replace(/^key\s*=\s*/, ""), x)) || args.some((x) => /^verify\s*=/.test(x) && !/=\s*True$/.test(x) || /^\*\*/.test(x))) return false;
    const opt = args.find((x) => /^options\s*=/.test(x));
    return !opt || (/^options\s*=\s*\{[^{}]*\}$/.test(opt) && [...opt.matchAll(/["']verify\w*["']\s*:\s*([^,}]+)/g)].every((x) => x[1]!.trim() === "True"));
  }
  /** `jwt.verify(token, req.headers["x-key"])`: the caller brought the key along. */
  private ownKey(c: string): boolean {
    const at = /\b(?:jwt\.verify|jwtVerify|constructEvent(?:Async)?)\s*\(/.exec(c);
    if (!at) return false;
    const from = at.index + at[0].length, key = this.args(from, c.length, c)[/constructEvent/.test(at[0]) ? 2 : 1];
    if (!key) return false;
    const k = c.slice(key.start, key.end);
    return !/=>|\bfunction\b/.test(k) && this.isSent(k.replace(/(["'`])[^"'`]*\1/g, (x) => x[0] + "x".repeat(Math.max(0, x.length - 2)) + x[0]), k);
  }
  private named(t: string, c: string, awaited = false): boolean {
    const n = /^(?:[\w$]+\s*(?:\.|->|::)\s*)*([A-Za-z_$][\w$]*)\s*\(/.exec(t)?.[1];
    if (n && this.o.distrust?.has(n)) return false;
    if (n === "isAuthenticated" && (this.o.doubt?.has("user") || this.o.doubt?.has(EVERYBODY))) return false; // passport only looks whether `req.user` is there
    if (n && this.coroutine && !awaited && PY_ASYNC.test(n) && !/^[\w.]+\.\w+\s*\(/.test(t)) return false;
    if (atTop(this.w.read, t) || atTop(this.w.enforce, t)) {
      if (this.lang === "python" && /\bjwt\.decode\s*\(/.test(t) && !this.decodes(c)) return false;
      if (/unverified/i.test(n ?? "")) return false;
      if (/equal|compare/i.test(t.slice(0, 400)) && !this.fair(t, c)) return false;
      if (this.lang === "js" && (/["']none["']/i.test(c) || this.ownKey(c))) return false;
      return !(this.lang === "js" && ASYNC_READ.test(t) && !this.awaited);
    }
    return !!n && (!!this.o.enforce?.has(n) || !!this.o.read?.has(n));
  }
  /** remembers the text that proved somebody known: for `a || b` (refused when true) each part, for `a && b` the weakest. */
  private prove(at: Span, when: boolean, depth = 0): void {
    if (this.proof.length > 64 || depth > 6) return;
    let { start, end } = at;
    while (start < end && /\s/.test(this.m[start]!)) start++;
    const no = /^(?:!(?!=)|not\b)\s*/.exec(this.m.slice(start, Math.min(end, start + 80)));
    const inner = this.m.slice(start + (no?.[0].length ?? 0), end).trim();
    if (no && !/&&|\|\||\band\b|\bor\b/.test(inner.replace(/^\([\s\S]*\)$/, ""))) return this.prove({ start: start + no[0].length, end }, !when, depth + 1);
    if (inner[0] === "(" && !no && inner[inner.length - 1] === ")") { let d = 0, k = start; for (; k < end; k++) { if (this.m[k] === "(") d++; else if (this.m[k] === ")" && --d === 0) break; } if (!this.m.slice(k + 1, end).trim()) return this.prove({ start: start + 1, end: k }, when, depth + 1); }
    const or = this.split({ start, end }, true), parts = or.length > 1 ? or : this.split({ start, end }, false);
    if (parts.length > 1) {
      if ((or.length > 1) !== when) { this.inTurn(parts, or.length > 1, (x) => { if (this.says(x).some(Boolean)) this.prove(x, when, depth + 1); }); return; }
      const weak = parts.find((x) => !STRONG.test(this.sources(x))) ?? parts[0]!;
      this.proof.push(this.sources(weak)); return;
    }
    this.proof.push(this.sources({ start, end }));
  }
  private sources(s: Span): string {
    const c = this.c.slice(s.start, Math.min(s.end, s.start + 2_000)).trim();
    return [c, ...[...this.m.slice(s.start, Math.min(s.end, s.start + 2_000)).matchAll(/(?<![.\w$])[$@]?[A-Za-z_$][\w$]*/g)].slice(0, 20).map((x) => this.k.from.get(x[0]) ?? "")].filter(Boolean).join("\n");
  }
  private awaited = true; private keyOfCaller = false;

  /** the parts of an expression around a top-level operator. */
  private split(s: Span, or: boolean): Span[] {
    const out: Span[] = [];
    let d = 0, from = s.start;
    for (let k = s.start; k < s.end; k++) {
      const c = this.m[k]!;
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]" || c === "}") d--;
      else if (d === 0) {
        let len = 0;
        if (this.lang !== "python" && ((or && c === "|" && this.m[k + 1] === "|") || (!or && c === "&" && this.m[k + 1] === "&"))) len = 2;
        else if ((this.lang === "python" || this.lang === "ruby" || this.lang === "php") && /\s/.test(this.m[k - 1] ?? " ") && this.m.startsWith(or ? "or" : "and", k) && !/\w/.test(this.m[k + (or ? 2 : 3)] ?? " ")) len = or ? 2 : 3;
        if (len) { out.push({ start: from, end: k }); from = k + len; k += len - 1; }
      }
    }
    out.push({ start: from, end: s.end });
    return out;
  }
  says(at: Span, depth = 0): Says {
    if (depth > 12) return NOTHING;
    let { start, end } = at;
    for (;;) { // blanks and one pair of parentheses around all of it
      while (start < end && /\s/.test(this.m[start]!)) start++;
      while (end > start && /\s/.test(this.m[end - 1]!)) end--;
      if (this.m[start] !== "(") break;
      let d = 0, k = start;
      for (; k < end; k++) { if (this.m[k] === "(") d++; else if (this.m[k] === ")" && --d === 0) break; }
      if (k !== end - 1) break;
      start++; end--;
    }
    const s = { start, end };
    if (start >= end || end - start > 4_000) return NOTHING;
    const or = this.split(s, true);
    if (or.length > 1) {
      const v = this.inTurn(or, true, (x) => this.says(x, depth + 1));
      return [v.every((x) => x[0]), v.some((x) => x[1])];
    }
    const and = this.split(s, false);
    if (and.length > 1) { const v = this.inTurn(and, false, (x) => this.says(x, depth + 1)); return [v.some((x) => x[0]), v.every((x) => x[1])]; }
    const t = this.m.slice(start, end);
    const no = /^(?:!(?!=)|not\b)\s*/.exec(t);
    if (no) { const v = this.says({ start: start + no[0].length, end }, depth + 1); return [v[1], v[0]]; }
    // a comparison at the top
    let d = 0;
    for (let k = start; k < end; k++) {
      const c = this.m[k]!;
      if (c === "(" || c === "[" || c === "{") { d++; continue; }
      if (c === ")" || c === "]" || c === "}") { d--; continue; }
      if (d !== 0) continue;
      const op = /^(?:===|!==|==|!=|<=|>=|is\s+not\b|is\b(?!\w)|instanceof\b|<(?![\w<])|>(?![\w>=]))/.exec(this.m.slice(k, k + 12))?.[0];
      if (this.lang === "python" && /^(?:not\s+in|in)\s/.test(this.m.slice(k, k + 10)) && /\s/.test(this.m[k - 1] ?? "")) { // `"user_id" not in session`
        const where = this.text({ start: k + /^(?:not\s+in|in)/.exec(this.m.slice(k, k + 10))![0].length, end }).trim(), what = this.c.slice(start, k).trim();
        if (!/^(?:self\.)?(?:request\.)?session$/.test(where) || (where === "session" && this.dbSession) || !/^["']/.test(what) || !personKey(what) || this.k.put.length || this.o.doubt?.has(EVERYBODY) || this.o.doubt?.has("session")) return NOTHING;
        return this.m[k] === "n" ? [false, true] : [true, false];
      }
      if (!op || (/^i/.test(op) && /[\w$]/.test(this.m[k - 1] ?? " ")) || (/^[<>]$/.test(op) && !/\s/.test(this.m[k - 1] ?? "")) || (op === "is" && this.lang !== "python" && this.lang !== "csharp" && this.lang !== "jvm")) continue;
      const l = { start, end: k }, r = { start: k + op.length, end };
      const lt = this.text(l).trim().replace(/^typeof\s+/, ""), rt = this.text(r).trim();
      const typeofL = /^typeof\b/.test(this.text(l).trim());
      if (op === "instanceof") { const v = this.kind(l) === "neg" || (this.kind(l) === "id" && /Response$/.test(rt)); return v ? [false, true] : NOTHING; }
      const typeofAny = typeofL || /^typeof\b/.test(rt);
      const eq = op === "===" || op === "==" || /^is(?!\s+not)/.test(op), ne = op === "!==" || op === "!=" || /^is\s+not/.test(op);
      if (!eq && !ne) { if (/^[<>]$/.test(op) && rt === "0" && this.kind(l) === "id") return op === ">" ? [true, false] : [false, true]; return NOTHING; }
      const cl = this.c.slice(l.start, l.end).trim(), cr = this.c.slice(r.start, r.end).trim();
      if (typeofAny) { // `typeof x === "undefined"`; the bare word undefined is no answer of typeof, and null is an "object"
        const word = /^["'](\w+)["']$/.exec(cr)?.[1], x = { start: l.start + this.text(l).indexOf(lt), end: l.end };
        if (!typeofL || !word || !/^(?:undefined|string|number|bigint)$/.test(word) || this.kind(x) !== "id" || (word === "undefined" && !this.emptyIs(x, "undefined", true))) return NOTHING;
        return (word === "undefined") === eq ? [false, true] : [true, false];
      }
      if (/^(?:true|True|TRUE)$/.test(rt)) { const v = this.says(l, depth + 1), b = YES_OR_NO.test(lt); return eq ? [v[0], b && v[1]] : [b && v[1], v[0]]; }
      const nullR = NULLISH.test(cr), nullL = !nullR && NULLISH.test(cl);
      const other = nullR ? l : nullL ? r : null;
      if (other) {
        const val = nullR ? cr : cl, strict = op.length === 3 || /^is/.test(op);
        if (/^(?:false|False)$/.test(val) && YES_OR_NO.test(this.text(other).trim()) && !/\?\.|&\.|\?->/.test(this.text(other))) { const v = this.says(other, depth + 1); return eq ? [v[1], v[0]] : v; }
        const kd = this.kind(other);
        if (kd === "neg" && !/^(?:null|undefined|nil|None|void 0)$/.test(val)) return NOTHING;
        if (kd === "id" && !this.emptyIs(other, val, strict)) return NOTHING; // the stranger's empty place is not equal to it
        const v: Says = kd === "id" ? [false, true] : kd === "neg" ? [true, false] : NOTHING; // `== null`
        return eq ? v : [v[1], v[0]];
      }
      const key = (s: Span) => this.kind(s) ?? (this.w.raw.test(this.c.slice(s.start, s.end)) && sentName(this.c.slice(s.start, s.end)) === "other" ? "raw" as const : null); // any header may carry a shared secret
      const kl = key(l), kr = key(r);
      const other2 = kl ? r : l;
      if ((kl || kr) && this.isSent(this.text(other2), this.c.slice(other2.start, other2.end))) return NOTHING;
      // `session?.user?.id !== post?.authorId`: nobody equals nothing. The person's side must fail when nobody is there, or
      // the other side must be written out
      if (kl === "id" || kr === "id") { const who = kl === "id" ? l : r, ot = kl === "id" ? r : l; if (!WRITTEN_OUT.test(this.c.slice(ot.start, ot.end).trim()) && !this.failsAlone(who)) return NOTHING; }
      else if (/\?\.|&\.|\?->|\|\||\?\?|\?:|\bor\b/.test(this.text(other2))) return NOTHING; // it may be empty, and so may what the caller sends
      const same = kl === "id" || kr === "id" || ((kl === "raw") !== (kr === "raw") && (kl === "raw" || kr === "raw") && !/^["'`]?\s*["'`]?$/.test(rt) && !/^["'`]/.test(rt));
      return same ? (eq ? [true, false] : [false, true]) : NOTHING;
    }
    // Ruby: `session[:user_id].nil?`, `current_user.blank?`, `.present?`
    const asks = this.lang === "ruby" ? /(?:&\.|\.)(nil|blank|present)\?$/.exec(t) : null;
    if (asks && !/&\.$/.test(asks[0].slice(0, 2)) && this.kind({ start, end: start + asks.index }) === "id") return asks[1] === "present" ? [true, false] : [false, true];
    const kd = this.kind(s);
    return kd === "id" ? [true, false] : kd === "neg" ? [false, true] : NOTHING;
  }

  /** is this what really stands there when nobody is signed in? A missing user is not equal to "" or false in most languages:
   *  `session["user"] == ""` turns nobody away. Only the value the place holds then counts; anything else is not known. */
  private emptyIs(s: Span, val: string, strict: boolean): boolean {
    const t = this.text(s).trim(), c = this.c.slice(s.start, s.end).trim(), root = /^[$@]?[A-Za-z_$][\w$]*/.exec(t)?.[0] ?? "";
    const from = this.k.from.get(root), whole = t === root, src = whole && from ? from : c; // where the value comes from
    const text = /^(?:""|''|``)$/.test(val), no = /^(?:false|False)$/.test(val), none = !text && !no && val !== "0";
    if (from?.startsWith(DIFFERS)) return none && !(this.lang === "js" && strict);
    if (val === "0" && COUNTED.test(t)) return !/\?\.|&\.|\?->/.test(t);
    switch (this.lang) {
      case "js": {
        if (!none) return false;
        if (!strict) return true; // `== null`, `== undefined`: both of them
        const optional = /\?\./.test(t), src1 = src.replace(/^\s*\(?\s*(?:await\s+)?/, "");
        if (val === "null") return !optional && (whole || !from) && GIVES_NULL.test(src1) && !/\?\.\w+\s*$/.test(src1) && !/(?:\)|\])\s*\)?\s*\??\.\w+\s*$/.test(src1);
        // undefined: a place of the request that nobody filled; `?.` over a user who is null gives undefined as well
        return GIVES_UNDEFINED.test(src1) || (optional && /\?\.[\w$]+\s*$/.test(t) && !/\?\.(?:user|data|session)\s*$/.test(t));
      }
      case "go": { // typed: only a value of type `any` (a context value, a session value) is nil and never "" or 0
        const any = /\.Value\s*\(|\.(?:Get|MustGet|Locals)\s*\(|\.Values\s*\[/.test(src) && !/\)\s*\.\s*\(\s*\*?[\w.]+\s*\)|\b(?:GetHeader|Header)\b|\.Header\.Get\s*\(|\bClaims\b/.test(src);
        return none ? true : !any;
      }
      case "php": return !strict || (none && !/(?:\?\?|\?:)\s*\S/.test(src.replace(/\?\?\s*null\b/, ""))) || (text && /\?\?\s*(?:''|"")/.test(src));
      case "python": return none || (text && /\.get\s*\([^()]*,\s*(?:""|'')\s*\)/.test(src));
      case "ruby": return none || (text && /\.to_s\s*$/.test(t));
      default: return none; // Java, Kotlin, C#
    }
  }
  /** `user.id`, `session.user.id`: reading it stops with an error when there is no user. */
  private failsAlone(s: Span): boolean {
    const t = this.text(s), m = /^(\s*[\s\S]*[\w)\]])(?:\.|->)\w+(?:\(\s*\))?\s*$/.exec(t);
    return !!m && !/\?\.|&\.|\?->|\?\?|\|\|/.test(t) && this.kind({ start: s.start, end: s.start + m[1]!.length }) === "id";
  }
  private learn(lhs: string, rhs: Span): void {
    // Go: a query for a list, and gorm's Find, find nothing without an error. The rows say something, the error does not
    if (this.lang === "go" && LISTS.test(chain(this.text(rhs))) && !ONE_ROW.test(chain(this.text(rhs))) && (!/\.(?:Select|SelectContext|Find|Scan|Pluck|Count)\s*\(/.test(chain(this.text(rhs))) || /\.(?:Select|SelectContext|Find|Scan|Pluck|Count)\s*\([^()]*&/.test(this.text(rhs)))) { for (const x of lhs.matchAll(/[A-Za-z_]\w*/g)) { this.k.ids.delete(x[0]); this.k.raws.delete(x[0]); this.k.negs.delete(x[0]); this.k.unsure.delete(x[0]); this.k.errOf.delete(x[0]); this.k.from.set(x[0], ""); } return; }
    const place = /(?:^|\()\s*(?:req|request|ctx|context|c|event|res|r|rq|_req|g|self)\b(?:\s+as\s[^()]{1,80}\))?[\w.?]*\.(\w+)\s*(\|\||\?\?|&&|or)?\s*$/.exec(lhs);
    if (place && PERSON_PLACE.test(place[1]!)) this.fill(place[1]!, lhs, rhs, !!place[2]);
    else if (/^\s*(?:req|request)\s*\[/.test(lhs)) this.filled.push({ name: "user", good: false });
    if (/^\s*[$@]?[\w$]+(?:\.|->)/.test(lhs) && /user|session|auth|principal/i.test(lhs) && this.k.put.length < 64) { const k = this.kind(rhs); if (k !== "id" || /\|\||\?\?|\?:|\bor\b/.test(this.text(rhs))) this.k.put.push(lhs.trim()); }
    if (/^\s*(?:request\.|self\.request\.)?(?:session|\$_SESSION)\s*\[/.test(lhs)) { const k = this.kind(rhs); if (k !== "id" || /\|\||\?\?|\bor\b/.test(lhs + this.text(rhs))) this.k.put.push(/^[^\[]*/.exec(lhs)![0].trim()); return; }
    const names = [...lhs.replace(/\b(?:const|let|var|val|final|my)\b/g, " ").matchAll(/([$@]?[A-Za-z_$][\w$]*)(\s*:(?!=))?/g)];
    const pattern = /^\s*(?:const|let|var)?\s*[{[(]/.test(lhs);
    let list = names.filter((x) => (pattern ? !x[2] : true)).map((x) => x[1]!);
    if (!pattern && !/,/.test(lhs)) list = this.lang === "python" || (this.lang === "js") || (this.lang === "jvm" && /:/.test(lhs)) ? list.slice(0, 1) : this.lang === "go" ? list.slice(0, 1) : list.slice(-1);
    if (/^\s*[\w$@]+(?:\.|->)/.test(lhs)) { const p = lhs.trim(); if (/^@/.test(p) || /user|session|auth/i.test(p)) list = [p.split(/\.|->/)[0]!]; else return; if (!/^@/.test(p)) return; }
    const t = this.text(rhs), c = this.c.slice(rhs.start, rhs.end);
    for (const n of list) { this.k.boxes.delete(n); this.k.ids.delete(n); this.k.negs.delete(n); this.k.raws.delete(n); this.k.sent.delete(n); this.k.helped.delete(n); this.k.many.delete(n); this.k.from.set(n, c.slice(0, 1_000)); }
    if (!DIGEST.test(t) && (SENT.test(c) || [...t.matchAll(/(?<![.\w$>])[$@]?[A-Za-z_$][\w$]*/g)].some((x) => this.k.sent.has(x[0]) && !list.includes(x[0])))) for (const n of list) this.k.sent.add(n);
    if (this.opened(t, c)) { for (const n of list) this.k.sent.add(n); return; }
    if (this.lang === "js" && /^(?!.*(?:\|\||\?\?))/s.test(t)) {
      const b = this.box(t.trim().replace(/^await\s+/, ""));
      if (b && b.part === null) { // all of it: there for everybody
        if (!pattern) { for (const n of list) this.k.boxes.set(n, b.from); return; }
        if (!/auth\./.test(b.from)) { for (const x of lhs.matchAll(/([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*(?=[,}=])/g)) if (PERSON.test(x[1]!)) this.k.ids.add(x[2] ?? x[1]!); return; }
        const d = /\bdata\s*(?::\s*([A-Za-z_$][\w$]*)\s*)?(?=[,}=])/.exec(lhs);
        if (d) { const n = d[1] ?? "data"; list = list.filter((x) => x !== n); this.k.boxes.set(n, b.from); }
        for (const n of list) { if (ERR_NAME.test(n)) { if (/getUser/.test(b.from)) this.k.negs.add(n); } else if (WHO_NAME.test(n)) this.k.ids.add(n); }
        return;
      }
    }
    const by = CALLEE.exec(t.slice(0, 600));
    if (by && (this.o.read?.has(by[2]!) || /\bauth\.$/.test(by[1]!))) for (const n of list) this.k.helped.add(n);
    if (/\.catch\s*\(|(?:\|\||\?\?)\s*(?!\s*(?:null|undefined|false|throw)\b|(?:""|''|``)\s*;?\s*$)/.test(c) && this.lang === "js") { if (this.isSent(t, c)) for (const n of list) this.k.sent.add(n); return; } // `sent || KEY` may be what was sent
    if (this.lang === "go" && list.length && (this.open(t) !== undefined || this.o.distrust?.has(by?.[2] ?? ""))) { this.waits(list, t, false); return; }
    const v = this.says(rhs);
    const root = this.kind(rhs);
    let kind: "id" | "raw" | null = root === "id" || root === "raw" ? root : null;
    if (v[0]) kind = "id";
    else if (v[1] && !pattern) { for (const n of list) this.k.negs.add(n); return; }
    if (kind !== "id" && (this.plain(t, c) || (this.lang === "js" && this.ownKey(c)))) { for (const n of list) this.k.sent.add(n); return; } // only says who he is
    if (!kind || kind === "raw") {
      const uses = this.w.raw.test(c) || [...t.matchAll(/[$@]?[A-Za-z_$][\w$]*/g)].slice(0, 80).some((x) => this.k.raws.has(x[0]));
      // something looked up with the credential (`users.byToken(token)`), not the credential cut to size
      const looked = uses && /[\w\])]\s*(?:\(|\[)/.test(t) && !UNPACKS.test(t) && !(this.lang === "python" && !this.decodes(c)) && !this.w.raw.test(c.replace(/\([\s\S]*$|\[[\s\S]*$/, "")) && !RAW_OP.test(t.replace(/^\s*await\s+/, "").replace(/[([][\s\S]*$/, "("));
      // a function nobody has read (`whoIs(token)`), or one that was read and proves nothing: what it hands back may be anything
      const bare = this.lang === "js" ? /^\s*(?:await\s+)?(?:[\w$]+\.)*([A-Za-z_$][\w$]*)\s*\(/.exec(t) : null;
      if (bare && (this.o.distrust?.has(bare[1]!) || !/\./.test(bare[0]))) { for (const n of list) this.k.sent.add(n); return; }
      if (uses) kind = looked ? "id" : "raw";
    }
    if (this.lang === "go" && list.length && this.waits(list, t, kind === "id")) return;
    if (!kind) return;
    if (kind === "id" && !(this.lang === "js" && (/^\s*(?:const|let|var)?\s*(?:\[\s*\[|\{\s*rows\s*:\s*\[)/.test(lhs) || (/^\s*(?:const|let|var)?\s*\[/.test(lhs) && !/\.(?:query|execute)\s*\(/.test(flat(t))))) && !(this.lang === "jvm" && !/\b(?:Optional|List|Collection|Set|Stream|var)\b/.test(lhs)) && MANY[this.lang]?.test(flat(t))) { for (const n of list) if (n !== "rowCount" && n !== "count") this.k.many.set(n, this.lang === "js" && !pattern && /\.(?:query|execute)\s*\(/.test(flat(t)) ? "result" : "list"); else this.k.ids.add(n); return; }
    for (const n of list) {
      if (n === "_" || n === "nil") continue;
      if (ERR_NAME.test(n) && (list.length > 1 || pattern || /^(?:err|error|\w+(?:Err|Error|_err|_error))$/.test(n))) { if (kind === "id" && /\(/.test(t) && !/\bgetSession\s*\(/.test(t)) this.k.negs.add(n); } // no session is no error there
      else if (list.length > 1 && pattern && !WHO_NAME.test(n)) continue;
      else (kind === "id" ? this.k.ids : this.k.raws).add(n);
    }
  }

  /** the index of the top-level "=" of an assignment, or -1. */
  private assign(s: Span): number {
    let d = 0;
    for (let k = s.start; k < s.end && k < s.start + 600; k++) {
      const c = this.m[k]!;
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]" || c === "}") d--;
      else if (d === 0 && c === "=" && !/[=!<>]/.test(this.m[k - 1] ?? "") && !/[=>~]/.test(this.m[k + 1] ?? "")) return k;
      else if (d === 0 && (c === "?" && this.lang === "js" && !/[?.]/.test(this.m[k + 1] ?? ""))) return -1;
    }
    return -1;
  }
  private writes(t: string, c = t): boolean {
    for (const x of t.matchAll(WRITES)) {
      const at = x.index!;
      let k = at; // what the call hangs on (`db.item?.`), read backwards and never further than 200 characters
      while (k > 0 && at - k < 200 && /[\w$@\])!?&.:>-]/.test(t[k - 1]!)) k--;
      if (DIGEST.test(t.slice(Math.max(0, at - 200), at)) && /^update/i.test(x[1]!)) continue;
      if (!NOT_A_WRITE.test(t.slice(k, at)) && !MAKES.test(t.slice(at, at + 80))) return true;
    }
    return this.rawSql(t, c);
  }
  /** SQL text run as it is, that is not a plain SELECT (or cannot be read). */
  private rawSql(t: string, c: string): boolean {
    let n = 0;
    for (const x of t.matchAll(RAW_SQL)) {
      if (++n > 40) return true;
      const before = t.slice(Math.max(0, x.index! - 80), x.index!), from = x.index! + x[0].length - (x[2] === "`" ? 1 : 0);
      if (NOT_DB.test(before) || /^\s*\)/.test(t.slice(from, from + 40))) continue;
      const arg = c.slice(from, from + 4_000), text = /^\s*(?:\w+\s*,\s*)?(?:sql\s*)?[rf]?(["'`])\s*([\s\S]*)/.exec(arg);
      if (text) { if (/^\(?\s*(?:select|with|show|explain|pragma|begin|set)\b/i.test(text[2]!)) { const e = text[2]!.indexOf(text[1]!); if (!/\b(?:insert\s+into|update\s+\S+\s+set|delete\s+from|truncate|drop|alter)\b/i.test(text[2]!.slice(0, e < 0 ? undefined : e))) continue; return true; } if (/^\w+\s*(?:into|from|table|\S+\s+set|\w+)\b/i.test(text[2]!) && /^(?:insert|update|delete|truncate|drop|alter|create|replace|merge|call|grant)\b/i.test(text[2]!)) return true; if (/^\$?(?:execute|query)Raw|^sql$/i.test(x[1]!)) return true; continue; }
      if (DB_NAME.test(before) || /^\$?(?:execute|query)Raw|^(?:statement|unprepared|affectingStatement)$/i.test(x[1]!)) return true;
    }
    return false;
  }
  /** a call that does something: none of its first words says it only looks or gets ready. */
  private acts(t: string, kept = false): boolean {
    const m = CALLEE.exec(t.slice(0, 600));
    if (!m || (!kept && NOT_A_WRITE.test(m[1]!))) return false;
    const w = wordsOf(m[2]!);
    if (!w.length || (w.length === 1 && w[0] === "abort") || PREPARES.has(w[0]!) || (kept && (LOOKS.has(w[0]!) || MAKES.test(m[2]!)))) return false;
    return !(w.length > 1 && LEADS.has(w[0]!) && TAILS.has(w[w.length - 1]!));
  }
  /** walks a list of statements; ok = everyone who is still here is known (or has been refused). */
  run(nodes: Node[], ok: boolean, inCases = false): { ok: boolean; out: boolean } {
    const entry = ok;
    let out = false;
    for (const n of nodes) {
      if (out && !inCases) break; // nothing below runs
      if (n.k === "stmt") {
        const t0 = this.text(n.at);
        if (inCases && /^(?:case|when|defa|else|in\b)/.test(t0) && n.at.end - n.at.start === 4) { ok = entry; out = false; continue; }
        if (out) continue;
        const r = this.stmt(n, ok);
        ok = r.ok; out = r.out;
        continue;
      }
      if (out) continue;
      if (n.k === "if") {
        // Rails: `return unless require_login`. The filter of the repo that is asked has sent the stranger away by then
        if (this.lang === "ruby" && this.mode === "filter" && !ok && this.o.enforce?.has(this.text(n.cond).trim().replace(/^!\s*/, ""))) { ok = true; this.saw = true; this.proof.push(this.sources(n.cond)); }
        this.awaited = !/^(?!.*\bawait\b)/s.test(this.text(n.cond)) || !ASYNC_READ.test(this.text(n.cond));
        const v = this.says(n.cond);
        this.awaited = true;
        if (!ok && this.writes(this.text(n.cond), this.c.slice(n.cond.start, n.cond.end))) this.bad = true;
        if (!ok && this.mode === "gate" && this.pass.test(this.text(n.cond))) this.bad = true;
        const save = this.k.copy();
        const said = this.said;
        const h = this.lang === "jvm" ? this.halves(n.cond) : null;
        if (h) this.halve(h[0]);
        const calls = this.vouch(n.cond);
        if (calls[0].length) this.k.passed(calls[0]);
        const in1 = h !== null && this.k.there && this.k.named;
        if (in1 && !ok) { this.saw = true; this.proof.push(this.sources(n.cond)); }
        const a = this.run(n.then, ok || v[0] || in1);
        const saidA = this.said; this.said = said;
        const afterA = this.k; this.k = save;
        if (h) this.halve(h[1]);
        if (calls[1].length) this.k.passed(calls[1]);
        const in2 = h !== null && this.k.there && this.k.named;
        if (in2 && !ok) { this.saw = true; this.proof.push(this.sources(n.cond)); }
        const b = n.else ? this.run(n.else, ok || v[1] || in2) : { ok: ok || v[1] || in2, out: false };
        this.k = a.out ? this.k : b.out ? afterA : Known.join(afterA, this.k);
        if (v[0] || v[1]) this.saw = true;
        if (v[1] && a.out) this.prove(n.cond, false); else if (v[0] && (!ok || b.out)) this.prove(n.cond, true); else if (v[1] && !ok) this.prove(n.cond, false);
        this.said = (saidA || a.ok || a.out) && (this.said || b.ok || b.out) && (saidA || this.said) && !(a.out && b.out);
        if (a.out && b.out) { out = true; ok = true; } else ok = a.out ? b.ok : b.out ? a.ok : a.ok && b.ok;
        continue;
      }
      if (n.k === "try") {
        const before = ok, entered = this.k.copy();
        const a = this.run(n.body, ok);
        // what the block found holds after it only when a catch that goes on leaves it that way
        let after = this.k;
        const cs = n.catches.map((x) => { this.k = Known.join(entered, after); const r = this.run(x, before); if (!r.out) after = a.out ? this.k : Known.join(after, this.k); return r; });
        this.k = after;
        const leaves = cs.every((x) => x.out);
        ok = a.out ? cs.length > 0 && !leaves ? before : true : leaves ? a.ok : a.ok && cs.filter((x) => !x.out).every((x) => x.ok);
        out = a.out && leaves;
        if (!leaves) this.said = false; // what was said may have been caught
        if (n.last) this.run(n.last, before);
        continue;
      }
      const save = this.k.copy();
      this.run(n.body, ok, n.cases);
      this.k = Known.join(save, this.k);
    }
    return { ok, out };
  }
  private stmt(n: Extract<Node, { k: "stmt" }>, ok: boolean): { ok: boolean; out: boolean } {
    let at = n.at;
    let t = this.text(at);
    for (const s of n.skip) t = t.slice(0, s.start - at.start) + " ".repeat(s.end - s.start) + t.slice(s.end - at.start);
    if (!t.trim()) return { ok, out: false };
    const bare = /^\s*(?:let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{1,200}|\*[\w.]+|(?:any|error|interface\s*\{\s*\}))?\s*$/.exec(t); // `let user;`, `var user *User`: nobody yet
    if (bare && (this.lang === "js" || this.lang === "go")) { this.k.forget(bare[1]!); this.k.from.set(bare[1]!, ""); }
    const ret = /^(?:return(?:@\w+)?|co_return)\b\s*/.exec(t);
    const thrown = /^(?:throw|raise)\b/.test(t);
    // `cond ? a : b`, `cond || refuse()`, `cond or abort(401)` as a statement of its own
    const body: Span = { start: at.start + (ret?.[0].length ?? 0), end: at.end };
    const eqAt = ret || thrown ? -1 : this.assign(at);
    this.awaited = /\bawait\b/.test(t) || !!ret;
    // Rails: `respond_to do |format|` with an answer for each format. Every one of them has to send the stranger away
    if (this.lang === "ruby" && this.mode === "filter" && !ok && /^respond_to\b/.test(t) && n.fns.length === 1) {
      const all = n.fns[0]!.nodes, no = (x: Node): boolean => {
        if (x.k === "if") return !!x.else && x.then.length > 0 && x.else.length > 0 && no(x.then[x.then.length - 1]!) && no(x.else[x.else.length - 1]!) && [...x.then, ...x.else].every((y) => y.k !== "stmt" || no(y));
        if (x.k !== "stmt") return false;
        const s = this.text(x.at), form = /^format\.\w+[!?]?\s*(?:\([^()]*\))?\s*/.exec(s);
        if (!form) return this.refuses(x.at, s);
        if (x.fns.length) return x.fns.length === 1 && x.fns[0]!.nodes.length > 0 && x.fns[0]!.nodes.every(no);
        const o = s.indexOf("{", form[0].length - 1), e = s.lastIndexOf("}");
        return o === form[0].length && e > o && this.refuses({ start: x.at.start + o + 1, end: x.at.start + e }, s.slice(o + 1, e).trim());
      };
      return { ok: all.length > 0 && all.length <= 24 && all.every((x) => x.k === "stmt" && /^format\./.test(this.text(x.at)) && no(x)), out: false };
    }
    const inner = (known: boolean) => {
      for (const f of n.fns) {
        // Go: the function that hands jwt.Parse its key. It has to be a key of our own and must not switch the check off
        if (this.lang === "go" && /\bfunc\s*\(\s*\w+\s+\*?(?:\w+\.)?Token\s*\)/.test(f.params) && /\.Parse\w*\s*\(/.test(t)) {
          const sk = n.skip[n.fns.indexOf(f)]!, b = this.text(sk), bc = this.c.slice(sk.start, sk.end);
          if (!this.pass.test(b) && !this.writes(b, bc) && !/None|Unsafe/.test(b) && ownKeyFunc(b, bc, /(\w+)\s+\*?(?:\w+\.)?Token\s*\)/.exec(f.params)![1]!) && !this.isSent(b, bc.replace(/\.Header\s*\[/g, "["))) continue;
          this.keyOfCaller = true;
        }
        const save = this.k.copy();
        const e = /\(?\s*(?:async\s*)?\(?\s*(\w*[eE]rr(?:or)?|e)\s*[,)]/.exec(f.params.slice(-160))?.[1];
        const checked = this.w.read.test(t) || this.w.enforce.test(t);
        if (e && checked) { this.k.negs.add(e); for (const x of f.params.slice(-160).matchAll(/[A-Za-z_$][\w$]*/g)) if (x[0] !== e && WHO_NAME.test(x[0]) && !/^verify|^auth/i.test(x[0])) this.k.ids.add(x[0]); }
        this.run(f.nodes, known);
        // the names of the function itself are its own; what it gave to names outside may have happened or not
        const own = new Set([...f.params.slice(-160).matchAll(/[$A-Za-z_][\w$]*/g)].map((x) => x[0]));
        for (const x of this.k.from.keys()) if (!save.from.has(x)) own.add(x);
        for (const x of own) if (!save.from.has(x)) this.k.forget(x);
        this.k = Known.join(save, this.k);
      }
    };
    const set = eqAt < 0 && this.lang === "js" ? /^\s*(?:(?:c|ctx|context)\.set\s*\(\s*["'`](\w+)["'`]\s*,|Object\.assign\s*\(\s*(?:req|request)\b)/.exec(this.c.slice(at.start, at.end)) : null;
    if (set?.[1] && PERSON_PLACE.test(set[1])) { const a = this.args(at.start + this.m.slice(at.start, at.end).indexOf("(") + 1, at.end)[1]; if (a) this.fill(set[1], set[0], a, false); }
    else if (set && !set[1]) this.filled.push({ name: "user", good: false });
    if (eqAt < 0 && !thrown) {
      const q = this.ternary(body);
      if (q) {
        const v = this.says(q.cond);
        if (v[0] || v[1]) { this.saw = true; this.prove(q.cond, v[0]); }
        const a = this.leaf(q.a, ok || v[0], !!ret), b = this.leaf(q.b, ok || v[1], !!ret);
        return { ok: ret ? true : a && b, out: !!ret };
      }
      const alt = ret ? [body] : this.split(body, true);
      if (alt.length >= 2) { // `known || refuse`, `session || token || ask_to_sign_in`
        const last = alt[alt.length - 1]!, v = this.says({ start: alt[0]!.start, end: alt[alt.length - 2]!.end }), rt = this.text(last).trim();
        if (/^(?:return|raise|throw)\b/.test(rt) || this.w.exit?.test(rt) || (this.mode === "filter" && this.refuses(last, rt))) { if (v[0]) { this.saw = true; this.prove({ start: alt[0]!.start, end: alt[alt.length - 2]!.end }, true); } return { ok: ok || v[0], out: false }; }
      }
    }
    // PHP: abort_unless(cond, 401), abort_if(cond, 401), throw_unless / throw_if
    const ab = this.lang === "php" ? /^(?:abort|throw)_(unless|if)\s*\(/.exec(t) : null;
    if (ab) {
      const args = this.args(at.start + ab[0].length, at.end);
      const v = args.length ? this.says(args[0]!) : NOTHING;
      const known = ab[1] === "unless" ? v[0] : v[1];
      if (known) { this.saw = true; this.prove(args[0]!, ab[1] === "unless"); }
      return { ok: ok || known, out: false };
    }
    inner(ok);
    if (thrown) return { ok: true, out: true };
    let e = this.w.enforce.exec(t);
    if (e && this.o.distrust?.has(/([\w$]+)\s*\($/.exec(e[0])?.[1] ?? "")) e = null;
    const own = this.o.enforce?.size && this.lang === "ruby" ? [/([a-z_]\w*[?!]?)(?![\w.:])/.exec(t)].find((x) => !!x && !t.slice(0, x.index).trim() && this.o.enforce!.has(x[1]!)) ?? undefined : this.o.enforce?.size ? [...t.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].slice(0, 20).find((x) => this.o.enforce!.has(x[1]!)) : undefined;
    if (e && this.lang === "ruby" && /http_(?:basic|token|digest)$/.test(e[0])) { // the block says whether the password is right
      const to = this.m.slice(at.start, at.start + 2_000), block = /\bdo\b\s*\|/.test(t) ? to.slice(0, (/\n\s*end\b/.exec(to)?.index ?? 0)) : t;
      if (!/secure_compare|==\s*(?!["']\s*["']|nil\b|true\b)|find_by|authenticate\b|compare|exists|valid|digest|lookup|verif/i.test(block.slice(e.index + e[0].length)) || /\|\s*true\b|\|\||\bor\b/.test(block.slice(e.index))) e = null;
    }
    const hit = own ?? e;
    if (hit) {
      const before = t.slice(0, hit.index!), after = t.slice(hit.index!);
      const sure = !/&&|\|\||\?(?!\.)|=>|\bfunction\b|\bor\b|\band\b/.test(before) && !/\)\s*\.\s*catch\s*\(|\boptional\s*[=:]\s*(?!(?:false|False)\b)/.test(after)
        && !(this.lang === "js" && (/["']none["']/i.test(this.c.slice(at.start, at.end)) || this.ownKey(this.c.slice(at.start, at.end)))) && (this.lang !== "python" || (this.decodes(this.c.slice(at.start, at.end)) && !(this.coroutine && !/\bawait\s+(?:[\w]+\.)*$/.test(before) && /^requires?_|^verify_api_key/.test(after))))
        && (this.lang !== "js" || SYNC_ENFORCE.test(after) || /\bawait\s+(?:[\w$]+\.)*$/.test(before) || !!ret) && !(n.fns.length && /^jwt\.verify/.test(after));
      if (sure) { ok = true; this.saw = true; this.proof.push(this.sources({ start: at.start + hit.index!, end: at.end })); }
    }
    if (eqAt >= 0) {
      const rhs = { start: eqAt + 1, end: at.end };
      const lhs = this.m.slice(at.start, eqAt).replace(/:$/, "");
      // `x = who() ?: throw ...`, `?? throw`, `or raise`, `.orElseThrow(`
      const rt = this.text(rhs), dead = /(?:\?:|\?\?|\|\||\bor\b)\s*(?:throw|raise|return|abort|halt)\b|\.orElseThrow\s*\(|!!\s*$/.exec(rt);
      const kept = !ok && this.mode === "handler" && (this.lang !== "js" || /^\s*await\b/.test(rt)) && this.acts(rt, true) && !this.named(rt.trim().replace(/^await\s+/, ""), this.c.slice(rhs.start, rhs.end).trim().replace(/^await\s+/, ""), true);
      if (!ok && (this.writes(rt, this.c.slice(rhs.start, rhs.end)) || kept)) this.bad = true;
      if (dead) { const v = this.says({ start: rhs.start, end: rhs.start + dead.index }); if (v[0]) { ok = true; this.saw = true; this.proof.push(this.sources(rhs)); } }
      if (this.mode === "gate" && this.pass.test(rt)) { this.passed = true; if (!ok) this.bad = true; }
      if (this.keyOfCaller) { this.keyOfCaller = false; return { ok, out: false }; }
      this.learn(lhs, rhs);
      return { ok, out: false };
    }
    if (this.lang === "go" && !ret && /\bParseWithClaims\s*\(/.test(t)) this.waits([], t, false);
    if (ret && this.lang === "go") this.handsOn(body);
    if (ret) { ok = this.leaf(body, ok, true, n.fns.length > 0 ? t.slice(ret[0].length) : undefined); return { ok: true, out: true }; }
    if (this.mode === "gate" && this.pass.test(t)) { this.passed = true; if (!ok) this.bad = true; return { ok, out: false }; }
    // `setTimeout(next, 0)`, `other(req, res, next)`: the way on is given to something that is not read here
    if (this.mode === "gate" && !ok && this.lang === "js" && /[(,]\s*next\s*[,)]/.test(t)) { this.passed = true; this.bad = true; }
    if (this.w.exit?.test(t.trim())) { // `redirect(secretUrl())` stops the handler and still gives something away
      if (!ok && this.mode === "handler" && /^\s*(?:await\s+)?(?:redirect|permanentRedirect|error|unauthorized|forbidden|notFound|abort|halt|error!)\b/.test(t) && !this.nothing(t, this.c.slice(at.start, at.end))) this.bad = true;
      return { ok: true, out: true };
    }
    if (this.mode === "filter" && !ok && this.lang !== "python" && this.lang !== "ruby" && this.pass.test(t)) this.bad = true;
    if (this.mode === "filter" && this.refuses(at, t)) return { ok: true, out: false };
    if (!ok && this.mode === "handler") {
      const c = this.c.slice(at.start, at.end), stops = this.refuses(at, t);
      if (this.writes(t, c) || (n.fns.length === 0 && this.acts(t) && !stops && !SENDS.test(t) && !(this.answers(t) && this.nothing(t, c))) || ((SENDS.test(t) || ERR_HELPER.test(CALLEE.exec(t.slice(0, 600))?.[2] ?? "")) && !stops && !this.nothing(t, c))) this.bad = true;
      this.said = stops || (this.said && /^(?:await\s+)?(?:res(?:ponse)?\.(?:end|send)\(\s*\)|(?:console|log\w*|slog)\b)/.test(t));
    }
    return { ok, out: false };
  }
  /** is the first argument of this call the answer itself? `ctx` is one only where the framework says so. */
  private answers(t: string): boolean {
    const a = /^\s*(?:await\s+)?[\w$.]+\s*\(\s*(\w+)\s*[,)]/.exec(t)?.[1];
    return !!a && (/^(?:w|rw|res|reply|response|writer)$/.test(a) || (/^(?:c|ctx)$/.test(a) && new RegExp(this.lang === "go" ? `\\b${a}\\s+\\*?(?:gin\\.Context|echo\\.Context|fiber\\.Ctx)\\b` : `^[^{]{0,200}\\(\\s*${a}\\b[^{]{0,200}=>`).test(this.m.slice(0, 2_000))));
  }
  /** a refusal that happens for certain: not one behind `flag &&`, inside a `? :`, or a redirect to an address worked out. */
  private refuses(s: Span, t: string): boolean {
    const c = this.c.slice(s.start, s.end);
    if (this.lang === "ruby") {
      // `head :unauthorized, "WWW-Authenticate" => "..."`: headers only, and `redirect_to signin_path(back_url: url)`
      if (/^\s*head\s*\(?\s*(?::(?:unauthorized|forbidden)|40[13])\b[^()\[\]#]*\)?\s*$/.test(c)) return true;
      const to = /^\s*redirect_to\s*\(?\s*(?:new_)?(?:log_?in|sign_?in|(?:\w+_)?session)\w*_(?:path|url)\s*\(([^()]*)\)\s*\)?\s*$/.exec(t);
      if (to && to[1]!.split(",").every((x) => { const v = /(?:=>|\w:)\s*(?:(\w+)|["'][^"']*["'])\s*$/.exec(x); return !!v && (!v[1] || (this.k.from.get(v[1]) ?? "-").replace(DIFFERS, "").split("\n").every((y) => /^\s*(?:request\.\w+|url_for\b[^\n]*|params\b[^\n]*)\s*$/.test(y))); })) return true;
    }
    if (!(this.w.refuse.test(t) || (!!this.o.refuses?.size && [...t.matchAll(/([A-Za-z_]\w*)\s*\(/g)].slice(0, 8).some((x) => this.o.refuses!.has(x[1]!))) || (this.lang === "ruby" && this.w.refuse.test(c)))) return false;
    if (this.split(s, true).length > 1 || this.split(s, false).length > 1 || this.ternary(s)) return false;
    if (REDIRECT.test(t) && !/\b40[13]\b|[uU]nauthori[sz]ed|[fF]orbidden/.test(t)) return this.nothing(t, c);
    if (this.o.refuses?.size && [...t.matchAll(/([A-Za-z_]\w*)\s*\(/g)].slice(0, 8).some((x) => this.o.refuses!.has(x[1]!))) return true; // read already
    return /^\s*(?:throw|raise)\b/.test(t) || this.nothing(t.replace(/^\s*return\b\s*/, ""), c.replace(/^\s*return\b\s*/, ""));
  }
  /** an early answer that gives a stranger nothing: the whole of it is on the short list of answer.ts. */
  private nothing(t: string, c: string): boolean { return harmless(t.trim(), c.trim(), this.lang as AnswerLang); }

  /** a value handed back: in a handler unknown callers may get errors only; in a gate only the pass counts. */
  private leaf(s: Span, ok: boolean, returned: boolean, seen?: string): boolean {
    const t = (seen ?? this.text(s)).trim(), c = this.c.slice(s.start, s.end).trim();
    const e = this.w.enforce.test(t);
    if (this.mode === "gate") { if (this.pass.test(t)) { this.passed = true; if (!ok) this.bad = true; } const stops = ok || /^\s*(?:throw)\b/.test(t) || this.refuses(s, t);
      // `return pass`, `return other(req, res, next)`: handed on to something that is not read here
      if (!stops && returned && !this.nothing(t, c) && !SENDS.test(t)) this.bad = true;
      return stops; }
    if (ok || !returned) { if (!ok && this.writes(t, seen ? t : c)) this.bad = true; return ok || this.refuses(s, t) || !!this.w.exit?.test(t); }
    if (this.mode === "filter") { if (!this.refuses(s, t) && !this.w.exit?.test(t)) { if (e) { this.saw = true; return true; } this.bad = true; } return true; }
    if (seen !== undefined && /\{\s*\}/.test(t.replace(/\s+/g, " "))) return true; // `return wrap(async () => { ... })`: the inner function was read
    if (!this.nothing(this.text(s).trim(), c)) this.bad = true;
    return true;
  }
  private args(from: number, end: number, m = this.m): Span[] {
    const out: Span[] = [];
    let d = 0, s = from;
    for (let k = from; k < end; k++) {
      const c = m[k]!;
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]" || c === "}") { if (d === 0) { out.push({ start: s, end: k }); return out; } d--; }
      else if (c === "," && d === 0) { out.push({ start: s, end: k }); s = k + 1; }
    }
    return out;
  }
  private ternary(s: Span): { cond: Span; a: Span; b: Span } | null {
    if (this.lang === "go" || this.lang === "python" || s.end - s.start > 4_000) return null;
    let d = 0, q = -1;
    for (let k = s.start; k < s.end; k++) {
      const c = this.m[k]!;
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]" || c === "}") d--;
      else if (d !== 0) continue;
      else if (c === "?" && q < 0) { if (/[?.:]/.test(this.m[k + 1] ?? "") || this.m[k - 1] === "?") { k++; continue; } if (this.lang === "ruby" && !/\s/.test(this.m[k - 1] ?? "")) continue; q = k; }
      else if (c === ":" && q >= 0 && this.m[k + 1] !== ":" && this.m[k - 1] !== ":") return { cond: { start: s.start, end: q }, a: { start: q + 1, end: k }, b: { start: k + 1, end: s.end } };
    }
    return null;
  }
}
/** a check that asks for more than a signed-in caller. */
const STRONG = /admin|role|staff|superuser|owner|api_?key|sign(?:ature|ed)|hmac|digest/i;
/** `ApiKey.exists?(token: t)`, `keys.has(t)`, `in_array($t, $keys)`: looked up by the credential in something that is kept. */
function inStore(t: string, name: string, at: number): boolean {
  return /^(?:exists|includes?|contains(?:Key)?|ContainsKey|Contains|has|find\w*|lookup\w*|any)$/.test(name) ? /[\w\])?!](?:\??\.|->|::)\s*$/.test(t.slice(0, at)) : /^(?:in_array|array_key_exists)$/.test(name);
}
/** does the pattern stand in the expression itself, and not inside the arguments of another call? */
function atTop(re: RegExp, t: string): boolean {
  for (let from = 0, n = 0; n < 6; n++) {
    const m = re.exec(t.slice(from));
    if (!m) return false;
    const at = from + m.index;
    let d = 0;
    for (let k = 0; k < at; k++) { const c = t[k]; if (c === "(" || c === "[" || c === "{") d++; else if (c === ")" || c === "]" || c === "}") d--; }
    if (d <= 0) return true;
    from = at + 1;
  }
  return false;
}
/** calls that hand back a promise: without `await` the promise itself is always there. */
const ASYNC_READ = /(?<![\w$])(?:getServerSession|currentUser|getSession|getIronSession|getToken|auth\.(?:getUser|getSession)|auth\.api\.getSession|auth)\s*\(/;
const SYNC_ENFORCE = /^(?:[\w$]+\.)*(?:jwt\.verify|constructEvent)\s*\(|^verify\s*\(|^(?:wh|webhook|svix)\.verify\s*\(/;

/** The function a handler or middleware text stands for: past its signature, down to the body that does the work. */
function entry(m: string, r: BraceReader, lang: FlowLang, pair: Int32Array): Node[] {
  let i = 0;
  if (lang === "js") { // a whole file (Next.js pages): the function it exports
    const x = /(?:^|[\n;}])[ \t]*export[ \t]+default[ \t]+(?:([A-Za-z_$][\w$]*)[ \t]*(?:;|\n|$))?/.exec(m);
    if (x) {
      i = x.index + x[0].length;
      if (x[1] && !/^(?:async|function|class)$/.test(x[1])) { const d = new RegExp(`(?:^|[\\n;}])[ \\t]*(?:export[ \\t]+)?(?:async[ \\t]+)?(?:function[ \\t]*|(?:const|let|var)[ \\t]+)${x[1].replace(/\$/g, "\\$")}\\b`).exec(m); if (!d) return []; i = d.index + d[0].length; }
    } else if (/^\s*import\b/.test(m)) return [];
  }
  for (;;) { // annotations, attributes and blanks in front
    while (i < m.length && /[\s;]/.test(m[i]!)) i++;
    if (m[i] === "[" && (lang === "csharp" || lang === "php")) { i = pair[i]! + 1; continue; }
    if (m[i] === "@" || (m[i] === "#" && m[i + 1] === "[")) { const a = /^(?:@[\w.]+|#)/.exec(m.slice(i, i + 200))![0].length; i += a; while (/[ \t]/.test(m[i] ?? "")) i++; if (m[i] === "(" || m[i] === "[") i = pair[i]! + 1; continue; }
    break;
  }
  for (let k = i; k < m.length; k++) {
    const c = m[k]!;
    if (c === "(" || c === "[") { k = pair[k]!; continue; }
    if (c === ";" && lang !== "js") break;
    if (c === "=" && m[k + 1] === ">") { // an arrow: its block, or its one expression
      let b = k + 2; while (b < m.length && /\s/.test(m[b]!)) b++;
      if (m[b] === "{") return r.block(b + 1, pair[b]!, 0);
      let e = m.length; while (e > b && /[\s;,)]/.test(m[e - 1]!) && m[e - 1] !== ")") e--;
      return [{ k: "stmt", at: { start: b, end: e }, fns: [], skip: [] }];
    }
    if (c === "{") {
      const p = m.slice(Math.max(0, k - 40), k).trimEnd().slice(-1);
      if (/[<:|&,=(]/.test(p)) { k = pair[k]!; continue; }
      return r.block(k + 1, pair[k]!, 0);
    }
    if (c === "=" && lang === "js") break; // `export const POST = wrap(async (req) => { ... })`
  }
  const out = r.block(i, m.length, 0);
  return out.slice(0, 1);
}

/** One name or chain (`a.b.c`) longer than this is no code a person wrote; the patterns here would read it slowly. */
const MAX_RUN = 600;
/** the text with the filling of long strings turned into blanks; null when a name or chain in the code itself is that long. */
function shortRuns(t: string, strings: boolean): string | null {
  let out = "", from = 0, start = 0, same = true;
  for (let i = 0; i <= t.length; i++) {
    const c = t.charCodeAt(i);
    if (i < t.length && c > 32 && c !== 40 && c !== 41 && c !== 91 && c !== 93 && c !== 123 && c !== 125 && c !== 34 && c !== 39 && c !== 96) { if (c !== 120) same = false; continue; }
    if (i - start > MAX_RUN) { if (!strings && !same) return null; out += t.slice(from, start) + " ".repeat(i - start); from = i; }
    start = i + 1; same = true;
  }
  return from ? out + t.slice(from) : t;
}
const memo = new Map<string, string | null>();
let doubted: ReadonlySet<string> = new Set();
/** reads one language of a repo with the names its own code fills by guess (doubt.ts): they say nothing about the caller. */
export function doubting<T>(names: ReadonlySet<string>, read: () => T): T {
  const before = doubted;
  doubted = names;
  try { return read(); } finally { doubted = before; }
}
/** true = nobody unknown gets to the work (or past the middleware). Anything unread or unsure is false. */
export function holds(code: string, masked: string, lang: FlowLang, mode: FlowMode = "handler", o: FlowOptions = {}): boolean { return proof(code, masked, lang, mode, o) !== null; }
/** the same question; the answer is the text of the checks that did it (which KIND of check stands there), or null. */
export function proof(code: string, masked: string, language: FlowLang, mode: FlowMode = "handler", o: FlowOptions = {}): string | null {
  if (masked.length > MAX_TEXT || code.length !== masked.length) return null;
  if (doubted.size && language !== "js") o = { ...o, doubt: doubted };
  const plain = !o.enforce?.size && !o.read?.size && !o.distrust?.size && !o.refuses?.size && !o.pass && !o.doubt?.size && !o.always?.size;
  const key = plain ? `${language}${mode}${o.refuse ? 1 : 0}\0${code}` : "";
  if (plain) { const hit = memo.get(key); if (hit !== undefined) return hit; }
  let res: string | null = null;
  const short = shortRuns(masked, false);
  if (short === null) { if (plain) memo.set(key, null); return null; }
  masked = short; code = shortRuns(code, true)!;
  const lang = language === "kotlin" ? "jvm" : language;
  try {
    let nodes: Node[];
    if (lang === "python") nodes = readPython(masked);
    else if (lang === "ruby") nodes = readRuby(masked);
    else { const pair = brackets(masked); if (!pair) throw new Bail(); nodes = entry(masked, new BraceReader(masked, lang, pair, language === "csharp" || language === "jvm"), lang, pair); }
    if (mode === "gate" || (mode === "filter" && lang === "go")) nodes = innermost(nodes, masked);
    const w = new Walk(masked, code, lang, mode, o);
    if (lang === "php" && mode === "handler") w.given();
    const r = w.run(nodes, false);
    const ends = r.ok || r.out || w.refused;
    if (!w.bad && w.saw && (mode === "gate" ? w.passed : ends)) res = w.proof.join("\n");
  } catch (e) { if (!(e instanceof Bail) && !(e instanceof RangeError)) throw e; }
  if (plain) { if (memo.size > 4_000) memo.clear(); memo.set(key, res); }
  return res;
}
/** does this function write or delete something? It stands in front of a check, so the check comes after that. */
export function writesSomething(code: string, masked: string, language: FlowLang): boolean {
  const m = masked.slice(0, MAX_TEXT), short = shortRuns(m, false);
  return short === null || masked.length > MAX_TEXT || new Walk(short, shortRuns(code.slice(0, m.length), true)!, language === "kotlin" ? "jvm" : language, "handler", {}).works();
}
/** Go: does this helper hand back a token or a user although verifying it may have failed, and not say so? */
export function losesError(code: string, masked: string, distrust: ReadonlySet<string>): boolean {
  if (masked.length > MAX_TEXT || code.length !== masked.length) return true;
  const short = shortRuns(masked, false), pair = short === null ? null : brackets(short), unread = /\bjwt\w*\.|[vV]erif/.test(masked);
  if (short === null || !pair) return unread;
  try {
    const w = new Walk(short, shortRuns(code, true)!, "go", "handler", { distrust });
    w.run(entry(short, new BraceReader(short, "go", pair, false), "go", pair), false);
    return w.leaks;
  } catch (e) { if (!(e instanceof Bail) && !(e instanceof RangeError)) throw e; return unread; }
}
/** what the function puts into the places that say who is calling (`req.user = ...`); null = it could not be followed. */
export function fills(code: string, masked: string, language: FlowLang, o: FlowOptions = {}): { name: string; good: boolean }[] | null {
  if (masked.length > MAX_TEXT || code.length !== masked.length) return null;
  const short = shortRuns(masked, false), lang = language === "kotlin" ? "jvm" : language;
  if (short === null) return null;
  masked = short; code = shortRuns(code, true)!;
  try {
    let nodes: Node[];
    if (lang === "python") nodes = readPython(masked); else if (lang === "ruby") nodes = readRuby(masked);
    else { const pair = brackets(masked); if (!pair) return null; nodes = entry(masked, new BraceReader(masked, lang, pair, language === "csharp" || language === "jvm"), lang, pair); }
    const w = new Walk(masked, code, lang, "gate", o);
    w.run(nodes, false);
    return w.filled;
  } catch (e) { if (!(e instanceof Bail) && !(e instanceof RangeError)) throw e; return null; }
}
type Kind = "session" | "admin" | "api_key" | "signature";
const KIND_WORDS: [Kind, RegExp][] = [["signature", /sign|verif|hmac|digest|equal|event|webhook|unmarshal|svix|compare/i], ["admin", /admin|role|staff|superuser|owner|\bperm|has_perm|permission|can\s*\(|authorize|denies|allows|policy/i], ["api_key", /api[-_]?key/i]];
/** the kind a route may be given: the one its text names only when the check that held is of that kind, else plain sign-in. */
export function provenKind(p: string, claimed: Kind): Kind {
  if (claimed === "session" || KIND_WORDS.some(([k, re]) => k === claimed && re.test(p))) return claimed;
  return /api[-_]?key/i.test(p) ? "api_key" : "session";
}
/** an `if` in front that may hand something else back (`if open { return next }`): the function below is not the only way. */
const leavesEarly = (n: Node, m: string): boolean => n.k !== "stmt" && (n.k !== "if" || [...n.then, ...(n.else ?? [])].some((x) => x.k !== "stmt" || x.fns.length > 0 || /^(?:return|throw|panic)\b/.test(m.slice(x.at.start, x.at.start + 8))));
/** `func(next) { return func(w, r) { ... } }`, `(opts) => (req, res, next) => { ... }`: the function that sees the request. */
function innermost(nodes: Node[], m: string): Node[] {
  for (let hop = 0; hop < 4; hop++) {
    const last = nodes[nodes.length - 1];
    if (!last || last.k !== "stmt" || last.fns.length !== 1 || !/^return\b/.test(m.slice(last.at.start, last.at.start + 7)) || nodes.some((n) => leavesEarly(n, m))) break;
    nodes = last.fns[0]!.nodes;
  }
  return nodes;
}
