/**
 * A file too large to be read as code (over 512 KB) is nearly always written by a generator: messages, tables, an API
 * description. It must not put a whole language in doubt when nothing in it can touch a sign-in check. This looks through
 * the raw text for the three ways it could: it fills a place that says who is calling, it writes a function with the name
 * of a check, or it has a say in which routes and checks there are. One hit, and everything stays in doubt as before.
 * Raw text, comments and strings included: a hit too many only costs answers, never makes one wrong. Each pattern is one
 * pass without nesting. Files over 8 MB are not looked through.
 */
export const MAX_ASIDE_BYTES = 8 * 1024 * 1024;

/** puts somebody, or something, where a check looks for the caller. */
const FILLS = /\b(?:g|request|req|ctx|c|res|event|r|_req|self)\s*\??\.\s*(?:state\s*\.\s*|locals\s*\.\s*|request\s*\.\s*)?(?:user|current_user|currentUser|auth|session|account|principal|identity|role|claims|is_admin|isAdmin|user_id|userId|uid)\s*(?:\|\||\?\?|&&)?=(?![=>])|\bsession\s*\[|\$_SESSION\b|\bWithValue\s*\(|\.(?:Set|Locals|set)\s*\(\s*["'`]?\w{0,60}(?:[uU]ser|[aA]uth|[sS]ession|[cC]laims|[rR]ole|[pP]rincipal|[iI]dentity)|\b[A-Z]\w*\.(?:current|user)\s*=(?!=)|\bObject\.assign\s*\(\s*(?:req|request)\b|\bAuth::|\bauth\s*\(\s*\)|\bsetAuthentication\s*\(|\bSecurityContext|\bHttpContext\s*\.\s*User\b/;
/** a function or class with the name of a check, or of what a check asks. */
const CHECKS = /\b(?:def|function|func(?:\s*\([^()\n]{0,80}\))?|class|fun|fn|const|let|var|void|bool(?:ean)?|Boolean|String|Object|Task|static|exports\.)\s*(?:self\.)?\w{0,60}(?:[rR]equire[A-Z_]|[eE]nsure[A-Z_]|[aA]uthenticat|[aA]uthori[sz]|[aA]uth(?:Middleware|Guard|Filter|Handler|_required|_middleware|_guard)|[wW]ithAuth|[cC]heck_?(?:[aA]uth|[sS]ession|[aA]dmin|[tT]oken|[aA]pi)|[vV]erify_?\w{0,30}(?:[tT]oken|[jJ][wW][tT]|[sS]ession|[sS]ignature|[aA]pi|[aA]uth|[uU]ser)|[vV]alidate_?(?:[tT]oken|[sS]ession|[aA]pi|[aA]uth|[uU]ser)|[lL]ogin_?[rR]equired|[iI]s_?(?:[aA]dmin|[lL]ogged|[sS]igned)|[lL]ogged_?[iI]n|[sS]igned_?[iI]n|[cC]urrent_?[uU]ser|[uU]serFrom|[cC]laimsFrom|FromContext|[gG]uard\b|[pP]rotect|has_perm|[hH]as(?:Role|Permission))/;
/** routes, middleware, filters and the rules of a framework. */
const RULES = /\bmiddleware|\bMIDDLEWARE\b|\bRoute::|\b(?:skip_|prepend_|append_)?(?:before|around)_(?:action|filter|request)\b|\.routes\.draw\b|\.Use\s*\(|\b(?:app|router|r|e|api|server|fastify)\s*\.\s*use\s*\(|\.(?:Group|HandleFunc|Handle|MapControllers|MapGet|MapPost)\s*\(|@(?:\w+\.)?(?:route|get|post|put|patch|delete|before_request|login_required)\s*\(|\b(?:permitAll|AllowAnonymous|AllowAny|SecurityFilterChain|HttpSecurity|WebSecurity|dependency_overrides|permission_classes|DEFAULT_PERMISSION_CLASSES|AUTHENTICATION_BACKENDS|LOGIN_EXEMPT\w*)\b|@(?:RestController|Controller|RequestMapping|(?:Get|Post|Put|Patch|Delete)Mapping|PreAuthorize|Secured|RolesAllowed|ControllerAdvice)\b|\[\s*(?:Authorize|ApiController|Http(?:Get|Post|Put|Patch|Delete))\b/;

/** true = no sign-in check of the app can depend on this text. */
export function aside(text: string): boolean { return text.length <= MAX_ASIDE_BYTES && !FILLS.test(text) && !CHECKS.test(text) && !RULES.test(text); }
